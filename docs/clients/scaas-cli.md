# `scaas`: the command line over `scaas-sdk`

`scaas` is the command line of the SDK and, PLANNED, of the app cores above it: one command per call, a thin client with no
logic of its own, and the reference client of the SDK's end-to-end tests. Status: **BUILT** where a section says so (plan T22 of the SDK plan and its gaps of
2026-11-21; crate `clients/scaas-cli`, binary `scaas`), the rest SPECIFIED or PLANNED. Design, reasons and the owner's
rulings of 2026-11-27 on its questions: spec [2026-11-27-scaas-cli.md](../superpowers/specs/2026-11-27-scaas-cli.md), whose appendix lists every command;
the means are the T22 controller calls under [CLI-SDK-0017](../decisions/CLI-SDK-0017.md)
in decisions.md. UNAUDITED.

**Contents**

1. [Scope](#1-scope)
2. [Commands](#2-commands)
3. [Output, errors and exit codes](#3-output-errors-and-exit-codes)
4. [Secrets](#4-secrets)
5. [Chain profiles, user profiles and the profile root](#5-chain-profiles-user-profiles-and-the-profile-root)
6. [Features](#6-features)
7. [Tests](#7-tests)
8. [Not built](#8-not-built)

## 1. Scope

<a id="CLI-SDK-0017"></a>**CLI-SDK-0017** — **The CLI `scaas` is a thin client of the SDK and of the app cores above it** (BUILT
for the SDK: `clients/scaas-cli`, tests `clients/scaas-cli/tests/cli.rs`, `tests/e2e.rs`; the means are the T22 controller
calls in decisions.md, CLI-SDK-0017; PLANNED for the app cores, owner 2026-11-27, §8). One subcommand per SDK call or app-core call, named
flags, JSON or a table; it shows the review and the quote and asks before submitting. Passphrases, words and keys come from the
terminal without echo or from a file descriptor, never from the command line or the environment; nothing secret is printed except a
new seed's one reveal. Every command runs inside one user profile of the root it shares with the TUI and the app
([CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016); §5), holds no logic of its own and
serves as the reference client of the SDK's end-to-end tests. Its chain profiles are pinned (owner 2026-11-17): compiled in or digest-pinned in a release build; a chain profile file only in a development build that says so on every run; a profile's settings may add a credential by file and lower caps, never change a `chain_uid`, a contract or an RPC list (the overlay of the same rule is withdrawn into them, plan W6); a release build compiles in the chain profiles of the chains
[chain-support.md](../networks/chain-support.md) marks for release (owner 2026-11-27). It links the app cores `pqvault-core` and
`pqchat-core`, each behind its own feature, and `scaas-matrix` for PqChat's Matrix transport (owner 2026-11-27); every app-core
write is signed only after the confirm ([CLI-SDK-0036](../decisions/CLI-SDK-0036.md)). It shares its call and action names with
`scaas-tui`; neither calls the other.

The interactive front-end over the same SDK is `scaas-tui` ([CLI-TUI-0001](scaas-tui.md#CLI-TUI-0001)); the CLI runs one call per
command, or one per line in a session. Where the CLI sits among the client crates: [stack.md](stack.md).

## 2. Commands

**BUILT.** `scaas [options] <group> <call> [--flag value…]`. The group is the SDK module (`sdk`, `vault`, `account`, `wallet`,
`confidential`, `dex`, `admin`, `op`, `app-core`) or the SDK type a call belongs to (`prepared`, `registry-write`,
`prepared-order`, `seed-backup`, `keystore`, `ua-line`, `signed-op-blob`, `registration-blob`, `subscription`, `subject-key`,
`msig-structure`, `op-state`, `gas-table`, `import-review`), and `profile` for the calls of `UserProfiles` and `UserProfile`; the
call is the SDK call's name with `-` for `_` (`Wallet::prepare_pay` is `wallet prepare-pay`, `UserProfile::set_passphrase` is
`profile set-passphrase`, owner 2026-11-28). There are 561
commands; `scaas commands` (no data directory needed) lists
each one with its SDK call, its flags, its secret descriptors and its confirm class, and the SDK calls without a command with
their reason. One table in `src/calls.rs` produces the dispatch, that list and the flags.

- **Flags.** A request struct's fields, flattened, or one flag per parameter; `--a.b x` sets a nested field; a repeated flag is
  a list; a value in `{…}` or `[…]` is JSON; other values are read as the SDK field's type asks (number, bool, text, `0x` hex
  bytes). `-` and `_` are the same in a flag's name. An unknown flag is refused.
- **A record that holds a salt** (a taxed payment's reference, an invoice, a credit) is given as `--<name>-file <path>`, a file
  its owner alone can open (`FileUnreadable` else), or `--<name>-file -` for stdin, whose confirm is then answered on the
  terminal or by `--yes`; an inline value that holds a `salt` is `Argument`, the value not echoed.
- **A refusal quotes no secret that was typed** (test `no_secret_flag_exists`, `salt_never_in_a_flag`): of `--<name>=<value>`
  before the group it says the name alone, of a word with no flag or of one that names no command nothing, and of a value of the
  wrong type in a record that can hold a salt nothing. The process list of the machine has shown the words already.
- **Options** before the group: `--data-dir <dir>` (the profile root, §5), `--profile <name>`, `--profile-hidden`,
  `--profile-hidden-match <match>`, a secret's descriptor `--<name>-fd <n>` (`--profile-passphrase-fd`, `--profile-name-fd`,
  `--passphrase-fd`, …; §4), `--chain-profiles <file>` (a `dev-chain-profiles` build only),
  `--unlock <seed>` with `--passphrase-fd <n>`, `--app <file>` (the `AppDesc` JSON of the `app-core` group),
  `--path <SubmitPath>` (a name or JSON; default `Auto` without a payer), `--json`, `--yes`, `--as <name>` (a session).
  `--overlay` is withdrawn (`UnknownFlag`): `profile set-settings --file` replaces it.
- **The `profile` group** (BUILT, plan W6; spec [2026-11-27-user-profiles.md](../superpowers/specs/2026-11-27-user-profiles.md)
  §13, owner 2026-11-28 on its names): `list`, `create`, `create-hidden`, `hidden-matches`, `delete-locked`, `rebuild-index`,
  `purge-tombstones`, `import-preview`, `import`, `migrated-seeds`, `set-passphrase`, `change-passphrase`, `hide`, `show`,
  `rename`, `enable-platform-unlock`, `disable-platform-unlock`, `delete-preview`, `delete`, `settings`, `set-settings`, `export`,
  `accept-rollback`; `import-review name | hidden | settings | seeds | accounts` over a session's review (an endpoint of its `settings`,
  and of the ones `import-preview` answers, is its host and `plain_http`: true where what is sent there can be read and changed on its way). `list`, `create`, `create-hidden`,
  `hidden-matches`, `delete-locked`, `rebuild-index`, `purge-tombstones`, `import-preview`, `import` and `import-review` open no
  profile; every other command (of every group) opens one, and a session opens it at its first line that is not one of
  those (review E-2: a session of `import-preview` and `import` opens none). The commands of the `profile` group use the
  profile alone; the profile's `Sdk` is opened at the first command of another group (review B-3), so `profile settings`
  and `set-settings` still repair settings the `Sdk` cannot apply. The key lock: `vault import-key-locked`, `unlock-key`,
  `lock-key`, `lock-key-separately`; `op follow-imported` follows an imported operation, and `op resend-imported --contract
  <address>` resends a followed one by a payer's self-relay, its confirm naming the contract and the calldata's origin
  (`imported`; review B-2); `op drop-unsent --op <id>` drops a written-ahead `OFFCHAIN` debit whose verdict was never
  attached, and nothing is sent then or later (`Op::drop_unsent`, core-l0 audit G-1). The group's confirm flags (review E-13): `set-passphrase --keep-settings true | false` keeps or
  drops the stored settings (§5); `set-passphrase --migrated <n>` confirms the `n` migrated seeds it seals (`migrated-seeds`
  lists them, §5); `delete-locked --unreadable true` is the word that the locked profile's data cannot be opened and is lost
  (without it `ConfirmationMissing`); `delete --unbacked true` also deletes seeds without a backup (`delete-preview` counts
  them).
- **Confirm classes.** `op` (176 commands): the call returns an operation object (a prepared operation, registry writes, a
  DEX order, a native send quote); the command quotes it, prints the review and the quote, asks, submits and waits up to 30 s
  for the send's state. A registration is shown whole
  before its first signature, then each write is quoted, shown and asked once the write before it landed; a pool receive's
  steps go the same way. One that ends early prints what was signed and sent (`registration` or `receive`) and refuses by the
  step's own code, `WriteNotLanded` for a write that is not on chain. `sign` (90 commands): the command signs with a held key or submits (submits and resends, hand-offs,
  `msig` member signatures, BLS parts, consents, the rescue vault, app and PqChat records, DEX place and cancel-all, seed
  removal, and the root's `profile rebuild-index` and `purge-tombstones`, review E-9) and asks before the SDK call. None
  (319 commands): no signature, no submit; the few of them that ask in one case say when under `asks` of `scaas commands`. The answer is `y` or `yes`; anything
  else is `NotConfirmed`, nothing signed or sent. `--yes` answers for a script, never for a seed's reveal (§4).
- **An answer that holds a salt** (`confidential zether-tax-invoice`, `zether-tax-credits`, `zether-tax-sent`,
  `zether-tax-review`, `zether-anon-tax-review`, `zether-tax-invoice-check`, `pqz-tax-invoice`, `pqz-tax-invoice-check`, the four
  `qr` commands, and the pool's lists, whose received payment's
  line holds the reference it opened: `zether-anon-scan`, `-replay`, `-notes`, `-view-scan`, `-view-notes`; on a PQZ token
  `pqz-anon-scan`, `-notes`, `-import-opening`, `-view-scan`, `-view-notes`, `-view-import-opening`, `-audit-scan`, `-audit-import`,
  `pqz-audit-read`, `prepare-pqz-tax-payment`, `pqz-anon-tax-review`, `pqz-anon-tax-continue`, in a session
  `prepared review` and `pqz-anon-tax-review fields`, and `pqz-tax-received`, `pqz-tax-sent`) goes
  whole to `--out-file <path>`, a new file of mode `0600` (an existing path or a symlink is `Argument` before anything is
  asked), or to stdout by `--stdout`; with neither the first three and the last two are `Argument`, and the others are
  printed without the salt and saying that there is one, as every confirm
  over a prepared payment is. A test holds the list to the answer types of the SDK.
- **The pool's view key** ([ZAP-0082](../superpowers/specs/2026-11-30-zether-anonymity-cli-bindings.md#ZAP-0082)): `confidential
  zether-anon-view-key-export` shows its terms and writes the key to a new file of mode `0600` (`--out-file`), its bytes to
  nothing else; `zether-anon-view-key-import` reads it from a private file (`--file`) or a descriptor (`--view-key-fd`), raw
  bytes, once the notice of who learns what is watched is answered. A key on descriptor 0 is never that answer: `--yes` or
  the terminal gives it, else `NoTerminal`.
- **An ASP's list for a pool scan** is given as files: `confidential zether-anon-scan --asp-file <path>`, once a list. One that is
  unreadable, too large or refused by the SDK is named under `asp_files_refused` and ends neither the scan nor the other lists.
- **A pool command that proves** loads the reference string of the chain profile first, once a process (a session: once);
  with no source named there it is `PoolTranscript`. `confidential zether-anon-load-reference` tells on stderr how far its load is.
- **An invoice as a carrier** (BUILT; the QR spec's [§8.6](../superpowers/specs/2026-11-28-qr-payloads.md)): `qr pay-request` and
  `qr sign-request` make one from named fields, `qr export --format text` or `uri` writes an issued one, `qr import --file` reads a
  `.scaasqr` text (`-`: a paste, the readable URI too). `qr import` signs and sends nothing, with `--yes` too. Each answer holds a
  salt and goes to `--out-file` or `--stdout`. Images and the other kinds are not built.
- **A group's pool deposit** is built by one member (`confidential zether-anon-deposit-propose`, which first says that this
  member's seed alone will hold and recover the note), attested and checked (`zether-anon-custody-attest`,
  `zether-anon-custody-check`), then signed by `zether-anon-deposit-public` with the proposal as `--group`.
  In a PQZ pool: `pqz-anon-deposit-public-propose` or `pqz-anon-deposit-hidden-propose`, `pqz-anon-custody-attest`,
  `pqz-anon-custody-check`, then `op member-sign` over `pqz-anon-deposit-public` or `-hidden` with the proposal as
  `--group` and the attestation as `--attestation`. A record that holds a salt or a proof goes by its file:
  `--group-file` of `-hidden`, `--req-file` of the two custody commands.
- **A pool entry sent by the user's own account** (BUILT;
  [ZAP-0059 "The own account"](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#own-account))
  is chosen for one operation: `--path` with a `SelfRelay` of that account, and `--own-account <its address>` where the command has
  that flag (both withdraws, `zether-anon-withdraw-next`, `op revise`, the hidden deposit, the taxed payment's two commands). The
  account is printed and asked by itself: before anything is proved for an entry built for it, after the review for the others,
  and not where the entry's signer is that account. In a session the ask is `op submit-linked`'s, `op submit-bls-multi-linked`'s
  and `op resend-linked`'s, and `op submit` of one not asked yet is `ConfirmationMissing`. With no gateway and no choice,
  `SubmitPathNone` prints both ways; the program takes neither by itself. That refusal and `NoFreeRelayer` name the account by the
  input the command takes it by, `NoFreeRelayer` only where it takes one.
- **The same in the PQZ pool** (BUILT as one command where the gas table has a row of the entry in the token's form, else
  `GasUnquoted`, nothing sent; BUILT in a session, where `op quote-with-gas` states the gas;
  [PQP-0093 "The own account"](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#own-account)): the input is
  the request's own field, with `--path` beside it outside a session: `--by '{"Own": {"account": "<its address>", "linked": false}}'`
  of `pqz-anon-withdraw`, `-withdraw-next` and `-withdraw-owed`, where `linked` is the answer at the prompt and `true` given is
  `Argument`; `--payer <its key>` with `--own-steps One|Two|Both` of `pqz-anon-deposit-hidden`, and `--own-account` of
  `pqz-anon-deposit-complete`, which sends step 2 by a choice of its own; `--own-account` of `pqz-anon-ragequit`; `--path` alone of
  `pqz-anon-deposit-public` and `admin pqz-anon-post-asp-root`; `by` in the request of `pqz-anon-tax-review` (with `"fee_b": "0"`) and of
  `pqz-anon-tax-continue`. What a spend owes may be built for `Anyone`: the account of `--path`
  is asked before the build and again at the submit. `op resend-linked` of either pool's entry says that whoever was given it before
  may still land it first; a row whose bytes name another account, the user's own or not, is `Argument` before any question.
- **A landed PQZ link proved again** (BUILT, UNAUDITED;
  [the spec](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#link-again)): `pqz-anon-link-proof --nullifier <the spend's>` prints
  what the item shows of whoever hands it over, asks, and proves only then. The item goes to `--out-file <path>`, a new file of mode
  `0600`, or to stdout by `--stdout`, and with neither the command is `Argument` before anything is asked; the CLI sends it nowhere.
  `{"link": "Waits"}`, no file made: the auditor's key is not read yet, run it again later. The auditor takes the item, or an export
  of at most 1 MiB, with `pqz-anon-audit-import --item-file <path>`. `pqz_anon_replay` has no command: it is never offered (`EXCLUDED`).
- **An exit from a PQZ pool** (BUILT): `pqz-anon-ragequit --value` is the note's value as the user confirmed it, which the SDK holds
  to the note before it proves; another is `Argument`. The flag is one the process list shows (`scaas commands`). A cooperative
  exit is the owner's `pqz-anon-ragequit-prove`, whose answer the depositor signs by `pqz-anon-ragequit-sign --handoff-file <path>`,
  a file its owner alone can open.
- **A verifier request signed for an operation another party holds** (BUILT;
  [PQP-0172](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0172)): `pqz-anon-payout-auth --handoff-file <path>`, the recipient's
  of a payout, and `pqz-anon-request-auth --handoff-file <path>`, the depositor's of its step 2, print the request's terms, who sends it and
  what the verifier learns, ask, and sign only that. The spender's side of a payout is `pqz-anon-payout-handoff --op <id>` and
  `pqz-anon-payout-attach --op <id> --auth <answer>`, which asks before the verifier is asked. A refusal is for whoever ran the command: do
  not send its name back to the party that handed the file.
- **A payment with tax from a PQZ pool** (BUILT in a session;
  [PPX-0060](../superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0060)) is two transactions and one word.
  `confidential pqz-anon-tax-review` (its request by `--req-file`, `by` naming who sends) proves nothing and returns the
  review, named by `--as`; `pqz-anon-tax-pay --review <name>` prints every field of it but the salt and asks before step A is
  proved, then asks by itself where the payment shows, or may show, which deposit paid. Once step A landed and a scan read it,
  `pqz-anon-tax-continue` prepares the link or the taxed step B, one a run: with no second question where nothing changed,
  else as a review again, for `pqz-anon-tax-pay`. `TaxReadUnconfirmed`: `pqz-anon-tax-reread` prints what changed at the
  seller's side, and `pqz-anon-tax-confirm --confirm <its word>` takes it. `PayIdPaid` names the operations that paid the
  reference; the caller hands them back in `paid_confirmed`, and the program fills none in. `"untaxed": true` pays the seller
  without tax: the user's choice, never the program's.
- **A later attempt of a pool withdraw** (`confidential zether-anon-withdraw-next`, `op revise`) runs in a
  session that opened the pool (`zether-anon-scan`) and loaded the reference string, else `WalletLocked` or `PoolTranscript`;
  a no there prints the operation as it stands.
- **An auditor's commands** ([ABS-0012](../superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0012),
  [ABS-0016](../superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0016)): `confidential zether-payment-auditors` says from public
  words, with no seed open, whom a payment would name; `admin sign-zether-auditor-list-consent` and the holder's `admin
  ua-enrol-auditor-key`, `ua-enable-auditor`, `ua-disable-auditor`, `ua-set-ua-auditor`, `ua-set-ua-auditor-group` and
  `ua-set-group-auditor` keep a token's list; `confidential zether-audit-read` opens one balance entry by its place, and
  `zether-anon-audit-scan` the pool's records. A leg whose copy did not open has `"amount": null`, never a 0.
  `confidential pqz-audit-read` and `pqz-anon-audit-scan` do the same on a PQZ token; one whose key is its own without
  an opening is read only with `--accept-token-key-exposure true` and a yes. A taxed payment's reference is printed
  without its salt unless `--stdout` or `--out-file` asks for it.
- **A second auditor of one Zether payment** ([SAU-0070](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0070),
  [SAU-0042](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0042); BUILT, UNAUDITED). The payer: `confidential
  zether-transfer-second-auditor-review` and `zether-anon-withdraw-hidden-second-auditor-review` print what naming one means and
  the word (`confirm`) the payment takes in its `second_auditor`; the review of a taxed payment prints the same. On a
  chain without a measured gas row of its form such a payment is `GasUnquoted`. The second auditor: `zether-second-auditor-list` pages through the
  payments that name a UA, `zether-second-auditor-read` opens one, `zether-second-auditor-check` names each leg's payee with a
  public key alone and no amount, and `zether-second-auditor-disclose` asks first, for whoever holds its opening learns that
  amount for good. The prompt names the leg and not its payee, for nothing is read before the answer: run the check first.
- **A second auditor of one PQZ payment** ([SAU-0070](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0070),
  [SAU-0042](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0042); BUILT for the tokens whose proofs the chain checks itself, UNAUDITED).
  The payer: `confidential pqz-transfer-second-auditor-review` and `pqz-pool-withdraw-second-auditor-review` print what naming one
  means and the word the payment takes; the review of a taxed payment prints the same. On a chain
  without a measured gas row of its form such a payment is `GasUnquoted`. The second auditor: `pqz-second-auditor-list`, `pqz-second-auditor-read`, and `pqz-second-auditor-disclose`, which asks
  first: whoever holds its opening learns that amount for good.
- **Sessions.** `scaas [options] session` reads one command per line from stdin, each a JSON array of words; `["--as", "p",
  …]` names what the line returns (a prepared operation, registry writes, an order, a quote, an app key, a subscription, a seed
  backup), and later lines pass it by that name. An `op` command in a session keeps its object instead of submitting it; the
  confirm reads the terminal (`/dev/tty`), and with no terminal it refuses (`NoTerminal`). Objects never cross processes,
  except the hand-off blob (`op hand-off`, `op import-signed`). An air-gapped signer uses that blob, which the payee imports,
  quotes and submits; the CLI has no other offline format (owner 2026-11-27) than that blob in its JSON form or in the QR forms
  of [CLI-QR-0006](../decisions/CLI-QR-0006.md) (`qr export`, `qr show`, `qr import`; owner 2026-11-28, SPECIFIED).
- **The send.** A submitted operation is followed to its state by the SDK's event, at most 30 s; an operation ends only on a
  chain fact ([CLI-SDK-0018](scaas-sdk.md#CLI-SDK-0018)); `op state` follows it later, `op refusal` says why a self-relay's simulation refused it or why a verdict is missing, `op raised-quote` the new quote of one that costs more than was confirmed (for `op resend`), `op deadline` until when it may land, and `op resume` sends a row not yet sent.
  A submit that retries an operation imported with the user profile answers with that operation, sends nothing, and its output
  names `op follow-imported` (review H-16).
- **Shell completion** (PLANNED; owner 2026-11-27). `scaas completions <shell>` for bash, zsh and fish, generated from the same
  `calls!` table, with a test that every command appears in each; it carries no logic and no secret.
- **`pqvault`, `pqchat`, `pqchat topic`** (PLANNED; owner 2026-11-27; §8). One command per call of `pqvault-core` and
  `pqchat-core`, named flags, `--json`, the confirm classes above; every write prepared, shown (review and quote) and signed
  only after the confirm. Chat commands are non-interactive (send, list sessions, read a page, sync once); a long-running
  chat UI stays `scaas-tui`'s. Public topics (on chain, no Matrix) are included.

## 3. Output, errors and exit codes

**BUILT.** With `--json` every output is one JSON object on one line on stdout: an SDK type's `serde` form (named fields, the
SDK's own types) or a named result (`{"ok": true}`, `{"op": …, "state": …}`, `{"handle": …}`). Without it, named rows
`a.b: value`, one per leaf, with anything outside printable ASCII drawn as `\u{…}`. One output is at most 1 MiB, else
`OutputTooLarge` and nothing is printed.

<a id="CLI-CMD-0002"></a>**CLI-CMD-0002** — **The CLI's `--json` is the SDK's API, versioned by `Sdk::api_version()`'s minor**
(owner 2026-11-27; SPECIFIED). There is no separate CLI schema. Any change to the JSON's shape (a field added, renamed or
removed, or a type changed) moves the minor of `Sdk::api_version()` and is listed in the commit; the major moves only on an
explicit owner decision for a large change. A script reads `sdk api-version` first; that command opens the user profile like
every other outside the `profile` group's list (§5: one Argon2id and the instance lock; `ProfileInUse` beside a TUI on the
same user profile). **The version is a pair**
(owner 2026-11-27): `Sdk::api_version()` returns `{major, minor}`, starting at `1.0` (`sdk api-version` prints `1.0`); it stays
`1.0` until the first release (the 2026-11-18 ruling that kept it at 1), and this rule applies from that release on; a binding
refuses only a different major, the minor is information (a binding is generated in the same build as the SDK). Not built yet:
today `Sdk::api_version()` is one `u32` (`API_VERSION = 1`, which a binding must equal), and no test sees a shape change. The
proposed check: a field-set snapshot of each command's `--json` output in the CLI's tests, failing on any added, renamed, removed or
retyped field unless the minor moved with it.

<a id="CLI-CMD-0001"></a>**CLI-CMD-0001** — **A refusal is a named code on stderr and a fixed exit code** (BUILT: `src/main.rs`
`main`; tests `tests/cli.rs` `one_command_per_sdk_call_both_ways` (exit 2), `json_output_has_named_fields` (the named code)).
A refusal prints `error: <Code> <detail>` on stderr, or with `--json` `{"error": "<Code>", "detail": "<detail>"}`; nothing of it
goes to stdout. In a session, `--json`'s object names its command in a field of its own, `"command": "<group> <call>"`, as `commands`
lists it and with no argument; a line that names no command has no such field (test `a_refused_step_names_its_command`). `<Code>` is the SDK's stable code (`SdkError::code`) or one of the CLI's own: `Argument`, `UnknownCommand`,
`UnknownFlag`, `NotConfirmed`, `NoTerminal`, `SecretUnreadable`, `SecretFdReused`, `OutputTooLarge`, `ChainProfilesPinned`,
`ChainProfilesRefused`, `DataDirMissing`, `AppMissing`, `FileUnreadable` and `FileTooLarge` (a file named by
`set-settings --file`, `--app`, `--chain-profiles`, a record's `--<name>-file` or a view key), `FileUnwritable`, `WriteNotLanded`, `Internal`; the profile's refusals are the SDK's (`ProfileUnknown`,
`ProfileInUse`, `ProfileOpen`, `ProfileRootUnsafe`, …; plan W6). The detail of a CLI code names a flag, a file or a count, at
most 64 characters, escaped as table output; an SDK refusal prints no detail, so no secret or remote text reaches the
terminal, but one: `PAY_ENVELOPE_NO_KEY` says which UA has published no payment key and what then (test
`a_missing_payment_key_names_its_account`). Exit codes: 0 success; 1 a refusal; 2 an unknown command or flag; 70 the runtime
cannot start.

## 4. Secrets

**BUILT.** A secret (a passphrase, a seed's words, a key, a signature, a backup's answers, a hidden profile's name) comes only
from `--<name>-fd <n>`, read from `/dev/fd/<n>` (`0` is stdin in one command), or from the terminal without echo. Before the
command it names a secret some command reads (else `UnknownFlag`); after the command it names one of that command's own
secrets (else `Argument`); the profile's `--profile-name-fd` and `--profile-passphrase-fd` go before a command that opens a
profile (after it, `Argument`: the open has already read them, so no command runs on another profile than the one named;
review E-1). In a session descriptor 0 is `Argument`, nothing read (stdin carries the commands; review H-7). A descriptor
that is a terminal is read without echo, and a descriptor's line is read unbuffered into a wiped buffer (review E-16).
**One descriptor per secret** (owner 2026-11-28, [CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016)): a descriptor this process
read once is never read for another secret, in one command or a session (`SecretFdReused`, nothing read), by its number
(`3` and `03` are one). The profile's:
`--profile-passphrase-fd` (read once at the open, also the old passphrase of `change-passphrase`), `--new-profile-passphrase-fd`,
`--profile-name-fd`, `--new-name-fd` (a rename's, and a hidden profile's new name at `profile import`: `--name` is
`Argument` for a hidden export, review E-5); a seed's: `--passphrase-fd` (`--unlock`), `--vault-passphrase-fd` and its
call's own names; a key lock's
`--key-passphrase-fd`; an export's `--export-passphrase-fd`. No flag takes a secret's value and no secret is read from the
environment. One line, at most 4,096 bytes; a key or a signature is `0x` + hex. `--unlock <seed>` unlocks with
`--passphrase-fd` (or the terminal) before the command. A new
seed's words are shown once, after the typed word `reveal`, never on `--yes`; without an answer they stay hidden. No secret is
printed otherwise: an app key is a handle that is never readable, and `vault signature-from-compact` reports only validity.
**A session is one unlocked-profile scope** (owner 2026-11-28, [CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016)'s Change, review G-5 (b)):
inside `scaas session` the profile passphrase typed at its start is remembered for the whole session and stands in for the
re-asks of the user-profiles spec §7.7 (a weakening `set-settings`, `export`, `hide`, `change-passphrase`,
`enable-platform-unlock` take it and ask nothing). The cost: a session left open acts as an unlocked user profile, so whoever can
type into it can weaken the settings or export the user profile without the passphrase; end a session when its work is done.

## 5. Chain profiles, user profiles and the profile root

**BUILT** except the digest-pinned chain profile file.

- **Chain profiles.** A release build uses the chain profiles compiled into it (`clients/scaas-cli/chain-profiles/release.json`) and no
  other: `--chain-profiles` is `ChainProfilesPinned`. As at `66a39524c` that file holds no chain profile, so a release build reaches no chain
  yet. A `dev-chain-profiles` build takes `--chain-profiles <file>` (at most 64 KiB) and prints on every run a banner with the file's
  SHA-256, or that it runs the release chain profiles. A chain profile without a finality (the tag or a depth) is `ChainProfilesRefused`.
  The second pinned form of CLI-SDK-0017, a chain profile file shipped beside the binary with a digest it pins, is SPECIFIED, not
  built, and stays unbuilt until a packager asks for it (owner 2026-11-27).
- **A release's chain profiles** (SPECIFIED; owner 2026-11-27). A release build compiles in the chain profiles of the chains
  [chain-support.md](../networks/chain-support.md) marks for release. Gap: `chain-profiles/release.json` holds no chain profile, and
  chain-support.md marks no chain for release yet.
- **Settings, not an overlay** (plan W6, review E-7). The overlay is withdrawn (`--overlay` is `UnknownFlag`): its rules hold for
  the profile's settings (`profile settings`, `profile set-settings --file <file>`, the settings JSON, at most 64 KiB, unknown
  fields refused): named endpoints, `first` marks, a strengthened policy, lowered caps, and credentials per endpoint label by a
  file (refused when group- or world-readable) or an environment variable's name, never a value; no field for a `chain_uid`, a
  contract or an endpoint list's removal. A weakening change takes the profile passphrase (spec §7.7). The profile's `Sdk`
  opens with them applied (`UserProfile::sdk`).
- **The profile root** (spec §5, §12). `--data-dir`, else the platform's root (Linux and BSD `$XDG_DATA_HOME/scaas`, else
  `~/.local/share/scaas`; macOS `~/Library/Application Support/scaas`; Windows `%APPDATA%\scaas`), shared with `scaas-tui` and
  the app; none found is `DataDirMissing`. A symlink, another user's directory, or a wider directory holding neither
  `profiles.json` nor `p/` is `ProfileRootUnsafe`; a root holding them is tightened to `0700`. Today's data directory
  (`--data-dir`, else `$XDG_DATA_HOME/scaas`) is migrated into "default" once, with the overlay `overlay.json` (under
  `$XDG_CONFIG_HOME/scaas`, else `~/.config/scaas`) only when no `--data-dir` is given: the overlay belongs to the default data
  directory, so a `--data-dir` store migrates without it and the file stays (review E-10, H-9). An overlay given by the old
  `--overlay <file>` is not migrated: convert it by hand into a settings file (`limits` becomes `caps`, each credential's
  `profile` becomes `chain_profile`) and run `profile set-settings --file`. The migrated vault is refused until `profile
  set-passphrase --migrated <n>` seals it (`profile migrated-seeds` shows the seeds); that seal keeps the migrated settings
  (`--keep-settings false` drops them). Elsewhere `set-passphrase` drops the stored settings unless `--keep-settings true`, and
  says so on stderr (review E-3).
- **The migration's cost** (controller call 7, 2026-11-29). A migrated "default" is unprotected, so the overlay's credentials
  and endpoints in its settings are refused at its `Sdk` (`ProfilePassphraseRequired`, review H-1) until it is protected: every
  command outside the `profile` group fails until then, and stderr names the setting (`credential <chain profile>/<label>` or
  `endpoint <chain profile>/<label>`) and the command that protects the user profile with its settings kept (`scaas profile
  set-passphrase --keep-settings true --migrated <n> --new-profile-passphrase-fd <n>`). The `profile` commands run meanwhile.
- **Which profile** (CLI-UPR-0016). `--profile <name>`, else `--profile-name-fd`, else "default"; never `last`, which the CLI never
  writes either; a name no visible profile has is `ProfileUnknown` before any prompt; `--profile-hidden` by name and passphrase.
  The profile is named on stderr (`profile: <name>`, `profile: hidden`, and when it is unprotected); one instance per profile
  (`ProfileInUse`), locked at the command's end. Two visible profiles named "default" (one planted by whoever can write the
  root) make every command that opens one `ProfileNameTaken`, `delete-locked` included: the way out is to remove the planted
  directory under `p/` by hand (review H-16).
- **The cost per command** (review E-14). Every command that opens a profile (all but the `profile` group's list above, so
  `sdk api-version` and `sdk features` too) takes the profile's instance lock for its run and, on a protected profile, reads
  its passphrase and pays one Argon2id run of its KDF parameters (64 MiB and 3 passes at the default), so it is `ProfileInUse`
  beside a TUI or the app on that user profile. A script of many commands runs them in one `scaas session` to pay that once.
- **A legacy data directory must be `0700`** (review E-11). A data directory of the old binary that is wider (`0755`) holds
  neither `profiles.json` nor `p/`, so it is `ProfileRootUnsafe` at every command: `chmod 700 <dir>`, then run again; the
  migration then runs.

## 6. Features

**BUILT.** The crate links `scaas-sdk` with `vault`, `account`, `wallet`, `evm`, `file-store`, `mlock`, `zether`, `pqz` (one
set, `n2304-kmax4096`), `dex`, `admin`, `classical-roots`, `app-core`, `pqchat-records`, `native-networks` and every family
(`near`, `algorand`, `cosmos`, `aptos`, `solana`, `soroban`, `sui`, `ton`); `ua-rs` with `wallet` and every `fam-*`; `scaas-rpc`
without defaults. It never links `raw-native` or `opaque-calls` (no input that signs undecoded bytes, as
[CLI-TUI-0017](scaas-tui.md#CLI-TUI-0017)), `vectors` (the SDK's test feature, refused by `scripts/check_test_features.py`) or
`arweave` (a permanent public upload, [CLI-SDK-0021](scaas-sdk.md#CLI-SDK-0021)); the SDK calls those features add are listed by
`scaas commands` as excluded. Its own feature `dev-chain-profiles` enables `--chain-profiles` (§5). PLANNED (owner 2026-11-27): one feature
each for `pqvault-core` and `pqchat-core`, the latter with `scaas-matrix` and `pqchat-transport`. The CLI configures no `Authenticator`,
so passkey and platform unlock have nothing to answer them.

## 7. Tests

**BUILT.** `cargo test --locked` and `cargo test --locked --features dev-chain-profiles` in `clients/scaas-cli` (CI job `scaas-cli`):
`tests/cli.rs` holds the command table equal to the SDK's public calls both ways, every command's confirm class against the
rule on its SDK call's name, every `sign` command reaching its confirm (answered `n`, nothing sent), review and quote before a
submit, no secret flag and no secret from the environment, the one reveal, sessions, named JSON fields and error codes, pinned
chain profiles; unit tests hold the output bound, the escaping, the secret line bound, and the chain
profiles' parse; plan W6's profile tests (G12 of the user-profiles spec §17: `last` never followed nor written, `ProfileUnknown`
before a prompt, one descriptor per secret, the commands that open no profile, one instance beside another profile, the
stderr line and the unprotected note, a hidden profile by descriptors, settings applied, the migration from `--data-dir`, the
root's modes and a symlinked root, the anchor taking turns with a keychain client). `tests/e2e.rs` `cli_pay_on_anvil` (ignored by default; gate step `cli-e2e`, local anvil) runs a `mtxPay`
through the binary: reviewed, refused on `n`, submitted on `y`, followed to `Landed`, and again in a session; `cli_zether_pool_on_anvil`, in the same gate step,
runs the Zether pool with no gateway listed: a public deposit to a published request, the payee's scan and withdraw, its view key read by another wallet, and
an `msig`'s deposit that leaves by the cooperative exit, each entry from the user's own account. The full list
and what is not covered: the spec's §7.

## 8. Not built

- **`SignReview`** (PLANNED, after the pre-freeze tag): the confirm prints the SDK's `SignReview`
  ([CLI-SDK-0035](../decisions/CLI-SDK-0035.md)) instead of today's review rows.
- **The digest-pinned chain profile file** (SPECIFIED, unbuilt until a packager asks, §5) and **release chain profiles** (SPECIFIED, §5:
  none shipped yet; chain-support.md marks no chain for release).
- **JSON stability** (SPECIFIED, [CLI-CMD-0002](#CLI-CMD-0002)): the minor of `Sdk::api_version()` and the field-set snapshot test.
- **Shell completion** (PLANNED, §2).
- **PqVault and PqChat commands** (PLANNED, §2; owner 2026-11-27): the CLI links `pqvault-core`, `pqchat-core` and
  `scaas-matrix` (one Matrix client per open user profile, [CLI-PQC-0020](../decisions/CLI-PQC-0020.md),
  [CLI-UPR-0029](../decisions/CLI-UPR-0029.md)). Order (controller call, the owner may veto): after `pqvault-core`'s
  sign-after-confirm (branch `pqvault-ui-rules`), the `pqchat-core` round (CLI-SDK-0036, G3, F6) and `scaas-matrix` have landed
  on `dev`; built after the pre-freeze tag, before the freeze. Today the CLI exposes the SDK's `AppCore` calls only.
