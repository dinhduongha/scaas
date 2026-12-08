# Zether anonymity: L6, CLI and bindings

**Status:** SPECIFIED, except §23.8, which says what is BUILT today (without the pool), and the browser part of
§23.10, which is PLANNED; nothing of the pool is built. Written 2026-12-08 from the frame of 2026-12-01 (owner
2026-12-01: one file per layer). Not reviewed. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings and §0's table of every layer. Rule
ids and section numbers are the design's: this file continues §23 after L5's §23.1 to §23.7, and its new ids start at
ZAP-0110 (ZAP-0105 to ZAP-0109 are left free for the specs written beside it). Zether ≠ PQZ: the PQZ pool's L6 is
[2026-11-30-pqz-anonymity-cli-bindings.md](2026-11-30-pqz-anonymity-cli-bindings.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | the calls, their feature and their refusals (ZAP-0077), the records, note states and the reference string (ZAP-0078), the wallet rules (ZAP-0052, ZAP-0059, ZAP-0060) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) (L3) | the display rows (ZAP-0075), the signer's surface and its wrappers (ZAP-0076), the view key's form and custody (ZAP-0087) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [zether-anonymity-app](2026-11-30-zether-anonymity-app.md) (L5) | that a request travels as the SDK's own value until its carried form exists (ZAP-0104); no oracle through a channel (ZAP-0101) | written 2026-12-08; **review pending** |
| The CLI: [scaas-cli](../../clients/scaas-cli.md) (CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002), spec [2026-11-27-scaas-cli.md](2026-11-27-scaas-cli.md) | the command model, the confirm classes, the secret rules, the exit codes | partly BUILT; the spec has **no review recorded** |
| The bindings: [CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012) | one generated surface per language, the load check | BUILT; reviewed with the scaas-sdk spec (Fable, 2026-11-17) |
| [operation lifecycle](2026-12-08-confidential-op-lifecycle.md) (S3), [before-confirmation](2026-12-08-before-confirmation.md) (S4, a proposal, not ruled), [refusal parity](2026-12-08-refusal-parity.md) (S6) | OPL-0008 (what the holder sees), BCF-0004 (nothing added before the confirmation), RFP-0004 (who reads a refusal list) | written 2026-12-08; **review pending** |

This spec closes only after L4 and L5 are reviewed clean. Where S4 is cited, the rule here holds on its own words and
does not wait for the owner's ruling on S4.

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls (ZAP-0077) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (ZAP-0071).

## 23. CLI and bindings (part of §23)

### 23.8 What exists today, and what L6 adds (BUILT, without the pool)

L6 holds no logic. Its two parts are built for the SDK's calls of today, and the pool's calls enter both by the same
means:

| Part | Where | What holds it to the SDK |
|---|---|---|
| The CLI's commands | one table, `clients/scaas-cli/src/calls.rs` (`calls!`, with `EXCLUDED`) | `clients/scaas-cli/tests/cli.rs`: `one_command_per_sdk_call_both_ways`, `every_command_declares_its_confirm_class` (the class from the call's name, `confirm_class`), `no_secret_flag_exists` |
| The bindings' surface | one list, `clients/scaas-sdk/src/binding_list.rs` (`binding_list!`), read by UniFFI (`src/binding.rs`), wasm-bindgen (`src/wasm.rs`) and `flutter_rust_bridge` (`src/frb.rs`) | `clients/scaas-sdk/tests/binding.rs`: `every_async_call_has_a_blocking_twin`, `every_typed_entry_point_is_listed`, `every_sync_call_is_exported`, `wasm_exports_every_binding_call`, with its two Rust-only lists |
| The libraries | `clients/scaas-sdk/ffi` (native), `clients/scaas-sdk/bindings/js` (wasm32); the languages on in `clients/scaas-sdk/bindings/langs` | the load check (`AbiMismatch`; `the_opening_runs_the_load_check`) |

Both libraries and the CLI link the SDK's `zether` feature today. The pool's calls are behind the SDK's feature
`zether-anon` (ZAP-0077), which none of the three links yet. Once a build links it, a pool call on the SDK's
`Confidential` or `Admin` object fails those tests until it has a command or an `EXCLUDED` row, and a list entry or a
Rust-only row. What L6 builds for the pool is the feature (ZAP-0115), those rows, the rules below and their tests
(§23.11).

### 23.9 The CLI (SPECIFIED)

<a id="ZAP-0082"></a>**ZAP-0082 — The CLI.** One command per SDK call of ZAP-0077, named after it
([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017): the group is the SDK's module and the command the call's
name with `-` for `_`, so `Confidential::zether_anon_withdraw` is `confidential zether-anon-withdraw`, and the issuer's
and the ASP's calls sit in `admin`). Its flags are the call's named inputs and nothing else; its `--json` is the SDK's
API ([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)); every refusal is a named code and a fixed exit code
([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)), the SDK's and the contract's names unchanged
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)). No secret is on the command line (ZAP-0111). A call the CLI
does not offer is listed in `EXCLUDED` with its reason, as for every SDK call. The CLI adds no check, no default and no
retry of its own to a pool call: what the SDK refuses it prints, and what the SDK asks it asks. So the hidden-amount
withdraw's `auditorCopy` under `OPTIONAL` is the SDK's default unless the flag names it, and the confirm prints which
it is (ZAP-0075).

<a id="ZAP-0110"></a>**ZAP-0110 — Every command that proves, signs, seals or sends has a confirm.** The class of a
command is fixed by what its SDK call does, never left at "none" because of its name (today `confirm_class` reads the
name: `prepare_*` is `op`, `sign_*` is `sign`; the pool's rows are added to that rule together with the calls):

| The call's step (ZAP-0077) | Class | What the confirm prints before it asks |
|---|---|---|
| hidden deposit, public deposit, withdraw, hidden-amount withdraw, ragequit, the payment KEM version, the published request, the issuer's exclusion, the ASP's root | `op` | the SDK's review and quote: ZAP-0075's row for the step, §12's row of what it reveals, the relayer and the fee in token units, ZAP-0052's warnings (a full public withdraw of a known value, a recipient linked to the depositor) |
| the cooperative ragequit's owner proof and the depositor's signature, the custody attestation, the resend of an opening, the dedications' confirmation, the view-key export | `sign` (asked before the SDK call) | ZAP-0075's row for it; for the export, the tier, the token and what it discloses; for the dedications, the entries |
| the payment request, the read of a published request, the scans and the notes, the import of an opening, the custody check, the auditor's scan, the view-key import | none | — (a first receive that must first register version 1 is an `op`: ZAP-0077's row) |

The answer is `y` or `yes`; anything else is `NotConfirmed`, with nothing proved, signed or sent. `--yes` answers the
review that the flags fix. It never answers the four below, which read the terminal and refuse without one
(`NoTerminal`):

1. the view-key export (it cannot be revoked, ZAP-0087);
2. a self-relay's confirmation, which names the link to the sender's account (ZAP-0059);
3. a rebuild for another relayer at another fee than the one first confirmed (ZAP-0059: "each new fee shown and
   confirmed again"); the command ends with the first attempt shown as still live;
4. a fee that no flag fixed. No SDK rule caps a pool fee in token units, and the confirmation row that shows it is
   its only guard (ZAP-0077, "a withdraw's token fee"). So under `--yes` a hidden deposit or a withdraw is sent only
   when the fee the SDK shows equals the fee a flag named; otherwise the command asks.

<a id="ZAP-0111"></a>**ZAP-0111 — The pool's secrets at the CLI.** The one secret of this design that reaches the CLI's
edge is a view key's bytes; every other secret stays in `ua-rs` (ZAP-0074).

- **Export.** `confidential zether-anon-view-key-export` writes the bytes of ZAP-0087's form, unchanged, to the file
  `--out <path>` names: created new with mode `0600`, an existing path refused, no symlink followed. The bytes never go
  to stdout, stderr, `--json` or a log; the output names the file, the token, the tier and the scope. A failed write
  leaves no partial file.
- **Import.** `confidential zether-anon-view-key-import` reads the bytes from `--view-key-file <path>` (refused when
  the file is readable by group or others, as a credential file is) or from the descriptor `--view-key-fd <n>`, as raw
  bytes: at most the longest form ZAP-0087 allows plus one byte, read into a wiped buffer and handed to the SDK
  unparsed. The length and every field are `ua-rs`'s to check (`Argument`). One descriptor per secret holds
  ([CLI-UPR-0016](../../clients/scaas-sdk.md#CLI-UPR-0016), `SecretFdReused`).
- **Never.** No flag takes a view key, a note's secret, a Zether account key or a seed as its value, and none is read
  from the environment (`no_secret_flag_exists` gains the pool's names). A payment request, a replacement opening as it
  travels (a KEM ciphertext and a sealed note), the recipient's key `Y_rcpt` and a handoff hold no secret and are
  ordinary values.
- **What an output may hold.** `zether-anon-notes` and the scans print what ZAP-0078 lets the handle's tier show, to
  stdout, for the user: values, states, labels. They print no nullifier, `ρ` or key.

<a id="ZAP-0112"></a>**ZAP-0112 — A public value too long for a command line travels as a file.** Two inputs of
ZAP-0077 can exceed what one argument holds: an ASP root's leaf list and a list of dedication entries. Each has, in
place of its flag, the form `--<field>-file <path>` (for the entries, JSON of the same named fields; for a leaf list
its bytes), bounded per field before it is read (`FileTooLarge`, `FileUnreadable`). A leaf list's bound is the
caller's size limit of ZAP-0056, a flag with no default above the SDK's. The cooperative ragequit's handoff holds a
proof whose length ZAP-0070 fixes (PLONK: 1,984 B and 32 B per committed value) and is an ordinary value. The CLI reads
these files whole and checks nothing in them.

<a id="ZAP-0113"></a>**ZAP-0113 — A command ends; its operation may not have.** A pool operation ends only on the chain
facts of ZAP-0077 ("when an operation ends") and has no cancel. The CLI runs nothing after a command returns, so:

- An `op` command waits for the SDK's state as every `op` command does (at most 30 s after the submit; the proof's
  time comes before the submit and is not bounded by it) and prints `{"op", "state"}` with the SDK's state and reason.
  For a state that is not an end it also names the command that follows it: `op state`, `op resume`.
- It prints "failed", "dead" or "cancelled" for no operation that may still land: it prints the SDK's state words only
  ([OPL-0008](2026-12-08-confidential-op-lifecycle.md#OPL-0008)). Exit code 0 means the command did what it was asked
  up to the state it printed, not that the operation landed; a script reads `state`.
- Nothing scans, resumes, re-proves or resends between commands. The SDK's re-prove after `POOL_ROOT_STALE` and its
  next relayer (ZAP-0060, ZAP-0059) happen only while a command runs; a withdraw still unlanded when its command
  returned stays live until its `validUntilBlock`, and the user runs the withdraw again after `op state` shows it
  expired. Note states are those of the last `zether-anon-scan`; `zether-anon-notes` prints the final block that scan
  reached.
- In a session an `op` command keeps its object instead of submitting it, as every `op` command does, and the confirm
  still reads the terminal.

<a id="ZAP-0114"></a>**ZAP-0114 — The CLI answers the user only.** The result of `zether-anon-import-opening`
(`OpeningRefused` or the merged note), of a scan and of a refused preview goes to the command's own stdout, stderr and
exit code and nowhere else: the CLI makes no request that depends on it, writes no log of it and has no telemetry
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); ZAP-0101 for a channel;
[BCF-0004](2026-12-08-before-confirmation.md#BCF-0004)). Between a pool command's preview and its confirm the CLI makes
no request of its own. **Stated limit:** a script that feeds the CLI another party's openings and reports each exit
code back to that party is itself the oracle. The CLI cannot see that; `scaas commands` says so on that command's row.

<a id="ZAP-0115"></a>**ZAP-0115 — One feature, and the reference string is the SDK's.** The CLI, the native library and
the JS library link the SDK's `zether-anon` with their `zether` (ZAP-0077); the feature has its bit in
`Sdk::features()`, and `sdk features` prints it. A build without it has none of the pool's commands and none of its
binding calls, by the compile-time feature, never by generated code that drops calls. The reference string
(`srs/eip4844-2p15.json`, 3,552,323 bytes) is downloaded and checked by the SDK alone (ZAP-0078,
`POOL_TRANSCRIPT_SHA256`): no flag names a file for it, no binding call takes its bytes, and no L6 code holds a second
pin.

### 23.10 Bindings (SPECIFIED; the browser PLANNED)

<a id="ZAP-0086"></a>**ZAP-0086 — Bindings** (split from ZAP-0083, 2026-12-01). Every call of ZAP-0077 is bound by the
SDK's generated bindings (`flutter_rust_bridge` for Dart; UniFFI for Python, Kotlin, Swift, Go, C# and Java, with the
`*_blocking` twins of `sync-api` for C++; `wasm-bindgen` for JS / TS;
[CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) through `binding_list!`, or named in
`clients/scaas-sdk/tests/binding.rs`'s Rust-only list with its reason, which that test enforces. No pool binding is
written by hand in any language, and no app-facing binding reaches the pool through `ua-rs` or a signer wrapper
(ZAP-0119).

<a id="ZAP-0116"></a>**ZAP-0116 — What crosses the boundary.** As CLI-SDK-0012 has it for every call, read for the pool:

- **Named records.** Each call takes and returns records of named fields in the SDK's own types. A payment request, an
  opening and a handoff are records of ZAP-0076's named fields; their fixed-length fields are byte vectors (a binding
  has no fixed-size array) whose lengths `ua-rs` checks before any parse. No binding packs several fields into one
  byte string, and none offers a hex bundle.
- **Secrets.** A view key's bytes cross only as `SecretBytes` (out of the export, into the import). Nothing else secret
  of the pool crosses at all: no pool seed, nullifier key, `ρ` or KEM seed has a type on the surface. The spend handle
  and a view handle are the SDK's handles; a binding cannot read one.
- **Refusals.** A refusal is its code, the same string in every language (`AnonTierRefused`, `OpeningRefused`, the
  contract's names); a binding adds no message that carries a value.
- **States and events.** Note states and operation states are the SDK's enums, one name per state of ZAP-0078 and of
  the lifecycle, delivered by the SDK's subscription ([CLI-SDK-0011](../../clients/scaas-sdk.md#CLI-SDK-0011)). A
  binding maps no state onto another (no "failed" for a state that is not an end) and drops none.

<a id="ZAP-0117"></a>**ZAP-0117 — A binding knows whether its library has the pool.** The pool's feature bit and its
calls are part of what the load check compares: a binding generated with them refuses at load a library without them,
and the reverse (`AbiMismatch`, the existing load check). Adding the pool's calls changes the surface, so it moves the
minor of `Sdk::api_version()` once CLI-CMD-0002's pair is built; until then it moves the one `API_VERSION`, which a
binding must equal. The generated files of every language on in `bindings/langs` are regenerated in the same commit,
held by the generator's drift check.

<a id="ZAP-0118"></a>**ZAP-0118 — Long calls.** A pool call that proves runs its proof as the SDK runs every heavy job:
off the async workers, bounded, one at a time by default (CLI-SDK-0011). Through a binding:

- an async binding awaits it; a `*_blocking` twin blocks its thread and is refused on a runtime thread, as every twin;
- dropping or cancelling the call before the confirmation leaves nothing (no row, no request); once the SDK wrote the
  operation's row, a dropped call does not end the operation, which follows ZAP-0113's facts;
- what the caller sees while it waits is the SDK's state, never a guess of the binding's.

A proof that takes longer than the 30-root window allows cannot land (ZAP-0060: the ceiling is stated per prover
target once ZAP-0048's proving times exist). A binding hides none of that: the SDK's re-prove and its end state reach
the caller as they are.

**In the browser (PLANNED).** The JS binding exists and links `zether`, and it has no wasm threads (`src/wasm.rs`
refuses `atomics`). Where a pool proof runs in a web build, whether its time fits ZAP-0060's window, and how the web
build fetches and keeps the reference string, are not specified here: they belong to scaas-app's web build
([CLI-SDK-0037](../../decisions/CLI-SDK-0037.md), bridge mode first) and need measured figures first. Until then the
pool's calls are bound in JS as the rest are, and nothing here claims that a browser can prove in time.

<a id="ZAP-0119"></a>**ZAP-0119 — The signer wrappers.** ZAP-0076 gives every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`,
`ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) the pool's builders, digests and signing calls beside its Zether
calls (kept by the owner, 2026-12-05). At L6 that means:

- A wrapper is the signer's surface for a client that uses the signer without the SDK. It has no pool operation: no
  scan, no chain read, no quote, no send, no records and no reference-string download. Those exist only in the SDK.
- A wrapper adds no cryptography ([CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006)): each pool call is
  `ua-rs`'s, reached as the wrapper reaches its Zether calls today.
- Each wrapper's test reads ZAP-0079's typed, derivation and delivery rows, and asserts the recorded outcome of every
  refusal row of an entry point it offers ([RFP-0004](2026-12-08-refusal-parity.md#RFP-0004)).
- An app links the SDK's binding for the pool, never a wrapper: two Rust libraries in one process are not allowed
  (CLI-SDK-0012).

### 23.11 Tests (SPECIFIED)

L6's tests, in the crates that exist. Each negative has its positive control and is run once with the rule's guard
removed, through `scripts/mutant_guard.py` (AGENTS.md "Security").

| Test | Where | Fails when |
|---|---|---|
| One command per pool call, both ways | `clients/scaas-cli/tests/cli.rs` (`one_command_per_sdk_call_both_ways`) | a call of ZAP-0077 has neither a command nor an `EXCLUDED` row, or a pool command names no SDK call |
| The class of every pool command | `tests/cli.rs` (`every_command_declares_its_confirm_class`) | a command of ZAP-0110's `op` or `sign` rows is listed without that confirm, or a reading command with one |
| Each `op` and `sign` pool command reaches its confirm | `tests/cli.rs` | answered `n`, anything is proved, signed or sent (counted on a counting gateway and a counting RPC list); `y` as the control |
| What `--yes` does not answer | `tests/cli.rs` | the export, a self-relay, a second fee, or a withdraw whose shown fee no flag named goes through on `--yes` with no terminal; a withdraw at the named fee on `--yes` as the control |
| The view key's file | `tests/cli.rs` | the export's bytes appear on stdout, on stderr or in `--json`; the file is wider than `0600`; an existing path is overwritten; a symlink is followed; an import reads a group-readable file |
| No pool secret flag | `tests/cli.rs` (`no_secret_flag_exists`) | a flag of a pool command takes a view key, a note's secret, a Zether account key or a seed |
| Values by file | `tests/cli.rs` | 1,024 dedication entries cannot be passed by file; a file over its bound is read |
| The state words | `tests/cli.rs` | an operation that is not ended is printed as failed, dead or cancelled |
| The feature | `tests/cli.rs`, `clients/scaas-sdk/tests/feature_tree.rs` | a build without `zether-anon` lists a pool command or exports a pool call; a build with it lacks the bit |
| The pool's calls in the list | `clients/scaas-sdk/tests/binding.rs` | a pool call is in neither `binding_list!` nor a Rust-only list; a twin is missing; the wasm export set differs |
| No pool secret on the surface | `tests/binding.rs` | a record of a pool call has a secret field other than the view key's `SecretBytes` |
| The load check | `tests/binding.rs` (`the_opening_runs_the_load_check`) | a binding generated with the pool opens a library without it |
| Each wrapper reads the pool's rows | each `ua-*` test | a wrapper offers a pool entry point and its test reads no row of ZAP-0079 for it, or asserts no refusal outcome |
| End to end | `clients/scaas-cli/tests/e2e.rs` (ignored by default; a local chain) | a public deposit and a withdraw through the binary: reviewed, refused on `n`, sent on `y`, followed to the SDK's end state |

### 23.12 Open, for the owner

1. **`--yes` and the four confirmations of ZAP-0110.** This spec lets `--yes` answer none of: the view-key export, a
   self-relay's link, a second fee, a fee no flag named. A script can then do none of the first three without a
   terminal. Confirm, or name which of them a script may answer.
2. **The call names.** ZAP-0077 names the pool's calls `zether_anon_*`. Every operation call the SDK has today is
   `prepare_*` and returns a prepared value that `Op` submits; the CLI's class rule is keyed on that name. Whether the
   pool's calls keep ZAP-0077's names or take the `prepare_*` form is L4's to settle in its plan. L6 follows either
   (ZAP-0082, ZAP-0110).
3. **The reference string on a machine with no network** (ZAP-0115). The SDK downloads it; this spec gives the CLI no
   flag to supply the file. An air-gapped signer that proves would need one. Wanted?
4. **The browser** (ZAP-0118). No figure exists for a pool proof on wasm32 without threads against ZAP-0060's window.
   Measure with the L4 build, or leave the pool out of the web build until bridge mode?
5. **The wrappers without Zether key code.** The refusal-parity spec (§8, question 2) reports that `ua-py`, `ua-go`,
   `ua-cs` and `ua-dart` hold no Zether key code today. ZAP-0119 keeps ZAP-0076's words: every wrapper adds the pool's
   builders, digests and signing calls. Confirm that these four add them too, or only the wrappers that offer Zether
   calls today.
