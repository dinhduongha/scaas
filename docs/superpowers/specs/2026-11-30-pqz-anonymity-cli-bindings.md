# PQZ anonymity: L6, CLI and bindings

**Status:** SPECIFIED, except §28.8, which says what is BUILT today (without the pool), and the browser part of
§28.10, which is PLANNED; nothing of the pool is built. Written 2026-12-08 from the frame of 2026-12-01 (owner
2026-12-01: one file per layer). Not reviewed. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's: this file continues
§28 after L5's §28.1 to §28.7, and its new ids start at PQP-0150 (PQP-0147 to PQP-0149 are left free for the specs
written beside it). PQZ ≠ Zether: the Zether pool's L6 is
[2026-11-30-zether-anonymity-cli-bindings.md](2026-11-30-zether-anonymity-cli-bindings.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls and their refusals (PQP-0116), the records and note states (PQP-0117), when an operation ends, the wallet rules (PQP-0093) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | the display rows (PQP-0114), the signer's surface and its wrappers (PQP-0115), the view key's form and custody (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [pqz-anonymity-app](2026-11-30-pqz-anonymity-app.md) (L5) | that a request travels as the SDK's own value until its carried form exists (PQP-0146); no oracle through a channel (PQP-0143) | written 2026-12-08; **review pending** |
| The CLI: [scaas-cli](../../clients/scaas-cli.md) (CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002), spec [2026-11-27-scaas-cli.md](2026-11-27-scaas-cli.md) | the command model, the confirm classes, the secret rules, the exit codes | partly BUILT; the spec has **no review recorded** |
| The bindings: [CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012) | one generated surface per language, the load check | BUILT; reviewed with the scaas-sdk spec (Fable, 2026-11-17) |
| [operation lifecycle](2026-12-08-confidential-op-lifecycle.md) (S3), [before-confirmation](2026-12-08-before-confirmation.md) (S4, a proposal, not ruled), [refusal parity](2026-12-08-refusal-parity.md) (S6) | OPL-0008 (what the holder sees), BCF-0004 (nothing added before the confirmation), RFP-0004 (who reads a refusal list) | written 2026-12-08; **review pending** |

This spec closes only after L4 and L5 are reviewed clean. Where S4 is cited, the rule here holds on its own words and
does not wait for the owner's ruling on S4.

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls (PQP-0116) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (PQP-0107).

## 28. CLI and bindings (part of §28)

### 28.8 What exists today, and what L6 adds (BUILT, without the pool)

L6 holds no logic. Its two parts are built for the SDK's calls of today, and the pool's calls enter both by the same
means:

| Part | Where | What holds it to the SDK |
|---|---|---|
| The CLI's commands | one table, `clients/scaas-cli/src/calls.rs` (`calls!`, with `EXCLUDED`) | `clients/scaas-cli/tests/cli.rs`: `one_command_per_sdk_call_both_ways`, `every_command_declares_its_confirm_class` (the class from the call's name, `confirm_class`), `no_secret_flag_exists` |
| The bindings' surface | one list, `clients/scaas-sdk/src/binding_list.rs` (`binding_list!`), read by UniFFI (`src/binding.rs`), wasm-bindgen (`src/wasm.rs`) and `flutter_rust_bridge` (`src/frb.rs`) | `clients/scaas-sdk/tests/binding.rs`: `every_async_call_has_a_blocking_twin`, `every_typed_entry_point_is_listed`, `every_sync_call_is_exported`, `wasm_exports_every_binding_call`, with its two Rust-only lists |
| The libraries | `clients/scaas-sdk/ffi` (native), `clients/scaas-sdk/bindings/js` (wasm32); the languages on in `clients/scaas-sdk/bindings/langs` | the load check (`AbiMismatch`; `the_opening_runs_the_load_check`) |

Both libraries and the CLI link the SDK's `pqz` feature with one set, `n2304-kmax4096`. A pool call added to the SDK's
`Confidential` or `Admin` object therefore fails those tests until it has a command or an `EXCLUDED` row, and a list
entry or a Rust-only row. What L6 builds for the pool is those rows, the rules below and their tests (§28.11).

### 28.9 The CLI (SPECIFIED)

<a id="PQP-0122"></a>**PQP-0122 — The CLI.** One command per SDK call of PQP-0116, named after it
([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017): the group is the SDK's module and the command the call's
name with `-` for `_`, so `Confidential::pqz_anon_withdraw` is `confidential pqz-anon-withdraw`, and the issuer's and
the ASP's calls sit in `admin`). Its flags are the call's named inputs and nothing else; its `--json` is the SDK's API
([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)); every refusal is a named code and a fixed exit code
([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)), the SDK's and the contract's names unchanged
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)). No secret is on the command line (PQP-0151). A call the CLI
does not offer is listed in `EXCLUDED` with its reason, as for every SDK call. The CLI adds no check, no default and no
retry of its own to a pool call: what the SDK refuses it prints, and what the SDK asks it asks.

<a id="PQP-0150"></a>**PQP-0150 — Every command that proves, signs, seals or sends has a confirm.** The class of a
command is fixed by what its SDK call does, never left at "none" because of its name (today `confirm_class` reads the
name: `prepare_*` is `op`, `sign_*` is `sign`; the pool's rows are added to that rule together with the calls):

| The call's step (PQP-0116) | Class | What the confirm prints before it asks |
|---|---|---|
| hidden deposit, step 2 alone, public deposit, withdraw, ragequit, the payment KEM version, the published request, the issuer's exclusion, the ASP's root | `op` | the SDK's review and quote: PQP-0114's row for the step, §13's row of what it reveals, every fee and its recipient, the relayer, the number of transactions |
| the cooperative ragequit's owner proof and the depositor's signature, the submitter's handoff, the custody attestation, the resend of an opening, the dedications' confirmation, the view-key export | `sign` (asked before the SDK call) | PQP-0114's row for it; for the export, the tier and what it discloses; for the dedications, the entries |
| availability, the payment request, the read of a published request, the scans and the notes, the import of an opening, the custody check, the auditor's calls, the view-key import | none | — (a first receive that must first register version 1 is an `op`: PQP-0116's row) |

The answer is `y` or `yes`; anything else is `NotConfirmed`, with nothing proved, signed or sent. `--yes` answers the
review that the flags fix. It never answers the three below, which read the terminal and refuse without one
(`NoTerminal`):

1. the view-key export (it cannot be revoked, PQP-0126);
2. a self-relay's confirmation, which names the link to the sender's account (PQP-0093);
3. a rebuild for another relayer at another fee than the one first confirmed (PQP-0093: "each new fee shown and
   confirmed again"); the command ends with the first attempt shown as still live.

<a id="PQP-0151"></a>**PQP-0151 — The pool's secrets at the CLI.** The one secret of this design that reaches the CLI's
edge is a view key's bytes; every other secret stays in `ua-rs` (PQP-0112).

- **Export.** `confidential pqz-anon-view-key-export` writes the bytes of PQP-0126's form, unchanged, to the file
  `--out <path>` names: created new with mode `0600`, an existing path refused, no symlink followed. The bytes never go
  to stdout, stderr, `--json` or a log; the output names the file, the tier and the scope. A failed write leaves no
  partial file.
- **Import.** `confidential pqz-anon-view-key-import` reads the bytes from `--view-key-file <path>` (refused when the
  file is readable by group or others, as a credential file is) or from the descriptor `--view-key-fd <n>`, as raw
  bytes: at most the longest form PQP-0126 allows plus one byte, read into a wiped buffer and handed to the SDK
  unparsed. The length and every field are `ua-rs`'s to check (`Argument`). One descriptor per secret holds
  ([CLI-UPR-0016](../../clients/scaas-sdk.md#CLI-UPR-0016), `SecretFdReused`).
- **Never.** No flag takes a view key, a salt, a note's secret or a seed as its value, and none is read from the
  environment (`no_secret_flag_exists` gains the pool's names). A payment request, a replacement opening as it travels
  (a KEM ciphertext and a sealed note) and a handoff hold no secret and are ordinary values.
- **What an output may hold.** `pqz-anon-notes` and the scans print what PQP-0117 lets the handle's tier show, to
  stdout, for the user: values, states, deposit numbers. They print no nullifier, `ρ`, salt or key.

<a id="PQP-0152"></a>**PQP-0152 — A public value too long for a command line travels as a file.** Three inputs of
PQP-0116 can exceed what one argument holds: a handoff with its proof (the cooperative ragequit's, the submitter's),
an ASP root's leaf list, and a list of dedication entries. Each has, in place of its flag, the form
`--<field>-file <path>` (JSON of the same named fields; for a leaf list its bytes), bounded per field before it is
read (`FileTooLarge`, `FileUnreadable`). A leaf list's bound is the caller's size limit of PQP-0092, a flag with no
default above the SDK's. The calls that return a handoff write it to the file `--out <path>` names (required; public
data; created new, an existing path refused), so a proof is never made and then lost to the CLI's 1 MiB output bound.
The CLI reads and writes these files whole and checks nothing in them.

<a id="PQP-0153"></a>**PQP-0153 — A command ends; its operation may not have.** A pool operation ends only on the chain
facts of PQP-0116 ("when an operation ends") and has no cancel. The CLI runs nothing after a command returns, so:

- An `op` command waits for the SDK's state as every `op` command does (at most 30 s after the submit; the proof's
  time comes before the submit and is not bounded by it) and prints `{"op", "state"}` with the SDK's state and reason.
  For a state that is not an end it also names the command that follows or continues it: `op state`, `op resume`,
  `confidential pqz-anon-deposit-complete` for a hidden deposit whose step 2 has not landed, the withdraw's own
  command for a pending step B or link.
- It prints "failed", "dead" or "cancelled" for no operation that may still land: it prints the SDK's state words only
  ([OPL-0008](2026-12-08-confidential-op-lifecycle.md#OPL-0008)). Exit code 0 means the command did what it was asked
  up to the state it printed, not that the operation landed; a script reads `state`.
- Nothing scans, resumes, re-proves or resends between commands. Note states are those of the last
  `pqz-anon-scan`; `pqz-anon-notes` prints the final block that scan reached.
- In a session an `op` command keeps its object instead of submitting it, as every `op` command does, and the confirm
  still reads the terminal.

<a id="PQP-0154"></a>**PQP-0154 — The CLI answers the user only.** The result of `pqz-anon-import-opening`
(`OpeningRefused` or the merged note), of a scan and of a refused preview goes to the command's own stdout, stderr and
exit code and nowhere else: the CLI makes no request that depends on it, writes no log of it and has no telemetry
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); PQP-0143 for a channel;
[BCF-0004](2026-12-08-before-confirmation.md#BCF-0004)). Between a pool command's preview and its confirm the CLI makes
no request of its own. **Stated limit:** a script that feeds the CLI another party's openings and reports each exit
code back to that party is itself the oracle. The CLI cannot see that; `scaas commands` says so on that command's row.

<a id="PQP-0155"></a>**PQP-0155 — One set per build, named when it does not fit.** The CLI and each binding library link
one PQZ set (today `n2304-kmax4096`). A pool token of another set is refused by the SDK's existing `PqzSetMismatch`,
with zero sends; `sdk features` and the binding's feature bits (`Sdk::features()`) say which set a build holds. A build
for another set is another binary, chosen by a compile-time feature, never by generated code that drops calls.

### 28.10 Bindings (SPECIFIED; the browser PLANNED)

<a id="PQP-0125"></a>**PQP-0125 — Bindings** (split from PQP-0123, 2026-12-01). Every call of PQP-0116 is bound by the
SDK's generated bindings (`flutter_rust_bridge` for Dart; UniFFI for Python, Kotlin, Swift, Go, C# and Java, with the
`*_blocking` twins of `sync-api` for C++; `wasm-bindgen` for JS / TS;
[CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) through `binding_list!`, or named in
`clients/scaas-sdk/tests/binding.rs`'s Rust-only list with its reason, which that test enforces. No pool binding is
written by hand in any language, and no app-facing binding reaches the pool through `ua-rs` or a signer wrapper
(PQP-0159).

<a id="PQP-0156"></a>**PQP-0156 — What crosses the boundary.** As CLI-SDK-0012 has it for every call, read for the pool:

- **Named records.** Each call takes and returns records of named fields in the SDK's own types. A payment request, an
  opening and a handoff are records of PQP-0115's named fields; their fixed-length fields are byte vectors (a binding
  has no fixed-size array) whose lengths `ua-rs` checks before any parse. No binding packs several fields into one
  byte string, and none offers a hex bundle.
- **Secrets.** A view key's bytes cross only as `SecretBytes` (out of the export, into the import). Nothing else secret
  of the pool crosses at all: no `poolSeed`, `nk`, `ρ`, salt or KEM seed has a type on the surface. The spend handle
  and a view handle are the SDK's handles; a binding cannot read one.
- **Refusals.** A refusal is its code, the same string in every language (`AnonTierRefused`, `OpeningRefused`, the
  contract's names); a binding adds no message that carries a value.
- **States and events.** Note states and operation states are the SDK's enums, one name per state of PQP-0117 and of
  the lifecycle, delivered by the SDK's subscription ([CLI-SDK-0011](../../clients/scaas-sdk.md#CLI-SDK-0011)). A
  binding maps no state onto another (no "failed" for a state that is not an end) and drops none.

<a id="PQP-0157"></a>**PQP-0157 — A binding knows whether its library has the pool.** The pool's calls are part of the
library's feature bits and API version: a binding generated with them refuses at load a library without them, and the
reverse (`AbiMismatch`, the existing load check). Adding the pool's calls changes the surface, so it moves the minor of
`Sdk::api_version()` once CLI-CMD-0002's pair is built; until then it moves the one `API_VERSION`, which a binding must
equal. The generated files of every language on in `bindings/langs` are regenerated in the same commit, held by the
generator's drift check.

<a id="PQP-0158"></a>**PQP-0158 — Long calls.** A pool call that proves runs its proof as the SDK runs every heavy job:
off the async workers, bounded, one at a time by default (CLI-SDK-0011). Through a binding:

- an async binding awaits it; a `*_blocking` twin blocks its thread and is refused on a runtime thread, as every twin;
- dropping or cancelling the call before the confirmation leaves nothing (no row, no request); once the SDK wrote the
  operation's row, a dropped call does not end the operation, which follows PQP-0153's facts;
- what the caller sees while it waits is the SDK's state, never a guess of the binding's.

**In the browser (PLANNED).** The JS binding exists and links `pqz`, and it has no wasm threads (`src/wasm.rs` refuses
`atomics`). Where a pool proof runs in a web build, and whether its time and memory fit, is not specified here: it
belongs to scaas-app's web build ([CLI-SDK-0037](../../decisions/CLI-SDK-0037.md), bridge mode first) and needs measured
figures first. Until then the pool's calls are bound in JS as the rest are, and nothing here claims that a browser can
prove.

<a id="PQP-0159"></a>**PQP-0159 — The signer wrappers.** PQP-0115 gives every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`,
`ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) the pool's builders, digests and signing calls beside its PQZ
calls (kept by the owner, 2026-12-05). At L6 that means:

- A wrapper is the signer's surface for a client that uses the signer without the SDK. It has no pool operation: no
  scan, no chain read, no quote, no send and no records. Those exist only in the SDK.
- A wrapper adds no cryptography ([CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006)): each pool call is
  `ua-rs`'s, reached as the wrapper reaches its PQZ calls today.
- Each wrapper's test reads PQP-0119's typed, derivation and delivery rows, and asserts the recorded outcome of every
  refusal row of an entry point it offers ([RFP-0004](2026-12-08-refusal-parity.md#RFP-0004)).
- An app links the SDK's binding for the pool, never a wrapper: two Rust libraries in one process are not allowed
  (CLI-SDK-0012).

### 28.11 Tests (SPECIFIED)

L6's tests, in the crates that exist. Each negative has its positive control and is run once with the rule's guard
removed, through `scripts/mutant_guard.py` (AGENTS.md "Security").

| Test | Where | Fails when |
|---|---|---|
| One command per pool call, both ways | `clients/scaas-cli/tests/cli.rs` (`one_command_per_sdk_call_both_ways`) | a call of PQP-0116 has neither a command nor an `EXCLUDED` row, or a pool command names no SDK call |
| The class of every pool command | `tests/cli.rs` (`every_command_declares_its_confirm_class`) | a command of PQP-0150's `op` or `sign` rows is listed without that confirm, or a reading command with one |
| Each `op` and `sign` pool command reaches its confirm | `tests/cli.rs` | answered `n`, anything is proved, signed or sent (counted on a counting gateway and a counting RPC list); `y` as the control |
| What `--yes` does not answer | `tests/cli.rs` | the export, a self-relay or a second fee goes through on `--yes` with no terminal; a plain withdraw on `--yes` as the control |
| The view key's file | `tests/cli.rs` | the export's bytes appear on stdout, on stderr or in `--json`; the file is wider than `0600`; an existing path is overwritten; a symlink is followed; an import reads a group-readable file |
| No pool secret flag | `tests/cli.rs` (`no_secret_flag_exists`) | a flag of a pool command takes a view key, a salt, a note's secret or a seed |
| Values by file | `tests/cli.rs` | a handoff at the set's `max_proof_len` cannot be passed out and in by file; a file over its bound is read; a handoff call runs without `--out` |
| The state words | `tests/cli.rs` | an operation that is not ended is printed as failed, dead or cancelled; a hidden deposit after step 1 names no continuing command |
| The pool's calls in the list | `clients/scaas-sdk/tests/binding.rs` | a pool call is in neither `binding_list!` nor a Rust-only list; a twin is missing; the wasm export set differs |
| No pool secret on the surface | `tests/binding.rs` | a record of a pool call has a secret field other than the view key's `SecretBytes` |
| The load check | `tests/binding.rs` (`the_opening_runs_the_load_check`) | a binding generated with the pool opens a library without it |
| Each wrapper reads the pool's rows | each `ua-*` test | a wrapper offers a pool entry point and its test reads no row of PQP-0119 for it, or asserts no refusal outcome |
| End to end | `clients/scaas-cli/tests/e2e.rs` (ignored by default; a local chain) | a public deposit and a withdraw through the binary: reviewed, refused on `n`, sent on `y`, followed to the SDK's end state |

### 28.12 Open, for the owner

1. **`--yes` and the three confirmations of PQP-0150.** This spec lets `--yes` answer none of: the view-key export, a
   self-relay's link, a second fee. A script can then do none of them without a terminal. Confirm, or name which of
   them a script may answer.
2. **The call names.** PQP-0116 names the pool's calls `pqz_anon_*`. Every operation call the SDK has today is
   `prepare_*` and returns a prepared value that `Op` submits; the CLI's class rule is keyed on that name. Whether the
   pool's calls keep PQP-0116's names or take the `prepare_*` form is L4's to settle in its plan. L6 follows either
   (PQP-0122, PQP-0150).
3. **The browser** (PQP-0158). No figure exists for a pool proof on wasm32 without threads. Measure with the L4
   build, or leave the pool out of the web build until bridge mode?
4. **The wrappers without PQZ key code.** The refusal-parity spec (§8, question 2) reports that `ua-py`, `ua-go`,
   `ua-cs` and `ua-dart` hold no PQZ key code today. PQP-0159 keeps PQP-0115's words: every wrapper adds the pool's
   builders, digests and signing calls. Confirm that these four add them too, or only the wrappers that offer PQZ
   calls today.
