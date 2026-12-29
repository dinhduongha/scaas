# PQZ anonymity: L6, CLI and bindings

**Status:** BUILT, UNAUDITED, in `dev` since pull request 226 (`79bb4c000`; [the L6
plan](../plans/2026-12-09-pqz-anonymity-l6.md), its Tasks 1 to 15 and 20 to 29): the pool's commands (§28.9), its rows
in the bindings' list, the eight wrappers' readers and the browser custody tests (§28.10), and the tests of §28.11 but
for the clauses that section names. **Not built:** an `OFFCHAIN` token's cells beyond their refusals (the plan's Task
16, with [the `OFFCHAIN` landing](../plans/2026-12-29-offchain-pool-landing.md)); the local end-to-end through the
binary (its Task 18); the web build with the pool, PLANNED (§28.10). §28.12's questions are open where no answer
stands. The tags were set on 2026-12-29 by reading `dev` at `e4433ff19`; nothing was run. Written
2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer), kept to the frame's two rules (owner
2026-12-08): this file adds no rule id. Reviewed twice by Fable (2026-12-08); revision 3 is not reviewed again. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's, unchanged; this file's
subsections continue §28 after L5's (L5 ends at §28.4; L6 is §28.8 to §28.12). PQZ ≠ Zether: the Zether pool's L6 is
[2026-11-30-zether-anonymity-cli-bindings.md](2026-11-30-zether-anonymity-cli-bindings.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls and their refusals (PQP-0116), when an operation ends, the wallet rules (PQP-0093) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | the display rows (PQP-0114), the signer's surface and its wrappers (PQP-0115), the view key's form and custody (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| The CLI: [scaas-cli](../../clients/scaas-cli.md) (CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002), spec [2026-11-27-scaas-cli.md](2026-11-27-scaas-cli.md) | the command model, the confirm classes, the secret rules, the exit codes | partly BUILT; the spec has **no review recorded** |
| The bindings: [CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012) | one generated surface per language, the load check | BUILT; reviewed with the scaas-sdk spec (Fable, 2026-11-17) |

This spec closes only after L4 is reviewed clean.

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls (PQP-0116) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (PQP-0107).

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: U-1 (§28.11: a pool command's class comes from a two-sided list in the test), U-2 (§28.9: the two
limits as facts, and `EXCLUDED` until question 3 is answered), U-3 (§28.12: what is built while questions 1 and 4
are open), D-3 (the subsection numbers), D-4 (the languages by CLI-SDK-0012). No rule id is added.

**Revision 3 (2026-12-08).** After the second Fable review. Row fixed: R2-6 (§28.9, §28.12: the test that makes a call
an `EXCLUDED` row). No rule id is added.

**Revision 4 (2026-12-13).** After the Codex review of L5 to L7 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P-1 (§28.9, §28.11, §28.12: the view key's file is
created new; an existing path or a symlink is refused), P-3 (§28.9: the import's notice before its read), P-5 (§28.11
row 3: local proving for a preview is not counted), P-7 (§28.9, §28.12 question 3: the ASP lists from files the user
names; a controller call), Z-9's twin (§28.12 question 5 marked answered). No rule id is added.

**Revision 5 (2026-12-13).** After the Codex re-review of revision 4 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P3-1 (§28.9, §28.11: the registration's review is the SDK's `review_register`, before `prepare_register`), P3-2 (§28.9, §28.11: the import names the watched UA and is on the confirm side), P3-3 (§28.9, §28.11: a key on descriptor 0 is never the confirmation's input), P3-4 (§28.9, §28.11: a bad ASP list file is refused alone and the scan runs), Z3-3's twin (a later write declined keeps the earlier operations). No rule id is added.

**Revision 6 (2026-12-13).** After the second Codex re-review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P4-1, P4-2 (§28.9, §28.11: the registration command passes the printed plan to `prepare_register`, which signs only it; the plan carries each transaction's quote; changed writes are confirmed from the write), P4-4 (the first write declined never says nothing was signed), P4-3 (`review_register` has its command and its list row), P4-6 (§28.11: the terminal's answer for a key on descriptor 0 is tested). No rule id is added.

**Revision 7 (2026-12-13).** After the third Codex re-review and the owner's ruling of 2026-12-13 (the user sees the review and the quote first, then decides to sign). §28.9, §28.11: the registration command prints the unsigned registration `review_register` built, every write with its quote, asks, and `prepare_register` signs that value unchanged; round 3's plan comparison is withdrawn (P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6); a session's handles carry the registration; the import's recorded registry read is asserted (Z5-5's twin). No rule id is added.

**Revision 8 (2026-12-27).** §28.9 and §28.12 question 3, on the controller's ruling of that day: the two
dedication confirms are commands, not `EXCLUDED` rows (a list is one flag repeated, one entry an argument). No rule id
is added.

## 28. CLI and bindings (part of §28)

### 28.8 What existed before the pool, and what L6 added (BUILT)

L6 holds no logic. Its two parts are built for the SDK's calls of today, and the pool's calls enter both by the same
means:

| Part | Where | What holds it to the SDK |
|---|---|---|
| The CLI's commands | one table, `clients/scaas-cli/src/calls.rs` (`calls!`, with `EXCLUDED`) | `clients/scaas-cli/tests/cli.rs`: `one_command_per_sdk_call_both_ways`, `every_command_declares_its_confirm_class` (the class from the call's name, `confirm_class`), `no_secret_flag_exists` |
| The bindings' surface | one list, `clients/scaas-sdk/src/binding_list.rs` (`binding_list!`), read by UniFFI (`src/binding.rs`), wasm-bindgen (`src/wasm.rs`) and `flutter_rust_bridge` (`src/frb.rs`) | `clients/scaas-sdk/tests/binding.rs`: `every_async_call_has_a_blocking_twin`, `every_typed_entry_point_is_listed`, `every_sync_call_is_exported`, `wasm_exports_every_binding_call`, with its two Rust-only lists |
| The libraries | `clients/scaas-sdk/ffi` (native), `clients/scaas-sdk/bindings/js` (wasm32); the languages on in `clients/scaas-sdk/bindings/langs` | the load check (`AbiMismatch`; `the_opening_runs_the_load_check`) |

Both libraries and the CLI link the SDK's `pqz` feature with one set, `n2304-kmax4096`; a token of another set is the
SDK's existing `PqzSetMismatch`. A pool call added to the SDK's `Confidential` or `Admin` object fails those tests
until it has a command or an `EXCLUDED` row, and a list entry or a Rust-only row. What L6 built for the pool is those
rows and the tests of §28.11; the pool's rows are in both tables since pull request 226.

### 28.9 The CLI (BUILT, UNAUDITED)

<a id="PQP-0122"></a>**PQP-0122 — The CLI.** One command per SDK call of PQP-0116, named after it, its options the
call's named inputs, its `--json` the SDK's API ([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)), every refusal
a named code and a fixed exit code ([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)); no secret on the command
line; the view-key export writes its bytes to a new file the user names, created owner-only in one step (exclusive
create, mode `0600`, as `write_new` in `clients/scaas-profile/src/export.rs`): an existing path or a symlink there is
refused (`Argument`) and left unchanged, nothing written (review P-1); never to stdout or `--json`,
except `check`, the wire form's last field (PQP-0126), which the export and the import each print as 64 hex digits
for the user to compare; the import reads a file or stdin (PQP-0126's custody; review X-6) and, before
`pqz_anon_view_key_import` is called, prints that the nodes read learn this device watches `<ua>`, at import and at
each later scan of a shared or full handle (PQP-0126's notice), and asks: answered `n`, nothing is read (review P-3); `<ua>` is the watched UA the command names as the call's input: every read of the import is keyed by it and bytes of another UA are the SDK's `Argument` (PQP-0116; round-3 reread P3-2); a one-shot command reads its confirmation from stdin, so when the key comes from descriptor 0 the notice is answered by `--yes` or on the terminal, never from stdin, and with neither the command is `NoTerminal`, nothing read; the key is read from its descriptor by the raw unbuffered reader alone (round-3 reread P3-3);
the command of
`pqz_anon_view_key_check_confirm` shows the imported handle's `check` and is a command that needs a confirm, answered
only after the user has compared the two values (verdict P-1); a call the CLI does not offer is listed in its
excluded list, as for every SDK call ([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017)). **The registration** (owner 2026-12-13: the user sees the review and the quote first, then decides to sign; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6): the registration command (`account prepare-register`) calls the SDK's `review_register`, which builds every write unsigned (ZAP-0077), prints each write in order, a `cacheExpandedKey` part and a `setKemKey` fill like the others, with its review rows (PQP-0114's registration row among them: each family carried with version 1 and its `kemPkHash`, a family left out) and its quote from the gas table, and asks before `prepare_register` is called: answered `n`, `NotConfirmed` with "nothing was signed or sent", zero signatures and zero sends; answered `y`, `prepare_register` is called with the value that review returned, unchanged (the command has no input for a payload: none from a flag, a file or the environment), so the SDK signs exactly what was printed. Each signed write is then quoted when the one before it has landed, printed with that quote and confirmed on its own before it is sent; no request before that `y` carries a signature; after `y` the SDK's sender takes the write with the printed quote's gas limit and there is no second quote (ZAP-0077; round-8 rereads Z8-1, P8-1, P8-5; round-7 rereads Z7-1, P7-1, P7-5; round-6 rereads P6-2, P6-5, Z6-1); a write the chain refuses before its `y` is printed by the refusal's code, nothing of it sent; one the sender's simulation refuses after `y` is printed by its code, with its operation id and the state `InFlight { SimRefused }`, "nothing of it was sent from this device", that the SDK keeps it and only `resend` sends it again and, when the write carries a signature (a `cacheExpandedKey` part, `storePqzPop` and the `setKemKey` fill carry none), that the endpoint has seen the signed write (round-9 rereads Z9-5, P9-6); a write sent is printed with its operation id and SDK state: `Landed` as the SDK reports it, its record read decisively at the final block, whoever sent it (the payer's own transaction may have reverted because another sender landed the same write first), a write the SDK still reports in flight printed so with no later write quoted, and `Reverted` as the SDK reports it, the record absent at or after the failed receipt's block (round-10 rereads Z10-4, P10-4), printed as sent and reverted, never as not sent, ending the command as a refusal does (round-9 rereads Z9-4, P9-5). A quote that fails after `prepare_register` signed (a fee read without an answer) ends the command with the registration's detail, the signatures made listed (round-9 rereads Z9-3, P9-4). A write answered `n` or refused, the first included, ends the command with the registration's detail: that write named, the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"; "nothing was signed" where the registration's writes carried no signature, ZAP-0077), each earlier write's operation id and SDK state, and that the later writes, never handed to the sender, were dropped (a write the sender's simulation refused is not among them: the SDK keeps it) and that running the command again resumes what the UA still misses from the entries and the proof the SDK kept (round-10 reread P10-5; round-11 reread P11-1), never "nothing was signed or sent" once a signature was made or a write sent (round-3 reread Z3-3's twin). In a session `account review-register` keeps the unsigned registration under its handle, `account prepare-register` takes that handle, asks as above, and keeps the signed writes under handles that carry the registration (its signatures, its writes, which were sent); `account submit-registry-write` on such a handle confirms and refuses with the registration's detail, not the shared one. In a session a quote refused on such a handle (`account quote-registry-write`) prints the refusal's code with the registration's detail, as the submit does. `review_register` is a call of the account module: its own command prints the review and asks nothing, and it has its row and blocking twin in the bindings' list (round-4 reread P4-3).

Two fixed limits bound a command today: one command-line argument on Linux is at most 131,072 B, and the CLI prints
at most 1 MiB (`OutputTooLarge`, nothing printed). A handoff with one proof at the design set is 186,808 to 202,856 B,
373,616 to 405,712 hex characters; a three-job group's is 1,185,040 hex characters
([job-api.md](../../node/job-api.md#NODE-JOB-0032)). A call is an `EXCLUDED` row when a single value its rule allows
cannot pass a limit and no file form below carries it (the handoff calls), so the list is the same in every build.
A record that can hold a pool proof (the `group` of `pqz_anon_deposit_hidden`, the request of the two custody
calls) also has the file form `--<name>-file <file>`, `-` for stdin, held to 1 MiB, so its call is a command
(`calls.rs` `RECORDS`).
**The dedication calls are not among them** (controller call 2026-12-27, the owner may override; was: excluded, on
the premise that a list of 1,024 entries passes as one argument). The CLI takes a list as one flag repeated, one
entry an argument (`flex.rs`), so an entry is held to the limit and the list is not: both dedication confirms are
commands. Without them a wallet restored through the CLI could never confirm its dedications, and every request of
it would stay `KemDedicationsUnconfirmed`.

**The ASP lists** (controller call 2026-12-13, the owner may override; review P-7; question 3 of §28.12 for this
value). The SDK fetches no `NAMED_ASP` list and takes each posted root's leaf list from its caller (PQP-0092's
`NAMED_ASP` lists); the scan's command takes them from files the user names, one file per posted root's whole leaf list,
read on the user's command, whatever the wallet's notes match, within the wallet's size limit that the command hands
the scan (PQP-0038), refused above it before any parse (`FileTooLarge`) or when it cannot be read (`FileUnreadable`),
and passes each to `pqz_anon_scan` as its named input. A list the SDK refuses is its `AspListRefused` and its notes the
SDK's "no verified witness"; a note a verified older list includes while a newer one is refused or missing is the
SDK's "spendable using an older root" with its line (PQP-0038). A file the command refuses (missing, unreadable, over the limit) is refused alone: its name and code are printed, nothing of it is handed to the scan, the other lists are, and the scan runs, so the notes under the refused file's root are the SDK's "no verified witness", or "spendable using an older root" where a verified older list includes them, as for a list the SDK refuses (round-3 reread P3-4). With this file form the scan is a command, not an
`EXCLUDED` row.

How the CLI's existing rules read for the pool's commands; none of this is new:

| Existing rule | For a pool command |
|---|---|
| The name: the group is the SDK's module, the command the call's name with `-` for `_` (CLI-SDK-0017, scaas-cli §2) | `Confidential::pqz_anon_withdraw` is `confidential pqz-anon-withdraw`; the issuer's and the ASP's calls sit in `admin` |
| The confirm classes (scaas-cli §2): a command whose call returns an operation quotes it, prints the review and the quote, asks, then submits; one that signs asks before the SDK call | every pool command that proves, signs, seals or sends has its confirm; the review it prints is the SDK's, with PQP-0114's row. `confirm_class` reads the call's name (`prepare_*`, `sign_*`) today and classes no pool name, so §28.11's test takes a pool call's class from its own list |
| Secrets come from a descriptor or the terminal, never from a flag's value or the environment; one descriptor per secret (scaas-cli §4, [CLI-UPR-0016](../../clients/scaas-sdk.md#CLI-UPR-0016)) | the view key's import; `no_secret_flag_exists` covers the pool's flags. A payment request, a replacement opening as it travels and a handoff hold no secret and are ordinary values |
| A file a command reads is bounded and refused by name (`FileTooLarge`, `FileUnreadable`); a credential file readable by group or others is refused (scaas-cli §3, §5) | the view key's import file |
| The send: the command waits at most 30 s for the SDK's state and prints it; an operation ends only on a chain fact; `op state` and `op resume` follow it (scaas-cli §2, [CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) | a pool operation ends on PQP-0116's facts and has no cancel; the command prints the SDK's state, never "failed" for a row that may still land |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | the result of `pqz-anon-import-opening` goes to the command's own output and exit code; the CLI makes no request that depends on it |

### 28.10 Bindings (BUILT, UNAUDITED; the web build with the pool PLANNED)

<a id="PQP-0125"></a>**PQP-0125 — Bindings** (split from PQP-0123, 2026-12-01). Every call of PQP-0116 is bound by the
SDK's generated bindings ([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) or named in
`clients/scaas-sdk/tests/binding.rs`'s Rust-only list, which that test enforces.

What CLI-SDK-0012 already fixes holds for the pool's calls unchanged: named records, secrets only as `SecretBytes`
(for the pool, a view key's bytes), a refusal as its code, the load check, no binding written by hand.

Seven signer wrappers, including `ua-dart-frb`, add the pool's builders, digests and signing calls beside
their PQZ calls and test them against PQP-0119's rows. Under [PQP-0115's Change of 2026-12-14](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115),
`ua-dart` holds no secret, never signs and offers only public struct builders, digests and display checks.
It reads their test rows itself and records `no entry point` with the `ua-dart-frb` reader for every other
pool operation. On native platforms `ua-dart-frb` signs in Rust through `ua-rs`. An app reaches the pool
through the SDK's bindings, never through a wrapper.
Whether a browser can run a pool proof is not claimed here: the JS binding has no wasm threads
(`clients/scaas-sdk/src/wasm.rs` refuses `atomics`), and the web build is PLANNED with
[CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

**Browser custody.** Before enabling the PQZ pool in the JS binding, pass §28.11's browser test against
[CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody) and [PQP-0115's web rule](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115).
The pool runs through `ua-rs` compiled to wasm for JS and for Dart through `dart:js_interop`. Use the SDK's
sealed transfer for PQP-0126's confirmed export to a watching device. Each device holds its own opaque
handle and computes its own `check`. This test applies regardless of the open question about proving time.

### 28.11 Tests (BUILT, UNAUDITED, but for the clauses named here)

The pool's tests through the binary are `clients/scaas-cli/tests/common/pqz_*_tests.rs` and `registration_tests.rs`
(built with the feature `dev-chain-profiles`), beside the three of `tests/cli.rs` the table names; the browser's are
`clients/scaas-sdk/bindings/js/test/pool.test.mjs`, run by the same `run.sh`. **No test was found, at the reading of
2026-12-29, for these clauses of the table, which stay SPECIFIED:** `pqz-anon-publish-request` answered `n` as a
command of its own (row "reaches its confirm"; its step is declined inside `publish-kem`); the export's bytes absent
under `--json`, and a handle still unconfirmed after `pqz_anon_view_key_check_confirm` answered `n` (row "the view
key's file"); an oversized list refused with nothing of it parsed, as an assertion, and `--asp-file` on the view
handle's scan (row "the ASP lists' files"); a `storePqzPop` write printed before the answer (row "the registration's
review"). The zeroization test in a separate test build (row "browser custody") was not confirmed.

Each negative has its positive control and is run once with its guard removed, through `scripts/mutant_guard.py`
(AGENTS.md "Security").

| Test | Where | Fails when |
|---|---|---|
| One command per pool call, both ways | `clients/scaas-cli/tests/cli.rs` (`one_command_per_sdk_call_both_ways`) | a call of PQP-0116 has neither a command nor an `EXCLUDED` row, or a pool command names no SDK call (`pqz_anon_view_key_check_confirm` among them); the account module's `review_register` has no command (round-4 reread P4-3) |
| The class of every pool command | `tests/cli.rs` (`every_command_declares_its_confirm_class`) | for a pool call the expected class comes from an explicit two-sided list in the test (needs a confirm; read-only), not from the call's name: a pool call is on neither side, one on the first side is listed without a confirm, or one on the second with one; `pqz_anon_view_key_check_confirm` and `pqz_anon_view_key_import` (its notice is asked before any read; round-3 reread P3-2) are on the first side. It holds whichever names question 2 settles |
| Each such command reaches its confirm | `tests/cli.rs` | answered `n`, anything is sent, signed or released (local proving for the preview is OPL-0007's; review P-5); the cooperative exit's owner proof (`pqz_anon_ragequit_prove`, PQP-0114) made before its own confirmation is answered `y`, or a handoff released after `n`; `y` as the control |
| The view key's file | `tests/cli.rs` | the export's bytes before `check` appear on stdout, on stderr or in `--json`; the file is readable by group or others; an export to an existing `0644` file or to a symlink is not refused, or the target's bytes change (review P-1); the import's notice answered `n` and the RPC record is not empty (`y` as the control; review P-3); the notice's `<ua>` is not the UA the command named, or bytes of another UA are imported; the registry read the import makes is not recorded with the named UA as its key, or bytes of another watched UA make any read before their `Argument` (the genuine bytes' read as the control; round-5 reread Z5-5's twin); the key on descriptor 0 with neither `--yes` nor a terminal is not `NoTerminal` with an empty RPC record, or a byte of it is taken as the answer (the key on descriptor 0 under `--yes`, and on another descriptor with `y` on stdin, as the controls; round-3 reread P3-3); the key piped on descriptor 0 with a terminal and no `--yes` is not asked on the terminal: `y` there does not import, or `n` there reads a byte of descriptor 0 or makes a read (round-4 reread P4-6); an import takes the key from a flag's value or the environment; `check` is missing from the export's or the import's output, or differs from the value the SDK returned (`check` printed by both as the control); `pqz_anon_view_key_check_confirm` answered `n` confirms the handle |
| No pool secret flag | `tests/cli.rs` (`no_secret_flag_exists`) | a flag of a pool command takes a secret |
| The ASP lists' files | `tests/cli.rs` | a missing file is not `FileUnreadable`, or an oversized one not `FileTooLarge` with nothing of it parsed; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, stops the scan or does not print "spendable using an older root" with its line for the note the older list includes (the malformed one also the SDK's `AspListRefused`); the same three with no usable older list do not print "no verified witness" (a valid newer list as the control; review P-7, round-3 reread P3-4) |
| The registration's review | `tests/cli.rs` | `prepare_register` is called before the answer; answered `n`, a signature is made, anything is sent, or the detail is not "nothing was signed or sent" (`y` as the control); a write `prepare_register` returns was not printed with its quote before that answer, each in its own case: a `cacheExpandedKey` part, a `setKemKey` fill, `storePqzPop`, a `setPaymentKemKey` (one `register` as the control); the value `prepare_register` receives is not the one printed, or a signed write differs from its printed payload outside the signature bytes, `pqzPopHash` included, under a prover whose two runs differ; `y` at the review and `n` at the first write prints "nothing was signed", or sends; a later write answered `n` loses an earlier write's operation id and state, or sends the declined write; with no family listed by the registry the detail names a payment KEM record as signed (one carried family, counted 1, as the control); a write refused by its simulation after the review is sent, or ends without the registration's detail; in a session `account submit-registry-write` answered `n`, on the first handle and on a later one, prints the shared detail; in a session a quote refused on the first handle, and on a later one, prints its code without the registration's detail (a successful quote as the control); a request made before a write's answer carries a signature byte (the request after `y` as the control); a registration of the KEM fill alone names a signature in its detail (round-6 rereads P6-2, P6-5, Z6-1; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; round-3 rereads P3-1, Z3-3's twin) |
| The pool's calls in the list | `clients/scaas-sdk/tests/binding.rs` | a pool call is in neither `binding_list!` nor a Rust-only list; a twin is missing; the wasm export set differs; `Account::review_register` or its blocking twin is missing, or the unsigned registration is not a bound object beside `RegistryWrite` (round-4 reread P4-3) |
| Each wrapper reads the pool's rows | each `ua-*` test (PQP-0115) | a required entry point or its reader of PQP-0119 is missing, `ua-dart` exposes a signing call, or the `ua-dart-frb` signature fails to verify over the digest built by `ua-dart` |
| Browser custody | `clients/scaas-sdk/bindings/js/run.sh` and `test/smoke.test.mjs` | export exposes plaintext, two fresh wasm instances cannot transfer and import a confirmed key with matching, independently computed checks, import accepts raw bytes or a foreign or generic handle, or either copy call exposes or changes a pool secret or fails on an ordinary secret. Automatically reject any production export that exposes secret memory and retain the zeroization test in a separate test build |

### 28.12 Open, for the owner

Questions only; none is a rule of this spec. Question 1 is answered before the L6 plan: left open, the built
behaviour is today's, `--yes` answering every confirm but a seed's reveal.

1. **`--yes`.** The CLI's `--yes` answers a confirm for a script (never a seed's reveal). Should it answer the
   view-key export (PQP-0126: it cannot be revoked), a self-relay's confirmation that names the link, and a rebuild
   for another relayer at a new fee (PQP-0093: "each new fee shown and confirmed again")?
2. **The call names.** PQP-0116 names the pool's calls `pqz_anon_*`. Every operation call the SDK has today is
   `prepare_*` and returns a prepared value that `Op` submits, and the CLI's `confirm_class` is keyed on that name.
   Do the pool's calls keep PQP-0116's names or take the `prepare_*` form? It is L4's to settle in its plan.
3. **Values longer than one argument.** A handoff with its proof (the cooperative ragequit's, the submitter's), an ASP
   root's leaf list and 1,024 dedication entries can fail §28.9's two limits, and a call whose rule allows such a value
   is an `EXCLUDED` row until this is answered. The CLI has no file form for a public value today. Add one?
   **Answered for the ASP root's leaf list** (controller call 2026-12-13, the owner may override; review P-7): §28.9's
   "The ASP lists". **Answered for the dedications** (controller call 2026-12-27, the owner may override): they need
   no file form, a list being one flag repeated (§28.9's limits), and their two calls are commands. The handoffs keep
   their `EXCLUDED` rows while the rest stays open. **Answered for a record with a pool proof** (2026-12-29, built):
   the hidden deposit's `group` and the two custody calls' request take the record file form of §28.9 and are
   commands; `pqz_anon_request_auth` stays an `EXCLUDED` row.
4. **The view key's file**: PQP-0122 creates it new and refuses an existing path and a symlink (review P-1). Should
   an explicit option allow overwriting an existing file?
5. **The wrappers without PQZ key code.** Which wrappers cover the pool? **Answered** (owner 2026-12-09
   and 2026-12-14). All eight, with the `ua-dart` exception in §28.10.
6. **The browser.** No figure exists for a pool proof on wasm32 without threads. Measure with the L4 build, or leave
   the pool out of the web build until bridge mode? **Answered in part** (owner 2026-12-14).
   §28.10 applies PQP-0115's web rule to the SDK binding. Proving time and when to include the pool
   in the web build remain open.
