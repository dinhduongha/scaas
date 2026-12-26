# Zether anonymity: L6, CLI and bindings

**Status:** SPECIFIED; §23.8 says what is BUILT today, without the pool; nothing of the pool is built. Written
2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer), kept to the frame's two rules (owner
2026-12-08): this file adds no rule id. Reviewed twice by Fable (2026-12-08); revision 3 is not reviewed again. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings and §0's table of every layer. Rule
ids and section numbers are the design's, unchanged; this file's subsections continue §23 after L5's (L5 ends at §23.4; L6 is §23.8 to §23.12). Zether ≠ PQZ:
the PQZ pool's L6 is [2026-11-30-pqz-anonymity-cli-bindings.md](2026-11-30-pqz-anonymity-cli-bindings.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | the calls, their feature and their refusals (ZAP-0077), the reference string (ZAP-0078), the wallet rules (ZAP-0059) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) (L3) | the display rows (ZAP-0075), the signer's surface and its wrappers (ZAP-0076), the view key's form and custody (ZAP-0087) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| The CLI: [scaas-cli](../../clients/scaas-cli.md) (CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002), spec [2026-11-27-scaas-cli.md](2026-11-27-scaas-cli.md) | the command model, the confirm classes, the secret rules, the exit codes | partly BUILT; the spec has **no review recorded** |
| The bindings: [CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012) | one generated surface per language, the load check | BUILT; reviewed with the scaas-sdk spec (Fable, 2026-11-17) |

This spec closes only after L4 is reviewed clean.

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls (ZAP-0077) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (ZAP-0071).

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: U-1 (§23.11: a pool command's class comes from a two-sided list in the test), U-2 (§23.9: the two
limits as facts, and `EXCLUDED` until question 4 is answered), U-3 (§23.12: what is built while questions 1 and 5
are open), D-3 (the subsection numbers). No rule id is added.

**Revision 3 (2026-12-08).** After the second Fable review. Row fixed: R2-6 (§23.9, §23.12: the test that makes a call
an `EXCLUDED` row). No rule id is added.

**Revision 4 (2026-12-13).** After the Codex review of L5 to L7 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z-1 (§23.9, §23.11, §23.12: the view key's file is
created new; an existing path or a symlink is refused), Z-2's notice part (§23.9: the import's notice before its
read), Z-6 (§23.9, §23.12 question 4: the ASP lists from files the user names; a controller call), Z-9 (§23.12
question 7 marked answered). No rule id is added.

**Revision 5 (2026-12-13).** After the Codex re-review of revision 4 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z3-1 (§23.9, §23.11: the registration's review is the SDK's `review_register`, before `prepare_register`), Z3-2 (§23.9, §23.11: a key on descriptor 0 is never the confirmation's input), Z3-3 (§23.9, §23.11: a later write declined keeps the earlier operations), the twins of P3-2 (the import is on the confirm side) and P3-4 (a bad ASP list file is refused alone and the scan runs). No rule id is added.

**Revision 6 (2026-12-13).** After the second Codex re-review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z4-1, P4-1, P4-2 (§23.9, §23.11: the registration command passes the printed plan to `prepare_register`, which signs only it; the plan carries each transaction's quote; changed writes are confirmed from the write), P4-4's twin (the first write declined never says nothing was signed), Z4-3 (`review_register` has its command and its list row), Z4-4 (§23.11: the terminal's answer for a key on descriptor 0 is tested), P4-5's twin (bytes of another UA). No rule id is added.

**Revision 7 (2026-12-13).** After the third Codex re-review and the owner's ruling of 2026-12-13 (the user sees the review and the quote first, then decides to sign). §23.9, §23.11: the registration command prints the unsigned registration `review_register` built, every write with its quote, asks, and `prepare_register` signs that value unchanged; round 3's plan comparison is withdrawn (Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5); a session's handles carry the registration; the import's recorded registry read is asserted (Z5-5). No rule id is added.

**Revision 8 (2026-12-26).** §23.9: the taxed payment's and the auditor list's commands and rows under ZAP-0082 and
ZAP-0086, read from the SDK as built at `0cafbfc68`. No rule id is added.

**Revision 9 (2026-12-26).** §23.9, the same paragraph, on the controller's rulings of that day: a `salt` is never
a flag's value; the signed invoice asks; the custody calls and an auditor's read of a balance entry, an ordinary
transfer or a taxed payment, get their command and row with the SDK's calls. No rule id is added here;
[ABS-0016](2026-12-24-auditor-by-sender.md#ABS-0016) and [ZTX-0032](2026-12-22-zether-taxed-payment.md#ZTX-0032)
are new in their own specs.

**Revision 10 (2026-12-27).** §23.9 and §23.12 question 4, on the controller's rulings of that day: the two dedication
calls are commands, not `EXCLUDED` rows (a list is one flag repeated, one entry an argument); the proposal of a
group's deposit, `zether_anon_deposit_propose`, takes ZAP-0082 and ZAP-0086 with the custody calls. No rule id is
added.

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
`zether-anon` (ZAP-0077: a build without it has none of these calls), which none of the three links yet. Once a build
links it, a pool call on the SDK's `Confidential` or `Admin` object fails those tests until it has a command or an
`EXCLUDED` row, and a list entry or a Rust-only row. What L6 builds for the pool is that feature in the three builds,
those rows and the tests of §23.11.

### 23.9 The CLI (SPECIFIED)

<a id="ZAP-0082"></a>**ZAP-0082 — The CLI.** One command per SDK call of ZAP-0077, named after it, its options the
call's named inputs, its `--json` the SDK's API ([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)), every refusal
a named code and a fixed exit code ([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)); no secret on the command
line; the view-key export writes its bytes to a new file the user names, created owner-only in one step (exclusive
create, mode `0600`, as `write_new` in `clients/scaas-profile/src/export.rs`): an existing path or a symlink there is
refused (`Argument`) and left unchanged, nothing written (review Z-1); never to stdout or `--json`,
except `check`, the wire form's last field (ZAP-0087), which the export and the import each print as 64 hex digits
for the user to compare; the import reads a file or stdin (ZAP-0087's custody; review X-6) and, before
`zether_anon_view_key_import` is called, prints that the nodes read learn this device watches `<ua>`, at import and
at each later scan of a shared or full handle (ZAP-0087's notice), and asks: answered `n`, nothing is read (review
Z-2); `<ua>` is the UA the command names as the call's input (ZAP-0077); a one-shot command reads its confirmation from stdin, so when the key comes from descriptor 0 the notice is answered by `--yes` or on the terminal, never from stdin, and with neither the command is `NoTerminal`, nothing read; the key is read from its descriptor by the raw unbuffered reader alone (round-3 reread Z3-2); the command of
`zether_anon_view_key_check_confirm` shows the imported handle's `check` and is a command that needs a confirm,
answered only after the user has compared the two values (verdict Z-1); a call the CLI does not offer is listed in its
excluded list ([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017)). **The registration** (owner 2026-12-13: the user sees the review and the quote first, then decides to sign; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5): the registration command (`account prepare-register`) calls the SDK's `review_register`, which builds every write unsigned (ZAP-0077), prints each write in order, a `cacheExpandedKey` part and a `setKemKey` fill like the others, with its review rows (ZAP-0075's registration row among them: each family carried with version 1 and its `kemPkHash`, a family left out) and its quote from the gas table, and asks before `prepare_register` is called: answered `n`, `NotConfirmed` with "nothing was signed or sent", zero signatures and zero sends; answered `y`, `prepare_register` is called with the value that review returned, unchanged (the command has no input for a payload: none from a flag, a file or the environment), so the SDK signs exactly what was printed. Each signed write is then quoted when the one before it has landed, printed with that quote and confirmed on its own before it is sent; no request before that `y` carries a signature; after `y` the SDK's sender takes the write with the printed quote's gas limit and there is no second quote (ZAP-0077; round-8 rereads Z8-1, P8-1, P8-5; round-7 rereads Z7-1, P7-1, P7-5; round-6 rereads Z6-1, Z6-3, Z6-6); a write the chain refuses before its `y` is printed by the refusal's code, nothing of it sent; one the sender's simulation refuses after `y` is printed by its code, with its operation id and the state `InFlight { SimRefused }`, "nothing of it was sent from this device", that the SDK keeps it and only `resend` sends it again and, when the write carries a signature (a `cacheExpandedKey` part, `storePqzPop` and the `setKemKey` fill carry none), that the endpoint has seen the signed write (round-9 rereads Z9-5, P9-6); a write sent is printed with its operation id and SDK state: `Landed` as the SDK reports it, its record read decisively at the final block, whoever sent it (the payer's own transaction may have reverted because another sender landed the same write first), a write the SDK still reports in flight printed so with no later write quoted, and `Reverted` as the SDK reports it, the record absent at or after the failed receipt's block (round-10 rereads Z10-4, P10-4), printed as sent and reverted, never as not sent, ending the command as a refusal does (round-9 rereads Z9-4, P9-5). A quote that fails after `prepare_register` signed (a fee read without an answer) ends the command with the registration's detail, the signatures made listed (round-9 rereads Z9-3, P9-4). A write answered `n` or refused, the first included, ends the command with the registration's detail: that write named, the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"; "nothing was signed" where the registration's writes carried no signature, ZAP-0077), each earlier write's operation id and SDK state, and that the later writes, never handed to the sender, were dropped (a write the sender's simulation refused is not among them: the SDK keeps it) and that running the command again resumes what the UA still misses from the entries and the proof the SDK kept (round-10 reread P10-5; round-11 reread P11-1), never "nothing was signed or sent" once a signature was made or a write sent (round-3 reread Z3-3). In a session `account review-register` keeps the unsigned registration under its handle, `account prepare-register` takes that handle, asks as above, and keeps the signed writes under handles that carry the registration (its signatures, its writes, which were sent); `account submit-registry-write` on such a handle confirms and refuses with the registration's detail, not the shared one. In a session a quote refused on such a handle (`account quote-registry-write`) prints the refusal's code with the registration's detail, as the submit does. `review_register` is a call of the account module: its own command prints the review and asks nothing, and it has its row and blocking twin in the bindings' list (round-4 reread Z4-3).

Two fixed limits bound a command today: one command-line argument on Linux is at most 131,072 B, and the CLI prints
at most 1 MiB (`OutputTooLarge`, nothing printed). A call is an `EXCLUDED` row when a single value its rule allows
cannot pass a limit and no file form below carries it, so the list is the same in every build. **No pool call is one**
(controller call 2026-12-27, the owner may override; was: the two dedication calls, on the premise that a list of
1,024 entries passes as one argument). The CLI takes a list as one flag repeated, one entry an argument (`flex.rs`),
so an entry is held to the limit and the list is not: both dedication calls are commands. Without them a wallet
restored through the CLI could never confirm its dedications, and every request of it would stay
`KemDedicationsUnconfirmed`.

**The ASP lists** (controller call 2026-12-13, the owner may override; review Z-6; question 4 of §23.12 for this
value). The SDK fetches no `NAMED_ASP` list and takes each posted root's leaf list from its caller (ZAP-0056's
`NAMED_ASP` lists); the scan's command takes them from files the user names, one file per posted root's whole leaf list,
read on the user's command, whatever the wallet's notes match, within the wallet's size limit that the command hands
the scan (ZAP-0026), refused above it before any parse (`FileTooLarge`) or when it cannot be read (`FileUnreadable`),
and passes each to `zether_anon_scan` as its named input. A list the SDK refuses is its `AspListRefused` and its notes
the SDK's "no verified witness"; a note a verified older list includes while a newer one is refused or missing is
the SDK's "spendable using an older root" with its line (ZAP-0026). A file the command refuses (missing, unreadable, over the limit) is refused alone: its name and code are printed, nothing of it is handed to the scan, the other lists are, and the scan runs, so the notes under the refused file's root are the SDK's "no verified witness", or "spendable using an older root" where a verified older list includes them, as for a list the SDK refuses (round-3 reread P3-4's twin). With this file form the scan is a command, not
an `EXCLUDED` row.

**The taxed payment and the auditor list** (controller call 2026-12-26; owner: no, the owner may override;
SPECIFIED, but for the balance route's six commands and their list rows, which are built and have no test of their
own through the binary). ZAP-0082 and ZAP-0086 hold unchanged for the SDK calls that ZAP-0077's table does not list:
the taxed payment from a balance and its seller's reads
([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)), the taxed payment from the pool
([ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)) and the auditor list
([ABS-0012](2026-12-24-auditor-by-sender.md#ABS-0012)). Each call is one command and one list row. Where the SDK
makes one payment of two calls, a review and then the build that takes the review's word, the CLI has those two
commands and takes the word from the user's input alone; `--yes` never stands for it. A command prints the SDK's
answer under the SDK's field names and builds nothing of the job, whose names and nesting are
[ZTX-0021](2026-12-22-zether-taxed-payment.md#ZTX-0021)'s. No command takes or prints a Zether key, a view key or a
note's opening before it is sealed; a seed is named, never given. **A `salt` is never a flag's value:** a record
in which one occurs (an issued invoice, a payment that pays one, a credit with its reference, the `meant` of a
match) is read from a file the user names or from standard input, as the view key's import reads its file, and an
inline value that holds one is refused with no second form kept. The payment's amounts, `pay_no` and the review's
word are ordinary values, and what the CLI prints of a command's flags says that the machine's process list shows
an amount and a `pay_no`. **A signed invoice is a signature:** its command asks before the SDK call, as every
signing command does. **The calls the SDK gains in the L6 round** take ZAP-0082 and ZAP-0086 like the rest: the
group custody's attestation and check (ZAP-0077's row, made public), the proposal of a group's deposit beside them
(`zether_anon_deposit_propose`, controller call 2026-12-27) and an auditor's read of a balance entry
([ABS-0016](2026-12-24-auditor-by-sender.md#ABS-0016); a taxed payment's parts,
[ZTX-0032](2026-12-22-zether-taxed-payment.md#ZTX-0032)), one command for an ordinary transfer and a taxed payment,
which prints a copy that did not open as not opened and makes no request after the read. Every command is a new
process, so a payment's state
after a restart is read
from the user profile's kept rows and the chain by the same commands, in the SDK's words (`PaymentLanded`,
`PaymentNonceSpent`, `LaneCommitted`), never as "not paid" for one that may still land. Tasks: the
[L6 plan](../plans/2026-12-09-zether-anonymity-l6.md)'s Part E.

How the CLI's existing rules read for the pool's commands; none of this is new:

| Existing rule | For a pool command |
|---|---|
| The name: the group is the SDK's module, the command the call's name with `-` for `_` (CLI-SDK-0017, scaas-cli §2) | `Confidential::zether_anon_withdraw` is `confidential zether-anon-withdraw`; the issuer's and the ASP's calls sit in `admin` |
| The confirm classes (scaas-cli §2): a command whose call returns an operation quotes it, prints the review and the quote, asks, then submits; one that signs asks before the SDK call | every pool command that proves, signs, seals or sends has its confirm; the review it prints is the SDK's, with ZAP-0075's row, the fee in token units among its lines. `confirm_class` reads the call's name (`prepare_*`, `sign_*`) today and classes no pool name, so §23.11's test takes a pool call's class from its own list |
| Secrets come from a descriptor or the terminal, never from a flag's value or the environment; one descriptor per secret (scaas-cli §4, [CLI-UPR-0016](../../clients/scaas-sdk.md#CLI-UPR-0016)) | the view key's import; `no_secret_flag_exists` covers the pool's flags. A payment request, a replacement opening as it travels, the recipient's key `Y_rcpt` and a handoff hold no secret and are ordinary values |
| A file a command reads is bounded and refused by name (`FileTooLarge`, `FileUnreadable`); a credential file readable by group or others is refused (scaas-cli §3, §5) | the view key's import file |
| The send: the command waits at most 30 s for the SDK's state and prints it; an operation ends only on a chain fact; `op state` and `op resume` follow it (scaas-cli §2, [CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) | a pool operation ends on ZAP-0077's facts and has no cancel; the command prints the SDK's state, never "failed" for a row that may still land |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | the result of `zether-anon-import-opening` goes to the command's own output and exit code; the CLI makes no request that depends on it |

### 23.10 Bindings (SPECIFIED)

<a id="ZAP-0086"></a>**ZAP-0086 — Bindings** (split from ZAP-0083, 2026-12-01). Every call of ZAP-0077 is bound by the
SDK's generated bindings ([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) or named in
`clients/scaas-sdk/tests/binding.rs`'s Rust-only list, which that test enforces.

What CLI-SDK-0012 already fixes holds for the pool's calls unchanged: named records, secrets only as `SecretBytes`
(for the pool, a view key's bytes), a refusal as its code, the load check, no binding written by hand.

Seven signer wrappers, including `ua-dart-frb`, add the pool's builders, digests and signing calls beside
their Zether calls and test them against ZAP-0079's rows. Under [ZAP-0076's Change of 2026-12-14](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076),
`ua-dart` holds no secret, never signs and offers only public struct builders, digests and display checks.
It reads their test rows itself and records `no entry point` with the `ua-dart-frb` reader for every other
pool operation. On native platforms `ua-dart-frb` signs in Rust through `ua-rs`. An app reaches the pool
through the SDK's bindings, never through a wrapper.
The reference string is downloaded and checked by the SDK (ZAP-0078); L6 adds no second source or pin.
Whether a browser can run a pool proof within ZAP-0060's window is not claimed here: the JS binding has no wasm
threads (`clients/scaas-sdk/src/wasm.rs` refuses `atomics`), and the web build is PLANNED with
[CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

**Browser custody.** Before enabling the Zether pool in the JS binding, pass §23.11's browser test against
[CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody) and [ZAP-0076's web rule](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076).
The pool runs through `ua-rs` compiled to wasm for JS and for Dart through `dart:js_interop`. Use the SDK's
sealed transfer for ZAP-0087's confirmed export to a watching device. Each device holds its own opaque
handle and computes its own `check`. This test applies regardless of the open question about proving time.

### 23.11 Tests (SPECIFIED)

Each negative has its positive control and is run once with its guard removed, through `scripts/mutant_guard.py`
(AGENTS.md "Security").

| Test | Where | Fails when |
|---|---|---|
| One command per pool call, both ways | `clients/scaas-cli/tests/cli.rs` (`one_command_per_sdk_call_both_ways`) | a call of ZAP-0077 has neither a command nor an `EXCLUDED` row, or a pool command names no SDK call (`zether_anon_view_key_check_confirm` among them); the account module's `review_register` has no command (round-4 reread Z4-3) |
| The class of every pool command | `tests/cli.rs` (`every_command_declares_its_confirm_class`) | for a pool call the expected class comes from an explicit two-sided list in the test (needs a confirm; read-only), not from the call's name: a pool call is on neither side, one on the first side is listed without a confirm, or one on the second with one; `zether_anon_view_key_check_confirm` and `zether_anon_view_key_import` (its notice is asked before any read; round-3 reread P3-2) are on the first side. It holds whichever names question 2 settles |
| Each such command reaches its confirm | `tests/cli.rs` | answered `n`, anything is sent, signed or released (local proving for the preview is OPL-0007's; Codex L3L4 E-14); the cooperative exit's owner proof (`zether_anon_ragequit_prove`, ZAP-0075) made before its own confirmation is answered `y`, or a handoff released after `n` (round-2 review Z-14); `y` as the control |
| The view key's file | `tests/cli.rs` | the export's bytes before `check` appear on stdout, on stderr or in `--json`; the file is readable by group or others; an export to an existing `0644` file or to a symlink is not refused, or the target's bytes change (review Z-1); the import's notice answered `n` and the RPC record is not empty (`y` as the control; review Z-2); the notice's `<ua>` is not the UA the command named, or bytes of another UA are imported (round-4 reread P4-5's twin); the registry read the import makes is not recorded with the named UA as its key, or bytes of another watched UA make any read before their `Argument` (the genuine bytes' read as the control; round-5 reread Z5-5); the key on descriptor 0 with neither `--yes` nor a terminal is not `NoTerminal` with an empty RPC record, or a byte of it is taken as the answer (the key on descriptor 0 under `--yes`, and on another descriptor with `y` on stdin, as the controls; round-3 reread Z3-2); the key piped on descriptor 0 with a terminal and no `--yes` is not asked on the terminal: `y` there does not import, or `n` there reads a byte of descriptor 0 or makes a read (round-4 reread Z4-4); an import takes the key from a flag's value or the environment; `check` is missing from the export's or the import's output, or differs from the value the SDK returned (`check` printed by both as the control); `zether_anon_view_key_check_confirm` answered `n` confirms the handle |
| No pool secret flag | `tests/cli.rs` (`no_secret_flag_exists`) | a flag of a pool command takes a secret |
| The ASP lists' files | `tests/cli.rs` | a missing file is not `FileUnreadable`, or an oversized one not `FileTooLarge` with nothing of it parsed; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, stops the scan or does not print "spendable using an older root" with its line for the note the older list includes (the malformed one also the SDK's `AspListRefused`); the same three with no usable older list do not print "no verified witness" (a valid newer list as the control; review Z-6, round-3 reread P3-4) |
| The registration's review | `tests/cli.rs` | `prepare_register` is called before the answer; answered `n`, a signature is made, anything is sent, or the detail is not "nothing was signed or sent" (`y` as the control); a write `prepare_register` returns was not printed with its quote before that answer, each in its own case: a `cacheExpandedKey` part, a `setKemKey` fill, `storePqzPop`, a `setPaymentKemKey` (one `register` as the control); the value `prepare_register` receives is not the one printed, or a signed write differs from its printed payload outside the signature bytes, `pqzPopHash` included, under a prover whose two runs differ; `y` at the review and `n` at the first write prints "nothing was signed", or sends; a later write answered `n` loses an earlier write's operation id and state, or sends the declined write; with no family listed by the registry the detail names a payment KEM record as signed (one carried family, counted 1, as the control); a write refused by its simulation after the review is sent, or ends without the registration's detail; in a session `account submit-registry-write` answered `n`, on the first handle and on a later one, prints the shared detail; in a session a quote refused on the first handle, and on a later one, prints its code without the registration's detail (a successful quote as the control); a request made before a write's answer carries a signature byte (the request after `y` as the control); a registration of the KEM fill alone names a signature in its detail (round-6 rereads Z6-1, Z6-3, Z6-6; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5; round-3 rereads Z3-1, Z3-3) |
| The feature | `tests/cli.rs`, `clients/scaas-sdk/tests/feature_tree.rs` | a build without `zether-anon` lists a pool command or exports a pool call (ZAP-0077) |
| The pool's calls in the list | `clients/scaas-sdk/tests/binding.rs` | a pool call is in neither `binding_list!` nor a Rust-only list; a twin is missing; the wasm export set differs; `Account::review_register` or its blocking twin is missing, or the unsigned registration is not a bound object beside `RegistryWrite` (round-4 reread Z4-3) |
| Each wrapper reads the pool's rows | each `ua-*` test (ZAP-0076) | a required entry point or its reader of ZAP-0079 is missing, `ua-dart` exposes a signing call, or the `ua-dart-frb` signature fails to verify over the digest built by `ua-dart` |
| Browser custody | `clients/scaas-sdk/bindings/js/run.sh` and `test/smoke.test.mjs` | export exposes plaintext, two fresh wasm instances cannot transfer and import a confirmed key with matching, independently computed checks, import accepts raw bytes or a foreign or generic handle, or either copy call exposes or changes a pool secret or fails on an ordinary secret. Automatically reject any production export that exposes secret memory and retain the zeroization test in a separate test build |

### 23.12 Open, for the owner

Questions only; none is a rule of this spec. Question 1 is answered before the L6 plan: left open, the built
behaviour is today's, `--yes` answering every confirm but a seed's reveal.

1. **`--yes`.** The CLI's `--yes` answers a confirm for a script (never a seed's reveal). Should it answer the
   view-key export (ZAP-0087: it cannot be revoked), a self-relay's confirmation that names the link, and a rebuild
   for another relayer at a new fee (ZAP-0059: "each new fee shown and confirmed again")?
2. **The call names.** ZAP-0077 names the pool's calls `zether_anon_*`. Every operation call the SDK has today is
   `prepare_*` and returns a prepared value that `Op` submits, and the CLI's `confirm_class` is keyed on that name.
   Do the pool's calls keep ZAP-0077's names or take the `prepare_*` form? It is L4's to settle in its plan.
3. **A token fee under `--yes`.** ZAP-0077 says no SDK rule caps a pool fee in token units and the confirmation row
   is its only guard. Under `--yes` nobody reads that row. Should a script have to name the fee, or is that accepted?
4. **Values longer than one argument.** An ASP root's leaf list and 1,024 dedication entries can exceed one
   command-line argument (§23.9's limits), and a call whose rule allows such a value is an `EXCLUDED` row until this is
   answered.
   The CLI has no file form for a public value today. Add one? **Answered for the ASP root's leaf list**
   (controller call 2026-12-13, the owner may override; review Z-6): §23.9's "The ASP lists". **Answered for the
   dedications** (controller call 2026-12-27, the owner may override): they need no file form, a list being one flag
   repeated (§23.9's limits), and their two calls are commands. No value is left under this question.
5. **The view key's file**: ZAP-0082 creates it new and refuses an existing path and a symlink (review Z-1). Should
   an explicit option allow overwriting an existing file?
6. **The reference string without a network** (ZAP-0078): the SDK downloads it. Should the CLI take it from a file
   for an air-gapped machine?
7. **The wrappers without Zether key code.** Which wrappers cover the pool? **Answered** (owner 2026-12-09
   and 2026-12-14). All eight, with the `ua-dart` exception in §23.10.
8. **The browser.** No figure exists for a pool proof on wasm32 without threads against ZAP-0060's window. Measure
   with the L4 build, or leave the pool out of the web build until bridge mode? **Answered in part** (owner 2026-12-14).
   §23.10 applies ZAP-0076's web rule to the SDK binding. Proving time and when to include the pool
   in the web build remain open.
