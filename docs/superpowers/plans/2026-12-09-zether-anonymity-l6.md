# Zether anonymity, L6 (CLI and bindings) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** BUILT on branch `zether-pool-l6-c` (2026-12-27), UNAUDITED, but for Task 16 Step 2 (the web build with the
pool, open point 3) and the round's end (Task 18). The plan is of 2026-12-09; brought to the built SDK on 2026-12-26, read at `0cafbfc68` (the L4
head on branch `zether-l4-fix`). **L4 is in `dev`** since 2026-12-26 (PR #182, `67e74fe59`): from `0cafbfc68` to it
no public call of the SDK and no command of the CLI changed (the names a rebuild opens on moved into
`src/op/row.rs`, the bindings were generated again), so what follows holds at `dev`.
**Read again on 2026-12-27 at `41467b71c`** (PRs #185 and #188 as they go into `dev`), every name of this plan looked
up in that tree: no call was removed or renamed; one was added, `Confidential::zether_tax_sent` (ZTX-0033, a rule the
taxed spec has in that tree and not yet on this branch), with its command and its list row built (Tasks 20 and 23);
the review's `warning.paid` names the operations of a reference already paid (Task 19); an `msig` that
holds the role signs an exclusion by its members (Task 10); both exception lists are as they were (56 names, 49
pairs). `ZetherTaxMatch` is four booleans and holds no `salt` (Part E's frame, Task 20). What waits for code that is
not in that tree is marked "waits" where it stands: the `waiting` line of
[ZAP-0078](../specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of 2026-12-27 (Task 4).
**Changed on 2026-12-27** (controller calls of that day, the owner may override each; found while Task 24 was built):
a third call beside the custody attestation and its check, `zether_anon_deposit_propose` (Task 24; its command Task 6,
its row Task 13), for an `msig` and a `bls12381-multi` group; a MuSig2 or FROST group is refused by name, the SDK
having no signer for it in any operation;
the two dedication calls are commands of class `sign`, not `EXCLUDED` rows (Tasks 3, 5, 9; §23.12's question 4 is
answered); `Op::revise` is under the feature (Task 2); `cli-pool-command-without-bit` is killed at the SDK's feature
cell (Task 1); Task 1's half for the reference library moves to Task 13; the taxed review and the build's confirm
print every field but the `salt` (Part E's frame, Task 19); a group's ragequit is a task of this round (Task 24b, its
command's line Task 8), through the two calls of the cooperative exit.
[§ The SDK as built](#the-sdk-as-built) says what each task reads there, Part E adds
the taxed payment's and the auditor list's commands, Part F the SDK's custody calls and the auditor's read of a
balance entry, an ordinary transfer or a taxed payment (controller calls 2026-12-26), and [§ Lanes](#lanes) says what
each task waits
for and which
files it owns. The spec is SPECIFIED. Built of this plan's subject, with L4's taxed round: the balance route's six
taxed commands and their binding rows, with no test of their own through the binary (Tasks 19, 20).
Reviewed: the L5–L7 round ended with no P0–P2 at `1ea979f9d` (re-read 12, 2026-12-13); the later diff carrying the
owner's rulings of 2026-12-14 was re-reviewed (area L6) to no P0–P2 and reached `dev` in PR #108. Everything cryptographic below this layer is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool;
the PQZ pool's L6 has its own plan.

**Goal:** build layer L6 of the Zether anonymity design: the SDK's feature `zether-anon` in the three builds that
link the SDK for others (`clients/scaas-cli`, `clients/scaas-sdk/ffi`, `clients/scaas-sdk/bindings/js`), one `scaas`
command per pool call of ZAP-0077 or its `EXCLUDED` row (ZAP-0082), every pool call in the bindings' one list or in
its Rust-only list (ZAP-0086), the tests of §23.11, and what the cross-layer specs ask of the CLI: S4's paired
request traces through the CLI's commands and S3's states printed as the SDK gives them.
With them (Part E, 2026-12-26): the commands, tests and binding rows of the taxed payment from a balance and from
the pool, the seller's and the tax account's reads, the auditor list, and a taxed payment's state after a restart.

**What it does not build:** no logic (§23.8: "L6 holds no logic"): no check, read, record, digest or proof; no SDK
call but Part F's two (any other call the CLI or a binding lacks is an L4 finding); no signer wrapper code (L3
Tasks 25 and 25b); no screen (L7); no file form for a public value but the ASP lists' files (§23.9 "The ASP lists",
controller call 2026-12-13) and the file of an input that holds a `salt` (Part E's frame), no reference string
from a file. Browser work covers the list, Task 13's
view-key transfer and custody tests, and Task 16's feature switch (§23.12's question 6 and the timing in
question 8 remain open; question 4 is answered, 2026-12-27). Payment requests carried as PqChat messages or QR
payloads are SPECIFIED in [ZAP-0081](../specs/2026-11-30-zether-anonymity-app.md#ZAP-0081)
and fall outside this L6 plan. The PQZ pool has its own plan.

**Architecture:** as §23.8 states it. The CLI's commands are one table (`clients/scaas-cli/src/calls.rs`, `calls!`
with `EXCLUDED`), held equal to the SDK's public calls both ways by `clients/scaas-cli/tests/cli.rs`
(`one_command_per_sdk_call_both_ways`, `every_command_declares_its_confirm_class`, `no_secret_flag_exists`); a
command that returns an operation goes through the CLI's one confirm of an operation (`confirm_op`: review, quote,
ask, submit), one that signs asks before the SDK call. The bindings' surface is one list
(`clients/scaas-sdk/src/binding_list.rs`, `binding_list!`), read by UniFFI (`src/binding.rs`), wasm-bindgen
(`src/wasm.rs`) and `flutter_rust_bridge` (`src/frb.rs`), held to the SDK by `clients/scaas-sdk/tests/binding.rs`.
A pool command is a row of the first table and a pool call a row of the second; both read the SDK's source, so a
pool call without its row is red.

**Tech stack:** Rust 1.100.1 (`scaas-cli`, `scaas-sdk`, `scaas-sdk-ffi`, `scaas-sdk-js`); the generators of
`clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh` at their pinned versions, one language of
`clients/scaas-sdk/bindings/langs` at a time; Python 3 stdlib (the mutant runner); Foundry 1.9.0 and anvil only for
the round end's local e2e.

**Spec (the authority):** [L6 CLI and bindings](../specs/2026-11-30-zether-anonymity-cli-bindings.md) (ZAP-0082,
ZAP-0086; §23.8 … §23.12; revision 3). Read with it: the [overview](../specs/2026-11-30-zether-anonymity.md)
(ZAP-0071), the [L4 SDK spec](../specs/2026-11-30-zether-anonymity-sdk.md) (ZAP-0059, ZAP-0077, ZAP-0078), the
[L3 `ua-rs` spec](../specs/2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0075, ZAP-0076, ZAP-0087), the
[L4 plan](2026-12-09-zether-anonymity-l4.md) and the [L3 plan](2026-12-09-zether-anonymity-l3.md), the component
docs [scaas-cli.md](../../clients/scaas-cli.md) (CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002) and
[scaas-sdk.md](../../clients/scaas-sdk.md) (CLI-SDK-0010, -0012, -0013, -0018), the CLI's spec
[2026-11-27-scaas-cli.md](../specs/2026-11-27-scaas-cli.md), and the cross-layer specs, final:
[before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4, with the draft
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3), [refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here: a task cites a
rule by id and does not restate it. Where a spec is silent or contradicts code the plan lists the point
([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing.

**Branch:** `zether-pool-l6`, its own worktree from `dev` once L4 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what L6 waits for

The spec's "Build when": L4 is merged (ZAP-0071); and "this spec closes only after L4 is reviewed clean". The last
column says what a task needs **technically**; whether it may start before the merge is the L4 plan's open point 1.

### From L4 (the [L4 plan](2026-12-09-zether-anonymity-l4.md), by its task numbers)

| L4 output | L4 task | Read here by |
|---|---|---|
| feature `zether-anon` of `scaas-sdk`, its bit in `Sdk::features`; the refusal codes of ZAP-0077's last column in the SDK's one code table (`KemKeyNotOwn`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `AnonRequestForeign`, `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`, `HandoffMismatch`, `AspListRefused`, `OpeningRefused`, `CustodyAttestationRefused`, `AnonTierRefused`, `RegistryReleaseUnsupported`, `ViewKeyCheckUnconfirmed`, `AnonRecipientKeyMismatch`; review Z-8), with `GasAboveTxCap`, `GasAboveBlockShare`, `GasFieldUnknown`, `Argument` reused | 1 | 1, 15 |
| the pool's operation classes in S3's machine: which decrypt in `prepare`, their states, no cancel | 2 | 11, 12 |
| `zether_anon_scan`, `zether_anon_notes`, the note states by name | 7 | 4 |
| the `NAMED_ASP` leaf lists as the scan's input, with the caller's size limit | 8 | 3, 4 |
| `zether_anon_import_opening`, `zether_anon_resend_opening` | 9 | 4, 8 |
| the registration's `payment_kem` switches on `RegisterAttrs` (a type the bindings export; L4's G-bind regenerated it) | 10 | 5, 13 |
| `zether_anon_publish_kem`, the first receive; each receive call returns a plan, quoted and submitted by its own calls ([as built](#the-sdk-as-built)) | 11 | 5 |
| `zether_anon_dedications_confirm` (at most 1,024 entries, one flag repeated) | 12 | 3, 5 |
| `zether_anon_request` | 13 | 5 |
| `zether_anon_publish_request`, `zether_anon_published_request` | 14 | 4, 5 |
| the custody attestation and its check: built below the SDK's public surface ([as built](#the-sdk-as-built)), made public by this plan's Task 24 | 15 | 24; then 4, 6, 8 |
| `zether_anon_view_key_terms`, `zether_anon_view_key_export`, `zether_anon_view_key_import`, `zether_anon_view_key_check_confirm`; the handle's own calls (`zether_anon_view_scan`, `zether_anon_view_notes`, `zether_anon_view_import_opening`, `zether_anon_view_request`, `zether_anon_view_dedications_confirm`), no other pool call taking a handle | 16 | 9 |
| the quote over the pool's gas rows; the wallet's door, one relayer | 17, 18 | 6, 7 |
| the reference string, fetched and checked by the SDK: `zether_anon_load_reference`, `zether_anon_ready` | 19 | 4 (each a command and a list row; §23.10: "L6 adds no second source or pin"; question 6) |
| `zether_anon_deposit_public`, `zether_anon_deposit_hidden` | 20, 21 | 6 |
| `zether_anon_withdraw`, `zether_anon_withdraw_hidden`; the self-relay's confirmation that names the link: `Op::submit_linked`, `Op::resend_linked` | 22, 23 | 7, 11 |
| `zether_anon_ragequit`, `zether_anon_ragequit_prove`, `zether_anon_ragequit_sign`; the handoff | 24 | 8; a group's: 24b |
| the own account's send of every pool entry (ZAP-0059 "The own account"; SPECIFIED 2026-12-27): no L4 task built it | — | 26 |
| the terminal facts (landed, consumed, expired), read by `Op`'s state calls | 25 | 11 |
| `Admin::zether_anon_exclude`, `Admin::zether_anon_set_asp_root` (`src/admin/zether_anon.rs`) | 26 | 10 |
| `zether_anon_audit_scan` | 27 | 4 |
| another relayer: the rebuild at a new fee, both attempts live: `zether_anon_withdraw_next`, `zether_anon_withdraw_state` | 28 | 7, 11 |
| `Op::revise`, the kept withdraw operation's re-confirmation with a revised `change` or `payout` (ZAP-0059; re-review 7, Codex L6-15 = Opus L6-17) | 28 | 7, 13 |
| the paired traces at the SDK; no row before `submit` | 29 | 12 |
| the call that ends a preview without sending (BCF-0006), on an exported object | 30 | 2, 13 |
| the pool's events (an exported type) | 31 | 13 |
| the fake chain's pool token, its request record and its counters (L4's controller call 4) | 4 and after | 6–12 |
| the local e2e's deploy | 34 | 17 |
| the taxed payment's calls: from a balance `zether_tax_review`, `prepare_zether_tax_payment`; the seller's side `zether_tax_credits`, `zether_tax_match`, `zether_tax_invoice`, `zether_tax_invoice_check`; the payer's own list `zether_tax_sent` (all under `zether`; commands and list rows built); from the pool `zether_anon_tax_review`, `zether_anon_tax_pay` | the [taxed plan](2026-12-22-zether-taxed-payment.md)'s Tasks Z20 to Z22 | 19–21, 23 |
| the auditor list: `zether_payment_auditors`, `Admin::sign_zether_auditor_list_consent`, the six holder entries of `admin.rs` | the [auditor plan](2026-12-24-auditor-by-sender.md) | 22 |
| L4 merged into `dev` and reviewed clean | 35 | every task |

**What L4 leaves at the two source scans.** Follow [L4's coverage procedure](2026-12-09-zether-anonymity-l4.md#coverage-until-l6).
Task 1 inventories the exact temporary exceptions alongside the unfiltered calls. This pool's CLI exceptions
leave name by name, each with the task that gives its call a command or an `EXCLUDED` row (Task 2 states it), and
Task 22's last step asserts the list empty and deleted. Task 13 removes its binding exceptions and temporary FRB
exclusions. Each task
also replaces the shared `Op::end_preview` and `Op::revise` exceptions as specified in L4, or checks the coverage already
in place. Test both scans without those exceptions. L4 Task 10's registration is already covered.
**As built:** the exceptions are the constant `ZETHER_POOL_UNTIL_L6` in both tests
([§ The SDK as built](#the-sdk-as-built)); `Op::end_preview` is `EXCLUDED` in the CLI and a method of the bound
operation object.

### The SDK as built

Read from the tree at `0cafbfc68` on 2026-12-26, and compared with `dev` at `67e74fe59` (PR #182): no public call
differs. Compared again with `41467b71c` on 2026-12-27: `zether_tax_sent` is added, with its command and its list
row; nothing else of the table below moved. A task that starts reads its calls again at its own base and
reports a difference before it writes. Where this section and a task below differ, this section holds. A call a
task needs and the tree lacks is a row for the controller, never a call the task adds (§23.8).

- **The feature.** `zether-anon = ["zether"]`; its bit is `ZETHER_ANON` (bit 35) of `scaas_sdk::features()`. The
  CLI's manifest does not link it. The taxed calls from a balance are under `zether`, which the CLI links today.
- **The exceptions to drain.** `ZETHER_POOL_UNTIL_L6` in `clients/scaas-cli/tests/cli.rs` (56 names) and in
  `clients/scaas-sdk/tests/binding.rs` (49 pairs): every pool call, the auditor list's two calls
  (`Confidential::zether_payment_auditors`, `Admin::sign_zether_auditor_list_consent`), `Op::submit_linked`,
  `Op::resend_linked`, `Op::revise` and the methods of the pool's two objects. Each constant fails for a name that
  has its command or row, or that names no call. A name leaves only in the commit that gives it its command or row.
- **Calls on `Confidential` unless named, by the task that gives them a command.** Every one is a list row of
  Task 13 too.

| Task | Calls | What differs from the task's text of 2026-12-09 |
|---|---|---|
| 4 | `zether_anon_scan`, `zether_anon_notes`, `zether_anon_replay`, `zether_anon_published_request`, `zether_anon_versions`, `zether_anon_audit_scan`, `zether_anon_import_opening`, `zether_anon_load_reference`, `zether_anon_ready` | new: `replay` (the whole pool read again from position 0), `versions` (what each payment KEM version is for, and the token's payment notice), the reference string's two calls; the custody check (`zether_anon_custody_check`) is Task 24's |
| 5 | `zether_anon_publish_kem`, `zether_anon_request`, `zether_anon_publish_request`; the object `ZetherAnonReceive` (`group`, `call`, `steps`, `terms`, `review`); `zether_anon_receive_quote`, `zether_anon_receive_submit`, `zether_anon_receive_owed`, `zether_anon_receive_next`, `zether_anon_receive_resume`; `zether_anon_dedications_confirm`; `Account::review_register`, `Account::prepare_register` (their commands built) | a receive is a plan of steps, not one operation; it has outcomes the task does not name: `ConfirmationMissing`, `PreparedUnknown` |
| 6 | `zether_anon_deposit_public`, `zether_anon_deposit_hidden`, `zether_anon_payee_terms`, `zether_anon_relayers` | new: the payee's terms to confirm, the gateways' list; a group UA's and an `msig`'s deposit are `Argument` until Task 24 |
| 7 | `zether_anon_withdraw`, `zether_anon_withdraw_hidden`, `zether_anon_withdraw_relayers`, `zether_anon_withdraw_next`, `zether_anon_withdraw_state`; `Op::submit_linked`, `Op::resend_linked`, `Op::revise` | another relayer is the operation's next attempt, not a second call of the withdraw; the self-relay is its own pair of calls |
| 8 | `zether_anon_ragequit`, `zether_anon_ragequit_prove`, `zether_anon_ragequit_sign`, `zether_anon_resend_opening` | the custody attestation (`zether_anon_custody_attest`) is Task 24's |
| 9 | `zether_anon_view_key_terms`, `zether_anon_view_key_export`, `zether_anon_view_key_import`, `zether_anon_view_key_check_confirm`; the object `ZetherAnonViewKey` (`scope`, `shown`); `zether_anon_view_scan`, `zether_anon_view_notes`, `zether_anon_view_import_opening`, `zether_anon_view_request`, `zether_anon_view_dedications_confirm` | the export is two calls; the import takes the user's `told`; a handle has its own calls and lives in its process |
| 10 | `Admin::zether_anon_exclude`, `Admin::zether_anon_set_asp_root` | the exclusion's answer has two forms; the SDK has no rebuild call and names no `AssociationPathStale` |
| 11 | `Op`'s state, resume, resend and hand-off calls on a pool row | tests `Op::resend_linked` and `zether_anon_withdraw_state` on a pool row; their commands are Task 7's. The link is asked by the linked calls, the generic ones refuse |
| 21 | `zether_anon_tax_review`, `zether_anon_tax_pay` | not in the plan of 2026-12-09 |
| 22 | `zether_payment_auditors`, `Admin::sign_zether_auditor_list_consent`, the six holder entries of `admin.rs`; the auditor's read of a balance entry (Task 25's call) | not in the plan of 2026-12-09 |

- **Not public at `0cafbfc68`:** the custody attestation and its check (L4 Task 15 built them in
  `confidential/pool_custody.rs`, called by its own tests alone); an auditor's read of a balance entry, an ordinary
  transfer's or a taxed payment's (no call at all). Both are this round's by the controller's rulings of 2026-12-26
  (open points 7 and 10):
  Part F's Tasks 24, 24b and 25, in lane S, with Task 25a below the SDK before 25 (the reader Task 25 needs; review
  row ZL-2). Their commands are in Tasks 4, 8 and 22, their list rows in Task 13.

### From L3 (the [L3 plan](2026-12-09-zether-anonymity-l3.md))

| L3 output | L3 task | Read here by |
|---|---|---|
| the display check: ZAP-0075's row per step, refused when a shown term differs | 19 | 6–10 (the review's lines are the SDK's) |
| the view key's wire form by tier and scope; the export only after ZAP-0075's row is confirmed | 14 | 9 |
| the seven signing wrappers and the public `ua-dart` surface, each with readers of ZAP-0079's rows for its calls | 25, 25b | 14 |
| L3's lines of the refusal table | 26 | 15 |

### Already in `dev`, read and not rebuilt

The tables and tests named under "Architecture"; the CLI's confirm of an operation and of a signing command; its
secret descriptors (one per secret, never a flag's value or the environment), `FileTooLarge`, `FileUnreadable`, the
refusal of a credential file readable by group or others, `OutputTooLarge` at 1 MiB; `op state` and `op resume`;
the 30 s wait; `scaas commands` (each command's `sdk`, `flags`, `secret_fds`, `confirm`, and the `excluded` list);
the load check (`AbiMismatch`); the bindings' drift check per language; `tests/cli.rs`'s use of the SDK tests' fake
chain under `dev-chain-profiles`.

**Tasks that wait for an owner's answer:** 16 in part (question 8); the rest follow "the built behaviour is
today's" (§23.12) and the readings marked "planned" below. Question 5 now asks only whether an option may allow
overwriting (Task 9 builds ZAP-0082's refusal, review Z-1); question 7 is answered (owner 2026-12-09; review Z-9).

## Global Constraints

- AGENTS.md in full; "Security", "Clients and vectors", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `npm`, `dotnet`, `anvil`, the generators' builds) through `scripts/capped`, foreground,
  never inside `timeout`; no background shell, no `sleep` loop, no `anvil` left running. After `capped dotnet …`,
  `dotnet build-server shutdown`. `cargo tree`, `deny`, `audit`, `metadata` may run in
  `systemd-run --user --scope -p MemoryMax=1G`.
- **No logic at this layer** (§23.8). A command passes named inputs to one SDK call and prints its answer; a list
  row names one SDK call. A check, a default, a retry or a read the CLI would add is refused in review: it is the
  SDK's (CLI-SDK-0017) or it is not built.
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): the result of a scan, an import or a preview goes to the
  command's own output and exit code; the CLI makes no request that depends on it (§23.9's last row).
- **No secret on the command line** (ZAP-0082): no flag takes a secret; a view key's bytes are a secret (ZAP-0087)
  and use `SecretBytes` in the SDK (CLI-SDK-0012). On the web only an opaque handle represents the key
  ([CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody)). A payment request, a replacement opening as it travels,
  `Y_rcpt` and a handoff hold no secret and are ordinary values (§23.9).
  A seed is a name (an open set's), never its words; a note's opening before it is sealed is no input and no
  output of a command. Part E's frame says how each taxed command takes each value: an invoice's `salt` is never
  a flag's value.
- **Explicit parameters:** a command's options are the call's named inputs; no packed value holding several fields.
- **The SDK's states, never the CLI's:** a pool operation is printed in the SDK's state; never "failed" or
  "cancelled" for a row that may still land (ZAP-0077 "No pool operation has a cancel"; OPL-0008).
- **Zero sends is counted:** every "nothing is sent, signed or released" of a task is asserted on the fake chain's
  gateway and RPC write counters and the signer's signature count, beside a positive control that sends. Local
  proving for a decrypting preview is OPL-0007's and is not counted (§23.11 row 3; review Z-11); the cooperative
  exit's owner proof is: the SDK's heavy-job count stays at its value until that confirmation is answered `y`.
- **No test feature in a product build:** `python3 scripts/check_test_features.py` stays green; the CLI never links
  `vectors` (`one_command_per_sdk_call_both_ways` asserts it).
- **No binding written by hand** (CLI-SDK-0012): a generated surface moves only by its generator, in the commit that
  moves the list.
- **No timing by an agent.** Whether a browser proves within ZAP-0060's window is the owner's run (question 8).
- Zether ≠ PQZ in code, tests and prose. No consumer or client-specific name in the CLI or the SDK.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-zether-pool-l6-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task chosen by
  `ZPL6_TASK=<n>`, record `runs/2026-12-09-zether-pool-l6-<n>-mutants.txt`. Each mutant names its killing test and
  that test's failure text; "killed elsewhere" is a survivor. The runner is written once, in Task 1, as L4's: it
  reads each task's list from that task's own file `runs/mutants/zether-pool-l6/<n>.py`, so no two tasks write one
  file.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit
  is made first; Step 5's mutants run against that SHA; a survivor's fix is committed, then the mutants run again;
  the last commit, `<title>: mutants`, holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): a task gives what
  a command or a row must do and the tests that show it; flag names, record names and test names are the build's
  unless a spec fixes them (the command's name is fixed by CLI-SDK-0017 from the call's name; the three test names
  of §23.11).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and the round rule (owner 2026-11-18): a task runs its own suites, its mutants and
every pin it moves; the full matrix runs once, at the round's end. No PQZ gate applies.

- **G-cli** (every CLI task), from `clients/scaas-cli`: `../../scripts/capped cargo test --locked --features
  dev-chain-profiles --test cli` (the task's tests; the whole file before the task's commit), `../../scripts/capped
  cargo test --locked --test cli` (the build without the development feature), `../../scripts/capped cargo clippy
  --locked --all-targets --features dev-chain-profiles -- -D warnings`.
- **G-sdk** (Tasks 24, 25; Task 25a has its own gate, stated there), from `clients/scaas-sdk`: the
  [L4 plan](2026-12-09-zether-anonymity-l4.md)'s G-sdk and
  G-trace as they stand for one task (the pool cell, CI's `scaas-sdk` features with `zether-anon`; the task's own
  tests and request traces; clippy in the pool cell and in CI's own cell), and `--test binding` in its CI cells.
- **G-list** (Tasks 1, 13): from `clients/scaas-sdk`, `cargo test --locked --test binding` in its CI cells (its
  `[[test]]` row's features, with and without `sync-api`), `--test feature_tree`, and CI's `scaas-sdk-wasm` line
  and the JS binding's clippy line.
- **G-bind** (Tasks 13, 16): for every language of `clients/scaas-sdk/bindings/langs`, `SCAAS_GEN=<lang> bash
  clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh --check`; a surface that moved is regenerated in the same
  commit; that language's own test line as CI's `scaas-sdk-bindings` cell runs it.
- **G-ffi** (Task 13): in `clients/scaas-sdk/ffi`, clippy with `--features sync-api` and with `--features
  uniffi`, and the build, as CI's lines.
- **G-deps** (Task 1, and any task that moves a lock): `cargo deny --locked check` and `cargo audit` for the crates
  whose lock moved; `python3 scripts/deps_current.py`; `python3 scripts/check_test_features.py`.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language (generated surfaces included where the script covers them).
  **G-refusals:** `python3 scripts/vector_refusals.py --check` once that script exists (S6's round).
- **G-round:** Task 18.

## Review Focus

1. **A command that sends without its confirm.** A pool command that proves, signs, seals or sends and is on the
   wrong side of the class list, or whose confirm is asked after the SDK call (Tasks 2, 6–10).
2. **A view key outside its file.** The export's bytes on stdout, stderr, `--json`, a log line or an error's
   detail; a file left readable; an import from a flag or the environment (Task 9).
3. **A request that follows a preview.** Anything the CLI does between a hidden deposit's `prepare` and the answer
   at the confirm that an RPC, a gateway or any other party could see (Task 12).
4. **A state the CLI invented.** "failed", "cancelled", a retry or an exit code that reads a send error as "not
   paid" for a row that may still land (Task 11).
5. **A pool call bound in one binding and not in another.** The wasm export set, the FRB surface and the UniFFI
   list must name the same calls; the Rust-only rows carry their reason (Task 13).
6. **A row excluded to make a test pass.** An `EXCLUDED` or a Rust-only row whose reason is not one the spec gives
   (Tasks 3, 13).
7. **A word the user did not see.** A review's `confirm` word, a plan's terms, a view key's `check` or a payer's
   link that the command supplies itself, not from what it printed and the user answered (Tasks 5, 7, 9, 19, 21).
8. **A taxed payment told wrongly after a restart.** "Not paid" for one that may land or has landed, a second
   payment built beside a live one, a credit read twice or passed over across two runs (Tasks 21, 23).
9. **An approval on a false attestation.** A cosigner shown a member, a payee or a record other than the one the
   attestation binds; an attestation taken for another deposit, or held to a member set the SDK did not read itself
   (Tasks 24, 4, 8).
10. **An auditor's read that decrypts more than it was asked, or guesses.** A copy opened for an entry recorded to
    another auditor or epoch; an amount filled in for a copy that did not open; a request made after the read; a
    tax record read for another entry than the one opened (Tasks 25, 22).
11. **A `salt` on a command line, or a signature nobody was asked for.** An inline value with a `salt` that runs; a
    signed invoice printed after `n` (Tasks 19, 20, 21).

## File Structure

Roles are the spec's; names are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `clients/scaas-cli/Cargo.toml`, `Cargo.lock`; `clients/scaas-sdk/ffi/Cargo.toml`, its lock; `clients/scaas-sdk/bindings/js/Cargo.toml`, its lock | feature `zether-anon` in the three builds | 1 (the reference library: 13; the JS build: 16) |
| `clients/scaas-cli/src/calls.rs` | the pool's rows of `calls!` and of `EXCLUDED`; the pool's taxed pair; the auditor list's rows; the signed invoice's class; the file form of an input that holds a `salt` | 2–10, 19 and 20 (Step 0), 21, 22 |
| `clients/scaas-cli/src/main.rs`, `src/config.rs`, `src/flex.rs` | only what a pool or a taxed command needs of the shared path: the view key's file, a receive plan's confirm, the linked submit, an input read from a file or standard input | 5, 7, 9, 19 (Step 0) |
| `clients/scaas-cli/tests/cli.rs` | §23.11's CLI rows; the pool's two-sided class list; S4's paired traces through the commands; `salt_never_in_a_flag` | 1–12, 15, 19 and 20 (Step 0), 21, 22 |
| `clients/scaas-cli/tests/zether_tax.rs` (new; a test target of its own, controller call 6) | the taxed commands through the binary: from a balance, the seller's and the tax account's reads, a payment after a restart | 19, 20, 23 |
| `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`, `ffi/src/` (generated), `bindings/<lang>/` (generated) | the pool's list rows and the regenerated surfaces | 13 |
| `clients/scaas-sdk/src/wasm/js.rs`, `bindings/js/run.sh`, `bindings/js/test/` | browser custody, sealed transfer and production export tests | 13 |
| `clients/scaas-sdk/tests/binding.rs`, `tests/feature_tree.rs` | §23.11's binding rows; the Rust-only rows with their reasons | 13; `tests/feature_tree.rs` also 1; `tests/binding.rs`'s `ZETHER_POOL_UNTIL_L6` lines of lane S's own calls: 24, 25, until lane S ends |
| `clients/scaas-sdk/src/surface.rs`, `tests/completeness.rs` | the auditor list's pairs out of `PLANNED`, with their commands (the CLI's scan reads a macro-made entry from `ENTRY_POINTS`) | 22 |
| `clients/scaas-sdk/src/confidential/` (the custody module, the deposits, the taxed reads, with their unit tests); one line a call in `clients/scaas-sdk/tests/binding.rs`'s `ZETHER_POOL_UNTIL_L6` | the custody calls made public and a group's deposit; an auditor's read of a taxed payment made from a balance | 24, 25 |
| `runs/2026-12-09-zether-pool-l6-wrappers.txt` | the wrappers' record (entry point ↔ reader) | 14 |
| `scripts/vector_refusals.py` (its table lines, when it exists) | nothing unless a list gains a reader here | 15 |
| `clients/scaas-cli/tests/e2e.rs` | the local e2e through the binary (ignored tests) | 17 |
| `docs/clients/scaas-cli.md`, `docs/clients/scaas-sdk.md`, the L6 spec's status line, `docs/superpowers/specs/README.md` | the pool's commands and rows written in, status tags | 16 |
| `runs/2026-12-09-zether-pool-l6-*`, `runs/mutants/zether-pool-l6/<n>.py` | the mutant runner (Task 1), each task's list in its own file, the records, the baseline, the summary | every task |

Who owns which file while the round runs: [§ Lanes](#lanes).

## Controller calls (the owner may override each)

1. **Names.** Flag names, the test names beyond §23.11's three, the branch `zether-pool-l6`. A command's name is
   not a call: CLI-SDK-0017 fixes it from the SDK call's name, whichever form the L4 plan's open point 13 leaves
   (`zether_anon_withdraw` gives `confidential zether-anon-withdraw`; a `prepare_` form gives
   `confidential prepare-zether-anon-withdraw`).
2. **The class list's sides come from ZAP-0077's table, not from this plan.** "Needs a confirm": every call that
   can prove, sign, seal or send on any path (§23.9: "every pool command that proves, signs, seals or sends has its
   confirm"); that is at least the calls ZAP-0077's view-handle row refuses "(each proves, signs or seals for
   another party)", the view-key export, the view key's import (its notice is asked before any read; round-3
   reread P3-2) and the dedications' confirm (each shows a row and then acts), the two
   `admin` calls, and a call that sends on its first-receive path. "Read-only": the rest. Task 2 writes the list
   from L4's built calls and the test holds every pool call to exactly one side.
3. **Rules of the CLI that are not the pool's are built once.** S4's trace test "through the CLI's commands" does
   not exist for any class today (S4 §2's last paragraph). The first L6 round that reaches it builds the recorder
   and the tokens' debits' rows; a task here starts by reading the tree and, where they exist, adds only the Zether
   pool's rows. Nothing of the PQZ pool is built or tested here.
4. **The commands are tested on the SDK tests' fake chain**, as `review_and_quote_before_submit` is today
   (`dev-chain-profiles`), with L4's pool token and counters. A real token runs only in Task 17.
5. **This layer generates no vector row** and reads none: the CLI and the bindings hold no byte format.
6. **The taxed tests' file** (2026-12-26). `clients/scaas-cli/tests/zether_tax.rs`, a test target of its own beside
   `tests/cli.rs`, so that the taxed tests have a writer who is not the pool commands' ([§ Lanes](#lanes)). It needs no
   manifest row: the file guards itself by the feature it needs and brings its own few lines that run the binary.
7. **Part F's names** (2026-12-26). The custody calls keep ZAP-0077's names. The auditor's read is named by its
   writer in the pattern of the built Zether calls (`zether_…`, as `zether_payment_auditors`), with no word that
   says taxed: it reads an ordinary transfer too, and its command is the one CLI-SDK-0017 gives
   that name. The file form of an input is the input's own flag name with `-file`, its value a path or `-` for
   standard input.

---

## Part A — the frame

### Task 1: Baseline: `zether-anon` in the builds, and the two scans (§23.8; §23.11 "The feature")

**Files:** Modify `clients/scaas-cli/Cargo.toml`, its lock, `clients/scaas-cli/src/config.rs` (the profile's
`zether_pool` row), `clients/scaas-cli/tests/cli.rs`, `clients/scaas-sdk/tests/feature_tree.rs`; Create
`runs/2026-12-09-zether-pool-l6-baseline.txt`

**Waits for:** L4 Task 1; open point 1 for how the CLI has a build without the feature.

**Required properties:** the CLI links the SDK's `zether-anon`. **The reference library's half is Task 13's** (changed
2026-12-27, as found): the feature in `ffi/Cargo.toml`, the load check's bit (a library built without it is refused
`AbiMismatch` when the caller asks for the bit) and the library's size pair. With `zether-anon` the generated
`frb_generated.rs` lacks `ChainProfile`'s new field until the bindings are generated again, which Task 13 does, so the
library cannot build with the feature before it. Here:
a build without `zether-anon` lists no pool command (`scaas commands` names none, and a pool command's name
answers `UnknownCommand`, exit 2) and exports no pool call (ZAP-0077); the baseline records, from the tree at L4's
merge, the pool calls the two source scans see, what L4 left there to stay green (§ Prerequisites) and the size of
the `scaas` binary before and after the feature (the method of
`clients/scaas-sdk/runs/2026-11-17-scaas-sdk-t42-evm-size.sh`), old → new.

**As built (2026-12-26).** The bit is `ZETHER_ANON` (bit 35) of `scaas_sdk::features()`. The baseline lists the 56
names of `ZETHER_POOL_UNTIL_L6` in `tests/cli.rs` and the 49 pairs in `tests/binding.rs` as what L4 left. This task
also writes the mutant runner (Global Constraints). It is the one task that writes in two lanes' files, so it ends
before lane B starts ([§ Lanes](#lanes)).

- [ ] **Step 1: tests:** the feature row of §23.11 in `tests/cli.rs` (the command list against
  `scaas_sdk::features()`'s bit, both ways) and in `feature_tree.rs` (L4 Task 1's row, read; extended only if it
  does not cover "exports a pool call"). Red: the CLI's build has no such bit.
- [ ] **Steps 2–4:** the feature in the CLI's manifest; green; G-cli, G-list, G-deps.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=1`): `cli-pool-command-without-bit` (one pool command's row left outside the
  feature's guard), killed at the SDK's feature cell, the build without `zether-anon`, where the row names a call
  that is not there (as found 2026-12-27: the CLI has no cell of its own without the feature). `ffi-bit-not-asked`
  is Task 13's.
- [ ] **Step 6: Commit** `zether-pool L6 T1: zether-anon in the CLI, baseline`.

**Closes:** §23.8's last paragraph for the CLI and the native library; §23.11's feature row.

### Task 2: The class of every pool command (§23.11 row 2; controller call 2)

**Files:** Modify `clients/scaas-cli/tests/cli.rs` (`every_command_declares_its_confirm_class`, `confirm_class`'s
caller), `clients/scaas-cli/src/calls.rs` (the rows' class marks as they land in Tasks 4–10)

**Waits for:** L4 Tasks 7–16, 20–27 (the built call names); Task 1.

**Required properties:** for a pool call the expected class comes from an explicit two-sided list in the test
(needs a confirm; read-only), never from the call's name; the test fails when a pool call is on neither side, when
one on the first side is listed by `scaas commands` without a confirm, and when one on the second is listed with
one; a call is a pool call by the SDK's source (its file under the feature), not by a name prefix, so the list
holds under either naming of the L4 plan's open point 13; the test's existing floor counts move old → new in the
commit; an `EXCLUDED` pool call is on a side too (its class is known when its command is added). What L4 left to keep
`one_command_per_sdk_call_both_ways` green (`ZETHER_POOL_UNTIL_L6`, 56 names; as built) is removed name by name, by
the task that gives a call its command or its `EXCLUDED` row. `Op::revise` is under the feature, in the pool's own
source (`confidential/pool_withdraw.rs`; as found 2026-12-27, where the plan had it outside the pool's sources), so
it is a
pool call by the test's own rule and stands on the confirm side with class `op` like the rest, with no naming of
its own; mutant `revise-class-not-op` (its class mark changed), killed by it (re-review 8, Codex L6-19).

**Restated from the spec (round 2):** ZAP-0082 and §23.11 row 2 (round-2 reread Z2-3): `zether_anon_view_key_check_confirm` is on the "needs a confirm" side of the test's two-sided list. So is `zether_anon_view_key_import` (round-3 reread P3-2), and the mutant `class-pool-call-moved` is run for it too.

**As built (2026-12-26).** The two-sided list is written from the names of [§ The SDK as built](#the-sdk-as-built),
the calls ZAP-0077's table does not name among them (the receive plan's calls and its object's methods, the view
handle's calls, the relayer lists, `zether_anon_replay`, `zether_anon_versions`, the reference string's two calls, the
pool's taxed pair, the auditor list's calls, `Op::submit_linked`, `Op::resend_linked`), each placed by controller
call 2's rule and by nothing else. A call that only plans and whose one-shot command goes on to submit (the three
receive calls) is on the confirm side, as a call that sends on its first-receive path.

- [ ] **Step 1: test:** the two lists and the three failures above. Red: every pool call is on neither side and
  has no command.
- [ ] **Steps 2–4:** the lists; the missing-row check stays green by L4's `ZETHER_POOL_UNTIL_L6`, which this task
  keeps and adds no `EXCLUDED` row of its own to; each later task shortens it by its own calls; Task 22's last step
  asserts the constant is gone. G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=2`): `class-pool-call-moved` (a proving call moved to the read-only side),
  `class-pool-call-unlisted` (one call removed from both sides), `class-by-name` (the pool's class taken from
  `confirm_class`), each killed by the test with the call named.
- [ ] **Step 6: Commit** `zether-pool L6 T2: the pool's confirm classes`.

**Closes:** §23.11 row 2.

### Task 3: The two limits decide the `EXCLUDED` rows (§23.9 "Two fixed limits"; §23.12 question 4; review R2-6)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`

**Waits for:** L4 Task 12 (the bound the rule gives: 1,024 dedication entries); Task 2. An ASP root's leaf list is
not among the values: the scan takes it from files (§23.9 "The ASP lists", Task 4).

**Required properties** (changed 2026-12-27, controller call): one test decides, for every pool call, whether it
is a command or an `EXCLUDED` row: a call is `EXCLUDED` when a single value its rule allows cannot pass a limit (one
command-line argument of 131,072 B; 1 MiB of output), and only then or for a reason `EXCLUDED` already uses for
today's calls. A list is one flag repeated, one entry an argument (`flex.rs`), so the test holds **each entry's**
largest size to the limit, computed from the rule's bound (the SDK's constant, not a number written in the test),
and never the list's sum. It fails both ways: a call whose largest single value exceeds a limit has a command, or a
call excluded "by the limit" whose values all fit. By it no pool call is excluded: the task adds **no exception
row**, and the two dedication calls get their commands in Tasks 5 and 9. The list is the same in every build. An
output with no rule's bound (a wallet's notes) is not a reason to exclude: it keeps `OutputTooLarge`, nothing
printed.

- [ ] **Step 1: test** as above, with two controls of its own: a made-up call whose single value exceeds the limit
  (it must be excluded) and a bounded call that fits (it must have its command). Red: the dedication calls are
  neither a command nor a row.
- [ ] **Steps 2–4:** green with the commands of Tasks 5 and 9 (until then the names stay in `ZETHER_POOL_UNTIL_L6`);
  G-cli. The task's commit body states the largest size of one dedication entry and of the whole list at 1,024
  entries, as the test computes them.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=3`): `limit-row-dropped` (the made-up oversized call given a command),
  `limit-row-unneeded` (a fitting call excluded by the limit), `limit-by-the-list` (the test measures the list's sum
  against one argument's limit, which would exclude the dedications), each killed by the test.
- [ ] **Step 6: Commit** `zether-pool L6 T3: the limits decide the excluded pool calls`.

**Closes:** §23.9's limits paragraph; revision 3's row R2-6.

## Part B — the commands

Every task of this part has the same frame, stated once. **Files of each task,** unless it names others: Modify
`clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`. **Required of each command:** its name is the call's
(CLI-SDK-0017); its options are the call's named inputs and nothing else; `--json` prints the SDK's answer with
named fields (CLI-CMD-0002); a refusal prints the SDK's code and exits with the fixed code (CLI-CMD-0001), each of
the call's refusals of ZAP-0077's last column shown once through the binary beside a call that succeeds; a command
on the confirm side prints the SDK's review (ZAP-0075's row for the step among its lines, the fee in token units,
the SDK's warnings as it gives them) before it asks, and answered `n` signs, sends and releases nothing
(`NotConfirmed`; local proving for the preview is OPL-0007's, and the cooperative exit's owner proof runs only after
its own `y`), answered `y` runs once (§23.11 row 3; review Z-11); no flag takes a secret. **Steps of each task:** tests
first (red: `UnknownCommand`), the rows, green, G-cli, the task's mutants, the commit; the calls' names leave
`ZETHER_POOL_UNTIL_L6` (Task 2) in the same commit.

### Task 4: The reading commands (ZAP-0082; ZAP-0077's scanning, auditor and read rows)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`

**Waits for:** L4 Tasks 7, 8, 9, 14, 15, 27; Tasks 2, 3; Task 24 joined (the custody check).

**Required properties:** commands for the scan and the notes (unless Task 3 excluded a call), the published
request's read, the auditor's scan, the custody check and the opening's import, each on the side Task 2 gave it; a
note is printed with the SDK's state under its name (`unknown` and `unverified` as those words, never a number; a
view handle's notes as the SDK's tier display, never a balance); the import's result goes to the command's output
and exit code only, and after it the CLI makes no request (§23.9's last row): the fake chain's request record is
equal after a merged opening and after `OpeningRefused`. **The ASP lists** (§23.9; controller call 2026-12-13;
review Z-6): the scan's command takes one file the user names per posted root's whole leaf list, on the user's
command, whatever the wallet's notes match; each file is read within the wallet's size limit that the command hands
the scan, refused above it before any parse (`FileTooLarge`) or when it cannot be read (`FileUnreadable`), and
passed to `zether_anon_scan` as its named input; the CLI parses nothing of it; a note is printed as the SDK
classifies it ("no verified witness", "spendable using an older root" with its line, `AspListRefused` by its code).
A file the command
refuses is refused alone: its name and code are printed, nothing of it is handed to the scan, the other lists are,
and the scan runs (round-3 reread P3-4). Tests: a missing, an oversized and a malformed newer list, each beside a
valid older one whose list includes the wallet's note: the file's code (`FileUnreadable`, `FileTooLarge`) or the
SDK's `AspListRefused`, and the note printed "spendable using an older root" with its line, in all three; the same
three with no usable older list: "no verified witness"; a valid newer list as the control.

**As built (2026-12-26).** The commands are those of this task's row in [§ The SDK as built](#the-sdk-as-built):
with the calls the text names, `zether_anon_replay` (the scan's answer, the whole pool read again from position 0;
it recovers the detail of a taxed payment made from a note), `zether_anon_versions`, `zether_anon_load_reference`
(`PoolTranscript` and `EndpointAllFailed` by name; no file input, question 6) and `zether_anon_ready`. The custody
check is Task 24's call: its command takes the `msig`, the role, the record asked by its named fields (a deposit's
with the payee the cosigner is shown) and the attestation, and prints the SDK's answer: the attesting member, or
that the version's member is not verified, with who can spend, recover and ragequit. It approves nothing itself;
`CustodyAttestationRefused` by name beside a check that holds. Mutant `custody-check-unverified-as-member` (a
member printed where the SDK gave none), killed by the role-3 case with no kept attestation. The scan's answer carries,
beside the notes, the received hidden credits, the taxed payments that credit the UA's Zether account (`taxed`) and
those made from its notes (`paid`), each printed as the SDK gives it: a payment's `detail` that is absent is printed
as absent, never as amounts of zero, and a recovered detail's parts as the SDK marks them (`unverified`: the payer's
own memo). Test and mutant `scan-paid-detail-none-as-zero`, beside a payment whose detail is there.

**A line that does not read** ([ZAP-0078](../specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of
2026-12-27, with PQP-0117's points 2 and 4; SPECIFIED on branch `nothing-back`). **Waits:** the SDK's part is not in
`41467b71c`, where such a record ends the scan; the tests below are written against the rule and are red until the SDK
gives the state. Required: the scan and the notes print such a line in its own state, `waiting`, by that word, with no
amount, no balance and no second name, and go on with the lines after it; the auditor's scan prints its unread result
the same way. `zether-anon-replay` is the user's own command: no command runs it for the user, and none prints a hint,
a prompt or a next step that names it or any other reread, on a `waiting` line, after a refusal or in the exit text.
Test: for a record that reads and one that does not, the fake chain's request record is equal in this process and in
the next one on the same user profile, and both outputs of the second case hold no line that names a reread. Mutants
`waiting-line-as-zero` and `waiting-line-offers-replay`, each killed by that test.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=4`): `asp-file-unbounded` (the size check removed), killed by the oversized
  test; `asp-bad-file-stops-scan` (the command
  returns at the first refused file), killed by the three older-root cases; `import-follow-up-read` (one read added after a merged import), killed
  by the equal-record test; `notes-unknown-as-zero` (the `unknown` state printed as 0), killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T4: the pool's reading commands`.

### Task 5: Requests, the KEM record, the dedications, the registration's switches (ZAP-0077's rows; ZAP-0087)

**Waits for:** L4 Tasks 10–14; Tasks 2, 3.

**Required properties:** commands for `zether_anon_request`, `zether_anon_publish_request`,
`zether_anon_publish_kem` and the dedications' confirm (class `sign`: it shows the entries and then keeps them; its
entries one flag repeated, Task 3); the registration command that
exists gains the two `payment_kem` switches as the struct's named fields, both on by default as the SDK's; the
first-receive path of a request (a KEM record sent first) passes the confirm before anything is sent; answered `n`
at a later confirm of that operation (after the KEM record was sent), the command prints the earlier operation's id
and its SDK state and the refusal's detail names only the declined step, never "nothing was signed or sent" (review
P-6's twin); a published request shown as pending is printed as the SDK's state. The registration command (`account prepare-register`; owner 2026-12-13: the user sees the review and the quote
first, then decides to sign) calls the SDK's `review_register` (ZAP-0077's row; L4 Task 10), prints every write it
returns in order, a `cacheExpandedKey` part and a `setKemKey` fill included, with its rows (ZAP-0075's
registration row: each family carried with version 1 and its `kemPkHash`, a family left out) and its quote from
the gas table, and asks **before** `prepare_register` is called: answered `n`, zero signatures and zero sends,
"nothing was signed or sent"; answered `y`, `prepare_register` is called with that value, unchanged (the command
has no input for a payload); each signed write is quoted when the one before it has landed, printed with that
quote and confirmed on its own; a write answered `n` or refused by its simulation, the first included, ends the
command with the registration's detail: that write named, the signatures made (the PoP; the number of payment KEM
records, "no payment KEM record was signed" where none was carried), the earlier writes' operation ids and SDK
states, the later writes dropped (one the sender's simulation refused is kept by the SDK and printed as kept) with the line that running the command again resumes what the UA still misses from the entries and the proof the SDK kept (round-10 reread P10-5; round-11 reread P11-1), never "nothing was signed or sent" (today's loop loses them,
`clients/scaas-cli/src/main.rs` `finish`). In a session the signed writes' handles carry that registration, and
`account submit-registry-write` on one confirms and refuses with the same detail, not `confirm`'s shared one; a quote refused on such a handle (`account quote-registry-write`) prints the refusal's code with the same detail, as the submit does (round-6 rereads Z6-6, P6-5); no request before a write's `y` carries a signature; `y` hands the write to the SDK's sender with the printed quote's gas limit and no second quote follows; a write that sender's simulation refuses after `y` prints its code, its operation id and `InFlight { SimRefused }`, that nothing of it was sent from this device, that the SDK keeps it and only `resend` sends it again and, when the write carries a signature (a `cacheExpandedKey` part, `storePqzPop` and the `setKemKey` fill carry none), that the endpoint has seen the signed write; a write sent prints its operation id and SDK state, `Landed` as the SDK reports it, its record read decisively at the final block, whoever sent it (the payer's own transaction may have reverted because another sender landed the same write first), a write the SDK still reports in flight printed so with no later write quoted, `Reverted` as the SDK reports it, the record absent at or after the failed receipt's block (round-10 rereads Z10-4, P10-4), never "nothing of it sent", ending the command as a refusal does, no later write quoted; a quote that fails after `prepare_register` signed (a fee read without an answer) ends the command with the registration's detail, the signatures made listed (CLI-SDK-0030's Changes of 2026-12-13; round-7 rereads Z7-1, P7-1, P7-5; round-8 rereads Z8-1, P8-1, P8-5; round-9 rereads Z9-3 to Z9-5, P9-4 to P9-6), and the detail says "nothing was signed" where the registration's writes carried no signature (ZAP-0077; round-6 rereads Z6-1, Z6-3, P6-2)
(`calls.rs`; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5; review Z-3; round-3 rereads Z3-1, Z3-3). A republication answered `n`
also prints ZAP-0077's payment notice and any pending signature warning.
In the CLI tests, answer `n` after the KEM record lands, once with a version-1 request published and once
with that request only signed and pending. Check the earlier operation's id and state in both cases.
The first run must name version 1. The second must report that no request is published and warn that anyone may
land the signed request. Test the registration's `n` at the review on the signature and send
counters, with "nothing was signed or sent" (`y` as the control); every write `prepare_register` returns printed
with its quote before that answer, for one `register`, a split, a missing cache part and a hash-committed KEM key;
the value `prepare_register` received the one printed, and each signed write equal to its printed payload outside
the signature bytes under a prover whose two runs differ; `y` at the review, then the first write answered `n`:
zero sends, the detail naming that write and the signatures and not saying "nothing was signed"; the split's
second write answered `n` (the first write's id and state printed, the declined write not sent); a registry
listing no family: the detail says no payment KEM record was signed (one carried family, counted 1, as the
control); a write refused by its simulation after the review (a family the registry stopped listing): its code
printed, nothing of it sent, the detail as for `n`; in a session, `account submit-registry-write` answered `n` on
the first handle and on a later one: the same detail (`y` as the control); in a session, a quote refused on the first handle and on a later one: its code with the registration's detail (a successful quote as the control); the requests recorded before a write's `y` carrying no signature byte (those after `y`, carrying it, the control); a write refused by the sender's simulation after `y`: its code, zero broadcasts and the line that the endpoint has seen the signed write (a write refused at its quote before `y`: no such line, the control), its operation id and `InFlight { SimRefused }` printed, not listed as dropped, and `resend` of that id broadcasting it; a `setKemKey` fill refused by that simulation: no endpoint line and "nothing was signed" (a `register`: the line, the control); a write that lands reverted: its operation id, `Reverted` and its SDK state printed, no "nothing of it sent" and no later write quoted (a write that lands: the next write quoted, the control); a write whose transaction reverted with its record present, landed by another sender: printed `Landed`, the next write quoted (the record absent: `Reverted`, the control); a write the SDK reports in flight, its record reported only by a later endpoint of the list: printed in flight, no later write quoted (`Landed`: the next write quoted, the control); after a stop, the command run again: the review lists only what the UA still misses and asks, zero sends before the answer (a later write sent without that answer: the red case); a fee read failing at a write's send quote: its code, the signatures made listed, zero sends of that write (failing at the review: "nothing was signed or sent", the control); a registration of the KEM fill alone answered `n`: "nothing was signed" (one `register` as the control); the review's own command alone: the
review printed, both counters zero.

**As built (2026-12-26).** `clients/scaas-cli/src/main.rs` is among this task's files. A receive is a plan of
steps, not one operation: `zether_anon_publish_kem`, `zether_anon_request` and `zether_anon_publish_request` sign
nothing and return the object `ZetherAnonReceive`; `zether_anon_receive_quote` quotes its first step (none: the step
sends nothing); `zether_anon_receive_submit` signs and sends that step on the plan's own terms as the user confirmed
them (`ConfirmationMissing` for other terms; `PreparedUnknown` when the steps changed since the plan was shown or it
was submitted before). Required: one-shot, the command of a planning call prints the plan's steps, review and terms
and the quote, asks once, and on `y` submits with exactly the terms it printed; `n`: zero signatures and sends. In a
session the plan is kept under its name and each of the object's calls is a command on it. The later steps are owed:
the command prints what the submit's answer says is owed; `zether_anon_receive_owed` lists the owed calls (it reads
nothing from the chain); `zether_anon_receive_next` plans the next step, to be shown and confirmed again;
`zether_anon_receive_resume` sends it only on the confirmation the same process still holds, so in a new process it
is `ConfirmationMissing` and the user goes through `receive-next`. Tests: the two refusals by name, each beside its
control; a next step in a second process: `receive-resume` refused with zero sends, `receive-next` shown, asked and
sent; in a session, the same step by `receive-resume` in the process that submitted the call: sent (the control).
Mutants `receive-submit-other-terms` (the command passes terms it did not print) and `receive-resume-reconfirms-itself`
(on the refusal the CLI plans the next step and submits it unasked), each killed by its test.
`zether_anon_dedications_confirm` refuses 1,025 entries by `Argument`, passed as 1,025 flags; a wallet restored
through the binary confirms its dedications and its next request is no longer `KemDedicationsUnconfirmed`. The
registration's
commands exist (`account review-register`, `account prepare-register`, `account quote-registry-write`, `account
submit-registry-write`): this task reads the tree first and adds only what its tests show missing.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=5`): `first-receive-no-confirm` (the KEM record sent before the answer),
  killed by row 3's test; `register-switch-default-off` (a switch defaulted in the CLI), killed by a test that
  compares the command's default against the SDK's; `register-signs-before-confirm` (`prepare_register` called
  before the answer), killed by the signature count; `later-n-says-nothing-sent` (the shared "nothing was signed or
  sent" detail after the KEM record was sent), `register-later-n-loses-ops` (the loop's shared refusal at a later write),
  `republication-n-warning-dropped`, `register-review-not-the-sdks` (the row built in the CLI), `register-signs-another-review` (a second `review_register`'s value signed, not the one printed), `register-review-omits-a-write` (a `cacheExpandedKey` or `setKemKey` write not printed before the answer), `register-n-says-nothing-signed` (the shared detail after `prepare_register`), `register-n-counts-kem-unsigned` (the detail naming a payment KEM record where none was signed), `register-session-handle-loses-context` (`account submit-registry-write`'s refusal the shared one), `register-session-quote-loses-context` (a refused session quote printed without the registration's detail), `register-fill-only-names-a-signature`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T5: requests, KEM versions, dedications`.

### Task 6: The deposits (ZAP-0077's two deposit rows)

**Waits for:** L4 Tasks 17, 18, 20, 21; Task 2; Task 24 joined (a group's deposit); Tasks 4 and 8 (its `msig`
test attests by Task 8's command and checks by Task 4's).

**Required properties:** commands for both deposits with the payee as a request, a payee UA alone, or none; the
review shows what the SDK gives, the hidden deposit's fee and beneficiary as the SDK shows them (the L4 plan's open
point 15: no line of the CLI's own); the payer's refusals (`AnonRequestForeign`, `KemHashMismatch`,
`AnonRequestNone`, `AnonRequestUnverified`) by their names with zero sends.

**As built (2026-12-26).** With the two deposits: `zether_anon_payee_terms` (the payee's terms for the person to
confirm, which the deposit takes back as its `confirmed` input: other terms than the confirmed ones are `Argument`)
and `zether_anon_relayers` (the gateways a hidden deposit may go through, each with its payee and what it is paid;
`SubmitPathNone`: none), both reading commands. A group's deposit (an `msig`'s, a `bls12381-multi` group's) is built
by Task 24 (`Argument` before it), through a proposal: `zether_anon_deposit_propose` has its command here, on the
confirm side (its confirm tells the builder that its seed alone will hold and recover the note, and it seals the
builder's outgoing record), printing the built public fields as the SDK returns them; every signer's `zether_anon_deposit_public`
takes those fields as an ordinary value: the proposal's `salt` is a word the chain shows with the deposit, not a
reference's salt, and Part E's frame does not cover it. A MuSig2 or FROST group's deposit is refused by name (Task
24). Tests through the
binary, one process a step: an `msig`'s public deposit built by a member,
attested (Task 8's command), checked by a cosigner (Task 4's command) and approved with the `msig`'s built
member-signature commands, landing once; the same with an attestation made for another deposit, where the check is
`CustodyAttestationRefused` and the test makes no approval; a proposal whose stated leaf was changed, refused by
name by the second signer with nothing signed; a `bls12381-multi` group's deposit, its terms and its builder's name
as not verified among the review's lines before the confirm; a MuSig2 or FROST group's deposit, refused by name with
nothing built. The CLI
holds no order between the
check and an approval: the SDK's answer is what the cosigner reads. Mutant `deposit-terms-not-the-shown`
(the command reads the terms again after the answer and passes those), killed by a payee whose published request
changes between the two reads.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=6`): `deposit-confirm-after-prepare-send` (the submit moved before the
  answer), killed by row 3's test on the counters.
- [ ] **Step 6: Commit** `zether-pool L6 T6: the deposit commands`.

### Task 7: The withdraws, the self-relay's confirmation, another relayer (ZAP-0077; ZAP-0059)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/main.rs` only if the SDK asks a second confirmation the
shared path cannot print; `tests/cli.rs`

**Waits for:** L4 Tasks 22, 23, 28; Task 2; question 1 of §23.12 (planned: today's `--yes`).

**Required properties:** commands for both withdraws; a self-relay is sent only after the confirmation that names
the link is printed and answered, apart from the review's confirm if the SDK gives it apart; a rebuild for another
relayer at a new fee prints the new fee and asks again (ZAP-0059: "each new fee shown and confirmed again"), and
without that answer nothing of the second build leaves; answered `n` there while the first attempt is live, the
command prints the first attempt's operation id and its SDK state and the refusal's detail names only the declined
rebuild, never "nothing was signed or sent" (review P-6's twin); under `--yes` the built behaviour is today's (§23.12: `--yes`
answers every confirm but a seed's reveal) until question 1 is answered, and the test pins exactly that, so the
answer moves one test.

**Added (re-review 5, L6-13).** The chosen change `q` (ZAP-0059's chosen change, CLI-QR-0002) is a named option of
both withdraws, passed to the SDK unchanged. Under `CREATOR`, from a note of 100 with a payout of 91 and `q = 7`: at fee 2
the command sends (the control); with the next relayer at fee 5 it prints `Argument` and sends nothing, and never
sends or proposes 4 unasked. Mutant `cli-drops-chosen-change` (the option parsed, not passed to the SDK), killed by the fee-5 case.

**Added (re-review 6, L6-15; Codex and Opus L6-15).** The CLI's revision path is `op revise --op <id>` on a pool
withdraw row, for both withdraws: `--change <q>`, `--payout <w>` or both, named by the user and never proposed by the CLI, passed
unchanged to the SDK as the input of the kept operation's re-confirmation (ZAP-0059, CLI-SDK-0009), never a call of
the SDK's withdraw. For the revised build it prints both outputs and the fee,
with the earlier attempt beside it while that is live, and asks; `--yes` answers that prompt as above and never chooses a revision. Tests on the
fake chain, from the fee-5 `Argument` after a fee-2 attempt that timed out and is still live: `op revise --op <id> --change 4`
and, in a separate run, `op revise --op <id> --payout 88` (`q = 7` kept) each print both outputs and fee 5; answered `y`, one
send, both attempts in one operation (`op state` prints both attempts in it);
answered `n`, zero new sends and the earlier attempt still printed live. Mutants `cli-revise-starts-a-new-withdraw`
(the revision sent as a new withdraw call), killed by the operation count; `cli-revise-drops-the-revision` (the
options parsed, not passed), killed by the `--change 4` case.

**Added (re-review 7, Codex L6-15 = Opus L6-17, Codex L6-16, Codex L6-17 = Opus L6-16).** `op revise` is the
command of the shared SDK call `Op::revise` (L4 Task 28 states its properties; one subcommand per SDK call,
CLI-SDK-0017; confirm class `op`: the call returns the revised attempt as an operation object, which the
CLI quotes, reviews, asks for and submits), for both withdraws; the CLI adds no logic, and Task 13 binds
the call in every surface as it binds the call that ends a preview. The operation is named by `--op <id>`, never by
position. With two live withdraw operations, `op revise --op <id> --change 4` revises the named one, and `op state`
prints the other unchanged (its attempts, fee, outputs and state). After a job of the operation has read `dead`
(ZAP-0060), `op revise --op <id> --payout 88` prints the SDK's `Argument` by name with zero proofs and sends, prints
the earlier attempt still live, and names this task's withdraw command as the path. In a separate run, that withdraw
command, for each withdraw, with `--amount 88 --change 7` (the flags derived from the SDK's field names; re-review 8,
Codex L6-20) at fee 5 is a new operation under its own group id. It sends once, and the
earlier attempt is still printed live. Mutant `cli-revise-after-dead-starts-a-withdraw` (the CLI calls the withdraw
itself on that refusal), killed by the operation count of the `dead` case.

**Added (re-review 8, Codex L6-21, Codex L6-22).** The guidance after a refusal comes from the SDK's operation and job
state, never from the `Argument` code alone: the withdraw command is named only when a job of the operation read
`dead`. Tests: `op revise` on the `dead` case, on a landed operation and with mismatched amounts each print
`Argument` by name, also under `--json` with the same code, and only the `dead` case names the withdraw command;
mutant `cli-guidance-on-every-argument`, killed by the landed case. In a session, `op revise --op <id> --change 4`
prepared and quoted while live, then a job of the operation reads `dead`, then `op submit`: `Argument`, no attempt
added and zero sends, the kept choice unchanged; the same with the operation still live, one send, the control; L4's
mutant `revise-checked-at-prepare-only` is killed by it too.

**As built (2026-12-26).** Another relayer is not a second call of the withdraw: `zether_anon_withdraw_next` takes
the operation's id and prepares its next attempt for the first gateway that holds no job of it, the earlier attempts
that can still land beside it in the review. `NoFreeRelayer`: every gateway holds one. `Argument`: a job of it read
`dead`, it ended, a chosen change the new fee does not leave (`op revise` is the path), a taxed payment (Task 21),
no witness at the head. `WalletLocked`: the wallet's pool was not opened in this session. Where the text above says
"a rebuild for another relayer", read `confidential zether-anon-withdraw-next`. `zether_anon_withdraw_relayers` lists
the gateways with their least fee for the entry; `zether_anon_withdraw_state` tells the withdraw over all its
attempts (`payout_proven`, `change_proven`, `dead`; a gateway's report beside each attempt ends nothing). The
self-relay is its own pair of calls: `Op::submit` and `Op::resend` of a withdraw the user's own account sends are
`ConfirmationMissing`; `Op::submit_linked` and `Op::resend_linked` take the payer the display showed beside the
withdrawal (`ConfirmationMissing` for none or for another account; `Argument` for an operation that is no pool
withdraw). Required: the commands of the two linked calls print the payer's address beside the withdrawal, ask, and
pass that printed address and no other; the one-shot withdraw whose path is the user's own account ends in the
linked submit after that prompt, never in the generic one; a self-relay through `op submit` prints
`ConfirmationMissing` by name and sends nothing. `Op::revise` is as the text states it. Mutants
`linked-payer-not-the-printed-one` (the link filled from the quote after the answer) and
`next-on-argument-starts-a-withdraw` (the CLI calls the withdraw when the next attempt is refused), each killed by
its test.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=7`): `self-relay-link-not-printed`, `rebuild-fee-not-asked`, each killed by
  its test (`n` at that prompt: zero sends of that build; `y` as the control); `rebuild-n-says-nothing-sent`, killed
  by the test that reads the live first attempt's id and state.
- [ ] **Step 6: Commit** `zether-pool L6 T7: the withdraw commands`.

### Task 8: The ragequit, the cooperative exit, the resend, the custody attestation (ZAP-0077)

**Waits for:** L4 Tasks 9, 15, 24; Task 2; Task 24 joined (the custody attestation).

**Required properties:** commands for `zether_anon_ragequit`, `zether_anon_ragequit_prove` (the two shown terms
among its inputs; its output the handoff's named fields and the proof), `zether_anon_ragequit_sign` (the handoff an
ordinary value; `HandoffMismatch` by name before anything is signed), `zether_anon_resend_opening` and
`zether_anon_custody_attest`; each on the confirm side; a handoff that passes one argument's limit is not excluded
(Task 3's test covers it).

**A group's exit** (changed 2026-12-27; waits for Task 24b joined, the rest of this task does not).
`zether_anon_ragequit_sign`'s command takes a group's key as the deposit's command does (Task 6) and prints the
review's lines as the SDK returns them, the bound and the blocks left among them, before the confirm. One test through
the binary, one process a step: the exit of an `msig`'s deposit to itself, proved by the builder's command, prepared
by two members from the same handoff, each signing with the `msig`'s built member-signature command, landing once; the
same with one byte of the handoff's proof changed, `HandoffMismatch` by name with nothing signed.

**As built (2026-12-26).** The attestation's command follows Task 24's call: on the confirm side (it signs as the
member), it prints the record's decoded fields as the SDK returns them, then asks; `n` signs nothing; `Argument` for
a record this seed did not build, `AnonTierRefused` on a view handle, both with nothing signed. Mutant
`custody-attest-signs-before-the-answer`, killed by the test that reads no attestation in the output after `n`.
`zether_anon_resend_opening` takes the scan's request and the note's position and returns the replacement opening in
its sealed wire form (ZAP-0076), an ordinary value; nothing else of the note is printed.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=8`): `ragequit-prove-no-confirm`, killed by row 3's test (the heavy-job
  count at `n`).
- [ ] **Step 6: Commit** `zether-pool L6 T8: ragequit, resend, custody attestation`.

### Task 9: The view key's file (ZAP-0082; ZAP-0087; §23.11 row 4; review X-6)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/config.rs` or `src/main.rs` (the file's write and read),
`tests/cli.rs`

**Waits for:** L4 Task 16; Task 2.

**Required properties:** the export prints ZAP-0075's row and asks before the SDK returns bytes; it writes the
bytes to a new file the user names, created in one step, exclusive and owner-only (`O_CREAT | O_EXCL`, mode `0600`,
as `write_new` in `clients/scaas-profile/src/export.rs`): an existing path or a symlink there is refused
(`Argument`), the destination left unchanged and nothing written (ZAP-0082; review Z-1); and to nothing else: not
stdout, not stderr, not `--json`, not an error's detail (the `--json` answer names the file and the tier, no byte
of the key); the import reads a file or a descriptor (stdin among them), never a flag's value or the environment;
before `zether_anon_view_key_import` is called the import prints ZAP-0087's notice (the nodes read learn this device
watches `<ua>`, at import and at each later scan of a shared or full handle) and asks, so answered `n` nothing is
read (review Z-2); a one-shot command reads
its confirmation from stdin (`answer` in `clients/scaas-cli/src/main.rs`), so when the key comes from descriptor 0
the notice is answered by `--yes` or on the terminal, never from stdin, with neither the command is `NoTerminal`
and nothing is read, and the command's buffered text reader takes no byte of the key (the raw unbuffered reader
alone reads it); in a session descriptor 0 is `Argument` and a descriptor read before is `SecretFdReused`, as for
every secret (round-3 reread Z3-2); Task 16 writes the view key's exception to "one line, at most 4,096 bytes" into
`docs/clients/scaas-cli.md`; the key is read as raw bytes into a wiped buffer bounded by the wire form's largest length
(`ua-rs`'s constant for the tier, not a number in the CLI), from the file and from a descriptor alike, not as the
CLI's 4,096 B secret line (`SECRET_MAX`; review Z-7: a shared key with 31 dedication entries is already over it);
the import file is bounded and refused by
name (`FileTooLarge`, `FileUnreadable`) and refused when readable by group or others, as the CLI's credential
files; `AnonTierRefused` by its name for a tier or scope above the handle's; the key's bytes are held in the type
the CLI uses for a secret and wiped.

**Restated from the spec (round 2):** ZAP-0082 (verdict Z-1; round-2 reread Z2-3): the export and the import each print `check`, the wire form's last field, as 64 hex digits (the only part of the bytes printed); the command of `zether_anon_view_key_check_confirm` shows the imported handle's `check` and needs a confirm. Tests (§23.11's view key row): the export's bytes before `check` on stdout, stderr or `--json` fail; `check` missing from either output, or differing from the SDK's value, fails (both printed as the control); the confirm answered `n` confirms nothing.

**As built (2026-12-26).** The export is two calls. `zether_anon_view_key_terms` returns what the user is shown:
the scope, `check`, whether the importing device may issue payment requests, each version's use, and
`taxed_envelopes` (one version's key, while that version is the last published, also opens the envelopes of taxed
payments to this UA on every other token; [ZTX-0004](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0004)).
`zether_anon_view_key_export` returns the bytes (`SecretBytes`) only for the `check` it is handed. Required: the
export command prints the terms, `taxed_envelopes` among them, asks, and hands the export the `check` it printed.
The import takes `told` (`ConfirmationMissing` without it): the command sets it from the answer to ZAP-0087's notice
and from nothing else. An imported handle lives in its process: in a session it is kept under its name, and
`ZetherAnonViewKey`'s `scope` and `shown` and the handle's own calls (`zether_anon_view_scan`,
`zether_anon_view_notes`, `zether_anon_view_import_opening`, `zether_anon_view_request`,
`zether_anon_view_dedications_confirm`, class `sign` as the spend handle's and its entries one flag repeated, Task
3) are commands that take that name; a one-shot import prints `shown` and keeps
nothing. `zether_anon_view_request` takes `not_own_seed`, the user's confirmation that the address is not one this
wallet's own seed spends from: the command sets it from an answer to that question, never by default. No spend call
takes a handle, so that half of the tier's refusal is the handle's type (a test over the command list: no spending
command has an input for a handle); `AnonTierRefused` stays the code of an export from a handle whose tier or scope
is not below its own and of a request under a version not registered yet. Mutants `viewkey-export-other-check` (the
export handed a `check` the command did not print), `viewkey-told-without-answer`,
`viewkey-taxed-envelopes-not-printed`, `view-request-not-own-seed-defaulted`, each killed by its test.

- [ ] **Step 1: tests** (§23.11 row 4): the export's bytes searched in stdout, stderr and the `--json` line (a
  known key under the test's fixed seed); the created file's mode; an import given the key as a flag's value and
  through the environment refused (`Argument`), the same by a descriptor accepted; a group-readable import file
  refused; an export to an existing `0644` file and to a symlink each refused (`Argument`) with the target's bytes
  and mode unchanged, a new path as the control; the import's notice answered `n` with the RPC recorder empty, `y`
  as the control; the notice's UA equal to the named one, and bytes of another UA refused `Argument` (round-4 reread P4-5's twin); the registry read the import makes recorded with the named UA as its key, and bytes of another watched UA making no read before their `Argument` (round-5 reread Z5-5); the key on descriptor 0: a 1,024-entry key under `--yes` imported
  (the control), and with neither `--yes` nor a terminal `NoTerminal` with the RPC recorder empty and no byte of
  the key taken as an answer; the key on another descriptor with `y` and with `n` on stdin; the key piped on descriptor 0 with a pseudo-terminal as the controlling terminal and no `--yes`: `y` typed there imports (the control), `n` typed there leaves every byte of the pipe unread and the RPC recorder empty (round-4 reread Z4-4); in a session
  descriptor 0 refused `Argument`; a descriptor read before refused `SecretFdReused`; a 1,024-entry export round-tripped through the file and through a descriptor;
  `no_secret_flag_exists` over the pool's flags (row 5). Red: `UnknownCommand`.
- [ ] **Steps 2–4:** implement, green; G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=9`): `viewkey-in-json` (the bytes added to the answer), `viewkey-file-0644`
  (the mode widened), `viewkey-overwrites` (`create_new` dropped: an existing file or a symlink written through),
  `viewkey-import-before-notice` (the read made before the answer), `viewkey-answer-from-key-stdin` (the
  notice's answer read from stdin while the key is on descriptor 0), `viewkey-fd0-needs-yes` (the terminal's answer never taken for a key on descriptor 0), `viewkey-lookup-by-bytes-ua` (the registry read keyed by the UA inside the bytes, made before the mismatch is refused), `viewkey-import-flag` (a flag accepted),
  `viewkey-export-before-confirm`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T9: the view key's file`.

**Closes:** ZAP-0082's view-key clause; §23.11 rows 4 and 5.

### Task 10: The issuer's and the ASP's commands (ZAP-0077's issuer and ASP rows)

**Waits for:** L4 Task 26; Task 2.

**Required properties:** `admin` commands for the exclusion and the ASP root, named after the SDK's calls; an
exclusion whose `siblings` the SDK rebuilt after `AssociationPathStale` (`ref` unchanged; review Z-10) is printed again with its ZAP-0075 row and asked again before it is signed
again, under the SDK's call (the CLI re-signs nothing unseen and adds no retry of its own); the relayed exclusion
follows `op state` as every router operation. Last step of Part B: no `EXCLUDED` row carries Task 2's temporary
reason, and `one_command_per_sdk_call_both_ways` is green with no file left out of `sdk_calls`.

**As built (2026-12-26).** The exclusion's answer has two forms, and nothing is signed in either: the holder's own
transaction (a review and a native quote, sent by `Wallet::submit_native_send` once the review is confirmed) and the
router's entry (an operation, quoted and submitted as any). Required: the command confirms each form by the path
the CLI already has for it. The SDK names no `AssociationPathStale` and has no rebuild call: each call builds the 32
siblings anew, so a stale path is the sender's simulation refusal of that attempt, printed as the SDK reports it,
and the exclusion run again is a new review and a new prompt with the caller's `reference` unchanged; if the SDK's
refusal does not carry the contract's error by name, that is reported, not mapped by the CLI. Refusals by name:
`Argument` (a pool that is not `CHAIN_DERIVED`, a label it does not hold or that is excluded, a zero reference, a
fee, a key of no kind the call takes; for the root, a pool that is not `NAMED_ASP`, a key that is not a UA's) and
`SubmitPathNone`. An `msig` that holds the role (as built at `41467b71c`): the exclusion's operation is signed
by its members through the commands the CLI has for an `msig`'s operation (`op member-sign`, class `sign`, which
asks before a key is used; then the submit); a member twice or a set short of the threshold is `UAPoP`, zero sends.
The "last step of Part B" above is Task 22's: it is lane C's last command task.

- [ ] **Step 5: Mutants** (`ZPL6_TASK=10`): `exclude-resign-unseen` (the rebuilt exclusion signed without the
  second prompt), killed by its test, which also asserts `ref` equal across the two reviews; `pool-call-without-command` (one pool row removed from `calls!`), killed by
  `one_command_per_sdk_call_both_ways` (§23.11 row 1).
- [ ] **Step 6: Commit** `zether-pool L6 T10: the issuer's and the ASP's commands`.

**Closes (Part B):** ZAP-0082; §23.11 rows 1, 3 and 5.

### Task 11: A pool operation's state through `op` (§23.9's send row; ZAP-0077 "When an operation ends"; S3)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; `src/calls.rs` or `src/main.rs` only where a test goes red

**Waits for:** L4 Tasks 2, 25, 28; Tasks 6–8.

**Required properties:** a pool command waits at most 30 s for the SDK's state and prints it; `op state` prints a
pool operation's state as the SDK names it, on each terminal fact (landed, consumed, expired) and while live, a
landed withdraw with the SDK's `payout: unproven` or `payout: proven` and an ASP root whose slot left the ring as
the SDK's "sequence passed" (review Z-5; the stated limit B-1 unchanged); a
withdraw consumed by the depositor's ragequit is printed as the SDK's "consumed" with the note revoked, never as
landed or paid; a row past the wait, or whose send answered an error, is never printed as failed or cancelled and
never exits with a code that reads as "not sent" while it may land; the CLI offers no cancel for a pool operation:
the commands that cancel or hand off an operation answer the SDK's `Argument` for a pool row and send nothing;
`op resume` on a pool row does what the SDK's `resume` does and nothing more; `op resend` and `op resend-imported`
on a pool withdraw row (a self-relay by the generic `resend`, ZAP-0059) print the SDK's line that names the link and
ask; answered `n`, zero sends (review Z-4).

**As built (2026-12-26).** The link's line is not on `op resend` or `op resend-imported`: on a pool withdraw the
user's own account sends, those answer the SDK's `ConfirmationMissing` and send nothing, and `op resend-linked` (the
command of `Op::resend_linked`, which also takes the imported case's confirmation) prints the payer beside the
withdrawal, asks, and sends on `y`. Step 1's resend cases read so: `op resend` and `op resend-imported` refused by
name with zero sends; `op resend-linked` answered `n` (zero sends) and `y` (the control). A withdraw's state over
its attempts is `zether_anon_withdraw_state`'s answer, printed by its own command beside `op state`. The taxed
payment from the pool (Task 21) is a withdraw and is among the cases of this task.

- [ ] **Step 1: tests** on the fake chain: one per terminal fact and per distinction (`payout: unproven` for two
  withdraws of one note with equal amount and fee to two recipients, `payout: proven` as the control; a rotated ASP
  slot as "sequence passed"); `op resend` and `op resend-imported` on a pool withdraw row answered `n` (zero sends)
  and `y` (the control), the link line in the printed review; the live row after 30 s; two attempts of one
  withdraw both printed live until one lands; the cancel commands on a pool row. Red where the shared path prints a
  word of its own.
- [ ] **Steps 2–4:** fix what is red; G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=11`): `op-timeout-as-failed` (the state after the wait printed as an
  error), `op-consumed-as-landed`, `op-unproven-as-paid`, `resend-link-not-printed` (the link line dropped from the
  resend's review), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T11: pool operations through op state`.

**Closes:** §23.9's send row for the pool; OPL-0008's wording at the CLI.

### Task 12: One request trace through the CLI for every outcome (S4 §6's CLI row; BCF-0001, -0003, -0005)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; code only where a test goes red

**Waits for:** L4 Tasks 2, 21, 29; Task 6; the L4 plan's open points 4 and 7. Controller call 3.

**Required properties:** for each pool class L4 Task 2 marked as decrypting in `prepare`, through the CLI's own
command on the SDK's fake chain: the multiset of requests (destination, method, parameters) is the same for a
preview the facade refuses and for a successful preview answered `n` at the confirm; after either, the profile's
stores and a profile export hold nothing of the preview (BCF-0005; today's behaviour: the SDK writes a row only in
`submit`); the CLI prints a refused preview on the device only (stderr and the exit code) and writes no log line
that leaves; `--yes` is the holder's confirmation given ahead (S4 §9 point 1), so a successful preview under
`--yes` submits and its trace is the send's, outside the comparison. What binds today is CLI-SDK-0010 and S4 §2;
BCF-0004's wider words bind when CLI-SDK-0038 is ruled, and the test is written so that ruling adds outcomes, not
a second recorder.

- [ ] **Step 1: tests:** the paired traces per decrypting class; `cancelled_pool_preview_leaves_nothing_cli` with a
  submitted operation as its control. Red only if the CLI adds a request; if green at once, the mutants are the
  proof it can fail.
- [ ] **Steps 2–4:** fix what is red; G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=12`), S4 §6's: one request added in the CLI after a successful preview (the
  quote's `fresh` read made again; a read before the confirm prompt); a draft of the prepared value written into
  the profile at the prompt; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T12: pool previews through the CLI leave one trace`.

**Closes:** S4 §6's CLI row for the Zether pool's classes.

## Part C — the bindings

### Task 13: The pool's calls in the list (ZAP-0086; §23.11 rows 9 and 11)

**Files:** Modify `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`,
`src/wasm/js.rs`, `tests/binding.rs`, `bindings/js/run.sh`, `bindings/js/test/smoke.test.mjs` and the
test-only memory probe under `bindings/js/test/`; `clients/scaas-sdk/ffi/Cargo.toml` and its lock (the feature,
moved here from Task 1). Regenerate `ffi/src/` and `bindings/<lang>/` by the generator.

**Waits for:** L4 Tasks 7–16, 20–27, 30, 31; Task 1; lane S ended (Tasks 24, 25); open point 3 for the JS build.

**Required properties:** every call of ZAP-0077 on `Confidential` and `Admin` is a row of `binding_list!` under the
feature's guard, with its blocking twin, or a row of `tests/binding.rs`'s Rust-only list with its reason; the four
tests of §23.8 hold with no pool file left out of `exported` (whatever L4 left there is removed in this commit);
the wasm export set equals the list's; the FRB surface of the reference library names the same calls; a record a
pool call takes or gives is a named record; the only pool value typed `SecretBytes` is a view key's bytes, and no
other pool type carries one (a handle is an id, not key material); a refusal crosses as its code (the codes of ZAP-0077's last column,
`ViewKeyCheckUnconfirmed` and `AnonRecipientKeyMismatch` among them, answer by name in each generated surface that
has an error table; review Z-8); the call that ends a preview without sending
(L4 Task 30) is bound in every surface, since an application over the JS binding must make it after every
`prepare` error (BCF-0006); `Op::revise` (L4 Task 28) is bound the same way, one row for both pools (Task 7); every language of `bindings/langs` is regenerated and its `--check` is green.

**Browser custody (§23.10, L6-1).** Run the check with `zether-anon` enabled in a test build before
Task 16 enables it in the JS build under either reading of open point 3.
Keep the pool's `SecretBytes` inside wasm. The generated binding must distinguish a pool key handle from every
handle the generic copy calls accept, including when a record carries the handle. Apply
[CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody) at the wasm boundary shared by JS and Dart.
Implement its transfer in the SDK's wasm handle support using `ua-rs` for the ephemeral key, seal and open.
Treat the transfer as SDK handle management alongside the copy calls. It adds no pool operation to
`binding_list!`. Bind the confirmed export to its recipient and use only the Zether purpose on this path.
The binding passes the receiving instance's local handle to the existing ZAP-0087 import. Expose no generic
open or decapsulation call. Run the following tests before enabling the pool.

**Restated from the spec (round 2):** ZAP-0077's new call `zether_anon_view_key_check_confirm` (verdict Z-1) has its command and its list entry.

**Added (round-4 reread Z4-3; round-5 reread P5-3's twin):** the account module's `review_register` and the unsigned
registration (ZAP-0077) arrive bound with L4 Task 10, that plan's one exception: the row, its blocking twin, both
commands and every regenerated language are in that commit. This task adds none of them and asserts them in its
inventory beside `Confidential` and `Admin`. Test: the list read by name for `Account::review_register` and its
twin, the unsigned registration a bound object in each language's generated surface, the wasm and FRB surfaces
naming the call wherever they name `prepare_register`; mutant `list-review-register-dropped` (the row or the twin
removed), killed by `every_async_call_has_a_blocking_twin`.

**As built (2026-12-26).** The exception to drain is `ZETHER_POOL_UNTIL_L6` in `tests/binding.rs` (49 pairs): this
task ends with it empty and deleted. Beyond the text above, the rows are every call of
[§ The SDK as built](#the-sdk-as-built): `Op::submit_linked`
and `Op::resend_linked` with the payer's link as a named record; `ZetherAnonReceive` and `ZetherAnonViewKey` as
objects with their methods; the pool's taxed pair; `zether_payment_auditors`,
`Admin::sign_zether_auditor_list_consent` and the six holder entries of `admin.rs`; the two custody calls, the
proposal of a group's deposit and the auditor's read of a balance entry (Tasks 24 and 25, whose names lane S added
to the constant: 49 and those, 52 after Task 24). The
exclusion's answer carries an
operation object or a native quote: it crosses as a named type, or its call is a Rust-only row with that reason, by
the test. The auditor list's pairs of `surface.rs` are moved by Task 22, with their commands: this task writes their
list rows, which the binding test reads from the list's side for a macro-made entry. Built, and asserted here by
name with their twins and in every language's surface: `zether_tax_review`, `prepare_zether_tax_payment`,
`zether_tax_credits`, `zether_tax_match`, `zether_tax_invoice`, `zether_tax_invoice_check`, `zether_tax_sent`.
`Op::end_preview` is a
method of the bound operation object today; the check that the wasm and FRB surfaces name it stays this task's.
The languages are those of `bindings/langs` on the day: `cpp`, `cs`, `python`, `kotlin`, `swift`, `java`, `go`,
`dart`, `js`. Mutants `list-taxed-pool-call-dropped` and `list-auditor-list-call-dropped`, each killed by the
both-ways test.

- [ ] **Step 1: tests:** `tests/binding.rs` with the exception removed. Red: every pool call is in neither list.
  Run §23.11's browser test in G-bind's JS smoke suite with the pool present.
  - **Transfer.** Start two fresh wasm instances with separate memories, stores and handle tables. Only the
    exporter has the fixture wallet. Before implementing transfer, show that the exporter's handle alone
    cannot complete the round trip. For shared incoming, per-version incoming and full keys, confirm the
    watcher's public key and disclosure, deliver only the seal and import through the watcher's new handle.
    Assert the notice for the watched UA precedes the family-1 registry read. Check the UA, chain, token,
    tier and scope. Compare both displays to the fixture's SHA-256 `check` (64 hex digits). Give the watcher
    no expected digest as input to import. Verify `ViewKeyCheckUnconfirmed` on an otherwise permitted request
    before comparison and success after confirmation. Use a dedicated version for the per-version control.
    In a fresh session substitute a seal to that recipient of ZAP-0087's altered fixture with recomputed
    `check`. Require its own display value and `Argument` on confirmation with the original value.
  - **Refusals.** Decline disclosure and require no seal. After approval, substitute the recipient or the
    export in separate runs. Also try to seal twice with the same approval, recipient and export.
    Require `Argument` and no seal for each substitution and the second use. On receipt, change the
    tag, use another receiver or seal under the other pool's purpose, one change per run (`SealOpen`).
    Use a fresh valid transfer at the ciphertext bound as the control. In a separate run, append one byte
    to the ciphertext and require `Argument`. After a successful open, a bad tag, the oversized-input
    refusal and each fixed-length refusal (re-review 5, L6-12), each in its own run, retry the original valid seal on
    the same session. Require `Argument`
    on every retry. Each failed receive, including each retry, must yield no key handle and zero registry reads.
    Count the binding's input copies with a test-build counter (re-review 4, L6-11). The counter sits in the
    JS harness around the instance's allocator export, captured at instantiation as the production-export check
    captures the instance, so it also counts a copy the generated glue makes before the Rust body runs; the binding
    checks each field's length on the JS-side value before any copy into wasm memory (re-review 5, Opus L6-12). Each
    field crosses as a byte-slice parameter the glue copies through that export, never as a JS value (`Uint8Array`,
    `JsValue`) the Rust body copies inside wasm (`copy_to`, `to_vec`), which the counter cannot see (re-review 6,
    Codex and Opus L6-14); a test reads the generated JS glue of the receive call, or the Rust export's signature, and
    requires each field passed by copy through the allocator export, refusing a JS value. It never reads the `.d.ts`
    types, where `&[u8]` and `Uint8Array` look alike (re-review 7, Opus L6-18 (b)). For the ciphertext one
    byte over the bound and, in separate runs, each fixed field one byte short or long, require `Argument`
    with zero field copies into wasm memory. The valid transfer at the bound is the control and copies every field.
  - **Copies.** First show the test fails when `secret_read` copies a fixture export via a generic handle.
    Try `secret_read` and `secret_write` separately with correctly sized buffers on the export handle, the
    live receive-session handle, the receiving key handle and the imported view handle. Require `Argument`,
    an untouched read buffer and an unchanged key. After each refused copy on a live session, require
    successful receipt of its valid seal on that same session.
    Imports of raw fixture bytes, an ordinary handle holding them and the exporter's foreign handle
    must each fail with `Argument` before a registry read, even with coincident local and foreign handle
    numbers. Both copies must still work on the ordinary handle.
  - **Production exports.** In `bindings/js/run.sh`, automatically check the generated browser release
    package alongside the Node smoke build, with the pool enabled and no test hooks. Start red on
    `wasm_memory`, restoring it through the mutant below if the other pool already removed it. Fail the
    gate if any public export, re-export or initialization result exposes the helper, the raw instance,
    its exports or its linear memory. Have the test harness capture the instance at instantiation and
    compare public byte results and their backing buffers with the live memory, including after growth.
    Keep glue access internal. Run the existing marker scan in a separate build with a test-only probe.
    Require the probe to find the live marker first and its last 64 bytes to be absent after release.
    Neither probe nor test build may ship.
- [ ] **Steps 2–4:** the rows; regenerate one language per commit where a generator's run is heavy; green; G-list,
  G-bind, G-ffi. **From Task 1** (2026-12-27): the reference library links `zether-anon` in the commit that
  generates its surface again, the load check's asked bits include the pool's (a library built without it is
  `AbiMismatch`), and the baseline record gains the library's size before and after, old → new.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=13`): `ffi-bit-not-asked` (the load check's asked bits without the pool's;
  from Task 1), killed by the load-check test; `list-pool-call-dropped` (one row removed), killed by
  `every_async_call_has_a_blocking_twin`'s both-ways half; `list-twin-dropped`, killed by the same test;
  `wasm-pool-export-dropped`, killed by `wasm_exports_every_binding_call`; `viewkey-as-bytes` (the export's output
  typed as plain bytes), killed by a test that reads the list's types for the view-key rows.
  The JS smoke test must kill `pool-export-copyable` (return a generic handle), `pool-import-generic`
  (accept an ordinary secret handle), `pool-transfer-local` (pass the sender's handle in place of the
  seal) and `pool-recipient-unchecked` (seal to a substituted recipient), one change per run.
  The live-session copy tests must kill `pool-session-copyable` (allow a generic read or write on the
  session handle, one call per run). The second seal attempt must kill `pool-approval-reuse` (keep the
  approval valid after sealing). Each retry test must kill its own mutant. Use `pool-session-reuse-success`
  (retain the session after a successful open), `pool-session-reuse-failure` (retain it after a bad tag)
  and `pool-session-reuse-oversize` (return `Argument` for oversized ciphertext before consuming the session).
  The copy counter must kill `pool-copy-before-length-check` (the JS-side length check moved after the call into wasm)
  and, in its own run, `pool-glue-copies-before-check` (the glue copies one field into wasm before the JS-side length
  check of every field has run; re-review 7, Codex L6-18 = Opus L6-18 (a): an owned byte array alone adds no copy,
  since the pinned generator copies owned and borrowed slices alike).
  The glue test must kill `pool-field-as-js-value` (one field taken as a `Uint8Array` copied with
  `to_vec` before the Rust check).
  The fixed-length retries must kill `pool-session-reuse-length` (return `Argument` for a wrong fixed length before
  consuming the session).
  Restore `wasm_memory` in the production binding (`pool-memory-alias`). Rebuild and require the automated
  production export check itself to fail while the ordinary copy control still passes.
- [ ] **Step 6: Commit** `zether-pool L6 T13: the pool's calls in the bindings' list`.

**Closes:** ZAP-0086's first sentence and browser custody. §23.11 rows 9 and 11.

### Task 14: Each wrapper reads the pool's rows (ZAP-0086's wrapper sentence; ZAP-0076; §23.11 row 10)

**Files:** Create `runs/2026-12-09-zether-pool-l6-wrappers.txt`. Return code findings to L3.

**Waits for:** L3 Tasks 25 and 25b, merged. Question 7 of §23.12 is answered (owner 2026-12-09; ZAP-0076's
Change; review Z-9).

**Required properties:** L3 Tasks 25 and 25b supply the wrappers' pool code.
Record one line per wrapper and entry point (`wrapper | entry point | reader test | list`) for `clients/ua-c`,
`ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart` and `ua-dart-frb`. For each required entry point of ZAP-0076,
name the wrapper's own test that reads its ZAP-0079 rows, including each refusal list under RFP-0004.

Only `ua-dart` has a narrower surface ([ZAP-0076, Change of 2026-12-14](../specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076)).
It holds no secret. For every struct builder, digest and display check, record its own Dart reader, red-first
test and mutants. For every other pool operation, record `no entry point` for `ua-dart` and name
`ua-dart-frb`'s reader. Also record the test that the package exports no call taking, returning or
deriving a secret and `ua-dart-frb`'s test that its signature verifies over the digest `ua-dart` built.

Report missing calls or readers to L3 Task 25b for `ua-dart` and Task 25 for the other wrappers.
After fixing a missing reader, rerun that task's mutant. Replace one row's outcome in a scratch copy
and require the wrapper's reader to fail.
An app reaches the pool through the SDK's bindings, never through a wrapper (§23.10). No generated surface of
Task 13 names a wrapper's call.

- [ ] **Step 1:** build the record from the tree; run each wrapper's reader test as its CI cell runs it (after
  `dotnet`, `dotnet build-server shutdown`).
- [ ] **Step 2:** G-docs; commit `zether-pool L6 T14: the wrappers' pool readers, recorded`.

**Closes:** §23.11 row 10 as a checked record.

### Task 15: Refusal codes and exit codes; S6 at this layer (CLI-CMD-0001; CLI-SDK-0013; RFP-0008)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; Create `runs/2026-12-09-zether-pool-l6-refusals.txt`

**Waits for:** L4 Task 32; Tasks 4–10.

**Required properties:** from the tree, one record line per refusal of ZAP-0077's last column: the code, the
command that shows it through the binary, the exit code, its control; a code with no line is a finding fixed in
the Part B task that owns the call; the CLI maps no pool code to another name and adds no code of its own for the
pool beyond CLI-CMD-0001's list (`NotConfirmed`, `FileTooLarge`, `FileUnreadable`, `OutputTooLarge`, `Argument`).
S6: the CLI and the bindings read no refusal list, so no table line of RFP-0008 is theirs; if a task above added a
reader of one, it follows RFP-0004 and RFP-0005 and its line is added.

**Restated from the spec (round 2):** ZAP-0077's new refusals `ViewKeyCheckUnconfirmed` (verdict Z-1) and `AnonRecipientKeyMismatch` (round-2 review Z-13) take their exit codes.

**As built (2026-12-26).** The record also holds the codes ZAP-0077's last column does not name and the built calls
return: `ConfirmationMissing`, `PreparedUnknown`, `NoFreeRelayer`, `SubmitPathNone`, `LaneCommitted`,
`PoolReleaseUnsupported`, `PoolIndexRefused`, `PoolSpendEventUnknown`, and Part E's: `TaxReadUnconfirmed`,
`TaxRefusalStands`, `PaymentLanded`, `PaymentNonceSpent`, `PreparedStale`, `RollOverNeeded`, `AuditorNotListed`,
`AuditorNotAssigned`, `TokenUncatalogued`, `TX_EXCEEDS_CHAIN_LIMIT`, the tax rule's and the invoice's names (`TAX_…`,
`PAY_…`, `Qr…`). `PoolTranscript` and `WalletLocked` are `ua-rs`'s names, printed as the SDK carries them. The list is
read from the SDK's code table at the task's base, not from this paragraph. Lane T's lines (Tasks 19, 20, 23) are
taken from its test file once that lane has joined.

- [ ] **Step 1:** build the record from the tests; a missing cell goes back to its task.
- [ ] **Step 2:** G-refusals where the script exists; commit `zether-pool L6 T15: the pool's refusals through the
  CLI`.

**Closes:** ZAP-0082's "every refusal a named code and a fixed exit code" as one checked table.

## Part E — the taxed payment and the auditor's route

Added 2026-12-26; numbered after Part D's tasks so that no earlier reference moves. The SDK's calls are L4's (the
[taxed plan](2026-12-22-zether-taxed-payment.md), Tasks Z20 to Z22; the
[auditor plan](2026-12-24-auditor-by-sender.md)), read at `0cafbfc68`. Rules:
[ZTX-0005](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0005) and
[ZTX-0021](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0021) (from a balance),
[ZPX-0012](../specs/2026-12-22-zether-pool-taxed-payment.md#ZPX-0012) to
[ZPX-0015](../specs/2026-12-22-zether-pool-taxed-payment.md#ZPX-0015) (from the pool),
[ABS-0012](../specs/2026-12-24-auditor-by-sender.md#ABS-0012) (the auditor list), and §23.9's paragraph "The taxed
payment and the auditor list". Part B's frame holds for every command here. Stated once for this part:

- **Flags are the call's named inputs** (`calls.rs`, `flex.rs`). A record that is the call's only input gives one
  flag per field; a record beside other inputs is one flag whose value is JSON of the SDK's named fields, an unknown
  field refused. The CLI adds, renames and defaults none; a test compares each command's flags with the SDK type's
  fields, as `scaas commands` lists them, the file form of a record (below) beside its flag.
- **How each value is taken.** A seed: by its name (an open set's), opened by the user profile's unlock, its
  passphrase from a descriptor or the terminal. A Zether key, a view key and a note's opening before it is sealed
  are no input and no output of any command here: they stay in the SDK. An auditor's own key is named the same way
  (a seed's name and an account, or a key reference). Ordinary values (§23.9): the payment's id, the amounts,
  `pay_no`, the review's `confirm` word. The SDK keeps the amounts, the reference and the salt out of its log lines
  ([CLI-SDK-0002](../../decisions/CLI-SDK-0002.md)) and the CLI writes no log line that leaves.
  `no_secret_flag_exists` covers these commands.
- **A `salt` is never a flag's value** (controller call 2026-12-26; open point 9). Every record input of this
  part's commands (a payment, an invoice, a credit as a read printed it, the `meant` of a match) has a file form:
  the record is read from a file the user names or from standard input, in the SDK's named fields, an unknown field
  refused, within the CLI's file bound (`FileUnreadable`, `FileTooLarge`), and handed to the call unchanged. A
  file readable by group or others is refused before it is read, as Task 9 refuses the view key's import file and
  by its check: the ruling's reason is another user of the machine, who reads such a file as easily as the process
  list. Standard input has no such check. An
  inline value in which a `salt` occurs at any depth is `Argument` before any read, the value not echoed: so an
  issued invoice, a payment that pays one, a match's `meant` and a credit that carries its reference come from a
  file or standard input alone, and a payment by its amounts may stay inline. The built inline forms go with no
  second form kept. Standard input gives at most one input of a command; such a command has its confirm answered by
  `--yes` or on the terminal (`NoTerminal` with neither), and in a session, where standard input carries the
  commands, it is `Argument`: Task 9's rules for the view key's file. The amounts and `pay_no` stay flag values,
  as every amount the CLI takes: what the CLI prints of a command's flags (`scaas commands`; it has no other help
  text today) says of every flag whose value names a payment (its id, its payee, an amount, a `pay_no`, so an
  inline `--payment` too) that the machine's process list shows its value while the command runs.
- **An answer that holds a `salt` is written as the invoice is** (controller call 2026-12-26; review row ALL-6). Which
  commands those are is fixed by the answer's type, never by its value: the issued invoice, the read of credits (a
  credit carries its `reference`, which holds the `salt`) and the payer's list of its own payments (each of its two
  references, where it opens, holds the `salt`). The match is not among them: at `41467b71c` its answer is four
  booleans (`net`, `class`, `reference`, `paid`), so it prints as every other command, and only its inputs come
  from files. Each writes its answer to a
  new file the caller names, created in one step, exclusive and owner-only (an existing path or a symlink there is
  `Argument`, the destination unchanged), or to standard output only when the caller asks for that by name; with
  neither it is `Argument` before any read, signature or confirm. Written to a file, the answer is in no other sink:
  not standard output, not standard error, not the `--json` answer, which names the file. A command of this part whose
  answer type holds no `salt` prints as every other command. The two sink flags are the CLI's own, as a record's file
  form is: the flags' test lists them beside the SDK type's fields, for these commands alone. Task 20's Step 0 builds
  it and holds its tests and mutants.
- **The review and the build's confirm carry a `salt` too** (controller call 2026-12-27; found while Task 19 was
  built). The taxed review's `fields` hold `reference.salt` (`zether_tax.rs`), and the build's confirm shows those
  fields again. The rule above covers both, with one difference, because a person has to read them: they print every
  field but the salt and say that there is one. The whole answer, the salt in it, goes to the file the caller names by
  the rule above, or to standard output only when the caller asks for that by name; with neither it is written
  nowhere, which is no refusal. What is signed does not change. Task 19 holds its tests and mutants.
- **Two spellings, neither changed by the CLI.** A command's flags and its `--json` answer carry the SDK's own
  field names (`tax_class`, `pay_id`, `from_ua` in a credit; `class` in the amounts). The job is the SDK's: the
  struct's names in Solidity's spelling (`taxClass`, `payId`) under `op.args.args`, and `auditorUA`, `auditorCheck`
  and `proof` beside it under `op.args` (ZTX-0021); the pool's entry by ZPX-0015's named fields. Test, once per
  route: the job the fake chain's gateway received from the command has that nesting and those names, and none of
  the struct's fields flat under `op.args`. The CLI holds no byte of the job, so this test has no mutant at this
  layer; the refusal of a flat job (`BAD_PAYLOAD`) is the node's own test.
- **Bindings.** Every language of `clients/scaas-sdk/bindings/langs` (`cpp`, `cs`, `python`, `kotlin`, `swift`,
  `java`, `go`, `dart`, `js`): the call's row in `binding_list!` with its blocking twin, its records named, the
  surface regenerated, `--check` green (G-bind). The list is lane B's file: a task here names its rows, and Task 13
  writes or asserts them.

### Task 19: The payment with tax from a balance (ZTX-0005, ZTX-0021; ABS-0007)

**Files:** Create `clients/scaas-cli/tests/zether_tax.rs` (controller call 6; lane T). Step 0 alone, lane C's:
`clients/scaas-cli/src/calls.rs`, `src/main.rs`, `src/flex.rs`, `tests/cli.rs`.

**Waits for:** Step 1 on: nothing of this plan, both commands are built. Step 0: Task 3. The file form's tests of
Step 1 are green only once Step 0 is joined. Step 5: Task 1 joined (the mutant runner), as for Tasks 20 and 23.

**Commands (built, no test of their own):** `confidential zether-tax-review` (`Confidential::zether_tax_review`),
reading; `confidential prepare-zether-tax-payment` (`Confidential::prepare_zether_tax_payment`), class `op`.

**Flags.** `--payment`: the SDK's `ZetherTaxPayment` as JSON: `seed` (a name), `account` (a number), `chain`,
`token`, `batch`, `payment` (the caller's id, one for every try), `pay` (the amounts with their payee and class, or
an issued invoice with the choice made on it), `hidden_fee` (its payee and amount), `relayers` (a list), `auditor`
(`Include` or `Omit`), `auditor_of` (`Sender`, `Recipient`, or `Listed` with a UA), `auditor_check` (0 none, 1 the
sender's, 2 the payee's), `reference` (`pay_no`, whom it is sealed to, `without`), `valid_until_block`, `envelope`,
`read_with` (a list), `table_bits`, `bound_bits`. A payment that pays an invoice holds the invoice's `salt`: it
comes from its file form (this part's frame); one by its amounts may stay inline. `--reported` (the review alone):
text, what a relayer said its simulation refused the payment's last operation with. `--confirm` (the build alone):
the word the review printed.

**Required properties:** the review prints the SDK's `fields`, `changes` and `confirm` as given, but for
`reference.salt` (this part's frame: every field but the salt, and a line that there is one) (the net, the tax
and its class, the hidden fee, the tax account, the auditor, who can read the reference and under which key
version, every warning) and signs, proves and sends nothing. The build takes the word from `--confirm` alone:
without `--confirm` it is `Argument`, with a wrong or an empty word `TaxReadUnconfirmed`, and nothing is proven,
also under `--yes`, which answers the operation's confirm and never stands for the word; with it, the operation's
review and quote are printed and asked: `n` is `NotConfirmed` with zero sends, `y` sends once. `--reported` reaches
the SDK unchanged: it can make a read, never a value. **A reference already paid** (as built at `41467b71c`): the
review prints `warning.paid` with the operations it names, as given, and a build under that review's word is the only
one that passes; another payment of the reference that the review did not name is `PreparedStale` at the submit, zero
sends.
Refusals by name through the binary, each beside a call that succeeds:
`QrSignatureInvalid` (the RPC record empty: nothing is read before it), `TX_EXCEEDS_CHAIN_LIMIT`, one name each of
the tax rule (`TAX_…`), of the invoice (`PAY_…`) and of the read (`Qr…`), `PreparedStale`, `AuditorNotListed`,
`AuditorNotAssigned`, `TokenUncatalogued`, `TaxReadUnconfirmed`, `TaxRefusalStands`, `RollOverNeeded`;
`PaymentLanded`, `PaymentNonceSpent` and `LaneCommitted` are Task 23's. The job's nesting and names (this part's
frame). S4's paired trace for this class is controller call 3's and is not built here.

- [ ] **Step 0 (lane C; its own commit, `zether-pool L6 T19-0: a record input from a file, no salt in a flag`):**
  the file form of this part's frame for every record input of the seven built taxed commands, the refusal of an
  inline `salt`, and the process-list note. Tests in `tests/cli.rs`, red first: `salt_never_in_a_flag` (for each
  such input: inline with a `salt`, `Argument`, the fake chain's request record empty and the value absent from
  both outputs; the same record from an owner-only file and from standard input runs, the control; the same file
  made readable by group, and by others, refused with the request record empty and no byte of it in either output;
  a file above the bound, `FileTooLarge`; standard input with a confirm and neither `--yes` nor a terminal,
  `NoTerminal`; in a session,
  `Argument`) and `amount_flags_name_the_process_list` (the note on every flag of these commands whose value names
  a payment, and on none that does not). Mutants (`ZPL6_TASK=19-0`, lane C's list file `19-0.py`, record
  `runs/2026-12-09-zether-pool-l6-19-0-mutants.txt`, so that lane T's Task 19 keeps its own):
  `salt-inline-accepted`, `salt-refusal-echoes-the-value`, `file-input-unbounded`, `file-input-mode-unchecked` (a
  group-readable file read), `stdin-input-answers-the-confirm`
  (the answer read from the standard input that gave the record), `process-list-note-dropped`, each killed by
  those tests.
- [ ] **Step 1: tests** as above, on the SDK tests' fake chain (the file guards itself by `dev-chain-profiles` and
  edits no line of `tests/cli.rs`), a payment by its amounts inline and one that pays an invoice from a file. But
  for the file form, red until Step 0 is joined, no red can be promised, the commands exist: where a test is green
  at once, its mutant is the proof it can fail. A red test is a finding in a built command: reported, and fixed by
  lane C in lane C's file.
- [ ] **Steps 2–4:** G-cli's lines with `--test zether_tax`.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=19`): `tax-build-fetches-the-word` (the command calls the review itself and
  passes its word), killed by the test without `--confirm`; `tax-reported-dropped` (the input parsed, not passed),
  killed by the test in which the report makes the read; `tax-review-word-not-printed`, killed by the test that
  builds from the printed word; `review-prints-the-salt`, `confirm-prints-the-salt` and `review-salt-in-json` (the
  salt left in the `--json` answer that names the file), each killed by a test that reads both outputs for the
  salt's hex and finds it only in the sink asked for, with its control: the same review's digest and signed bytes
  with a sink and without one are equal.
- [ ] **Step 6: Commit** `zether-pool L6 T19: the taxed payment from a balance through the CLI`.

**Bindings:** `zether_tax_review` and `prepare_zether_tax_payment` are rows today; Task 13 asserts them.

### Task 20: The seller's credits and the tax account's records (ZTX-0005)

**Files:** Modify `clients/scaas-cli/tests/zether_tax.rs`. Step 0 alone, lane C's: `clients/scaas-cli/src/calls.rs`,
`src/main.rs` (the invoice's file), `tests/cli.rs`.

**Waits for:** Task 19 (one file). Step 0: Task 19's Step 0. Step 5: Task 1 joined (the runner).

**Commands (built, no test of their own), reading but for the invoice's:** `confidential zether-tax-credits`
(`Confidential::zether_tax_credits`; one flag per field of its request: `--seed`, `--account`, `--chain`, `--token`,
`--handled`, `--table-bits`, `--bound-bits`); `confidential zether-tax-sent` (`Confidential::zether_tax_sent`,
ZTX-0033, built at `41467b71c`; one flag per field of its request: `--seed`, `--account`, `--chain`, `--token`,
`--from`, `--table-bits`, `--bound-bits`); `confidential zether-tax-match` (the credit as the read wrote it,
and `meant`: the invoice's net, class and reference; `meant` holds a `salt`, and so does a credit with its
reference: each from its file form, this part's frame); `confidential zether-tax-invoice`, class `sign` (one flag
per field of its request: the seed's name and the account, the chain, the token, the price, the tax as a rate or
an amount, `pay_no`, the payer, `valid_until`, `sign`; the price, the tax amount and `pay_no` carry the
process-list note; the `salt` is the SDK's own and is in no input); `confidential zether-tax-invoice-check`
(`--chain`; the invoice from its file form).

**Required properties:** a seller and a tax account read with the same command, each under its own seed's name and
account. The answer's `credits` (at most 64 a call), `refused` (the positions of credits whose words do not hold
together or are above the bound: positions, never a value), `handled` (what the next call takes) and `complete` are
given unchanged, in the sink this part's frame names for an answer that holds a `salt`: a credit's `reference`
holds one, so the read of credits never prints to standard output unasked. A credit names its `receiver`
(`Payee`, `TaxAccount`, `FeePayee`) by that word and its own leg's
amount alone: the command derives no net, tax or rate for a tax account; a credit with no envelope it can open
prints no reference, never an empty one. `--handled` is the caller's count: the command keeps none and defaults
none. `zether-tax-match` gives its four booleans `net`, `class`, `reference` and `paid` unchanged, printed as
every other command prints (no `salt` is in them; the seller delivers on `paid` alone), and answers `Argument` for
a tax account's or a fee payee's credit. **The payer's own list** (`zether-tax-sent`): `payments` (at most 64
counters a call), `refused` (counters, never a value), `next`, `complete`, `block` and `block_hash` are given
unchanged, in the sink this part's frame names; `--from` is the caller's count, kept and defaulted by nobody; each
of a payment's two references is printed in the SDK's word, as having no envelope, as not opening again, or
opened, never as empty; a payment made from the pool is not among them (the scan's `paid` has it); after the read
the command makes no request, the fake chain's record equal for a payment whose reference opens and one whose does
not. The invoice command prints the invoice
with what it states, which is no class; unsigned, it says so. No oracle
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): after a read or a match the command makes no request, the fake
chain's request record equal after a match that holds, one that does not, and `Argument`. Refusals by name:
`TokenUncatalogued`, `Argument` (`handled` past the account's last credit), `QrMalformed`, `QrSignatureInvalid`
(nothing read, nothing built). **The signed invoice** (controller call 2026-12-26; open point 8): with `sign` the
call signs with the account's Zether key, the key that also spends, so the command is a signing command and asks
before the SDK call like every other one ([scaas-cli.md](../../clients/scaas-cli.md#CLI-SDK-0017) §2 "Confirm
classes", which holds over the built command). It is class `sign` and asks at every call, as the class does: the
CLI branches on no input's value. Answered `n`: `NotConfirmed`, nothing signed and no invoice printed; `y`: one
invoice; `--yes` answers. **Where the invoice goes** (controller call 2026-12-26; this part's frame says it for
every answer that holds a `salt`, the credits and the match among them). The invoice holds its `salt`,
so it is written to a new file the caller names, created in one step, exclusive and owner-only, as Task 9 writes
the view key's export (an existing path or a symlink there is `Argument`, the destination unchanged): the file the
other commands read. It goes to standard output only when the caller asks for that by name. With neither, the
command is `Argument` before it asks, and nothing is signed. Written to a file, the invoice is in no other sink:
not standard output, not standard error, not the `--json` answer, which names the file.

- [ ] **Step 0 (lane C; its own commit, `zether-pool L6 T20-0: the signed invoice asks, and where it goes`):** the
  row's class and the class list's entry (`every_command_declares_its_confirm_class`'s counts old → new in the
  commit body), and the invoice's two sinks. Tests in `tests/cli.rs`, lane C's own file, red first:
  `signed_invoice_asks_first` (answered `n`: `NotConfirmed`, no invoice in either output and no file created; `y`:
  one invoice, the control) and `invoice_goes_to_an_owner_only_file` (the created file's mode; an existing path and
  a symlink each `Argument` with the target's bytes and mode unchanged; no sink named: `Argument`, nothing asked;
  written to a file, the `salt` in neither output nor the `--json` line; standard output asked for by name: there,
  the control; the same four cases for the read of credits, one credit carrying its reference, and for the payer's
  list, one payment's reference opened: the `salt` in neither output unless standard output was asked for by name;
  the match prints its four booleans with no sink named, the control that the rule follows the type).
  Mutants (`ZPL6_TASK=20-0`, list `20-0.py`, its own record), each killed by those tests in this
  lane's tree: `invoice-signs-before-the-answer` (the confirm asked after the SDK call), `invoice-file-0644` (the
  mode widened), `invoice-overwrites` (an existing file written through), `invoice-stdout-unasked` (standard
  output the default sink), `credits-print-the-salt` (the read of credits printed as before, to standard output
  with no sink named), `sent-prints-the-salt` (the same for the payer's list).

- [ ] **Step 1: tests:** two pages of credits (65 of them: 64, then 1, `complete` on the second alone); a refused
  credit beside a good one; one payment read by its payee, by its tax account and by its fee payee; the match's
  answers, its two records from files; the payer's list over two pages (`--from` the first page's `next`), a
  refused counter beside a good one, a reference in each of its three forms; the request records; the invoice
  answered `n` (no invoice in the output, with
  `sign` and without) and `y` (one, signed, which `zether-tax-invoice-check` then reads from its file and holds
  good). Red until Step 0 is joined for the invoice's confirm, its file and the file forms; else as Task 19's Step 1
  says.
- [ ] **Steps 2–4:** G-cli's lines with `--test zether_tax`.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=20`): `credits-handled-defaulted` (the flag defaulted to 0 in the CLI),
  killed by the second page; `credit-reference-none-as-empty`, `credits-refused-not-printed`,
  `match-follow-up-read` (one read added after a match), `sent-from-defaulted` (`--from` defaulted to 0 in the
  CLI, killed by the second page), `sent-reference-unavailable-as-none`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T20: the seller's and the tax account's reads through the CLI`.

**Bindings:** the five calls are rows today; Task 13 asserts them.

### Task 21: The payment with tax from the pool (ZPX-0012 to ZPX-0015; ZAP-0059, ZAP-0060)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`.

**Waits for:** Task 7: it is a withdraw of the pool and takes that task's link and state commands; Task 19's
Step 0 (the file form).

**Commands (to add):** `confidential zether-anon-tax-review` (`Confidential::zether_anon_tax_review`), on the
reading side; `confidential zether-anon-tax-pay` (`Confidential::zether_anon_tax_pay`), on the confirm side, class
`op`.

**Flags.** The payment: the SDK's `ZetherAnonTaxPay` as JSON: `scan` (the pool, the UA whose note it is and how it
is scanned: the seed's name, `ua`, `chain`, `token`, `account`, the table and bound, the ASP lists as Task 4 gives
them), `note` (a note of the wallet's, by reference), `payment` (the caller's id, one for every try), `pay` (as
Task 19's), `hidden_fee` (a decimal amount; its payee is the account the gateway names), `gateway` (its index in
the chain's list; none: the first that takes it), `auditor`, `reference`, `payee` (under `CREATOR`: whom the change
pays; none: the wallet itself), `confirmed` (the payee's terms as confirmed), `valid_blocks` (one of the chain's
offsets, ZAP-0052), `read_with`, `least_deposits`. The record has its file form, and one that pays an invoice
comes from it alone (this part's frame): `salt_never_in_a_flag` gains this record's rows, with its mutant run
again. The review's report and the build's word as Task 19's.

**Required properties:** as Task 19's for the two commands and the word. The review prints what the SDK gives:
the change and who receives it, and the warning on few deposits, among its lines. A gateway by default:
`NoFreeRelayer` and `SubmitPathNone` by name with zero sends. The user's own account sends the payment only through
the linked submit with the payer the review printed (Task 7); the generic submit is `ConfirmationMissing`. A retry
is the same two commands under the same `--payment` id: `zether-anon-withdraw-next` on its operation is the SDK's
`Argument` with zero proofs and sends, and the CLI calls the build for nobody. A rebuild whose fee, change or root
moved has another word: the old one is `TaxReadUnconfirmed`. `LaneCommitted`: what was sent of the payment from a
balance may still land. The payment's attempts are printed by `zether-anon-withdraw-state` and `op state` in the
SDK's words, and the scan prints it under `paid` (Task 4). The job's nesting and names (this part's frame).

- [ ] **Step 1: tests** on the fake chain's pool token. Red: `UnknownCommand`.
- [ ] **Steps 2–4:** the rows, their names out of `ZETHER_POOL_UNTIL_L6`; green; G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=21`): `pooltax-pay-fetches-the-word`, killed as Task 19's;
  `pooltax-next-calls-the-build` (on the next attempt's `Argument` the CLI calls the build), killed by the proof and
  operation counts; `pooltax-link-not-printed` (the payer's line dropped from the review before the linked submit),
  killed by the test that reads the printed payer.
- [ ] **Step 6: Commit** `zether-pool L6 T21: the taxed payment from the pool through the CLI`.

**Bindings:** Task 13 writes the two rows with their twins.

### Task 22: The auditor's route (ABS-0012; ZAP-0077's auditor row)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`,
`clients/scaas-sdk/src/surface.rs`, `clients/scaas-sdk/tests/completeness.rs`.

**Waits for:** Task 3; Task 25 joined (the auditor's read); it is lane C's last command task, after Task 21.

**Commands (to add):** `confidential zether-payment-auditors` (`Confidential::zether_payment_auditors`), reading:
one flag per field of its request (`--chain`, `--token`, `--from-ua`, `--to-uas` as a list, `--auditor-of`,
`--auditor-check`); `admin sign-zether-auditor-list-consent` (`Admin::sign_zether_auditor_list_consent`), class
`sign`: `--signer` (a key reference: the auditor's Zether UA), `--chain`, `--token`; the six holder entries of
`admin.rs`, class `op`, each with its struct's named fields as flags: `admin ua-enrol-auditor-key`,
`admin ua-enable-auditor`, `admin ua-disable-auditor`, `admin ua-set-ua-auditor`, `admin ua-set-ua-auditor-group`,
`admin ua-set-group-auditor`; the command of Task 25's call, reading (controller call 7 for its name): the
auditor's seed by its name and its account, the chain, the token, the entry by its `fromUA` and `sendCounter`, the
table and the bound as the other reads take them, and no flag that says what the entry is. Built and read here, not
added: a payment's own auditor inputs
(`auditor`,
`auditor_of`, `auditor_check`; Tasks 19, 21), `admin sign-zether-auditor-consent`, `admin ua-set-auditor-key`,
`admin ua-set-auditor-ua`, and the pool auditor's scan (Task 4).

**Required properties:** the list read takes public data and no key, so no unlock is asked, and prints, for each
transfer to build, the auditor, how it was chosen in the SDK's word (`sender:own`, `recipient:shared`, `listed`, …)
and its recipients; `AuditorNotListed`, `AuditorNotAssigned`, `Argument` and `TokenUncatalogued` by name. The
consent shows what it signs and asks before the SDK call: `n`, zero signatures. Each holder entry goes through the
CLI's one confirm of an operation. The auditor reads with its own key, named by a seed and an account: the pool by
`zether-anon-audit-scan`, which prints a taxed payment's copies leg by leg and a record it refuses at its position
as `Refused` with its public fields, goes on, and makes no request after the read (the fake chain's record equal
for a record that opens and one that does not). For an entry made from a balance, an ordinary transfer or a taxed
payment, the call is Task 25's
([ABS-0016](../specs/2026-12-24-auditor-by-sender.md#ABS-0016), with the tax parts of
[ZTX-0032](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0032)): one command for both, which prints the block,
what the entry is as the SDK read it, the auditor the entry recorded and what it was read under, and each leg's
amount or that its copy did not open, as the SDK gives them, with the tax parts where the entry has them. A leg
that did not open is printed as not opened, never as 0 and never left out; a leg that opened to 0 (a decoy's) is
printed as 0; an entry the reader refuses is the SDK's code, with nothing of it printed; after the read the
command makes no request (the fake chain's record equal for an entry that opens, one with a leg that does not,
and one refused, each for an ordinary transfer and for a taxed payment). **The entry
table.** The auditor list's seven pairs of
`surface.rs` (the six `gov_router` ops and `AuditorListConsent` under `zether`) move from `PLANNED` to `ENTRY_POINTS`
in this task's commit: the CLI's scan reads a macro-made entry from `ENTRY_POINTS`, so a holder entry's command is red
without its row and its row is red without its command. `tests/completeness.rs` stays green, with a test that no
pair left in `PLANNED` has a command (red first); the PQZ pairs stay. **Last step of the command tasks:**
`ZETHER_POOL_UNTIL_L6` is
empty and deleted, and `one_command_per_sdk_call_both_ways` is green with no file left out of `sdk_calls`.

- [ ] **Step 1: tests** as above; the auditor chosen three ways (the sender's, the recipient's, a listed one), each
  printed with its word. Red: `UnknownCommand`.
- [ ] **Steps 2–4:** the rows; green; G-cli, and from `clients/scaas-sdk` `--test completeness` in its CI cell.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=22`): `auditors-chosen-reworded` (the SDK's word mapped by the CLI),
  `list-consent-signs-before-the-answer`, `audit-scan-stops-at-refused` (the print ends at the first `Refused`
  record), `audit-read-unopened-as-zero`, `audit-read-follow-up-read` (one read added after the answer), each killed
  by its test; `pool-call-without-command` (Task 10's, run again on the final table).
- [ ] **Step 6: Commit** `zether-pool L6 T22: the auditor's route through the CLI`.

**Bindings:** Task 13 writes the list rows of `zether_payment_auditors`, `sign_zether_auditor_list_consent`, the
six holder entries and Task 25's call.

### Task 23: A taxed payment after a restart (ZTX-0005; ABS-0007; ZAP-0060; OPL-0008)

**Files:** Modify `clients/scaas-cli/tests/zether_tax.rs`.

**Waits for:** Tasks 19, 20; Task 21 joined (the pool's cases). Step 5: Task 1 joined (the runner).

Every `scaas` command is a new process, so nothing of a payment lives in one: what a later command knows comes
from the user profile's kept rows and the chain, read by the same commands; the SDK tells a payment from its rows,
never from the kept record, which may be lost. This task adds no command. A gateway's job ends at its settlement
([NODE-JOB-0030](../../decisions/NODE-JOB-0030.md)); the CLI learns of it only through the SDK's state.

**Required properties**, each case two processes on one user profile, the second with the first's `--payment` id
(`PreparedStale` apart, below):

- **Sent, not landed.** The review prints what the SDK gives of what may still land, and goes on. From a note it
  names each live attempt (`live.<n>`). From a balance it prints `warning.live` only where a relayer's refusal
  stands ([OPL-0010](../specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010) (2b)); without one it prints no
  such line (corrected 2026-12-27 to the SDK's rule: this case read as if the warning were always printed). A build
  by the other route, from another account or of another token or chain is `LaneCommitted` by name, nothing
  proven. `op state` and `op resume` on the id the first process printed give the SDK's state.
- **Landed.** The review and the build answer `PaymentLanded` by name, by either route, zero proofs and sends.
- **Its nonce spent, not seen to land.** `PaymentNonceSpent`, with the SDK's meaning (whether it landed is not
  known); neither the text nor the exit code says "not paid" or "nothing sent".
- **The kept record lost,** where the test can lose it through the binary (a user profile imported from an export
  made after the first process sent: the row is `imported`, its record gone): the review reads anew and prints
  `warning.record`, saying that an operation of it may still land, and no `warning.live`, which the SDK gives only
  where a refusal stands; the first process's word is `TaxReadUnconfirmed`. An export made before the review
  carries no row and no record of the payment and is limit (iv) of the lifecycle spec's "Limits, stated" (the
  guarantee is per store; beside [OPL-0010](../specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010)), not this
  case. Where the test cannot lose the
  record, the case stays the SDK's own test and the task's record says so.
- **Refused by the token, nothing of it in flight.** `TaxRefusalStands` at the build until a review reads anew; a
  review with `--reported` is one that does.
- **Changed by another build meanwhile.** `PreparedStale`: review again. Shown with two builds in one session, not
  with two processes: a user profile is one process's at a time, so no other process can change a payment between
  a build and its send (corrected 2026-12-27).
- **The seller's side.** `zether-tax-credits --handled <n>` in a second process, `n` the first one's `handled`: no
  credit twice and none passed over across the two; `complete` as given.
- **The payer's side after a restore.** On a user profile restored from its seed, with no row of the payment,
  `zether-tax-sent --from 0` lists the payments made from the balance, and a second process with `--from` the
  first one's `next` gives no payment twice and passes none over.
- **From the pool.** The retry is the same two commands under the same id. `zether-anon-withdraw-state` in a new
  process lists the kept operation's attempts with `payout_proven`, `change_proven` and `dead` as given, a
  gateway's report beside them ending nothing; `zether-anon-withdraw-next` is `Argument`. For a note found after
  its spend was read (a user profile restored from its seed), the scan prints the payment under `paid` with no
  detail, and `zether-anon-replay` prints the detail the payer's seed recovers: its parts `unverified`, each
  envelope as having none, as not opening again, or opened.

Never "failed", "cancelled" or "not paid" for a payment that may still land (OPL-0008). Zero sends is counted in
every refused case, beside a payment that is sent.

- [ ] **Step 1: tests** as above. Red or green at once as Task 19's Step 1 says.
- [ ] **Steps 2–4:** G-cli's lines with `--test zether_tax`.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=23`): `restart-nonce-spent-as-not-sent` (the code's exit class moved to the
  one that reads "nothing sent"), `restart-live-warning-dropped` (the warning's rows left out of the review's
  print), `restart-replay-detail-as-verified` (the `unverified` mark dropped), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T23: a taxed payment after a restart`.

## Part F — the SDK's two calls of this round and the reader below one (lane S)

Added 2026-12-26 on the controller's rulings of that day (owner: no, the owner may override each; open points 7 and
10). §23.8 keeps L6 without logic, and that stands for the CLI and the bindings: these two tasks are SDK work,
done in this round because its commands wait for them. They follow the
[L4 plan](2026-12-09-zether-anonymity-l4.md)'s global constraints and review focus and this plan's G-sdk, not
Part B's frame. Stated once for both:

- **Files:** under `clients/scaas-sdk/src` only, lane B's adapter files and `surface.rs` excepted, with the unit
  tests beside the code. One line outside it: a call made public is red in the SDK's own binding scan, so its name
  enters `ZETHER_POOL_UNTIL_L6` of `clients/scaas-sdk/tests/binding.rs` in the task's commit (the count old → new
  in the commit body), a file with no other writer until lane S has ended ([§ Lanes](#lanes)). Task 13 drains it.
- **Nothing below the SDK.** A reader, a check or a field that `ua-rs` or `zether-prover` lacks is a row for the
  controller, with the property and its test, before any code that would bridge it. One such row is ruled: Task
  25a (controller call 2026-12-26; review row ZL-2), the one task of this plan below the SDK, with its own files
  and gate.
- **No signature written here.** A task states what its call must hold. The call's shape is its writer's, under
  CLI-SDK-0012 (named records and fields, no packed value, a secret never an input) and Task 13's rows.
- **Steps:** tests first (red), the code, green, G-sdk, the task's mutants through `scripts/mutant_guard.py`
  (Task 1's runner, so Step 5 waits for Task 1 joined), the commit. Everything cryptographic stays **UNAUDITED**.

### Task 24: Group custody through public calls, and a group's deposit (ZAP-0053; ZAP-0077; ARCH-POS-0018)

**Files:** Modify `clients/scaas-sdk/src/confidential/pool_custody.rs`, `pool_deposit.rs` and their tests, with
the registry read of an `msig` where `src` keeps such reads; the list line of this part's frame.

**Waits for:** nothing of this plan (L4 Task 15 built the module). Tasks 4, 6 and 8 wait for it.

**Ruling.** A deposit by a group is part of ZAP-0077, and [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) leaves no
kind out: the `Argument` the built deposit answers for it ends here for the two group kinds the SDK signs for, an
`msig` and a `bls12381-multi` group. **Changed 2026-12-27** (controller calls, the owner may override): a MuSig2 or
FROST group (kinds `0x0110` to `0x0113`) has no signer in the SDK in any operation, so its deposit is not built here.
It is refused by name (`KindUnavailable`) in place of `Argument`, and the missing signer is an item of the SDK as a
whole, a row for the controller and no task of this plan. A ragequit of a group's deposit answers `Argument` at this
task's end: Task 24b builds it.

**Required properties:**

- **The custody calls are public** under ZAP-0077's names, `zether_anon_custody_attest` and
  `zether_anon_custody_check`, with that table's group-custody row as their contract
  ([ZAP-0077](../specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0077)): the `msig`, the role (1 a deposit, 2 a payment
  KEM record, 3 a published request) and the record by its named fields, never its digest alone; for the check, the
  record asked to be approved, a deposit's with the payee the cosigner is shown, and the attestation. The answer
  names the attesting member, or says that the version's member is not verified, with who can spend, recover and
  ragequit. What L4 Task 15 checks is unchanged; who may call it changes.
- **The attestation** shows the member the record's decoded fields before it signs and signs only a record this
  seed built (`Argument` otherwise, nothing signed). It is refused on a view handle (`AnonTierRefused`); the check
  runs on one (ZAP-0077's view-handle row).
- **The check reads the `msig` itself.** Its first structure, its current ones and its members' keys come from the
  registry at one final block, through the list of nodes ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). The
  caller hands it no member set and no key.
- **A group's deposit is built, through a proposal.** The public deposit no longer answers `Argument` for a depositor
  that is an `msig` or a `bls12381-multi` group. The deposit's salt and its delivery are random at each build, so
  another device cannot rebuild it from its inputs: a third public call, `zether_anon_deposit_propose` (ZAP-0077's row
  "a group's deposit, proposed", which names the returned fields), is the builder's. It answers `ConfirmationMissing`
  before any read until the builder was told that its seed alone will hold and recover the note. It returns the built
  deposit's public fields, and only after the builder's outgoing record is sealed; the fields hold no opening and no
  secret. Every signer, the builder included, prepares from those fields with `zether_anon_deposit_public`, and the
  deposit is signed through the SDK's built calls for that group's signature, with no new signing path. The proposal
  is refused on a view handle (`AnonTierRefused`).
- **An `msig`'s builder attests** the proposed deposit under role 1, and each cosigner checks it. **A `bls12381-multi`
  group has no member key on chain and so no attestation:** each participant's review shows ZAP-0053's terms (the
  builder's seed alone holds the note's opening and alone withdraws a deposit for the group itself), the builder's
  name as a statement that is not verified and, where the deposit pays another, that no participant can check from it
  whom it pays, before the participant contributes (ZAP-0075). A builder's name on an `msig`, or none on a
  `bls12381-multi` group, is `Argument`.
- **Each signer derives the leaf and the label itself** from the proposal's public fields, by a derivation of `ua-rs`
  that takes no secret. A proposal that states another leaf or label is `LeafMismatch` before anything is signed.
- **A MuSig2 or FROST group is refused by name** (`KindUnavailable`, the ruling above), nothing built and nothing
  shown as a deposit. A UA whose key `ua-rs` does not hold (a passkey, a secure element) keeps its `Argument`.
- **Negatives,** each `CustodyAttestationRefused` with nothing approved and nothing kept in the sealed store,
  beside the attestation that holds:
  - *false or foreign:* a signature that does not verify under the member's key (a UA member's registered key, a
    native member's address); a signer that is no member; an attestation of another `msig` that has the same
    member; one of another role than the one asked.
  - *a changed member set:* an `updateMsig` that removes the attesting member between the attestation and the
    check: `CustodyAttestationRefused`. Its control: an `updateMsig` that adds a key before that key attests is
    answered for the member set at the check's own block, where the key is a member, and holds. Both follow
    ZAP-0053 for the structures as read at the check's block and the `custody` rows of
    `smartcontracts/vectors/zether-pool/typed.json`.
  - *another deposit:* a role-1 attestation offered with a deposit that differs in one field at a time: the
    denomination, the payee (another request; self), the delivery, and the same terms at the depositor's next
    `sendCounter`.
- *a proposal:* two builds of the same inputs give different fields (the control that a rebuild cannot stand in for
    the proposal); the fields returned before the outgoing record is sealed (a build that fails to seal returns
    nothing); a second signer that prepares from the proposal signs the same record as the builder; a proposal with
    its stated leaf changed, and one with its label changed, each `LeafMismatch` with nothing signed; the proposal on
    a view handle; a builder that was not told, `ConfirmationMissing` with nothing read; a `bls12381-multi` group's
    deposit, whose review holds the terms and the builder's name as not verified, signed by its participants and
    landing once; a MuSig2 or FROST group of each of the four kinds, `KindUnavailable`.

- [ ] **Step 1: tests** as above, through the public calls, with the kept cases of L4 Task 15 (role 3 against the
  kept role-2 attestation; a kept digest that is not the registered record's). Red: the calls are not reachable,
  and both kinds of depositor are `Argument`. The list line: 49 pairs to 52, three calls made public.
- [ ] **Steps 2–4:** the code; green; G-sdk.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=24`): `custody-members-from-an-earlier-read` (the check holds the attestation
  to a member set read before the `updateMsig`), `custody-foreign-msig-accepted` (the attestation's `msig` not
  compared with the one asked), `custody-role-not-compared`, `proposal-leaf-taken-as-stated` (a signer signs the
  leaf the proposal states), `proposal-before-the-record-is-sealed`, `proposal-on-a-view-handle`,
  `group-key-deposit-as-argument` (the refusal's own name lost), `proposal-builder-not-told`,
  `bls-multi-deposit-terms-not-shown` (the terms' line left out of a `bls12381-multi` group's review), each killed by
  its test; L4 Task 15's six
  (`cust-digest-unbound`,
  `cust-role1-payee-unchecked`, `cust-role3-member-unchecked`, `cust-unverified-approves`,
  `cust-attests-foreign-record`, `cust-ignores-registered-hash`) run again through the public calls, each still
  killed.
- [ ] **Step 6: Commit** `zether-pool L6 T24: group custody public, a group's deposit`.

**Closes:** open point 7; ZAP-0077's group-custody row at the SDK's surface. **Does not close:** a signer for
the MuSig2 and FROST kinds, in any operation (a row for the controller); a group's ragequit (Task 24b). Its
commands: Tasks 4 and 8; a
group's deposit through the binary: Task 6; its list rows: Task 13.

### Task 24b: A group's ragequit (ZAP-0022; ZAP-0053; ZAP-0077; ARCH-POS-0013; ARCH-POS-0018)

**Files:** Modify `clients/scaas-sdk/src/confidential/pool_ragequit.rs` and its tests; where the group's key is
resolved, Task 24's code, reused.

**Waits for:** Task 24 (one lane; a group's deposit, which its tests exit). Task 8's group line waits for it.

**Ruling** (controller call 2026-12-27, the owner may override). A group that can deposit can leave. The contract
takes it already: `mtxPoolRagequit` asks the registry for the recorded depositor's signature over
`ZetherPoolRagequit`, whatever the depositor's kind, and the proof may be another party's. At this task's base the SDK
refuses it: the one-wallet call and the depositor's half both answer `Argument` for a key that is not a single one. No
call is added. The cooperative exit has the shape: whoever holds the opening proves, the depositor signs; here the
depositor is a group, and each of its signers runs the depositor's half on its own device. ZAP-0077's row "a group's
ragequit" is this task's contract.

**Required properties:**

- **Who proves.** The wallet that holds the note's opening, with `zether_anon_ragequit_prove` as built: the builder's
  for a deposit to the group itself, the payee's for one that pays another. The task changes nothing in that call; its
  test shows that the builder's wallet, scanning at the group's UA, proves a note it built.
- **Who signs.** `zether_anon_ragequit_sign` takes an `msig`'s and a `bls12381-multi` group's key. Every signer
  prepares on its own device from the same handoff and the value it confirmed; the prepared operation is the same on
  each (one id), unsigned, and is signed through the SDK's built calls for that group's signature, with no new signing
  path and no attestation.
- **Every signer checks first.** `HandoffMismatch` before anything is signed, as for a single depositor: a label the
  group did not deposit, a leaf the tree does not have, a spent nullifier, another amount than the confirmed one, a
  passed `validUntilBlock`, a proof that does not verify on this device. No signer signs on another's word.
- **What a signer is shown.** The whole note, its value, goes back as public units to the account the deposit came
  from, the group's own; the label; what the exit reveals; that the proof is another wallet's, checked here;
  `validUntilBlock` and the blocks left at the head read.
- **The block bound** is the prover's, under the proof and under what is signed, so one for all signers. Once it has
  passed, a signer that has not prepared is `HandoffMismatch` and a late submit is the contract's `Expired`; nothing
  is spent, the note stays live, and a new proof is a new handoff: no signature over the old one counts for it.
- **Nothing is opened on a signer's device** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). Its checks read the
  chain's pages and the proof. A signer whose seed holds no note of the pool gets the same answers, and what its
  device asks of a node is the same for a handoff that holds and for one it refuses.
- **A MuSig2 or FROST group is `KindUnavailable`** in the depositor's half too. `zether_anon_ragequit` keeps
  `Argument` for a group's key, and a single depositor's exits are unchanged (L4 Task 24's tests stay green).

- [ ] **Step 1: tests,** each over Task 24's deposits, the wallets sharing nothing: an `msig`'s deposit to itself,
  proved by the builder, prepared by each member from the handoff, signed and landing once, the value back in the
  group's public balance and the note no longer live; the same for a `bls12381-multi` group through its parts; an
  `msig`'s deposit that pays another, proved by the payee; each field of the handoff changed in turn (label, amount,
  nullifier, bound, one byte of the proof), `HandoffMismatch` on a member's device with nothing signed; two proofs of
  one note give two operation ids, and a member's signature over one is not taken for the other; the bound passing
  between the first signature and the last: the last member `HandoffMismatch`, a submit after it `Expired`, the note
  live, and a new proof lands; the holder withdrawing the note between the handoff and the last signature:
  `HandoffMismatch`; a member whose seed holds no note: the same answers, and its requests equal for a handoff that
  holds and one refused; the four MuSig2 and FROST kinds, `KindUnavailable`; `zether_anon_ragequit` with a group's
  key, `Argument`. Red: the depositor's half is `Argument` for a group.
- [ ] **Steps 2–4:** the code; green; G-sdk.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=24b`): `group-ragequit-still-argument`, `group-ragequit-proof-not-checked` (a
  member's device prepares without verifying the proof), `group-ragequit-bound-not-shown`,
  `group-ragequit-musig-as-argument` (the refusal's own name lost), `group-ragequit-record-not-the-groups` (the
  label's recorded depositor not compared with the group), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T24b: a group's ragequit`.

**Closes:** a group's exit at the SDK's surface, for the two group kinds the SDK signs for. Its command's line: Task
8. No list row moves: no call is added.

### Task 25a: The read-only reader of an entry's auditor copies, below the SDK (ABS-0016; ZTX-0032; ARCH-POS-0013)

Added 2026-12-26 (controller call; review rows ZL-1, ZL-2; owner: no, the owner may override). Read at
`0cafbfc68`: the prover's auditor command (`openDisclosure`, kind `auditor`) takes no tax words, and after the
amount it makes a third-party opening with the auditor's key and returns it; the only parsers of a tax record are
the sender's and the receivers' commands, which refuse another UA. So the SDK cannot hold a tax record to an entry
for an auditor, and a read through the built command would use the key for a second duty.

**Files (lane S, no other writer):** `clients/zether-prover` (the command, its allow-list, its tests);
`clients/ua-rs` (the call over it, its tests); `clients/ua-c` where it exposes the prover's commands;
`smartcontracts/vectors/zether/state.json` through its generator, with every reader of that file green on the new
rows in the same commit; `scripts/vector_refusals.py` and its self-test, for the file's line. Nothing under
`clients/scaas-sdk`.

**Waits for:** Task 24b (one lane). Task 25 waits for it.

**Required properties:**

- A read-only auditor command over one entry: its stored record, its two auditor words, the key they name, and the
  words of a tax record at the same `entryRef`, empty for an ordinary transfer. It takes them as named fields.
- Refused before the key is used: an entry recorded to another auditor or to another epoch than the key's (as the
  built command, ABS-0008); a tax record of another `fromUA` or `sendCounter`, or one that names another entry.
- It returns each leg's amount, or that the leg is above the caller's bound, with the tax record's class, parties
  and `payId` where there is one. It computes no opening and no proof, signs nothing and writes nothing.
- The built `openDisclosure` stays as it is: the third-party opening is its duty (CTR-ZTH-0043). No proof, transcript
  or statement moves, so no `proofSystemId` does.
- Tests in the prover and in `ua-rs`: every form Task 25 lists opens to the amounts paid; each refusal above with
  the key-use counter at 0; a leg above the bound is reported and is no amount; no field of the answer holds an
  opening. Known-answer rows for the command in `state.json`, a positive and each refusal.
- Mutants (`ZPL6_TASK=25a`): `auditor-read-makes-the-opening`, `auditor-read-tax-record-of-another-entry`,
  `auditor-read-after-the-key` (a refusal moved behind the key's first use), `auditor-read-above-bound-as-zero`.
- Gate: the commands the header of `.github/workflows/ci.yml` lists for `zether-prover`, `ua-rs` and `ua-c`,
  through `scripts/capped`, and the vectors' check. The other readers of `zether/state.json` change no code and
  run their vector tests on the new rows: `ua-py`, `ua-go`, `ua-cs`, `ua-cxx`, `ua-dart-frb`, the forge side's
  generator and check, and any other reader found at the task's base; the task's record names each with its
  result.
  `scripts/vector_refusals.py` has no line for that file today: the task adds one for the command's refused rows,
  each beside its accepted twin, with the readers above, and `--check` and the script's self-test are green.
  Everything here is **UNAUDITED**.
- Commit `zether-pool L6 T25a: a read-only reader of an entry's auditor copies`.

### Task 25: An auditor's read of a balance entry, ordinary or taxed (ABS-0016; ZTX-0032; ARCH-POS-0013)

**Files:** new code under `clients/scaas-sdk/src/confidential/`, beside the seller's reads, with its unit tests; the
list line of this part's frame.

**Waits for:** Task 25a (its reader). Task 22 waits for it.

**Rule.** [ABS-0016](../specs/2026-12-24-auditor-by-sender.md#ABS-0016), with the tax parts of
[ZTX-0032](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0032); both written on 2026-12-26 for this task: no
rule of ZTX, ABS or the SDK's gave the call its properties. **One call** for every balance entry an auditor is
named for (controller call 2026-12-26): an ordinary transfer, single or multi-recipient, and a taxed payment
(kinds 2, 3, 10 and 11), the tax parts present where the entry has them. The pool's auditor keeps its own scan
(`zether_anon_audit_scan`, ZAP-0074).

**Required properties:** ABS-0016's five, not repeated here: what the caller names; the block; the key and its
version; what is returned; no oracle; and ZTX-0032's three for a taxed payment. With them:

- The call is under feature `zether`, as the other reads of a Zether balance are.
- The caller names no kind and no format. The call asks for a tax record's words at every entry and returns the
  tax parts when the record is there and is that entry's.
- It decrypts through Task 25a's read-only reader, which refuses another auditor's or epoch's entry and a foreign
  tax record before the key is used ([ABS-0008](../specs/2026-12-24-auditor-by-sender.md#ABS-0008)), on the raw
  words the SDK read. It does not use the built `openDisclosure`, which also returns a third-party opening.
- The token is catalogued by the factory at the block, else `TokenUncatalogued` with nothing decrypted (ABS-0016,
  "The block").
- Tests, on the SDK tests' fake chain with L4's taxed token and a token of kind 2 or 3 beside it; each test runs
  on an ordinary transfer and on a taxed payment but where it names one:
  - `zether_audit_read_opens_the_named_entry`: an ordinary transfer in the single format; one in the
    multi-recipient format with a decoy, whose leg is returned as 0 beside the paid legs; a taxed payment with and
    without a hidden fee leg, with its class, parties and `payId`. Each under the shared auditor and under a
    listed one on a token with a list; every leg's amount is the one paid, and the answer names the block by
    number and hash, what the entry is, and the auditor with the epoch or the list entry it was read under. Each
    leg's recipient is the UA its stored key gives (`uaOf`). One entry more, a hidden deposit into the token's
    pool: its leg has no recipient and is named as the pool's, with its amount. No answer has a field for the
    public fee, which no stored word holds, though the fake chain's event carries one (ABS-0016, "What it
    returns").
  - `zether_audit_read_refuses_before_the_key`: an entry recorded to another listed auditor; one recorded to the
    shared line's earlier epoch, read with the key that replaced it, and read with the earlier key as the control;
    one that left the auditor out, and one on a token of mode NONE; on a token with a list, a node that answers
    zero for the entry's auditor word; a taxed payment whose tax record the node answers from another payment; a
    contract the factory does not catalogue whose words name this auditor (`TokenUncatalogued`).
    Each is refused with nothing decrypted, the key-use counter at 0.
  - `zether_audit_read_returns_no_opening`: no field of the answer and no log line holds an opening, for an
    ordinary transfer and for a taxed payment.
  - `zether_audit_read_unopened_leg_is_reported`: a taxed payment's net above the caller's bound is reported as not
    opened, the tax leg and the fee leg beside it are returned, and no field of the answer holds an amount for the leg;
    the same for one leg of a multi-recipient transfer.
  - `zether_audit_read_same_requests`: the request traces of an entry that opens, of one with a leg that does not
    and of one refused are equal, and none has a request after the reader ran; an ordinary transfer's trace holds
    the request for a tax record's words, as a taxed payment's does.
  - `zether_audit_read_final_block_only`: an entry that landed and is not final is not read; a discovered node is
    refused but under the majority option with three nodes.

- [ ] **Step 1: tests** as above. Red: no such call.
- [ ] **Steps 2–4:** the code; green; G-sdk with the task's traces.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=25`): `audit-read-present-auditor` (the key resolved from the token's present
  auditor, not from the entry's record), killed by the replaced-key case; `audit-read-unopened-as-zero` and
  `audit-read-unopened-from-the-other-legs` (the leg filled from the class's rate), killed by the unopened-leg
  test; `audit-read-zero-leg-left-out` (a leg that opened to 0 dropped from the answer), killed by the decoy case;
  `audit-read-tax-record-not-held-to-the-entry`, killed by the foreign-record case; `audit-read-second-try` (a
  wider bound or another epoch's key tried after a failure), `audit-read-follow-up-read` and
  `audit-read-tax-words-by-kind` (the tax record asked only where the caller or an earlier answer said taxed),
  killed by the traces; `audit-read-at-the-head`, killed by the final-block test; `audit-read-token-not-catalogued`
  (the catalogue read dropped), killed by the uncatalogued case; `audit-read-fee-from-an-event` and
  `audit-read-sink-leg-as-a-ua` (the sink's key hashed to an id), killed by the named-entry test;
  `audit-read-returns-the-opening` (the call goes through `openDisclosure`), killed by the no-opening test.
- [ ] **Step 6: Commit** `zether-pool L6 T25: an auditor's read of a balance entry`.

**Closes:** open point 10; ABS-0016 and ZTX-0032 at the SDK, with Task 25a. Its command: Task 22; its list row:
Task 13.

## Part G — the own account's send (lane C)

Added 2026-12-27 (controller call of that day; owner: no, the owner may override). SDK work with its commands, in lane
C because the gap was found there and lane S has ended; Part F's frame holds for the SDK's files (nothing below the
SDK, no signature written here, the steps, **UNAUDITED**). Status: SPECIFIED, nothing built.

### Task 26: The own account sends every pool entry (ZAP-0059 "The own account"; ZAP-0077; ZPX's SDK rule)

**Files:** Modify `clients/scaas-sdk/src/op/pool_door.rs`, `src/op/submit.rs`, `src/op/quote.rs`,
`src/confidential/pool_withdraw.rs`, `pool_deposit.rs`, `pool_ragequit.rs`, `pool_tax.rs`, `src/admin/zether_anon.rs`
and their tests; `clients/scaas-cli/src/calls.rs`, `src/main.rs`, `tests/cli.rs`. A public record or call that moves
is lane B's row (Task 13): reported to the controller, not written here.

**Waits for:** Tasks 6, 7, 8, 10 and 21 (the commands it changes); lane S ended.

**Ruling.** The owner's rule of 2026-12-02 allows a withdraw from the user's own account on the user's explicit
choice; a relayer may refuse or delay and never holds funds. At this task's base a wallet none of whose gateways
serves the pool can neither deposit, withdraw nor ragequit (the spec's
["What holds as built"](../specs/2026-11-30-zether-anonymity-sdk.md#own-account)), and no contract rule asks for
that: no pool entry reads its sender. The Zether pool gets the PQZ pool's paths. The spec's paragraph "The own account" is this task's
contract; its eight tests and six mutants are this task's, at the SDK.

**Required properties:**

- **The SDK,** as the spec states them: the choice explicit and never a default or a fallback; the review and the
  confirmation that names the sending account, before anything is signed or proved; `relayer = 0` and `fee = 0` for a
  withdraw and a taxed payment, no hidden fee leg, a zero beneficiary for a hidden deposit; no gateway asked; the next
  attempt and `resend`; the gas rule; the quote and the submit agreeing for every entry and path.
- **The CLI's option.** One way per command and no new global option: where the SDK's request carries the choice
  (both withdraws, `zether-anon-withdraw-next`, the hidden deposit, the taxed payment's two commands), the flag
  derived from that field, planned `--own-account <address>`; for the public deposit, the ragequit and the depositor's
  half of the cooperative exit, and the ASP root, the built `--path` naming that account and no second flag. The path
  alone carries the choice of the public deposit; the other three read the gateways' listing in their prepare, before
  any path is known, so their request carries it too and the command fills it from `--path` (corrected 2026-12-27 to the
  code). A relayer option beside it is the SDK's `Argument`.
- **The CLI adds no logic.** It prints the SDK's review line that names the account and the link, asks apart from the
  review's confirm where the SDK asks, and passes the printed address and no other (Task 7's linked calls, for every
  entry now). `--yes` answers that prompt as Task 7 has it, until question 1 is answered. On `SubmitPathNone` it
  prints the SDK's detail with the two ways by name and sends nothing: it never chooses the own account, and never
  retries on it.
- **Nothing else moves.** A gateway stays the default of every command; a wallet with gateways and no option behaves
  as before this task (Tasks 6, 7, 8, 10 and 21's tests stay green).

- [ ] **Step 1: tests,** red first. The spec's (1) to (8) in the SDK's tests. In `tests/cli.rs`, on the fake chain
  with no gateway: each command with its option lands after `y` at the link's prompt and sends nothing after `n`; the
  address passed is the printed one; without the option, `SubmitPathNone` by name, the two ways printed, zero sends,
  the exit code a refusal's; the option beside a relayer, `Argument`; the public deposit whose depositor is the
  sending account, one prompt, and by a derived UA, two; under `--json` the same codes. Red: every command without a
  gateway is `SubmitPathNone`, and an own-account ragequit is quoted and refused.
- [ ] **Steps 2–4:** the code; green; G-sdk and the CLI's gate.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=26`): the spec's six (`own-account-by-default`, `own-account-after-none`,
  `own-account-link-not-asked`, `own-account-reads-an-announce`, `own-account-pays-a-relayer`,
  `own-account-quote-only`) and the CLI's `cli-own-account-not-the-printed-one`, `cli-own-account-on-none` (the CLI
  adds the option itself after `SubmitPathNone`), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T26: the own account sends every pool entry`.

**Closes:** the lock-in of a note where no gateway serves the pool. Task 17's run gains one case: on anvil with no
gateway in the chain profile, a note received from another wallet is withdrawn by the own account and the recipient
holds the units. Task 16 moves the component docs' lines with the built code.

## Part D — docs, the round

### Task 16: Component docs, status tags, and the JS build

**Files:** Modify `docs/clients/scaas-cli.md` (the pool's commands under CLI-SDK-0017's table of excluded calls and
its command groups), `docs/clients/scaas-sdk.md` (CLI-SDK-0012: the pool's rows and the Rust-only reasons; what an
application over the JS binding calls after a `prepare` error), the L6 spec's status line and §23.8's table, the
overview's layer table, `docs/superpowers/specs/README.md`; `clients/scaas-sdk/bindings/js/Cargo.toml` and its
lock only by open point 3's answer

- [ ] **Step 1:** BUILT only where code and tests exist, with the commit; the questions of §23.12 still open stay
  listed as open, question 7 marked answered (owner 2026-12-09) and question 4 answered for the ASP lists
  (controller call 2026-12-13); `docs/clients/scaas-cli.md` states the view key's exception to "one line, at most
  4,096 bytes" (raw bytes bounded by the wire form) and that a key on descriptor 0 is confirmed by `--yes` or on the
  terminal (round-3 reread Z3-2); the browser stays PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).
  Part E's commands and rows are written in beside the pool's, BUILT where their tests exist.
- [ ] **Step 2:** If open point 3 calls for the JS build to link the feature, require Task 13's custody test to pass
  first. Run G-list's wasm lines and the JS language's G-bind with the feature linked. Make no proving time claim.
- [ ] **Step 3:** G-docs, `python3 scripts/test_docs_check.py`; commit `zether-pool L6 T16: docs`.

### Task 17: The local end-to-end through the binary (what CI does not run)

**Files:** Modify `clients/scaas-cli/tests/e2e.rs` (ignored tests, as today's)

**Waits for:** every task above; L4 Task 34 (its anvil token and deploy).

**Required properties:** on anvil with the pool token L4's e2e deploys, through `scaas` alone: a public deposit
stopped on `n` (nothing sent) then sent on `y`, the payee's scan and notes, a withdraw followed by `op state` to
its chain fact, a view-key export to a file and its import in a second profile whose notes print as the tier's
display. The gateway path only where a built node serves the pool's door; without it the test self-relays and says
so in its summary line. A step whose command Task 3 excluded runs through the SDK in the same test, and the summary
line names it (review P-9's twin).
**Added (2026-12-26).** Where L4's e2e token has a tax class: a taxed payment from a balance and one from the pool,
each reviewed, built on the review's word and sent, then read by the seller's `zether-tax-credits` and matched; the
auditor's scan of the pool. Where it has none, the summary line says these did not run.
**Added (2026-12-27; controller call, the owner may override).** A group's public deposit leaves by the cooperative
exit: a deposit of a group to itself (Task 24; an `msig` at least, the summary line names the kind), proved by the
wallet that built it and signed by each member from a profile of its own through Task 24b's two calls, lands once.
After it the group's account holds the units again: the deposit's units read back in the group's public balance
from the chain, and the note is no longer live.

- [ ] **Step 1:** write the ignored tests; run them alone, as the CLI's `cli-e2e` gate runs (no other heavy job
  beside it; ask the owner before the run if other sessions are busy). No timing is read from the run.
- [ ] **Step 2:** record `step | commit | rc | counts`; commit `zether-pool L6 T17: local e2e through the CLI`.

### Task 18: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; G-deps; G-bind for every language; G-refusals;
  the whole mutant list once more (`ZPL6_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/`, JSON and the generated surfaces included, read the hits, then push by
  explicit SHA): `gh workflow run ci.yml --ref zether-pool-l6 -f full=ci-full` (`scaas-cli`, `scaas-sdk` in every
  cell, `scaas-sdk-wasm`, every cell of `scaas-sdk-bindings`, the `ua-*` jobs, the app cores, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: Task 17.
- [ ] **Step 4:** record `runs/2026-12-09-zether-pool-l6-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the CLI, one for the bindings, a cross-layer area (L4 ↔ L6: each call's inputs and refusals against its command
  and its list row; L3 ↔ the wrappers), a cryptography area (the view key's custody; nothing else new) and an
  adversarial area: a script under `--yes`, a hostile terminal, another user of the machine reading the file),
  looped until no P0, P1 or P2 is open; each P0–P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Until an AI audit round covers it: **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`. L7 starts once this layer is merged (ZAP-0071).

---

## Execution notes

- **Order and owners.** [§ Lanes](#lanes): four lanes, at most three agents at a time, one writer per file. Part D
  last: 16, 17, 18.
- **Gate once on the final tree:** the full matrix runs at Task 18 only.
- **With the PQZ pool's round.** What the two rounds build once, and what differs between the pools, is listed once:
  in the [PQZ pool's L6 plan](2026-12-09-pqz-anonymity-l6.md), its section "One surface for both pools" (on branch
  `pqz-l6-plan` until that is merged). This round is the first, so it builds the shared frames and paths; the two
  rounds never write one file at the same time. One fact of that list changes this plan's names: the PQZ pool's L4,
  drafted and not in `dev` on 2026-12-26, makes the receive plan's object and six records one for both pools and drops
  their prefix (`ZetherAnonReceive` becomes `AnonReceive`; so do `ZetherAnonReceiveRequest`, `ZetherAnonReceived`,
  `ZetherAnonDedication`, `ZetherAnonPayee`, `ZetherAnonPayeeTerms` and `ZetherAnonExclusion`). A task that starts
  after that merge reads the new names; a round that runs at the merge renames its commands on the object, its rows
  and the generated surfaces in one commit, old → new in its body (controller call 2026-12-26). That commit crosses
  lanes C and B, so no lane's agent writes it: the controller stops both lanes at a task boundary, joins them, and
  one agent makes the commit on the round's branch; the lanes start again from it. The file form of an
  input that holds a `salt` (Task 19 Step 0) is built once for both families: the PQZ round's Task 26 adds its tax
  commands to it; an opening is held the same way from the day a command's record carries one, which none does at
  the PQZ draft (controller call 2026-12-26: a `salt` or a secret is never a flag's value in any tax command).
- **A call the CLI needs and the SDK lacks** (a second confirmation it cannot reach, a state it cannot read, an
  input that is not a named field) is an L4 finding: it goes back with its property and test; the CLI grows no
  logic to bridge it (§23.8). Part F's two calls came that way: found, ruled by the controller, written by lane S.
- **Counts in existing tests** (`every_command_declares_its_confirm_class`'s floors, `no_secret_flag_exists`'s
  descriptor floor, the generated surfaces' drift checks) move with the commit that moves them, old → new in the
  commit body.
- **The generators are heavy and pinned.** One language per run through `scripts/capped`; a generator's version
  is not moved by this plan.
- **No PQZ gate, no forge suite, no `proofSystemId` moves. No vector moves** but Task 25a's rows for its new
  command.

### Lanes

Four lanes, and at most three agents write at a time, one per lane: lane S runs first, beside lanes C and T, and
lane B starts when lane S has ended. Each lane has its own worktree and branch off `zether-pool-l6`
(`scripts/vendor.sh link`, then `check`; its own `capped` slot), so a mutant run, which edits a source file, touches
one agent's tree. The controller merges a lane into `zether-pool-l6` where a row says "joined". A lane's files have
one writer: an agent that needs a line in another lane's file reports it to the controller and does not write it.
No two tasks of one lane run at once.

| Lane | Owns | Tasks, in this order |
|---|---|---|
| **C**, the CLI | `clients/scaas-cli/Cargo.toml` and its lock, `src/calls.rs`, `src/main.rs`, `src/config.rs`, `src/flex.rs`, `tests/cli.rs`, `tests/e2e.rs`; `clients/scaas-sdk/src/surface.rs`, `tests/completeness.rs` (Task 22); the runner `runs/2026-12-09-zether-pool-l6-mutants.py`, the baseline, the refusal record | 1, 2, 3; Step 0 of 19, then of 20; 4, 5, 8, 6, 7, 9, 10, 21, 22; 26; 11, 12, 15; 17 |
| **B**, the bindings | `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`, `src/wasm/js.rs`, `tests/binding.rs`, `tests/feature_tree.rs`, `ffi/`, `bindings/` | 13, once lane S has ended; 16 Step 2 |
| **T**, the taxed tests and the records | `clients/scaas-cli/tests/zether_tax.rs`, `runs/2026-12-09-zether-pool-l6-wrappers.txt` | 19, 20 (each from its Step 1); 14 once L3's wrappers are merged; 23 |
| **S**, the SDK's two calls and the reader below one | `clients/scaas-sdk/src` but lane B's files there and `surface.rs`; until it ends, the lines of its own calls in `clients/scaas-sdk/tests/binding.rs`'s `ZETHER_POOL_UNTIL_L6`; for Task 25a `clients/zether-prover`, `clients/ua-rs`, `clients/ua-c`, `smartcontracts/vectors/zether/state.json` with its generator and the file's line in `scripts/vector_refusals.py`, which no other lane writes | 24, 24b, 25a, 25 |

Every task owns its own `runs/mutants/zether-pool-l6/<n>.py` and its record. Task 1 runs before lane B starts: it
is the one task that writes in two lanes (the library's manifest and `tests/feature_tree.rs` with the CLI's). Task
16's Steps 1 and 3 and Task 18 run after the four lanes are joined, by one agent. After each join the controller
runs both source scans on `zether-pool-l6` (the both-ways tests of `tests/cli.rs` and of `tests/binding.rs`, and
`tests/completeness.rs`): a red there goes back to the lane that owns the file.

**Lane S joins through lane C.** A call made public is red in the CLI's scan until it has its command or its name
in lane C's `ZETHER_POOL_UNTIL_L6`. So the controller merges a finished task of lane S into lane C's branch at a
task boundary, never into `zether-pool-l6` itself; lane C's first commit on it adds the calls' names to its list
(the count old → new), and each name leaves with its command (Tasks 4, 8, 22). `zether-pool-l6` receives lane S's
code with lane C's next join, and lane B starts from the join that carries Task 25.

| Task | Lane | Waits for, in this plan | May run beside |
|---|---|---|---|
| 1 | C | open point 1 | 19; 24 |
| 2 | C | 1 | 19, 20; 24, 25 |
| 3 | C | 2 | 19, 20; 24, 25 |
| 19 Step 0, 20 Step 0 | C | 3; 20's after 19's | 19, 20; 24, 25 |
| 5, 9, 10 | C | 3; one at a time, in the lane's order | 19, 20, 14; 24, 25 or 13 |
| 4, 8 | C | 3; 24 joined into lane C; 8's group line: 24b joined | 19, 20, 14; 25a, 25 or 13 |
| 6 | C | 4 and 8 (its `msig` test uses their commands); 24 joined into lane C | 19, 20, 14; 25a, 25 or 13 |
| 7 | C | 6 | 19, 20, 14; 25a, 25 or 13 |
| 21 | C | 7; 19 Step 0 | 19, 20, 14; 25 or 13 |
| 22 | C | 3; 25 joined into lane C; after 21 in the lane (it ends the missing-row exceptions) | 13; 19, 20, 14 |
| 26 | C | 6, 7, 8, 10, 21 (the commands it changes); lane S ended (it writes in `clients/scaas-sdk/src`) | 13; 23, 14 |
| 11 | C | 6, 7, 8, 21 | 13; 23, 14 |
| 12 | C | 6, 7, 21 | 13; 23, 14 |
| 13 | B | 1 joined; lane S ended, its code in `zether-pool-l6`; open point 3 for the JS build alone | lanes C and T |
| 14 | T | L3 Tasks 25 and 25b merged | the two other running lanes |
| 15 | C | 4–10, 21, 22, 26; lane T's 19, 20, 23 joined | 13 |
| 16 | — | every lane joined; Step 2 (lane B's files): open point 3 and Task 13's custody test | — |
| 17 | C | every task above; L4 Task 34 | nothing heavy on the machine |
| 18 | — | every task | — |
| 19 | T | Step 1 on: nothing of this plan (its commands are built); green on the file form after its Step 0 is joined; its Step 5 after Task 1 is joined (the runner) | the two other running lanes |
| 20 | T | 19 (one file); green on the invoice's confirm, its file and the file forms after its Step 0 is joined; its Step 5 after Task 1 is joined | the two other running lanes |
| 23 | T | 19, 20; 21 joined; its Step 5 after Task 1 is joined | the two other running lanes |
| 24 | S | nothing of this plan; its Step 5 after Task 1 is joined (the runner) | lanes C and T |
| 24b | S | 24 (one lane) | lanes C and T |
| 25a | S | 24b (one lane) | lanes C and T |
| 25 | S | 25a | lanes C and T |

Every task waits for L4 in `dev` (ZAP-0071), which it is since PR #182 (`67e74fe59`): a task's base is `dev`, no
longer L4's branch. Lane S starts
with the round: lane C's longest chain runs through it (24, then 4, 8, 6, 7, 21, 22; and 25a, 25 before 22). While
a task of lane C waits for lane S, the lane takes its next one that does not (5, 9, 10).

## What belongs to L7

Named so that no task above grows into it: every screen and its wording (ZAP-0083), the choice of which note
states are summed into a figure, notifications, when a client scans, the view key's target on a device without a
file picker, the download's display for the reference string (the L7 spec's §23.16).

## Open points for the owner

§23.12's eight questions are the spec's own; this plan decides none. Listed here with what each holds
back, then the points the plan found.

**The spec's questions (§23.12):**

- **Q1 `--yes`** for the view-key export, the self-relay's link confirmation and a rebuild at a new fee. Until
  answered: today's (`--yes` answers them); Tasks 7 and 9 pin that in one test each.
- **Q2 the call names** (`zether_anon_*` or `prepare_*`): the L4 plan's open point 13. Task 2's list holds under
  either.
- **Q3 a token fee under `--yes`:** name the fee in the script, or accepted. Until answered: accepted, as built.
- **Q4 values longer than one argument:** a file form for a public value. **Answered for the ASP lists**
  (controller call 2026-12-13, the owner may override; review Z-6): one file per posted root's whole leaf list,
  Task 4. **Answered for the dedications** (controller call 2026-12-27): no file form, their calls are commands
  (Tasks 3, 5, 9).
- **Q5 the view key's file:** ZAP-0082 now refuses an existing path and a symlink (review Z-1), built by Task 9;
  the question left is whether an explicit option may allow overwriting.
- **Q6 the reference string without a network:** from a file for an air-gapped machine. Until answered: nothing
  built (the L4 plan's open point 8 names the source).
- **Q7 the wrappers without Zether key code:** **answered** (owner 2026-12-09; ZAP-0076's Change): all eight,
  `ua-dart` with its builders, digests and display check in Dart and no secret there, the rest through
  `ua-dart-frb` (owner 2026-12-14). Task 14 records it (review Z-9).
- **Q8 the browser:** measure, or leave the pool out of the web build. Open point 3 below.

**Points this plan found:**

1. **§23.11 "The feature": a CLI build without `zether-anon`.** §23.8 says the three builds link the feature; the
   test's CLI half needs a build that does not. The CLI links `zether` and `pqz` unconditionally today and has one
   feature of its own (`dev-chain-profiles`). Reading A: the CLI always links `zether-anon`; "a build without" is
   tested at the SDK (`feature_tree.rs`) and the CLI's half asserts only that its command list follows the SDK's
   bit. Reading B: the CLI gains a pass-through feature, on by default, and CI gains a cell without it. Task 1
   waits.
2. **§23.9's limits against a usable CLI.** Closed for the scan: it takes the ASP lists from files (§23.9 "The ASP
   lists", controller call 2026-12-13; review Z-6). Closed for the dedications too (controller call 2026-12-27): a
   list is one
   flag repeated, so their two calls are commands.
3. **§23.8 "the three builds" against Q8.** The JS binding is one of the three; Q8 asks whether the pool is left
   out of the web build until bridge mode. Reading A (planned, Task 16 Step 2 waits): the JS build links the
   feature only on the owner's answer to Q8; the list rows of Task 13 carry the feature's guard either way.
   Reading B: it links it now, with no claim about ZAP-0060's window.
4. **Source scans (resolved).** See the [L4 handoff](#prerequisites-what-l6-waits-for) and Tasks 2 and 13.
5. **§23.11 row 3, the cooperative exit's owner proof.** Row 3 counts what is sent, signed or released, and local
   proving for a preview is OPL-0007's (review Z-11); only the owner proof of `zether_anon_ragequit_prove` must not
   run before its own `y`. The CLI can count sends on the fake chain; a proof that ran is visible only through the
   SDK (its heavy-job count, a test's value the bindings keep Rust-only). Reading A (planned): the test reads that
   count in process, on the same command path the binary runs, for that call. Reading B: none other; listed so the
   count's source is stated.
6. **S4 §6's CLI row for the classes that exist today** (controller call 3). The row is PROPOSED and no CLI trace
   test exists for the tokens' debits. Reading A (planned): the first L6 round builds the recorder and those rows
   with its own. Reading B: the tokens' rows are a round of their own, and Task 12 builds the recorder for the
   pool's classes only.

**Points found against the SDK as built (2026-12-26), each ruled by the controller the same day (owner: no; the
owner may override each):**

7. **The custody calls are not public.** L4 Task 15 built the attestation and its check below the SDK's public
   surface (`clients/scaas-sdk/src/confidential/pool_custody.rs`, called by its own tests alone), and a group UA's
   and an `msig`'s deposit answer `Argument`. **Ruled:** the calls become public and a group's deposit is built: it
   is part of ZAP-0077, and ARCH-POS-0018 leaves no kind out. Task 24, in lane S, before Tasks 4, 6 and 8.
8. **The seller's signed invoice asks nothing.** `Confidential::zether_tax_invoice` signs with the account's Zether
   key where its request says `sign`; its built command has no confirm (the call's name puts it on the reading side
   of `confirm_class`). **Ruled:** the signing asks like every other signature; the CLI's rule holds over the built
   code. Task 20, code (its Step 0, in lane C's files) and test.
9. **The reference and the hidden amounts as flag values.** The built taxed commands take the amounts, `pay_no` and
   an invoice's `salt` as flag values; other users of the machine can read a flag's value from the process list
   while the command runs. **Ruled:** a `salt` is never a flag's value: it comes from the invoice's file or from
   standard input, and the built inline form goes with no compatibility kept. The amounts and `pay_no` stay flags,
   as every amount the CLI takes, and the CLI's text on a command's flags says that the process list shows them.
   Part E's frame; Task 19's Step 0, Tasks 20 and 21.
10. **The auditor's read of an entry made from a balance.** The pool's auditor has `zether_anon_audit_scan`; no
    public call reads an auditor's copies of a balance entry, an ordinary transfer's or a taxed payment's.
    **Ruled:** an auditor must be able to read every balance entry it is named for, through one call, the tax
    parts present where the entry has them. No rule gave such a call its properties, so
    [ABS-0016](../specs/2026-12-24-auditor-by-sender.md#ABS-0016) is written first, beside the readers of the
    auditor copy, and [ZTX-0032](../specs/2026-12-22-zether-taxed-payment.md#ZTX-0032) states the tax parts.
    Task 25, in lane S; its command in Task 22. The built reader below the SDK serves an ordinary entry's leg
    alone and returns a third-party opening with it, so Task 25a, in lane S before it, adds the read-only reader
    (review rows ZL-1, ZL-2).

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0059 "The own account" (controller call 2026-12-27; SPECIFIED) | 26 | every pool entry; lane C |
| ZAP-0082 one command per call, named after it, named inputs, `--json` | 4–10 | names: controller call 1 |
| ZAP-0082 refusals and exit codes | 4–10, 15 | |
| ZAP-0082 no secret on the command line; the view key's file | 9 | Q1; Q5 (overwrite only) |
| ZAP-0082 the excluded list | 3 | Q4 (open but for the ASP lists); open point 2 |
| §23.9 the ASP lists from files | 4 | controller call 2026-12-13 |
| §23.9's rows: confirm classes, the send, no oracle | 2, 4, 6–8, 11 | |
| ZAP-0086 every call bound or Rust-only | 13 | |
| ZAP-0086 CLI-SDK-0012 unchanged: named records, `SecretBytes`, codes, the load check | 1, 13 | |
| ZAP-0086 the wrappers | 14 | built by L3 Tasks 25, 25b; Q7 answered |
| ZAP-0086 browser custody | 13, 16 | Q8 and open point 3 concern timing and inclusion |
| ZAP-0086 the reference string | — | Q6 remains open |
| §23.11 rows 1–11 | 10, 2, 4–10, 9, 9, 4, 5, 1, 13, 14, 13 | in the table's order |
| ZAP-0077's refusals through the binary | 15 | |
| S3 (states, no cancel, `resume`) at the CLI | 11 | the machine: L4 Tasks 2, 28 |
| S4 BCF-0001, -0003, -0005 at the CLI | 12 | CLI-SDK-0038 open; `--yes` per S4 §9 point 1 |
| S4 BCF-0006 (the call after a `prepare` error) | 13, 16 | built by L4 Task 30; bound and documented here |
| S6 | 14, 15 | the CLI and the bindings read no refusal list |
| ZAP-0082, ZAP-0086 for the taxed calls and the auditor list (§23.9 "The taxed payment and the auditor list") | 19–23, 13 | controller call 2026-12-26 |
| ZTX-0005, ZTX-0021 at the CLI | 19, 20, 23 | the commands are built; the tests are new; the signed invoice's confirm and the `salt`'s file form: controller calls 2026-12-26 |
| ZPX-0012 to ZPX-0015 at the CLI | 4, 21, 23 | |
| ABS-0012 at the CLI and the bindings | 22, 13 | |
| ABS-0016 (an auditor's read of a Zether balance entry), ZTX-0032 (a taxed payment's parts in it) | 25a, 25, 22, 13 | controller calls 2026-12-26 |
| ZAP-0053, ZAP-0077 group custody at the SDK's surface; a group's deposit | 24, 4, 6, 8, 13 | controller call 2026-12-26; ARCH-POS-0018 |
