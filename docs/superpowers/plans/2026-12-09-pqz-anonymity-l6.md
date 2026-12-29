# PQZ anonymity, L6 (CLI and bindings) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, **built but for Tasks 16 and 18** (read 2026-12-29 at `dev` `38c3e9327`, nothing run):
Tasks 1 to 15 and 20 to 29 are in `dev` since pull request 226 (`79bb4c000`), UNAUDITED. Open: Task 16 in part (an
`OFFCHAIN` token's refusals and the `EXCLUDED` row of `pqz_anon_request_auth` are there; the submitter's handoff and
the other cells are [the `OFFCHAIN` landing](2026-12-29-offchain-pool-landing.md)'s); Task 17's tags of the spec, the
overview and the specs' index were set on 2026-12-29; Task 18 (the local end-to-end through the binary) is not built;
Task 19's summary record is written (`runs/2026-12-09-pqz-pool-l6-summary.txt`), and names what it does not cover. The steps' boxes below were not ticked by the build. What follows is the
plan's status as written before the build: written 2026-12-09; brought on 2026-12-26 to the SDK as drafted, read and not run at
`6b287242d` on branch `pqz-pool-l4-draft` (L4's second pull request, not in `dev`): [§ The SDK as
drafted](#the-sdk-as-drafted) says what each task reads there and holds where a task's older text differs, [§ One
surface for both pools](#one-surface-for-both-pools) says what this round and the Zether pool's build once, and [§
Lanes](#lanes) says what each task waits for and which files it owns. Those texts have had no review. The spec is
SPECIFIED; nothing here is built.
**Read again on 2026-12-27** against two trees, every name of this plan looked up in each, nothing run. *At
`41467b71c`* (PRs #185 and #188 as they go into `dev`): no pool call is in it. Of this plan's subject it holds the tax
commands from a balance, now eight with `pqz-tax-sent` (PTX-0045, a rule the taxed spec has in that tree and not yet
on this branch), and a payment under a reference already paid names its operations (`PayIdPaid`, the review's `paid`,
the payment's `paid_confirmed`: lists, no boolean): Task 26. *At `41e34ae98`*, the head of `pqz-pool-l4-draft`, which
holds `41467b71c`: since `6b287242d` no public call of the pool was added, removed or renamed (`pqz_tax_sent` alone is
new, and came with `dev`), so the facade's names are taken as settled; the CLI's exception list has 45 names, the
binding's 43 pairs. Not settled there, and marked "waits for L4's second pull request" where it stands: what the scan
does with a record that does not read (PQP-0117's Change of 2026-12-27 is text on that branch, its code is not
written) and the user's own full reread, which has no call (Task 4). **Everything of the pool waits for that pull
request in `dev`;** only Task 26's first two commits read nothing of it ([§ Lanes](#lanes)).
Reviewed: the L5–L7 round ended with no P0–P2 at `1ea979f9d` (re-read 12, 2026-12-13); the later diff carrying the
owner's rulings of 2026-12-14 was re-reviewed (area L6) to no P0–P2 and reached `dev` in PR #108. Part E (lane S, Tasks
20 to 24) was added on 2026-12-26 by controller calls and has
had no review; Tasks 27 to 29 (the own account, a landed link proved again) were added on 2026-12-28
and read the same day by two fresh reviewers (areas A and E: no P0 or P1; nine P2 and nine P3, fixed in the text).
Everything cryptographic below this layer is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: this is the PQZ pool; the classical
Zether pool's L6 is [its own plan](2026-12-09-zether-anonymity-l6.md).

**Goal:** build layer L6 of the PQZ anonymity design: one `scaas` command per pool call of PQP-0116 or its `EXCLUDED`
row (PQP-0122), every pool call in the bindings' one list or in its Rust-only list (PQP-0125), the tests of §28.11,
and what the cross-layer specs ask of the CLI: S4's paired request traces through the CLI's commands, as far as they
bind today, and S3's states printed as the SDK gives them.

**What it does not build:** no logic (§28.8: "L6 holds no logic"): no check, read, record, digest, price or proof;
no SDK call but Part E's (any other call the CLI or a binding lacks is an L4 finding); no signer wrapper code (L3 Tasks
23 and 23b);
no screen (L7); no file form for a public value but the ASP lists' files (§28.9 "The ASP lists",
controller call 2026-12-13). Browser work covers the list and Task 13's view-key transfer and custody tests
(§28.12's question 3 for the other values and the timing in question 6 remain open). All three builds keep
the SDK's existing `pqz` feature with one set (§28.8). Payment requests carried as PqChat messages or QR
payloads are SPECIFIED in [PQP-0121](../specs/2026-11-30-pqz-anonymity-app.md#PQP-0121)
and fall outside this L6 plan. The Zether pool has its own plan.

**Architecture:** as §28.8 states it. The CLI's commands are one table (`clients/scaas-cli/src/calls.rs`, `calls!`
with `EXCLUDED`), held equal to the SDK's public calls both ways by `clients/scaas-cli/tests/cli.rs`
(`one_command_per_sdk_call_both_ways`, `every_command_declares_its_confirm_class`, `no_secret_flag_exists`); a
command that returns an operation goes through the CLI's one confirm of an operation (`confirm_op`: review, quote,
ask, submit), one that signs asks before the SDK call. The bindings' surface is one list
(`clients/scaas-sdk/src/binding_list.rs`, `binding_list!`), read by UniFFI (`src/binding.rs`), wasm-bindgen
(`src/wasm.rs`) and `flutter_rust_bridge` (`src/frb.rs`), held to the SDK by `clients/scaas-sdk/tests/binding.rs`.
A pool command is a row of the first table and a pool call a row of the second; both read the SDK's source, so a
pool call without its row is red. The CLI (`clients/scaas-cli`), the reference library (`clients/scaas-sdk/ffi`)
and the JS binding (`clients/scaas-sdk/bindings/js`) link `pqz` and `pqz-set-n2304-kmax4096`; a token of another
set is the SDK's existing `PqzSetMismatch`.

**Tech stack:** Rust 1.100.1 (`scaas-cli`, `scaas-sdk`, `scaas-sdk-ffi`, `scaas-sdk-js`); the generators of
`clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh` at their pinned versions, one language of
`clients/scaas-sdk/bindings/langs` at a time; Python 3 stdlib (the mutant runner); for the round end's local e2e,
the local Nethermind copy with the PQZ plugin that the L4 plan's landing runner starts.

**Spec (the authority):** [L6 CLI and bindings](../specs/2026-11-30-pqz-anonymity-cli-bindings.md) (PQP-0122,
PQP-0125; §28.8 … §28.12; revision 3). Read with it: the [overview](../specs/2026-11-30-pqz-anonymity.md)
(PQP-0107, PQP-0119), the [L4 SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md) (PQP-0093, PQP-0116, PQP-0117,
§10, with their Changes of 2026-12-09), the [L3 `ua-rs` spec](../specs/2026-11-30-pqz-anonymity-ua-rs.md)
(PQP-0114, PQP-0115, PQP-0126), the [L4 plan](2026-12-09-pqz-anonymity-l4.md) and the
[L3 plan](2026-12-09-pqz-anonymity-l3.md), the component docs [scaas-cli.md](../../clients/scaas-cli.md)
(CLI-SDK-0017, CLI-CMD-0001, CLI-CMD-0002) and [scaas-sdk.md](../../clients/scaas-sdk.md) (CLI-SDK-0010, -0012,
-0013, -0018), the CLI's spec [2026-11-27-scaas-cli.md](../specs/2026-11-27-scaas-cli.md), and the cross-layer
specs, final: [before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4, with the draft
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here: a task cites a rule
by id and does not restate it. Where a spec is silent or contradicts code the plan lists the point
([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing.

**Branch:** `pqz-pool-l6`, its own worktree from `dev` once L4 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what L6 waits for

**The rule as ruled** (PQP-0107, build order (b); owner 2026-12-09, Q1: no early start): no task starts before the
layer below is merged into `dev` and reviewed clean. The spec's "Build when": L4 is merged; "this spec closes only
after L4 is reviewed clean". The tables say what each task reads; they give no task an earlier start. Lower outputs
are taken by name; the task numbers are those of the L3 and L4 plans as they stood when this plan was written
(`17ec1c0a1`, `6fee47c20`) and follow those plans if they are renumbered.

### From L4 (the [L4 plan](2026-12-09-pqz-anonymity-l4.md))

| L4 output | L4 task | Read here by |
|---|---|---|
| the pool module `src/confidential/pqz_pool/` under `pqz`; the public pool calls exactly PQP-0116's list; each refusal of PQP-0116's last column and of §20 with one stable code in the SDK's table | 6, 35 | 1, 2, 15 |
| the operation's states and calls by state; the export of a profile; the deadline by the chain | 2, 3, 4 | 11, 12 |
| `Op::end_preview`, the call that ends a preview without sending (BCF-0006) | 5 | 12, 13 |
| `Op::revise`, the kept withdraw operation's re-confirmation with a revised `change` or `payout` (PQP-0093; re-review 7, Codex L6-15 = Opus L6-17) | 31 | 7, 13 |
| `pqz_anon_scan`, `pqz_anon_notes`; the note states by name; the displays by tier; `AspListRefused` | 10, 11 | 3, 4 |
| `pqz_anon_import_opening`; `OpeningRefused` (the payer's `pqz_anon_resend_opening` was not built by L4: this plan's Task 21) | 12 | 4, 8 |
| `pqz_anon_request`, `pqz_anon_dedications_confirm` (at most 1,024 entries); `KemKeyNotOwn`, `PayoutBundleNotCurrent`, `KemVersionDedicated`, `KemDedicationsUnconfirmed` | 13 | 3, 5 |
| `pqz_anon_publish_kem`, `pqz_anon_publish_request`, `pqz_anon_published_request`; `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch` | 14 | 4, 5 |
| the registration's `payment_kem.pqz_pool` switch (one row for both families, built once by whichever pool's SDK round comes first); the first receive | 15 | 5 |
| `pqz_anon_view_key_export`, `pqz_anon_view_key_import`; `AnonTierRefused` from the handle's tier | 16 | 9 |
| `pqz_anon_custody_attest`, `pqz_anon_custody_check`; `CustodyAttestationRefused` | 17 | 4, 8 |
| the quote over the pool's gas rows | 18 | 6, 7 |
| `pqz_anon_availability`; `AnonDepositUnavailable`, `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, `AnonContinuationUnfit`, `AnonExitUnfit` | 19, 20 | 4, 6, 7, 8 |
| `pqz_anon_request_auth` reusing `HandoffMismatch` from the cooperative exit, `ProofNotValid` and §20's client | 21 … 25 | 16 (after the verifier-service round) |
| the pool's classes in S3's machine: one row per attempt and per transaction under one group id, no cancel, the terminal facts (landed, consumed, expired) | 26 | 11 |
| `pqz_anon_deposit_hidden`, `pqz_anon_deposit_complete`; `AnonRequestForeign`, `SubmitPathNone` | 27, 28 | 6 |
| `pqz_anon_deposit_public`, `admin::pqz_anon_exclude`, `admin::pqz_anon_post_asp_root` (an `msig` as the depositor or the ASP answers `Argument`, here and in the hidden deposit and the ragequit: this plan's Task 20) | 29 | 6, 8, 10 |
| `pqz_anon_withdraw` (its forms, the change, the bundles); `PayoutBundleRequired`, `PayoutBundleMismatch` | 30 | 7 |
| the relayers: the relayer and fee the quote reads from the announce and shows, the caller's override (PQP-0116's Change of 2026-12-09); the self-relay's confirmation that names the link; another relayer at a new fee; the state "committed fee below every quote" with its exits | 31 | 7, 11 |
| `pqz_anon_ragequit`, `pqz_anon_ragequit_prove`, `pqz_anon_ragequit_sign`, the handoff and `HandoffMismatch` | 32 | 3, 8 |
| `pqz_anon_audit_scan`, `pqz_anon_audit_export`, `pqz_anon_audit_import` | 33 | 10 |
| the pool's events (an exported type); the paired traces at the SDK | 34 | 12, 13 |
| the fake chain's pool state from L2's fixture, the counting gateway and RPC list, the fake verifier | 1, 7 and after | 4–12 |
| the landing runner and its local chain | 36 | 18 |
| L4 merged into `dev` and reviewed clean | 38 | every task |

**L4 closes twice** (owner 2026-12-09, Q14): §20's client (L4 Part F) and every `OFFCHAIN` step of an operation are
built after the verifier-service round; the `PRECOMPILE` steps do not wait. This plan follows it: Tasks 1 … 15 and
17 … 19 are built on L4's first merge and tested on a `PRECOMPILE` token; Task 16 holds what waits for the second
(`pqz_anon_request_auth`'s row, the `OFFCHAIN` cells of the commands' tests). Which merge opens the layer is open
point 1.

**What L4 leaves at the two source scans.** Follow [L4's coverage procedure](2026-12-09-pqz-anonymity-l4.md#coverage-until-l6).
Task 1 inventories the exact temporary exceptions alongside the unfiltered calls. Task 2 removes this
pool's CLI exceptions. Task 13 removes its binding exceptions and temporary FRB exclusions. Each task
also replaces the shared `Op::end_preview` and `Op::revise` exceptions as specified in L4, or checks the coverage already
in place. Test both scans without those exceptions. L4 Task 15's registration is already covered.

### The SDK as drafted

Read on 2026-12-26 at `6b287242d`, the head of branch `pqz-pool-l4-draft`: L4's second pull request with `dev`
(`67e74fe59`) merged in. It is not in `dev`, its writer marks parts of it as not compiled, and nothing of it was built
or run for this plan. A task that starts reads its calls again at its own base, the merged L4, and reports a
difference before it writes. Where this section and a task below differ, this section holds; where the merged L4 and
this section differ, the merged L4 holds and the difference is reported. A call a task needs and the tree lacks is a
row for the controller, never a call the task adds (§28.8); Part E's are the ones ruled.

- **No feature and no bit.** The pool is `src/confidential/pqz_pool/` and `src/admin/pqz_anon.rs` under `pqz`, with
  the receive plan's engine in `src/confidential/receive.rs` and the exclusion's answer in `src/admin/exclusion.rs`,
  which both pools use. The CLI's manifest links `pqz` and `pqz-set-n2304-kmax4096`, and its chain profile reads
  `pqz_signers` by name (`src/config.rs`; PQP-0097).
- **The exceptions to drain.** `PQZ_POOL_UNTIL_L6`: 43 pairs in `clients/scaas-sdk/tests/binding.rs`, 27 names in
  `clients/scaas-cli/tests/cli.rs`. The two do not name the same calls: the CLI's lacks eighteen that have no command
  either (the pool calls of rows 6, 7 and 8 below, `pqz_anon_availability`, the three audit calls and the two on
  `Admin`), so, read and not run, `one_command_per_sdk_call_both_ways` fails on them at the draft. That is a finding
  for L4's pull request; Task 1 checks it at the merged tree. At `41e34ae98` the CLI's list has 45 names, the 27 and
  eighteen more by count, so the finding looks closed there; Task 1 still checks it. `Op::revise`,
  `Op::submit_linked`, `Op::resend_linked` and the receive plan's object stand in the Zether pool's constant. A name
  leaves only in the commit that gives it its command or row.
- **`OFFCHAIN` is in the draft:** the verifier's client, the `OFFCHAIN` steps of the operations and
  `pqz_anon_request_auth`. "L4 closes twice" (above) is the owner's rule and stands; if the merged L4 carries them,
  Task 16's wait is met when the round starts ([§ Lanes](#lanes)).
- **Calls on `Confidential` unless named, by the task that gives them a command.** Every one is a list row of Task 13
  too.

| Task | Calls | What differs from the task's text of 2026-12-09 |
|---|---|---|
| 4 | `pqz_anon_availability`, `pqz_anon_scan`, `pqz_anon_notes`, `pqz_anon_published_request`, `pqz_anon_versions`, `pqz_anon_import_opening` | new: `versions` (what each payment KEM version is for, and the token's payment notice); the availability's answer has a fourth part, `unreached`; the scan names the lists it dropped by their place; the custody check is Task 20's |
| 5 | `pqz_anon_publish_kem`, `pqz_anon_request`, `pqz_anon_publish_request`; the object `AnonReceive` (`group`, `call`, `steps`, `terms`, `review`), one for both pools; `pqz_anon_receive_quote`, `pqz_anon_receive_submit`, `pqz_anon_receive_owed`, `pqz_anon_receive_next`, `pqz_anon_receive_resume`; `pqz_anon_dedications_confirm`; `Account::review_register`, `Account::prepare_register` (their commands built) | a receive is a plan of steps, not one operation; it has outcomes the task does not name: `ConfirmationMissing`, `PreparedUnknown` |
| 6 | `pqz_anon_deposit_public`, `pqz_anon_deposit_hidden`, `pqz_anon_deposit_complete`, `pqz_anon_payee_terms` | new: the payee's terms to confirm; step 2 has three answers and refusals of its own; `SignerPathUnconfigured`, `NoFittingPath`, `PqzOpeningUnsupported`; an `msig`'s deposit is `Argument` until Task 20 |
| 7 | `pqz_anon_withdraw_relayers`, `pqz_anon_withdraw`, `pqz_anon_withdraw_next`, `pqz_anon_withdraw_state`, `pqz_anon_withdraw_owed`; `Op::revise`, `Op::submit_linked`, `Op::resend_linked` | the carrier is one named input (a listed relayer, or the user's own account with the link chosen); another relayer is the operation's next attempt; what a first spend owes is a call of its own with four answers; the self-relay is its own pair of calls |
| 8 | `pqz_anon_ragequit`, `pqz_anon_ragequit_prove`, `pqz_anon_ragequit_sign` | the payout's form is a named input; `SignerPathUnconfigured`, `NoFittingPath`, `GasUnquoted`; the resend is Task 21's and the custody attestation Task 20's |
| 9 | `pqz_anon_view_key_terms`, `pqz_anon_view_key_export`, `pqz_anon_view_key_import_notice`, `pqz_anon_view_key_import`, `pqz_anon_view_key_check_confirm`; the object `PqzAnonViewKey` (`scope`, `shown`); `pqz_anon_view_scan`, `pqz_anon_view_notes`, `pqz_anon_view_import_opening`, `pqz_anon_view_request`, `pqz_anon_view_dedications_confirm` | the export is two calls; the notice is a call; the import takes the user's `told`; a handle has its own calls and lives in its process |
| 10 | `Admin::pqz_anon_exclude`, `Admin::pqz_anon_post_asp_root`; `pqz_anon_audit_scan`, `pqz_anon_audit_export`, `pqz_anon_audit_import` | the exclusion's answer has two forms (`AnonExclusion`, one type for both pools); the audit's request names the block its links are looked for from; no acceptance input before Task 24 |
| 11 | `Op`'s state, resume, resend and hand-off calls on a pool row | tests `Op::resend_linked` and `pqz_anon_withdraw_state` on a pool row; their commands are Task 7's. The link is asked by the linked calls, the generic ones refuse |
| 16 | `pqz_anon_request_auth` | in the draft, with its two records |

- **Not public at the draft:** the custody attestation and its check (the SDK's own, in `pqz_pool/custody.rs`): Task
  20; the payer's resend (no call): Task 21; an auditor's read of a balance entry (no call): Task 23. The taxed payout
  from the pool ([PPX-0060](../specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0060)) has no call either: it is Task
  PE2 of the [taxed plan](2026-12-22-pqz-taxed-payment.md), which waited for the pool's L4. It is built in this
  round, Task 25 (lane S), and its command follows it, Task 26: no command and no row before the call exists
  (controller call 9).

### From L3 (the [L3 plan](2026-12-09-pqz-anonymity-l3.md))

| L3 output | L3 task | Read here by |
|---|---|---|
| the display rows: PQP-0114's row per signature, the terms checked before each | 11, 20 | 5–10 (the review's lines are the SDK's) |
| the view key's wire form by tier and scope, the carried dedications; the export only after PQP-0114's row is confirmed | 3 | 9 |
| the seven signing wrappers and the public `ua-dart` surface, each with readers of PQP-0119's rows for its calls | 23, 23b | 14 |
| L3's lines of the refusal table | 25 | 15 |

### Already in `dev`, read and not rebuilt

The tables and tests named under "Architecture"; the CLI's confirm of an operation and of a signing command; its
secret descriptors (one per secret, never a flag's value or the environment), `FileTooLarge`, `FileUnreadable`, the
refusal of a credential file readable by group or others, `OutputTooLarge` at 1 MiB; `op state` and `op resume`;
the 30 s wait; `scaas commands` (each command's `sdk`, `flags`, `secret_fds`, `confirm`, and the `excluded` list);
the load check (`AbiMismatch`; `the_opening_runs_the_load_check`); the bindings' drift check per language;
`tests/cli.rs`'s use of the SDK tests' fake chain under `dev-chain-profiles`.

**Tasks that wait for an owner's answer:** none wholly. §28.12 says "question 1 is answered before the L6 plan";
it is not answered, so Tasks 7 and 9 pin "the built behaviour is today's" (§28.12) for `--yes` and an answer moves
one test each (open point 2). Question 4 now asks only whether an option may allow overwriting: Task 9 builds the
refusal of PQP-0122 (review P-1).

## Global Constraints

- AGENTS.md in full; "Security", "Clients and vectors", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `npm`, `dotnet`, the generators' builds) through `scripts/capped`, foreground, never
  inside `timeout`; no background shell, no `sleep` loop. After `capped dotnet …`, `dotnet build-server shutdown`.
  Docker (Task 18) with `--memory` and limited build jobs. `cargo tree`, `deny`, `audit`, `metadata` may run in
  `systemd-run --user --scope -p MemoryMax=1G`.
- **No logic at this layer** (§28.8). A command passes named inputs to one SDK call and prints its answer; a list
  row names one SDK call. A check, a default, a retry, a fit or a read the CLI would add is refused in review: it
  is the SDK's (CLI-SDK-0017) or it is not built.
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): the result of a scan, an import or a preview goes to the
  command's own output and exit code; the CLI makes no request that depends on it (§28.9's last row).
- **No secret on the command line** (PQP-0122): no flag takes a secret; a view key's bytes are a secret (PQP-0126)
  and use `SecretBytes` in the SDK (CLI-SDK-0012). On the web only an opaque handle represents the key
  ([CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody)). A payment request, a replacement opening as it travels
  and a handoff hold no secret and are ordinary values (§28.9).
- **Explicit parameters:** a command's options are the call's named inputs; no packed value holding several fields.
- **The SDK's states, never the CLI's:** a pool operation is printed in the SDK's state; never "failed" or
  "cancelled" for a row that may still land (PQP-0116 "No pool operation has a cancel"; OPL-0008).
- **Zero sends is counted:** every "nothing is sent, signed or released" of a task is asserted on the fake chain's
  gateway and RPC write counters and the signer's signature count, beside a positive control that sends. Local
  proving for a decrypting preview is OPL-0007's and is not counted (§28.11 row 3; review P-5); the cooperative
  exit's owner proof is: the SDK's heavy-job count stays at its value until that confirmation is answered `y`.
- **One set.** The CLI and both libraries are built at `n2304-kmax4096` (§28.8). No task adds a second set's build;
  a pool command on a token of another set prints the SDK's `PqzSetMismatch` (Task 6 shows it once).
- **No test feature in a product build:** `python3 scripts/check_test_features.py` stays green; the CLI never links
  `vectors` (`one_command_per_sdk_call_both_ways` asserts it).
- **No binding written by hand** (CLI-SDK-0012): a generated surface moves only by its generator, in the commit that
  moves the list.
- **No timing by an agent.** Whether a browser can run a pool proof is the owner's measurement (question 6).
- **Built once.** The Zether pool's L6 plan needs the same means in the same files: the two-sided class list's
  frame in `every_command_declares_its_confirm_class`, the limits test, the view key's file path through the CLI,
  the trace recorder of S4's CLI row, the scans' exception. Each is built once by whichever pool round comes first;
  a task here starts by reading the tree and, where they exist, adds only the PQZ pool's rows. Nothing of the
  Zether pool is built or tested here.
- PQZ ≠ Zether in code, tests and prose. No consumer or client-specific name in the CLI or the SDK.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-pqz-pool-l6-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in
  `runs/mutants/pqz-pool-l6/<task>.py` chosen by `POOL_TASK=<n>` (the L3 and L4 plans' form), record
  `runs/2026-12-09-pqz-pool-l6-<n>-mutants.txt`. Each mutant names its killing test and that test's failure text;
  "killed elsewhere" is a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit
  is made first; Step 5's mutants run against that SHA; a survivor's fix is committed, then the mutants run again;
  the last commit, `<title>: mutants`, holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): a task gives what
  a command or a row must do and the tests that show it; flag names, record names and test names are the build's
  unless a spec fixes them (the command's name is fixed by CLI-SDK-0017 from the call's name; the three test names
  of §28.11).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and the round rule (owner 2026-11-18): a task runs its own suites, its mutants and
every pin it moves; the full matrix runs once, at the round's end. No file of the PQZ gate's paths is edited, so the
gate is not run by this plan; Part E's Task 22 adds rows to a vector file and names its steps.

- **G-cli** (every CLI task), from `clients/scaas-cli`: `../../scripts/capped cargo test --locked --features
  dev-chain-profiles --test cli` (the task's tests; the whole file before the task's commit), `../../scripts/capped
  cargo test --locked --test cli` (the build without the development feature), `../../scripts/capped cargo clippy
  --locked --all-targets --features dev-chain-profiles -- -D warnings`.
- **G-list** (Tasks 1, 13): from `clients/scaas-sdk`, `cargo test --locked --test binding` in its CI cells (its
  `[[test]]` row's features, with and without `sync-api`), `--test feature_tree`, and CI's `scaas-sdk-wasm` line
  and the JS binding's clippy line.
- **G-bind** (Tasks 13, 16): for every language of `clients/scaas-sdk/bindings/langs`, `SCAAS_GEN=<lang> bash
  clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh --check`; a surface that moved is regenerated in the same
  commit; that language's own test line as CI's `scaas-sdk-bindings` cell runs it.
- **G-ffi** (Task 13): in `clients/scaas-sdk/ffi`, clippy with `--features sync-api` and with `--features uniffi`,
  and the build, as CI's lines.
- **G-deps** (any task that moves a lock): `cargo deny --locked check` and `cargo audit` for the crates whose lock
  moved; `python3 scripts/deps_current.py`; `python3 scripts/check_test_features.py`.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language (generated surfaces included where the script covers them).
  **G-refusals:** `python3 scripts/vector_refusals.py --check` once that script exists (S6's round).
- **G-low** (Part E): the [L3 plan](2026-12-09-pqz-anonymity-l3.md)'s G-ua and G-ck and the
  [L4 plan](2026-12-09-pqz-anonymity-l4.md)'s G-sdk as they stand for one task, with their G-sets at the lane's
  end where a task's bytes differ per set, and `--test binding` in its CI cells.
- **G-round:** Task 19.

## Review Focus

1. **A command that sends without its confirm.** A pool command that proves, signs, seals or sends and is on the
   wrong side of the class list, or whose confirm is asked after the SDK call (Tasks 2, 5–10).
2. **A view key outside its file.** The export's bytes on stdout, stderr, `--json`, a log line or an error's
   detail; a file left readable; an import from a flag or the environment (Task 9).
3. **A request that follows a preview.** Anything the CLI does between the `prepare` of a decrypting pool operation
   and the answer at the confirm that an RPC, a gateway or any other party could see (Task 12).
4. **A state the CLI invented.** "failed", "cancelled", "paid" for a consumed row, a retry, or an exit code that
   reads a send error as "not paid" for a row that may still land (Task 11).
5. **An exit sent unasked.** A committed-fee exit, a self-relay or a rebuild at a new fee that leaves without its
   own answer (Task 7).
6. **A pool call bound in one binding and not in another.** The wasm export set, the FRB surface and the UniFFI
   list must name the same calls; the Rust-only rows carry their reason (Task 13).
7. **A row excluded to make a test pass.** An `EXCLUDED` or a Rust-only row whose reason is not one the spec gives
   (Tasks 3, 13).
8. **A pool signature the token refuses, or a resend to a key read again.** An `msig`'s deposit a cosigner signed
   without the custody check; an `msig` that can deposit and cannot ragequit; a signer that is no CTR-PQZ-0012 holder
   let through to a send; a resend sealed to a
   key read after the payment, or for a payment that is not the seed's own (Tasks 20, 21). An auditor's read
   that takes a word from its caller or from a view, uses the token's present auditor, or reports an unreadable
   copy as a number (Task 23). A scan that reads an own-key token without the caller's acceptance, derives a
   handle for an `msig`, hands a refused reader the rows it could read, or answers a taxed payout's copy that
   nobody checked as `Refused` (Task 24).

## File Structure

Roles are the spec's; names are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `clients/scaas-cli/src/calls.rs` | the pool's rows of `calls!` and of `EXCLUDED` | 2–10, 16 |
| `clients/scaas-cli/src/main.rs`, `src/config.rs` | only what a pool command needs of the shared path: the view key's file, a second confirm where the SDK asks for one | 7, 9 |
| `clients/scaas-cli/tests/cli.rs` | §28.11's CLI rows; the pool's two-sided class list; S4's paired traces through the commands | 1–12, 16 |
| `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`, `ffi/src/` (generated), `bindings/<lang>/` (generated) | the pool's list rows and the regenerated surfaces | 13, 16 |
| `clients/scaas-sdk/src/wasm/js.rs`, `bindings/js/run.sh`, `bindings/js/test/` | browser custody, sealed transfer and production export tests | 13 |
| `clients/scaas-sdk/tests/binding.rs` | §28.11's binding row; the Rust-only rows with their reasons | 1, 13 |
| `runs/2026-12-09-pqz-pool-l6-wrappers.txt` | the wrappers' record (entry point ↔ reader) | 14 |
| `scripts/vector_refusals.py` (its table lines, when it exists) | nothing unless a list gains a reader here | 15 |
| `clients/scaas-cli/tests/e2e.rs` | the local e2e through the binary (ignored tests) | 18 |
| `docs/clients/scaas-cli.md`, `docs/clients/scaas-sdk.md`, the L6 spec's status line, `docs/superpowers/specs/README.md` | the pool's commands and rows written in, status tags | 17 |
| `runs/2026-12-09-pqz-pool-l6-*`, `runs/mutants/pqz-pool-l6/` | the mutant runner and lists, the records, the baseline, the summary | every task |
| `clients/ua-rs/src/facade/pqz_pool/` and its tests; `clients/scaas-sdk/src/confidential/pqz_pool/`, `src/admin/` (the deposits, the ragequit, the ASP root, the resend, with their unit tests); one line a call in `tests/binding.rs`'s `PQZ_POOL_UNTIL_L6` | lane S: what `ua-rs` and the SDK still owe | 20, 21 |
| `clients/clientkeys/scripts/pqz-pool-vectors.mjs`, `smartcontracts/vectors/pqz-pool/<set>/trees.json`, `scripts/vector_refusals.py` with its self-test, the test of the SDK's list reader | lane S: the ASP list's bytes as vector rows, a list of their own | 22 |
| `clients/ua-rs/src/facade/pqz.rs`, `src/facade/pqz/`, `src/pqz3k/handle/` and their tests (an auditor's reader where one is missing); the call's file under `clients/scaas-sdk/src/confidential/` with its unit tests; its line in `PQZ_POOL_UNTIL_L6` | lane S: an auditor's read of a balance entry | 23 |
| `clients/ua-rs/src/pqz3k/handle/`, `src/facade/pqz_pool/` and their tests (a reader that is missing); `clients/scaas-sdk/src/confidential/pqz_pool/audit.rs` with its tests | lane S: the pool's scan for an `msig` auditor and for an own-key token's auditor | 24 |

## One surface for both pools

This plan and the [Zether pool's](2026-12-09-zether-anonymity-l6.md) write the same files. What both need is built
once, by the round that comes first, and the other adds its rows; the Zether round is the first, since its L4 is in
`dev`. The list is here, once; the Zether plan's tasks are named by their numbers on its branch `zether-l6-plan`. No
command serves both pools unless its SDK call does: a command is named after one call (CLI-SDK-0017), so what is
shared is the SDK's shared calls and types and the CLI's and the bindings' shared paths, never a command with a switch
for the family. Zether ≠ PQZ: a test, a record and a mutant list are per pool.

| Built once | By: the Zether plan's task; this plan's | The Zether pool's side | The PQZ pool's side |
|---|---|---|---|
| the frame of the two-sided class list in `every_command_declares_its_confirm_class` | 2; 2 | a pool call is one under feature `zether-anon`, and its commands exist only with bit `ZETHER_ANON` | a pool call is one of `pqz_pool/` or `admin/pqz_anon.rs`; no feature, no bit |
| the calls neither pool's files hold, with their commands and list rows: `Op::revise`, `Op::submit_linked`, `Op::resend_linked`, `Account::review_register`, `Account::prepare_register`; and `Op::end_preview`, which has a list row and no command (`EXCLUDED` in the CLI) | 5, 7, 11, 13; the same, read first | the switch `payment_kem.zether_pool` | the switch `payment_kem.pqz_pool`; each command's tests run on a PQZ row too |
| the limits test | 3; 3 | its bounded values | its own: a handoff holds a proof of the set, so other calls are excluded |
| a file the user names for a public value: the ASP lists' reader with its size limit | 4; 4 | its lists | its lists |
| the file form of a record input that holds a `salt`: an owner-only file or standard input, never inline; the owner-only file of an answer that holds one | 19 Step 0 and 20 Step 0; 26 | its six taxed commands | its seven tax commands and the pool's taxed payout |
| the receive plan's path in `main.rs`: one-shot, a planning call's command prints the plan and its quote, asks once and submits with the printed terms; in a session the plan is kept under its name and its object's calls are commands on it | 5; 5 | the calls `zether_anon_…` | the calls `pqz_anon_…`; a request may ask a hidden payout (`PayoutBundleNotCurrent`) |
| the receive plan's object and the records both pools take or give at the draft: `AnonReceive`, `AnonReceiveRequest`, `AnonReceived`, `AnonDedication`, `AnonPayee`, `AnonPayeeTerms`, `AnonExclusion`; one object row, one set of commands on a kept plan | 5, 6, 10, 13; the same, read first | in `dev` they carry the pool's prefix (`ZetherAnonReceive` and the others): the merge of the PQZ L4 renames them | none: the names are the draft's |
| the view key's file: created exclusive and owner-only, read from a file or a descriptor as raw bytes within the wire form's bound, the notice asked before the import, a handle kept under its name in a session | 9; 9 | its form's bound; `taxed_envelopes` among the terms; `not_own_seed` on the handle's request | its form's bound; the terms are `ua-rs`'s text with the SDK's lines; no such input |
| `op state`, `op resume` and the cancel commands on a pool row, and the shared path's wording | 11; 11 | one transaction a withdraw | up to three (the first spend, step B, the link), rows of one group |
| the trace recorder of S4's CLI row | 12; 12 | its decrypting classes | its own |
| the browser's sealed transfer of a view key and the production export check ([CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody)) | 13; 13 | its purpose | the PQZ purpose alone on its path |

**The two view handles are two types.** `ZetherAnonViewKey` and `PqzAnonViewKey` each have their own row and their own
commands; no command of one pool takes the other's handle, and a plan made by one pool's call is `PreparedUnknown` to
the other's submit (Tasks 5 and 9 test both where the binary holds both pools' commands).

**What one pool has and the other has not,** so that no task looks for a twin. The Zether pool alone: a hidden
withdraw as a call of its own, the gateways' list of a hidden deposit, the replay, the reference string's two calls,
the pool's taxed pair as built in its L4 (the PQZ pool's taxed payout is one operation, built in this round: Tasks 25
and 26). The PQZ pool alone: `pqz_anon_availability`, step 2 as a call (`pqz_anon_deposit_complete`),
what a spend owes (`pqz_anon_withdraw_owed`), the audit's export and import, the submitter's handoff
(`pqz_anon_request_auth`), and the signers' paths of a chain profile.

**One writer a file, across the two rounds.** They run one after the other, or as one agent on one branch if the owner
folds them; the second round's lanes start from the first's merged tree and its generator runs from the first's merged
surfaces. If the PQZ L4 reaches `dev` while the Zether round runs, the controller brings `dev` into that round at a
lane join, and the renaming of the table's sixth row is that join's first commit in the lanes of the CLI and of the
bindings: the commands on the plan's object, the rows and every generated surface in one commit, old → new in its
body. The commit crosses lanes C and B, so no lane's agent writes it: the controller stops both at a task boundary,
joins them, and one agent makes the commit on the round's branch; the lanes start again from it.

## Controller calls (the owner may override each)

1. **Names.** Flag names, the test names beyond §28.11's three, the branch `pqz-pool-l6`. A command's name is not
   a call: CLI-SDK-0017 fixes it from the SDK call's name, whichever form §28.12's question 2 leaves
   (`pqz_anon_withdraw` gives `confidential pqz-anon-withdraw`; a `prepare_` form gives
   `confidential prepare-pqz-anon-withdraw`). The L4 plan keeps PQP-0116's names ("the call names are
   PQP-0116's").
2. **The class list's sides come from PQP-0116's table, not from this plan.** "Needs a confirm": every call that
   can prove, sign, seal or send on any path (§28.9: "every pool command that proves, signs, seals or sends has its
   confirm"); that is at least the thirteen calls PQP-0116's view-handle row refuses "(each proves, signs or seals
   for another party)", the view-key export, the view key's import (its notice is asked before any read; round-3
   reread P3-2) and the dedications' confirm (each shows a row and then acts), the two
   `admin` calls, and a call that sends on its first-receive path (`pqz_anon_request`). "Read-only": the rest.
   Task 2 writes the list from L4's built calls and the test holds every pool call to exactly one side.
3. **Rules of the CLI that are not the pool's are built once.** S4's trace test "through the CLI's commands" does
   not exist for any class today (S4 §6: PROPOSED). The first L6 round that reaches it builds the recorder and the
   tokens' debits' rows; a task here starts by reading the tree and, where they exist, adds only the PQZ pool's
   rows.
4. **The commands are tested on the SDK tests' fake chain**, as `review_and_quote_before_submit` is today
   (`dev-chain-profiles`), with L4's pool state and counters, on a `PRECOMPILE` token. A real chain runs only in
   Task 18.
5. **This layer generates no vector row** and reads none: the CLI and the bindings hold no byte format. Task 22
   is lane S's, below this layer, and adds a list of rows.
6. **No size record.** The three builds gain no feature here; what the pool adds to the `scaas` binary and the
   libraries is L4's code under a feature already linked. Task 1 records the sizes once, old → new against the
   last recorded figure, as a fact for the owner, and gates nothing on it.
7. **Part E** (2026-12-26). What the L4 round's second pull request left unbuilt is built in this round, in a lane of
   its
   own: an `msig` as a depositor and as the ASP, the payer's resend, the vector row of an ASP list's bytes. A call
   keeps PQP-0116's name; a new `ua-rs` command is named by its writer in the pool facade's pattern (`pool…`).
   Not taken: a native key as a depositor or as the ASP's key, which the token refuses (Task 20). Added the same
   day: an auditor's read of a PQZ balance entry (ABS-0017, Task 23), which is no pool call and rides this lane
   because it is work below the CLI in the same crates; and the pool's scan for the readers it refuses and for
   a taxed payout's amounts (PQP-0035, Task 24).
8. **Task 2 keeps L4's `PQZ_POOL_UNTIL_L6`** (2026-12-26) in the place of a temporary `EXCLUDED` row a call: one
   mechanism in both pools' rounds. The commands' tasks drain it, and Task 26's last step, the lane's last command,
   asserts it empty and deleted: the one place that says so.
9. **The pool's taxed payout** (2026-12-26): no command until the SDK call exists. The call is built in this round,
   below the CLI (Task 25, lane S), and its command after it (Task 26).
10. **A `salt` or a secret is never a flag's value in any tax command** (2026-12-26), PQZ's from a balance included.
    The frame is the Zether plan's, built once; the PQZ commands' missing tests through the binary are Task 26's.
11. **Task 16 runs in this round** where the merged L4 carries the `OFFCHAIN` steps and `pqz_anon_request_auth`
    (2026-12-26). The owner's rule (Q14) is not changed by that.
12. **The receive plan's rename** (the PQZ L4 merge drops the `Zether` prefix of one object and six records) is one
    commit of the Zether L6 round (2026-12-26; [§ One surface for both pools](#one-surface-for-both-pools)).
13. **The own account for every pool entry** (2026-12-27; ZAP-0059's rule, one for both pools): only by the user's
    choice for one operation, shown and confirmed first, never by `Auto`, never a fallback (Tasks 27 and 29). Taken
    with it on 2026-12-28: a first spend keeps `relayer` the account at fee 0 and not the Zether pool's `relayer = 0`
    (the token takes a named relayer's call from that address alone, and on an `OFFCHAIN` token the bound relayer
    signs the verdict request); a hidden deposit's choice says which of its two steps the account sends. After the
    review of 2026-12-28: a call whose `prepare` proves takes the choice in its request, and the path alone carries it
    for the public deposit and the ASP's root; the review's lines (a deposit and its withdrawal tied through one
    account, an attempt that may still land) hold for both pools and the Zether pool's display moves in Task 27;
    CLI-SDK-0042's check comes before the pages for every entry of this pool whose `prepare` reads them, on both
    paths, and an owed entry that no longer fits is refused by name and stays owed; Task 27 runs before Task 25.
14. **A landed link proved again** (2026-12-28; PFS-0030's replacement, the withdrawer's side; Tasks 28 and 29): the
    call is for an `OFFCHAIN` token alone; its `PqzPoolLinkOpen` carries a last block of 0, so the item can never
    land; its output is an export of the auditor's kept evidence; `n` is never searched for where the scan holds no
    note. After the review of 2026-12-28: every word comes from the committed scan, read on as ordered pages, with no
    read keyed by the nullifier and no key read of its own; the call, its command and its list row wait together for
    the payment-from-state plan's Tasks E1, E2 and E3, and where those are not in the round's base nothing of them
    enters the public surface.

---

## Part A — the frame

### Task 1: Baseline: the two scans and the builds (§28.8)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`, `clients/scaas-sdk/tests/binding.rs` only where a property is
not held; Create `runs/2026-12-09-pqz-pool-l6-baseline.txt`

**Required properties:** the baseline records, from the tree at L4's merge: the pool calls the two source scans
see (`sdk_calls`, `exported`), against PQP-0116's list both ways; what L4 left there to stay green (§
Prerequisites); that the CLI, the reference library and the JS binding link `pqz` with `pqz-set-n2304-kmax4096` and
no other set (read from the three manifests; `feature_tree`'s existing rows); that the load check's feature bits
are unchanged (no bit is added for the pool: it is under `pqz`); the sizes of controller call 6. A pool call the
scans see that PQP-0116 does not name, or the reverse, is a finding for L4 (its Task 35 holds the surface) and
stops the task.

**As drafted (2026-12-26).** There is no bit to record: the pool is under `pqz`. The baseline lists the names of
`PQZ_POOL_UNTIL_L6` in `tests/cli.rs` (27 at the draft) and the pairs in `tests/binding.rs` (43) as what L4 left, and
compares the two: a pool call in one constant and not in the other, or in neither with no command and no row, is a
finding for L4 and stops the task ([§ The SDK as drafted](#the-sdk-as-drafted) names eighteen at the draft). This task
also writes the mutant runner (Global Constraints). It is the one task that writes in two lanes' files ([§
Lanes](#lanes)).

- [ ] **Step 1:** read the tree; write the record (`what | commit | result`).
- [ ] **Step 2: test:** only if the three builds' set is not already held by a test: one assertion beside
  `feature_tree`'s rows, with its scratch-manifest control. Red only then.
- [ ] **Step 3:** G-cli, G-list; commit `pqz-pool L6 T1: baseline of the scans and the builds`.

**Closes:** §28.8's last paragraph as a checked record.

### Task 2: The class of every pool command (§28.11 row 2; controller call 2)

**Files:** Modify `clients/scaas-cli/tests/cli.rs` (`every_command_declares_its_confirm_class`, `confirm_class`'s
caller), `clients/scaas-cli/src/calls.rs` (the rows' class marks as they land in Tasks 4–10)

**Required properties:** for a pool call the expected class comes from an explicit two-sided list in the test
(needs a confirm; read-only), never from the call's name; the test fails when a pool call is on neither side, when
one on the first side is listed by `scaas commands` without a confirm, and when one on the second is listed with
one; a call is a pool call by the SDK's source (its file under `src/confidential/pqz_pool/`, and the two `admin`
calls by name), not by a name prefix, so the list holds whichever names question 2 settles; the test's existing
floor counts move old → new in the commit; an `EXCLUDED` pool call is on a side too (its class is known when its
command is added). Whatever L4 left at `sdk_calls` to keep `one_command_per_sdk_call_both_ways` green is removed
here, so from this commit on a pool call needs a command or an `EXCLUDED` row. Where the Zether round built the
frame of the two-sided list, this task adds the PQZ pool's two lists to it. The shared `Op::revise` lives outside the pool sources, so the
test names it on the confirm side with class `op`, once across both rounds (the first round to reach this task adds
it); mutant `revise-class-not-op` (its class mark changed), killed by it (re-review 8, Codex L6-19).

**Restated from the spec (round 2):** PQP-0122 and §28.11 row 2 (round-2 reread, the twin of Z2-3): `pqz_anon_view_key_check_confirm` is on the "needs a confirm" side of the test's two-sided list. So is `pqz_anon_view_key_import` (round-3 reread P3-2), and the mutant `class-pool-call-moved` is run for it too.

**As drafted (2026-12-26).** The two-sided list is written from the names of [§ The SDK as
drafted](#the-sdk-as-drafted), the calls PQP-0116's table does not name among them (the receive plan's calls and its
object's methods, the view handle's calls, `pqz_anon_versions`, `pqz_anon_payee_terms`, the withdraw's relayers, next
attempt, state and owed steps, the view key's terms and import notice, `Op::submit_linked`, `Op::resend_linked`), each
placed by controller call 2's rule and by nothing else. On the confirm side with those the rule names: a call that
only plans and whose one-shot command goes on to submit (the three receive calls); a call whose answer may be an
operation to send (`pqz_anon_deposit_complete`, `pqz_anon_withdraw_next`, `pqz_anon_withdraw_owed`);
`pqz_anon_request_auth`, which signs. A call both pools use is on the list once, by the round that reaches it first
([§ One surface for both pools](#one-surface-for-both-pools)). The missing-row check stays green by L4's
`PQZ_POOL_UNTIL_L6`, which this task keeps: it adds no temporary `EXCLUDED` row, each later task shortens the constant
by its own calls, and its end is in one place: Task 26's last step, the lane's last command, asserts it empty and
deleted. Where Steps 2–4 below, Task 10 and Part E's frame say a temporary `EXCLUDED` row, read: a name in that
constant.

- [ ] **Step 1: test:** the two lists and the three failures above. Red: every pool call is on neither side and
  has no command.
- [ ] **Steps 2–4:** the lists; the test stays red on "no command" until Tasks 3–10 land their rows, so this task's
  commit carries the lists and a temporary `EXCLUDED` row per pool call with the reason "command lands in L6 Task
  n"; each later task removes its rows; the end is Task 26's last step. G-cli.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `class-pool-call-moved` (a proving call moved to the read-only side),
  `class-pool-call-unlisted` (one call removed from both sides), `class-by-name` (the pool's class taken from
  `confirm_class`), each killed by the test with the call named.
- [ ] **Step 6: Commit** `pqz-pool L6 T2: the pool's confirm classes`.

**Closes:** §28.11 row 2.

### Task 3: The two limits decide the `EXCLUDED` rows (§28.9 "Two fixed limits"; §28.12 question 3; review R2-6)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`, `clients/scaas-cli/src/calls.rs` (`EXCLUDED`)

**Required properties:** one test decides, for every pool call, whether it is a command or an `EXCLUDED` row: a
call is `EXCLUDED` when a value its rule allows cannot pass a limit (one command-line argument of 131,072 B; 1 MiB
of output), and only then or for a reason `EXCLUDED` already uses for today's calls; the test computes each bounded
value's largest allowed size from the rule's bound (the SDK's constant or the set's `max_proof_len` row at
`n2304-kmax4096`, not a number written in the test) and fails both ways: a call whose largest allowed value exceeds
a limit has a command, or a call excluded "by the limit" whose values all fit. §28.9 names the values to compute:
a handoff with its proof as an input (186,808 to 202,856 B at the design set) and as an output, a three-job
group's handoff, one dedication entry, `pqz_anon_audit_import`'s largest value (≈ 200 KB a link, the contract
spec's auditor link; review P-9); an ASP root's leaf list is not among them: the scan takes it from files (§28.9
"The ASP lists", Task 4); the test's
figures are compared with §28.9's, and a figure that differs is a finding (stop and report both numbers). The list
is the same in every build. An output with no rule's bound (a wallet's notes) is not a reason to exclude: it keeps
`OutputTooLarge`, nothing printed. Each excluded row's reason names the value and question 3.

**A list is held by its entry** (changed 2026-12-27, controller call; the Zether plan's Task 3 the same). The CLI
takes a list as one flag repeated, one entry an argument (`flex.rs`), so the test holds each entry's largest size
to the limit and never the list's sum. The two dedication confirms are therefore commands (Tasks 5 and 9, class
`sign`), with no exception row: without them a wallet restored through the CLI could never confirm its
dedications (`KemDedicationsUnconfirmed`). The handoffs and the auditor's import are single values and stay as
the test finds them. Mutant `limit-by-the-list` (the list's sum measured against one argument's limit), killed by
the test.

**As drafted (2026-12-26).** The values to compute are the records' as the draft has them: the submitter's handoff
with its statement and proof (`pqz_anon_request_auth`'s input), the cooperative exit's handoff as
`pqz_anon_ragequit_prove`'s output and `pqz_anon_ragequit_sign`'s input, one dedication entry of the two confirms'
lists, and the audit's evidence as `pqz_anon_audit_export`'s output and `pqz_anon_audit_import`'s input. A
limit is held against what the command would take or print: a proof is hex text in a record, twice its bytes (the
draft's note on the evidence says about 400 KB a link where §28.9 counts about 200 KB of bytes), so the test computes
the text's length from the set's `max_proof_len`. A view key never passes an argument or the output (Task 9), so it is
not among them.

- [ ] **Step 1: test** as above, with its control (a bounded call that fits has its command). Red: the calls
  carrying a handoff or an auditor's import are neither, and the dedication confirms have no command yet.
- [ ] **Steps 2–4:** the rows; green; G-cli. The task's commit body lists the excluded calls and each value's
  largest size, so the owner sees what question 3 costs (open point 4).
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `limit-row-dropped` (one limit-excluded call given a command),
  `limit-row-unneeded` (a fitting call excluded by the limit), each killed by the test.
- [ ] **Step 6: Commit** `pqz-pool L6 T3: the limits decide the excluded pool calls`.

**Closes:** §28.9's limits paragraph; revision 3's row R2-6.

## Part B — the commands

Every task of this part has the same frame, stated once. **Files of each task,** unless it names others: Modify
`clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`. **Required of each command:** its name is the
call's (CLI-SDK-0017); its options are the call's named inputs and nothing else; `--json` prints the SDK's answer
with named fields (CLI-CMD-0002); a refusal prints the SDK's code and exits with the fixed code (CLI-CMD-0001), each
of the call's refusals of PQP-0116's last column shown once through the binary beside a call that succeeds; a
command on the confirm side prints the SDK's review (PQP-0114's row for the step among its lines, every fee, the
SDK's warnings as it gives them) before it asks, and answered `n` signs, sends and releases nothing
(`NotConfirmed`; local proving for the preview is OPL-0007's, and the cooperative exit's owner proof runs only after
its own `y`), answered `y` runs once (§28.11 row 3; review P-5); no flag takes a secret; a call Task 3 excluded has no command and its tests
wait with it. **Steps of each task:** tests first (red: `UnknownCommand`), the rows, green, G-cli, the task's
mutants, the commit; the temporary `EXCLUDED` rows of Task 2 for these calls are removed in the same commit.

### Task 4: The reading commands (PQP-0122; PQP-0116's availability, scanning, read and check rows)

**Waits for:** L4 Tasks 10, 11, 12, 14, 17, 19; Tasks 2, 3.

**Required properties:** commands for `pqz_anon_availability`, the scan and the notes, the published request's
read, the custody check and the opening's import, each on the side Task 2 gave it; the availability prints the
SDK's answer as it is (available or not, the continuation that does not fit, the largest fitting quorum) and the
CLI computes no fit of its own; a note is printed with the SDK's state under its name (PQP-0117's states;
`unknown` and `unverified` as those words, never a number; a view handle's notes as the SDK's tier display,
"watched" or "received; this handle does not report spend status", never a balance); the import's result goes to
the command's output and exit code only, and after it the CLI makes no request (§28.9's last row): the fake
chain's request record is equal after a merged opening and after `OpeningRefused`, and equal after a scan that
accepted a note and one that accepted none. **The ASP lists** (§28.9; controller call 2026-12-13; review P-7): the
scan's command takes one file the user names per posted root's whole leaf list, on the user's command, whatever the
wallet's notes match; each file is read within the wallet's size limit that the command hands the scan, refused
above it before any parse (`FileTooLarge`) or when it cannot be read (`FileUnreadable`), and passed to
`pqz_anon_scan` as its named input; the CLI parses nothing of it; a note is printed as the SDK classifies it ("no
verified witness", "spendable using an older root" with its line, `AspListRefused` by its code). A file the command
refuses is refused alone: its name and code are printed, nothing of it is handed to the scan, the other lists are,
and the scan runs (round-3 reread P3-4). Tests: a missing, an oversized and a malformed newer list, each beside a
valid older one whose list includes the wallet's note: the file's code (`FileUnreadable`, `FileTooLarge`) or the
SDK's `AspListRefused`, and the note printed "spendable using an older root" with its line, in all three; the same
three with no usable older list: "no verified witness"; a valid newer list as the control.

**As drafted (2026-12-26).** The commands are those of this task's row in [§ The SDK as drafted](#the-sdk-as-drafted):
with the calls the text names, `pqz_anon_versions`. The availability's answer has four parts, each printed as given:
available or not, the continuation that does not fit, the largest fitting quorum, and `unreached` (no signer list the
token accepts is reached from this configuration), which is printed in the SDK's words and never folded into "not
available". The scan's answer names the lists it dropped by their place in the call: the command prints each with the
file the user named at that place. `PoolIndexRefused` on the notes' read is printed by name with the SDK's line (scan
again); the CLI starts no scan. The custody check is Task 20's call and its command alone waits for that task joined:
it takes the `msig`, the role, the record asked by its named fields (a deposit's with the payee the cosigner is shown)
and the attestation, prints the SDK's answer and approves nothing itself; `CustodyAttestationRefused` by name beside a
check that holds. Mutants `availability-unreached-dropped` (the fourth part not printed),
`asp-refused-place-without-file` (a dropped list printed without its file's name), `notes-index-refused-rescans` (the
CLI scans on that refusal), each killed by its test.

**A line that does not read** (PQP-0117's Change of 2026-12-27, points 2 and 4; SPECIFIED, text on `pqz-pool-l4-draft`
since `41e34ae98` and not yet on this branch). **Waits for L4's second pull request:** at `41e34ae98` the scan still
reads a discarded line afresh by itself, which the Change forbids, and the state and the reread below have no code.
Required once they have: the scan and the notes print such a line in its own state, `waiting`, by that word, with no
amount, no balance and no second name, and go on with the lines after it; a view handle's scan (Task 9) and the
auditor's scan (Task 10) print their unread result the same way. **No command offers a reread:** none runs one for the
user, and none prints a hint, a prompt or a next step that names one, on a `waiting` line, after a refusal or in the
exit text. The user's own full reread is a call the SDK does not have: its command and its list row come with the call
and not before (§28.8), as one command per pool scope that takes its source list as the scan does. Test: for a record
that reads and one that does not, the fake chain's request record is equal in this process and in the next one on the
same user profile, and both outputs of the second case hold no line that names a reread. Mutants
`waiting-line-as-zero` and `waiting-line-offers-reread`, each killed by that test.

- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `asp-file-unbounded` (the size check removed), killed by the oversized
  test; `asp-bad-file-stops-scan` (the command
  returns at the first refused file), killed by the three older-root cases; `import-follow-up-read` (one read added after a merged import), killed
  by the equal-record test; `notes-unknown-as-zero` (the `unknown` state printed as 0), `availability-refit` (the
  CLI prints "available" from a figure of its own), each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T4: the pool's reading commands`.

### Task 5: Requests, the KEM version, the dedications, the registration's switch (PQP-0116's rows; PQP-0126)

**Waits for:** L4 Tasks 13, 14, 15; Tasks 2, 3.

**Required properties:** commands for `pqz_anon_request`, `pqz_anon_publish_request`, `pqz_anon_publish_kem` and
`pqz_anon_dedications_confirm` (class `sign`; its entries one flag repeated, Task 3);
the registration command that exists gains the
`payment_kem.pqz_pool` switch as the struct's named field, its default the SDK's (the shared registration row:
built once by whichever pool round comes first, here only PQZ's field and test); the first-receive path of a
request (version 1's `setPaymentKemKey` sent first) passes the confirm with PQP-0114's row before anything is
sent, and the request follows only as the SDK does it; a KEM version's republication of a published or pending request is
the SDK's second confirmation, printed and asked, never implied by the first; answered `n` there, the command
prints the earlier operation's id and its SDK state (the KEM record sent or landed) and the refusal's detail names
only the declined step, never "nothing was signed or sent" (review P-6); a published request shown as pending
is printed as the SDK's state, with the SDK's line that anyone may land a pending one; the dedications' confirm
prints the entries the SDK shows before they are added. The registration command (`account prepare-register`; owner 2026-12-13: the user sees the review and the quote
first, then decides to sign) calls the SDK's `review_register` (ZAP-0077's row; L4 Task 15), prints every write it
returns in order, a `cacheExpandedKey` part and a `setKemKey` fill included, with its rows (PQP-0114's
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
(`calls.rs`; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; review Z-3's twin; round-3 rereads P3-1, Z3-3's twin). A republication answered `n`
also prints PQP-0116's payment notice and any pending signature warning.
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

**As drafted (2026-12-26).** `clients/scaas-cli/src/main.rs` is among this task's files where the Zether round has not
built the path ([§ One surface for both pools](#one-surface-for-both-pools)). A receive is a plan of steps, not one
operation: `pqz_anon_publish_kem`, `pqz_anon_request` and `pqz_anon_publish_request` sign nothing and return the
receive plan's object; `pqz_anon_receive_quote` quotes its first step (none: the step sends nothing);
`pqz_anon_receive_submit` signs and sends that step on the plan's own terms as the user confirmed them
(`ConfirmationMissing` for other terms; `PreparedUnknown` when the steps changed since the plan was shown, it was
submitted before, or it is the other pool's). Required: one-shot, the command of a planning call prints the plan's
steps, review and terms and the quote, asks once, and on `y` submits with exactly the terms it printed; `n`: zero
signatures and sends. In a session the plan is kept under its name and each of the object's calls is a command on it.
The later steps are owed: the command prints what the submit's answer says is owed; `pqz_anon_receive_owed` lists the
owed calls (it reads nothing from the chain); `pqz_anon_receive_next` plans the next step, to be shown and confirmed
again; `pqz_anon_receive_resume` sends it only on the confirmation the same process still holds, so in a new process
it is `ConfirmationMissing` and the user goes through the next step's command. Where the text above says the SDK's
second confirmation of a republication, read: the next step's plan, shown and confirmed. A request with a hidden
payout on a UA without a key at the token's scope is `PayoutBundleNotCurrent`. `pqz_anon_dedications_confirm` refuses
1,025 entries by `Argument`, passed as 1,025 flags. The registration's commands exist: this task reads the tree
first and adds only what its tests show missing, the `payment_kem.pqz_pool` switch among it. Tests: the two refusals
by name, each beside its control; a next step in a second process: the resume refused with zero sends, the next step
shown, asked and sent; in a session, the same step by the resume in the process that submitted the call: sent (the
control). Mutants `receive-submit-other-terms` (the command passes terms it did not print) and
`receive-resume-reconfirms-itself` (on the refusal the CLI plans the next step and submits it unasked), each killed by
its test; where the Zether round built the path, both are run on this pool's commands.

- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `register-signs-before-confirm` (`prepare_register` called before the
  answer), killed by the signature count; `republication-n-says-nothing-sent` (the shared "nothing was signed or
  sent" detail), killed by the republication test; `first-receive-no-confirm` (the KEM record sent before the answer),
  `republication-not-asked`, each killed by row 3's test on the counters; `register-later-n-loses-ops` (the loop's
  shared refusal at a later write), `republication-n-warning-dropped`, `register-review-not-the-sdks` (the row
  built in the CLI), `register-signs-another-review` (a second `review_register`'s value signed, not the one printed), `register-review-omits-a-write` (a `cacheExpandedKey` or `setKemKey` write not printed before the answer), `register-n-says-nothing-signed` (the shared detail after `prepare_register`), `register-n-counts-kem-unsigned` (the detail naming a payment KEM record where none was signed), `register-session-handle-loses-context` (`account submit-registry-write`'s refusal the shared one), `register-session-quote-loses-context` (a refused session quote printed without the registration's detail), `register-fill-only-names-a-signature`, each killed by its test; `register-switch-default-in-cli` (the
  switch defaulted in the CLI), killed by a test that compares the command's default against the SDK's.
- [ ] **Step 6: Commit** `pqz-pool L6 T5: requests, KEM versions, dedications`.

### Task 6: The deposits (PQP-0116's hidden, step-2 and public deposit rows; §10)

**Waits for:** L4 Tasks 18, 19, 27, 28, 29; Task 2; Task 20 joined for the cells of an `msig`'s deposits, which alone
wait.

**Required properties:** commands for `pqz_anon_deposit_hidden`, `pqz_anon_deposit_complete` and
`pqz_anon_deposit_public`, the payee as a request, a payee UA alone, or none; the review shows what the SDK gives
(PQP-0114's step-1 row with its mode lines; that step 2 follows unsigned); the hidden deposit is one operation
over its transactions and is printed as the SDK's rows of one group; `pqz_anon_deposit_complete` has no refusal of
its own ("it waits") and its command prints the SDK's state, never an error for a step 2 not yet landed; the
SDK's refusals before step 1 (`AnonDepositUnavailable`, `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`,
`SubmitPathNone`, `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`) by their
names with zero sends; a token of another set answers `PqzSetMismatch` with zero sends (Global Constraints).

**As drafted (2026-12-26).** With the three deposits: `pqz_anon_payee_terms`, a reading command (the payee's terms for
the person to confirm, which a deposit takes back as its confirmed input: other terms than the confirmed ones are
`Argument`). Step 2 has answers and refusals of its own, so "it waits" above reads: `pqz_anon_deposit_complete` takes
the deposit's number and the last block the caller names and answers that the note is in the pool (`Landed`), that an
operation of it is out and may land yet, with that operation's id (`Waits`), or an operation to send (`Ready`), which
the command reviews, quotes, asks for and submits as any. The first two are printed as states with the exit code of
success, never as errors, and the command is run again until the answer is `Landed`. Its refusals by name, nothing
proved or sent: `Argument` (no signer, a deposit that is not this UA's hidden one in the last scan),
`SignerPathUnconfigured`, `NoFittingPath`, `PqzOpeningUnsupported`. The hidden deposit's own gain
`SignerPathUnconfigured`. An `msig`'s deposit is `Argument` until Task 20; its cells are built by a member, attested
(Task 8's command), checked by a cosigner (Task 4's command) and approved with the `msig`'s built member-signature
commands, landing once, beside an attestation made for another deposit, where the check is `CustodyAttestationRefused`
and the test makes no approval. Tests: step 2 on a landed deposit, on one whose operation is out (its id printed, zero
sends) and ready (`n`: zero sends; `y`: one). Mutants `complete-waits-sends-again` (the CLI sends the operation that
is out again) and `deposit-terms-not-the-shown` (the command reads the terms again after the answer and passes those),
each killed by its test.

- [ ] **Step 5: Mutants** (`POOL_TASK=6`): `deposit-confirm-after-submit` (the submit moved before the answer),
  killed by row 3's test on the counters; `complete-waiting-as-error`, killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T6: the deposit commands`.

### Task 7: The withdraw, its relayers, the self-relay, the committed fee (PQP-0116; PQP-0093)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/main.rs` only if the SDK asks a second confirmation the
shared path cannot print; `tests/cli.rs`

**Waits for:** L4 Tasks 30, 31; Task 2; question 1 of §28.12 (planned: today's `--yes`).

**Required properties:** one command for `pqz_anon_withdraw`, its options the call's named inputs (the note, the
recipient, the payout, `change`, and the relayer and fee as the caller's override); the review prints the relayer
and fee the SDK's quote read from the announce, every fee (`fee`, `feeB`, `feeL`) with its recipient, the number of
transactions, and under `CREATOR` the kept or passed change, as PQP-0114 lists them for an approved spend; a
self-relay is sent only after the confirmation that names the link is printed and answered, apart from the
review's confirm if the SDK gives it apart; a rebuild for another relayer at a new fee prints the new fee and asks
again (PQP-0093: "each new fee shown and confirmed again"), and without that answer nothing of the second build
leaves; answered `n` there while the first attempt is live, the command prints the first attempt's operation id and
its SDK state and the refusal's detail names only the declined rebuild, never "nothing was signed or sent" (review
P-6); the state "committed fee below every quote" is printed by its name with the exits the SDK lists, and an
exit is sent only on the user's own command and answer, never by the CLI; a job's waiting reason is printed as the
SDK's hint, never as an end; `AnonContinuationUnfit`, `PayoutBundleRequired`, `PayoutBundleMismatch`,
`AnonRequestForeign`, `KemHashMismatch` by name with zero sends. Under `--yes` the built behaviour is today's
(§28.12: `--yes` answers every confirm but a seed's reveal) until question 1 is answered, and one test pins exactly
that, so the answer moves one test.

**Added (re-review 5, L6-13).** The chosen change `q` (PQP-0093's chosen change, CLI-QR-0002) is a named option of
`pqz_anon_withdraw`, passed to the SDK unchanged. Under `CREATOR`, from a note of 100 with a payout of 91 and `q = 7`: at fee 2
the command sends (the control); with the next relayer at fee 5 it prints `Argument` and sends nothing, and never
sends or proposes 4 unasked. Mutant `cli-drops-chosen-change` (the option parsed, not passed to the SDK), killed by the fee-5 case.

**Added (re-review 6, L6-15; Codex and Opus L6-15).** The CLI's revision path is `op revise --op <id>` on a pool
withdraw row: `--change <q>`, `--payout <w>` or both, named by the user and never proposed by the CLI, passed
unchanged to the SDK as the input of the kept operation's re-confirmation (PQP-0093, CLI-SDK-0009), never a call of
the SDK's withdraw. For the revised build it prints both outputs and every fee (`fee`, `feeB`, `feeL`) with its recipient,
with the earlier attempt beside it while that is live, and asks; `--yes` answers that prompt as above and never chooses a revision. Tests on the
fake chain, from the fee-5 `Argument` after a fee-2 attempt that timed out and is still live: `op revise --op <id> --change 4`
and, in a separate run, `op revise --op <id> --payout 88` (`q = 7` kept) each print both outputs and fee 5; answered `y`, one
send, both attempts in one operation group (`op state` prints both attempts under its group id);
answered `n`, zero new sends and the earlier attempt still printed live. Mutants `cli-revise-starts-a-new-withdraw`
(the revision sent as a new withdraw call), killed by the operation count; `cli-revise-drops-the-revision` (the
options parsed, not passed), killed by the `--change 4` case.

**Added (re-review 7, Codex L6-15 = Opus L6-17, Codex L6-16, Codex L6-17 = Opus L6-16).** `op revise` is the
command of the shared SDK call `Op::revise` (L4 Task 31 states its properties; one subcommand per SDK call,
CLI-SDK-0017; confirm class `op`: the call returns the revised attempt as an operation object, which the
CLI quotes, reviews, asks for and submits); the CLI adds no logic, and Task 13 binds the call in every
surface as it binds `Op::end_preview`. The operation is named by `--op <id>`, never by position. With two live
withdraw operations, `op revise --op <id> --change 4` revises the named one, and `op state` prints the other
unchanged (its attempts, fee, outputs and state). After a job of the operation has read `dead` (PQP-0092),
`op revise --op <id> --payout 88` prints the SDK's `Argument` by name with zero proofs and sends, prints the earlier
attempt still live, and names this task's withdraw command as the path. In a separate run, that withdraw command with
`--payout 88 --change 7` at fee 5 is a new operation under its own group id. It sends once, and the earlier attempt
is still printed live. Mutant `cli-revise-after-dead-starts-a-withdraw` (the CLI calls the withdraw itself on that
refusal), killed by the operation count of the `dead` case.

**Added (re-review 8, Codex L6-21, Codex L6-22).** The guidance after a refusal comes from the SDK's operation and job
state, never from the `Argument` code alone: the withdraw command is named only when a job of the operation read
`dead`. Tests: `op revise` on the `dead` case, on a landed operation and with mismatched amounts each print
`Argument` by name, also under `--json` with the same code, and only the `dead` case names the withdraw command;
mutant `cli-guidance-on-every-argument`, killed by the landed case. In a session, `op revise --op <id> --change 4`
prepared and quoted while live, then a job of the operation reads `dead`, then `op submit`: `Argument`, no attempt
added and zero sends, the kept choice unchanged; the same with the operation still live, one send, the control; L4's
mutant `revise-checked-at-prepare-only` is killed by it too.

**As drafted (2026-12-26).** The withdraw is five calls and the three of `Op`. `pqz_anon_withdraw_relayers` lists the
relayers with their fees for the payout's form (`SubmitPathNone`: none). `pqz_anon_withdraw` takes the carrier as one
named input: a listed relayer with its fees as shown or the caller's own figures, or the user's own account at fee 0
with the person's choice of the link; "the relayer and fee as the caller's override" above reads so. Public or hidden
is the payout's form in the same call. Another relayer is not a second call of the withdraw: `pqz_anon_withdraw_next`
takes the operation's id and prepares its next attempt, for a relayer the caller names or for the next of the list
that holds no job of it and no attempt of it that can still land (one it refused at its intake among
them: built in `77e0cc64c`, with which this task's test of the list gone round moved), the earlier attempts that can still land beside it in the review (`NoFreeRelayer`: every one
holds one; `Argument`: a job of it read `dead`, it ended, or a chosen change the new fees do not leave, where `op
revise` is the path; `WalletLocked`: the wallet's pool was not opened in this session). Where the text above says "a
rebuild for another relayer", read that call's command. `pqz_anon_withdraw_state` tells the withdraw over all its
attempts from the pool's records at the final block; a gateway's report stands beside an attempt and ends nothing.
What the first spend owes, the auditor link and then step B, is `pqz_anon_withdraw_owed`: one transaction a call, sent
by the next relayer, by anyone who has its bytes, or by an account the person names; it answers `Landed`, `Waits`, an
operation to send, or that the fee the first spend fixed is below every relayer's quote, with the exits it lists. That
last answer is the state "committed fee below every quote": printed by its name with the listed exits, and an exit is
taken only by the user's own run of the command that names it. The self-relay's confirmation is an input of
the prepare (as built at `2977dd645`): a withdraw built for the user's own account names it in the carrier with the
link's answer (`ConfirmationMissing` without it, nothing proved) and is sent by `Op::submit`; a continuation at
`relayer = 0` goes from the person's own account only through `Op::submit_linked`, whose confirmation names that
account (`ConfirmationMissing` for none or for another; `Argument` for an operation that is no pool entry); the linked
resend is Task 27's for this pool. Required: the link's choice, in the carrier
and in an owed step, is set from the answer to the prompt that prints the link, and from nothing else; the commands of
the two linked calls print the payer's address beside the withdrawal, ask, and pass that printed address and no other;
the one-shot withdraw whose carrier is the user's own account ends in the linked submit after that prompt, never in
the generic one. Refusals by name, nothing proved or sent: with those the text names, `SignerPathUnconfigured`,
`NoFittingPath`, `SubmitPathNone`, `ConfirmationMissing`, `NoFreeRelayer`. Tests: each answer of the owed call through
the binary (the two that send nothing; the fee state with its exits and zero sends; the ready one answered `n` and
`y`); a first spend that owes two transactions, the command run until `Landed`, `op state` printing three rows of one
group; the next attempt beside a live first one; the own-account carrier without the link's answer:
`ConfirmationMissing`, zero sends (with it: the control). Mutants `owed-exit-taken-unasked` (the CLI runs a listed
exit), `linked-set-without-the-prompt`, `linked-payer-not-the-printed-one` (the link filled from the quote after the
answer) and `next-on-argument-starts-a-withdraw` (the CLI calls the withdraw when the next attempt is refused), each
killed by its test.

- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `self-relay-link-not-printed`, `rebuild-fee-not-asked`,
  `committed-fee-exit-sent-unasked`, each killed by its test (`n` at that prompt: zero sends of that build; `y` as
  the control); `rebuild-n-says-nothing-sent`, killed by the test that reads the live first attempt's id and state.
- [ ] **Step 6: Commit** `pqz-pool L6 T7: the withdraw command`.

### Task 8: The ragequit, the cooperative exit, the resend, the custody attestation (PQP-0116)

**Waits for:** L4 Tasks 12, 17, 32; Tasks 2, 3; Task 20 joined for the cell of an `msig`'s ragequit and Task 21 joined
for `pqz_anon_resend_opening`, whose command alone waits.

**Required properties:** commands for `pqz_anon_ragequit`, `pqz_anon_ragequit_prove` (the two shown terms, the
deposit's depositor and the note's value, among its inputs; its output the handoff's named fields and the proof),
`pqz_anon_ragequit_sign` (the handoff an ordinary value; `HandoffMismatch` by name before anything is signed),
`pqz_anon_resend_opening` and `pqz_anon_custody_attest`, each on the confirm side, each unless Task 3 excluded it
(a call excluded by the limit keeps its class and its reason; nothing is built to carry its value another way:
question 3); the cooperative exit's owner proof is approved, not signed, and still passes the confirm with
PQP-0114's row before the proof runs; answered `n`, no proof job runs and no handoff is
in the output (round-3 reread P3-5); `AnonExitUnfit` by name with zero sends; the resend's bytes are the
command's output ("the bytes for any off-chain channel") and the CLI sends them nowhere.

**As drafted (2026-12-26).** The ragequit's payout is a named input, public units or a credit of the depositor's own
PQZ account, and the depositor's key signs at the submit. Its refusals by name with zero sends: with `AnonExitUnfit`,
`SignerPathUnconfigured` and `NoFittingPath` on an `OFFCHAIN` token (PQP-0098 says when each is decided),
`GasUnquoted` (no figure prices a hidden one), and `SubmitPathNone` at the submit. A hidden exit refused by one of
them may still go as the public one: the command prints the refusal with the SDK's detail and starts nothing, the
public exit being the user's own run. The owner's half takes what the owner was shown as its confirmed input: the
command passes the terms it printed and no others (`Argument` otherwise, nothing proved). `pqz_anon_resend_opening`
and the custody attestation are not public at the draft: their commands wait for Tasks 21 and 20 joined; the
attestation's command prints the record's decoded fields as the SDK returns them, then asks, and `n` signs nothing.
Mutants `ragequit-hidden-refused-goes-public` (the CLI prepares the public exit on a refusal of the hidden one),
`ragequit-prove-terms-not-the-printed`, `custody-attest-signs-before-the-answer`, each killed by its test.

- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `ragequit-prove-no-confirm`, killed by row 3's test (the heavy-job
  count at `n`); `resend-sent-by-cli` (one request added after the resend), killed by the request record.
- [ ] **Step 6: Commit** `pqz-pool L6 T8: ragequit, resend, custody attestation`.

### Task 9: The view key's file (PQP-0122; PQP-0126; §28.11 rows 4 and 5; review X-6)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/config.rs` or `src/main.rs` (the file's write and read),
`tests/cli.rs`

**Waits for:** L4 Task 16; Task 2.

**Required properties:** the export prints PQP-0114's row (the tier, the UA, its general terms) and asks before
the SDK returns bytes; it writes the bytes to a new file the user names, created in one step, exclusive and
owner-only (`O_CREAT | O_EXCL`, mode `0600`, as `write_new` in `clients/scaas-profile/src/export.rs`): an existing
path or a symlink there is refused (`Argument`), the destination left unchanged and nothing written (PQP-0122;
review P-1); and to nothing else: not
stdout, not stderr, not `--json`, not an error's detail (the `--json` answer names the file, the tier and the
scope, no byte of the key); the import reads a file or a descriptor (stdin among them), never a flag's value or
the environment, and takes the chain whose registry it checks and the watched UA as named inputs (the notice's `<ua>`; bytes of
another UA are the SDK's `Argument`; round-3 reread P3-2); before `pqz_anon_view_key_import`
is called the import prints PQP-0126's notice (the nodes read learn this device watches `<ua>`, at import and at
each later scan of a shared or full handle) and asks, so answered `n` nothing is read (review P-3); a one-shot command reads
its confirmation from stdin (`answer` in `clients/scaas-cli/src/main.rs`), so when the key comes from descriptor 0
the notice is answered by `--yes` or on the terminal, never from stdin, with neither the command is `NoTerminal`
and nothing is read, and the command's buffered text reader takes no byte of the key (the raw unbuffered reader
alone reads it); in a session descriptor 0 is `Argument` and a descriptor read before is `SecretFdReused`, as for
every secret (round-3 reread P3-3); Task 17 writes the view key's exception to "one line, at most 4,096 bytes" into
`docs/clients/scaas-cli.md`; the key is read
as raw bytes into a wiped buffer bounded by the wire form's largest length (`ua-rs`'s constant for the tier, not a
number in the CLI), from the file and from a descriptor alike, not as the CLI's 4,096 B secret line (`SECRET_MAX`;
review Z-7's twin: a shared key with 26 dedication entries is already over it); the import file is bounded and
refused by name (`FileTooLarge`, `FileUnreadable`) and refused when readable by group or others, as the CLI's
credential files; the import prints the SDK's display (every registered version with its status); `AnonTierRefused`
by its name for a tier or scope above the handle's, `Argument` for a dedication list the SDK refuses; the key's
bytes are held in the type the CLI uses for a secret and wiped. The file's write and read through the CLI are
built once by whichever pool round comes first; the second adds its command and its tests over the same path.

**Restated from the spec (round 2):** PQP-0122 (verdict P-1; round-2 reread, the twin of Z2-3): the export and the import each print `check`, the wire form's last field, as 64 hex digits (the only part of the bytes printed); the command of `pqz_anon_view_key_check_confirm` shows the imported handle's `check` and needs a confirm. Tests (§28.11's view key row): the export's bytes before `check` on stdout, stderr or `--json` fail; `check` missing from either output, or differing from the SDK's value, fails (both printed as the control); the confirm answered `n` confirms nothing.

**As drafted (2026-12-26).** The export is two calls. `pqz_anon_view_key_terms` returns what the user is shown and no
bytes: `check`, `ua-rs`'s terms (what the key reads, its dedications) and the SDK's lines on what the publication of a
payment KEM version decides about these bytes. `pqz_anon_view_key_export` returns the bytes (`SecretBytes`) only for
the `check` it is handed. Required: the export command prints the terms and the lines, asks, and hands the export the
`check` it printed. An export may come from a wider imported handle in place of the set's own spend handle: in a
session, by that handle's name. The notice is a call too, `pqz_anon_view_key_import_notice`: the import command prints
its answer, the SDK's words, and sets the import's `told` from the answer to it and from nothing else
(`ConfirmationMissing` without it, before any read). An imported handle lives in its process: in a session it is kept
under its name, and the handle's `scope` and `shown` and its own calls (`pqz_anon_view_scan`, `pqz_anon_view_notes`,
`pqz_anon_view_import_opening`, `pqz_anon_view_request`, `pqz_anon_view_dedications_confirm`) are commands that take
that name; a one-shot import prints `shown` (the `check`, whether these bytes were compared here before, the versions
with their use, whether the handle issues nothing on this chain) and keeps nothing. No spend call takes a handle, so
that half of the tier's refusal is the handle's type (a test over the command list: no spending command has an input
for a handle); `AnonTierRefused` stays the code of an export above the handle's tier or scope and of a request under a
version not published yet. Mutants `viewkey-export-other-check` (the export handed a `check` the command did not
print), `viewkey-told-without-answer`, `viewkey-notice-not-the-sdks` (the CLI prints words of its own),
`viewkey-lines-not-printed`, each killed by its test.

- [ ] **Step 1: tests** (§28.11 row 4): the export's bytes searched in stdout, stderr and the `--json` line (a
  known key under the test's fixed seed); the created file's mode; an import given the key as a flag's value and
  through the environment refused (`Argument`), the same by a descriptor accepted; a group-readable import file
  refused; an export to an existing `0644` file and to a symlink each refused (`Argument`) with the target's bytes
  and mode unchanged, a new path as the control; the import's notice answered `n` with the RPC recorder empty, `y`
  as the control; the notice's UA equal to the named
  one, and bytes of another UA refused `Argument`; the registry read the import makes recorded with the named UA as
  its key, and bytes of another watched UA making no read before their `Argument` (round-5 reread Z5-5's twin); the key on descriptor 0: a 1,024-entry key under `--yes` imported
  (the control), and with neither `--yes` nor a terminal `NoTerminal` with the RPC recorder empty and no byte of
  the key taken as an answer; the key on another descriptor with `y` and with `n` on stdin; the key piped on descriptor 0 with a pseudo-terminal as the controlling terminal and no `--yes`: `y` typed there imports (the control), `n` typed there leaves every byte of the pipe unread and the RPC recorder empty (round-4 reread P4-6); in a session
  descriptor 0 refused `Argument`; a descriptor read before refused `SecretFdReused`; a 1,024-entry export round-tripped through the file and through a descriptor;
  `no_secret_flag_exists` over the pool's flags (row 5). Red: `UnknownCommand`.
- [ ] **Steps 2–4:** implement, green; G-cli.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `viewkey-in-json` (the bytes added to the answer), `viewkey-file-0644`
  (the mode widened), `viewkey-overwrites` (`create_new` dropped: an existing file or a symlink written through),
  `viewkey-import-before-notice` (the read made before the answer), `viewkey-answer-from-key-stdin` (the
  notice's answer read from stdin while the key is on descriptor 0), `viewkey-fd0-needs-yes` (the terminal's answer never taken for a key on descriptor 0), `viewkey-lookup-by-bytes-ua` (the registry read keyed by the UA inside the bytes, made before the mismatch is refused), `viewkey-import-flag` (a flag accepted),
  `viewkey-export-before-confirm`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T9: the view key's file`.

**Closes:** PQP-0122's view-key clause; §28.11 rows 4 and 5.

### Task 10: The issuer's, the ASP's and the auditor's commands (PQP-0116's last rows)

**Waits for:** L4 Tasks 29, 33; Tasks 2, 3; Task 20 joined for the cell of a root posted by an `msig`; Task 23
joined for the command of an auditor's read of a balance entry; Task 24 joined for the scan's cells of an
`msig` auditor, of an own-key token and of a taxed payout.

**Required properties:** `admin` commands for `admin::pqz_anon_exclude` and `admin::pqz_anon_post_asp_root`, named
after the SDK's calls, each with PQP-0114's row (as `S/ua-rs.md` PQP-0114 gives them; review P-8) before it is
signed; a pending deposit's exclusion prints the row's line that it only bars the later insertion;
the relayed exclusion (the router's `mtxPqzPoolExclude`) follows `op state` as every router operation; commands
for `pqz_anon_audit_scan`, `pqz_anon_audit_export` and `pqz_anon_audit_import` under the group the SDK's module
gives them, the three unread cases of PQP-0036 printed as the SDK names them, never as 0 or a blank; the auditor's
commands take the auditor's own key as the CLI takes every key, never a pool handle (open point 6 for the
export's form); one more command, outside the pool's group, for Task 23's call: the entry by its chain, token,
`fromUA` and `sendCounter`, no flag for a kind or a leg, an unreadable copy printed as the SDK names it and a 0
leg as 0. **Both audit commands, the scan's and that one, take the acceptance of an own-key token's exposure
as an input** (ABS-0017; Tasks 23 and 24): an explicit input for the token the command names, asked in words
that say what is exposed, never a default or a setting; without it the command prints the SDK's refusal, and
with it the exposure the answer says. Last step of Part B: `one_command_per_sdk_call_both_ways` is green with no
pool file left out of `sdk_calls`. Task 2's temporary names that are left then are those of Tasks 16 and 26 and of
a call lane S has yet to join; they end at Task 26's last step, not here.

**As drafted (2026-12-26).** The exclusion's answer has two forms, the ones both pools' calls give, and nothing is
signed in either: the holder's own transaction (a review and a native quote, sent by `Wallet::submit_native_send` once
the review is confirmed) and the router's entry (an operation, quoted and submitted as any). Required: the command
confirms each form by the path the CLI already has for it. Refusals by name: `Argument` (a pool that is not
`CHAIN_DERIVED`, a deposit it does not hold or that is excluded, a zero reference, a fee, a key of no kind the call
takes; for the root, a pool that is not `NAMED_ASP`, a key that is not its `aspUA`'s, a root that is no pool element)
and `SubmitPathNone`. The audit's three calls take one request: the auditor's UA key, the chain, the token and, on an
`OFFCHAIN` token, the block its link transactions are looked for from, a named input the command passes and never
chooses. `pqz_anon_audit_export` asks no node and returns the kept links' evidence, public data;
`pqz_anon_audit_import` takes it in the place of the chain's history; whether either is a command is Task 3's test. At
the draft an own-key token without the opening is `PqzOpeningUnsupported`, refused whole, and the request has no
acceptance input: that input and the cells it opens are Task 24's, and the commands gain it at that join. Mutant
`audit-from-block-defaulted` (the CLI fills the block), killed by the command run without it: the CLI's `Argument`, no
node asked.

- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `exclude-signed-before-row` (the exclusion signed without its review),
  `audit-unread-as-zero`, `audit-acceptance-by-default` (an audit command passes the acceptance unasked), each
  killed by its test; `pool-call-without-command` (one pool row removed from
  `calls!`), killed by `one_command_per_sdk_call_both_ways` (§28.11 row 1).
- [ ] **Step 6: Commit** `pqz-pool L6 T10: the issuer's, the ASP's and the auditor's commands`.

**Closes (Part B):** PQP-0122 on `PRECOMPILE` tokens; §28.11 rows 1, 3 and 5.

### Task 11: A pool operation's state through `op` (§28.9's send row; PQP-0116 "When an operation ends"; S3)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; `src/calls.rs` or `src/main.rs` only where a test goes red

**Waits for:** L4 Tasks 2, 26, 31; Tasks 6–8.

**Required properties:** a pool command waits at most 30 s for the SDK's state and prints it; `op state` prints a
pool operation as the SDK gives it: one row per attempt and per transaction, the rows of one operation under their
group id (OPL-0001's Change of 2026-12-09), each in the SDK's state, on each terminal fact (landed, consumed,
expired) and while live; a `CREATOR` withdraw consumed by the depositor's ragequit is printed as the SDK's
"consumed" with the note revoked, never as landed or paid; a row past the wait, or whose send answered an error,
is never printed as failed or cancelled and never exits with a code that reads as "not sent" while it may land; a
gateway's status or waiting reason is never printed as an end; the CLI offers no cancel for a pool operation: the
commands that cancel or hand off an operation answer what the SDK answers for a pool row and send nothing;
`op resume` on a pool row does what the SDK's `resume` does and nothing more (the step-2 retry and the renewal are
the SDK's steps of `resume`, the L4 plan's controller call 3; the CLI runs no loop). `op resend`, `op
resend-imported` and `op resend-linked` on a pool withdraw row built for a gateway, with the user's own account as
the path, print the SDK's `Argument` by name with its detail and send nothing: the CLI asks nothing first, since no
answer could send those bytes from that account (the spec's
["The own account"](../specs/2026-11-30-pqz-anonymity-sdk.md#own-account), `resend`, case (a); controller call
2026-12-28).

**As built (`612cb727b`), and what was drafted.** The draft of 2026-12-26 expected `ConfirmationMissing` from `op
resend` and `op resend-imported` and a send on `y` from `op resend-linked`. That is the Zether pool's withdraw, whose
bytes any account can send; a PQZ withdraw names its relayer and the token takes it from that address alone
(PQP-0026), so the built answer, `Argument` with nothing sent, is the right one and this task's test holds it for the
three commands. The own account comes by the next attempt (`pqz_anon_withdraw_next`, Task 7's command) and by the
option of Task 29, and the resends that do ask (an entry that names no sender, case (d)) are Task 29's tests, after
Task 27 has the SDK take them. A withdraw's state over its
attempts is `pqz_anon_withdraw_state`'s answer, printed by its own command beside `op state`: each attempt with the
contract function it calls (the first spend's, step B's, the link's), its state by a chain fact alone, its relayer and
fee, and what its gateway reports as a hint; `dead` with the SDK's line that a new withdraw is a new call. What `op
resume` does on a pool row is read from the merged `resume`: at the draft a spend's later transactions are prepared by
`pqz_anon_withdraw_owed` (Task 7) and step 2 by `pqz_anon_deposit_complete` (Task 6), each a call of its own; the test
pins what `resume` does, and the CLI adds no loop over those two.

- [ ] **Step 1: tests** on the fake chain: `op resend`, `op resend-imported` and `op resend-linked` on a pool withdraw
  row built for a gateway, on the own account's path: `Argument` by name, no prompt printed, zero sends (the control:
  the same row resent to its own gateway is sent); one per terminal fact; the live row after 30 s; two attempts of one
  withdraw both printed live until one lands; a three-transaction withdraw as three rows of one group; the cancel
  commands on a pool row. Red where the shared path prints a word of its own.
- [ ] **Steps 2–4:** fix what is red; G-cli.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `op-timeout-as-failed` (the state after the wait printed as an
  error), `op-consumed-as-landed`, `op-waiting-reason-as-end`, `resend-bound-row-asked` (the CLI prompts for the link
  before the SDK's answer on a row built for a gateway; it replaces `resend-link-not-printed`, which is Task 29's
  with the resends that ask), each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T11: pool operations through op state`.

**Closes:** §28.9's send row for the pool; OPL-0008's wording at the CLI.

### Task 12: One request trace through the CLI for every outcome (S4 §6's CLI row; BCF-0001, -0003, -0005)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; code only where a test goes red

**Waits for:** L4 Tasks 4, 5, 34; Tasks 6–8; open point 3 (owner 2026-12-09, Q13). Controller call 3.

**Required properties:** for each pool class OPL-0007's Change of 2026-12-09 lists as decrypting in `prepare` (a
withdraw of either form and each of its steps, a ragequit and the cooperative exit's proof, the hidden deposit),
through the CLI's own command on the SDK's fake chain: the multiset of requests (destination, method, parameters)
is the same for a preview the facade refuses and for a successful preview answered `n` at the confirm; the cooperative exit's proof
(`pqz_anon_ragequit_prove`) has no preview before its confirm (Task 8: its `n` comes before the proof, and is
tested there), so its pair is taken after `y`: the multiset is the same for a proof the facade refuses and for
one that succeeds, whose handoff is the command's output and is sent nowhere (round-3 reread P3-5); after
either, the profile's stores and a profile export hold nothing of the preview (the SDK writes a row only in
`submit`; BCF-0005's SDK test is L4's, and this is its cell through the binary); the CLI prints a refused preview
on the device only (stderr and the exit code) and writes no log line that leaves; `--yes` is the holder's
confirmation given ahead (S4 §9 point 1), so a successful preview under `--yes` submits and its trace is the
send's, outside the comparison. What binds today is ARCH-POS-0013, CLI-SDK-0010, §28.9's last row and the Changes
of 2026-12-09; BCF-0004's wider words bind when CLI-SDK-0038 is ruled, and the test is written so that ruling adds
outcomes, not a second recorder. The recorder is built once by whichever pool round comes first (controller
call 3).

- [ ] **Step 1: tests:** the paired traces per decrypting class; `cancelled_pool_preview_leaves_nothing_cli` with a
  submitted operation as its control. Red only if the CLI adds a request; if green at once, the mutants are the
  proof it can fail.
- [ ] **Steps 2–4:** fix what is red; G-cli.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`), S4 §6's: one request added in the CLI after a successful preview (the
  quote's `fresh` read made again; a read before the confirm prompt); a draft of the prepared value written into
  the profile at the prompt; each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T12: pool previews through the CLI leave one trace`.

**Closes:** S4 §6's CLI row for the PQZ pool's classes, as far as it binds today.

## Part C — the bindings

### Task 13: The pool's calls in the list (PQP-0125; §28.11 rows 8 and 10)

**Files:** Modify `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`,
`src/wasm/js.rs`, `tests/binding.rs`, `bindings/js/run.sh`, `bindings/js/test/smoke.test.mjs` and the
test-only memory probe under `bindings/js/test/`. Regenerate `ffi/src/` and `bindings/<lang>/` by the generator.

**Waits for:** L4 Tasks 5, 10 … 20, 26 … 34 (the built calls, their records and events); Task 1; open point 5 for
the JS build; lane S ended for the rows of Task 21's and Task 23's calls, which drain their lines of
`PQZ_POOL_UNTIL_L6`.

**Required properties:** every call of PQP-0116 on `Confidential` and `Admin` is a row of `binding_list!`, with
its blocking twin, or a row of `tests/binding.rs`'s Rust-only list with its reason; the four tests of §28.8 hold
with no pool file left out of `exported` (whatever L4 left there is removed in this commit); the wasm export set
equals the list's (the JS binding links `pqz` today, so `wasm_exports_every_binding_call` asks for the pool's
rows there too: open point 5); the FRB surface of the reference library names the same calls; a record a pool
call takes or gives is a named record (the note with its state, the availability's answer, the handoff, the
review's rows, the rows of one group); the only pool value typed `SecretBytes` is a view key's bytes, and no other
pool type carries one (a handle is an id, not key material; a payment request, a replacement opening and a handoff
are ordinary values); a refusal crosses as its code (the pool's codes answer by name in each generated surface
that has an error table); `Op::end_preview` is bound in every surface, since an application over the JS binding
must make it after every `prepare` error, and when the holder cancels a preview; never at `prepare`'s return
(BCF-0006; review P-4; the same row serves both pools, built once by whichever round comes
first); `Op::revise` (L4 Task 31) is bound the same way, one row for both pools (Task 7); every language of `bindings/langs` is regenerated and its `--check` is green; the load check is unchanged.

**Browser custody (§28.10, L6-1).** The JS build already links `pqz`. The first commit exposing pool rows
must pass the check, including under reading A of open point 5.
Keep the pool's `SecretBytes` inside wasm. The generated binding must distinguish a pool key handle from every
handle the generic copy calls accept, including when a record carries the handle. Apply
[CLI-SDK-0002](../../clients/scaas-sdk.md#pool-web-custody) at the wasm boundary shared by JS and Dart.
Implement its transfer in the SDK's wasm handle support using `ua-rs` for the ephemeral key, seal and open.
Treat the transfer as SDK handle management alongside the copy calls. It adds no pool operation to
`binding_list!`. Bind the confirmed export to its recipient and use only the PQZ purpose on this path.
The binding passes the receiving instance's local handle to the existing PQP-0126 import. Expose no generic
open or decapsulation call. Run the following tests before enabling the pool.

**Restated from the spec (round 2):** PQP-0116's new call `pqz_anon_view_key_check_confirm` (verdict P-1) has its command and its list entry.

**Added (round-4 reread P4-3; round-5 reread P5-3):** the account module's `review_register` and the unsigned
registration (ZAP-0077) arrive bound with L4 Task 15, that plan's one exception: the row, its blocking twin, both
commands and every regenerated language are in that commit. This task adds none of them and asserts them in its
inventory beside `Confidential` and `Admin`. Test: the list read by name for `Account::review_register` and its
twin, the unsigned registration a bound object in each language's generated surface, the wasm and FRB surfaces
naming the call wherever they name `prepare_register`; mutant `list-review-register-dropped` (the row or the twin
removed), killed by `every_async_call_has_a_blocking_twin`.

**As drafted (2026-12-26).** The exception to drain is `PQZ_POOL_UNTIL_L6` in `tests/binding.rs` (43 pairs at the
draft, and the names lane S added): this task ends with it empty and deleted. Beyond the text above, the rows are
every call of [§ The SDK as drafted](#the-sdk-as-drafted): `PqzAnonViewKey` as an object with its two methods; once
for both pools, by the round that comes first ([§ One surface for both pools](#one-surface-for-both-pools)), the
receive plan's object with its five methods, `Op::submit_linked`, `Op::resend_linked` with the payer's link as a named
record, `Op::revise` and `Op::end_preview`. An answer that carries an operation object (step 2's and an owed step's
ready answer, the exclusion's router form) or a native quote crosses as a named type, or its call is a Rust-only row
with that reason, by the test. `pqz_anon_view_key_import_notice` is not async, so no blocking twin is asked of it.
`pqz_anon_request_auth` is in the draft: its row is this task's if the merged L4 carries the call.

- [ ] **Step 1: tests:** `tests/binding.rs` with the exception removed. Red: every pool call is in neither list.
  Run §28.11's browser test in G-bind's JS smoke suite with the pool present.
  - **Transfer.** Start two fresh wasm instances with separate memories, stores and handle tables. Only the
    exporter has the fixture wallet. Before implementing transfer, show that the exporter's handle alone
    cannot complete the round trip. For shared incoming, per-version incoming and full keys, confirm the
    watcher's public key and disclosure, deliver only the seal and import through the watcher's new handle.
    Assert the notice for the watched UA precedes the family-2 registry read. Check the UA, import chain,
    tier and scope. Compare both displays to the fixture's keccak256 `check` (64 hex digits). Give the watcher
    no expected digest as input to import. Verify `ViewKeyCheckUnconfirmed` on an otherwise permitted request
    before comparison and success after confirmation. Use a dedicated version for the per-version control.
    In a fresh session substitute a seal to that recipient of PQP-0126's altered fixture with recomputed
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
  G-bind, G-ffi.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `list-pool-call-dropped` (one row removed), killed by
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
- [ ] **Step 6: Commit** `pqz-pool L6 T13: the pool's calls in the bindings' list`.

**Closes:** PQP-0125's first sentence and browser custody. §28.11 rows 8 and 10.

### Task 14: Each wrapper reads the pool's rows (§28.10's wrapper sentence; PQP-0115; §28.11 row 9)

**Files:** Create `runs/2026-12-09-pqz-pool-l6-wrappers.txt`. Return code findings to L3.

**Waits for:** L3 Task 23 and, for `ua-dart`, its Task 23b (added by the L3 plan's revision of 2026-12-09), merged.

**Required properties:** Question 5 of §28.12 is answered (owner 2026-12-09, Q3). L3 Tasks 23 and 23b supply the wrappers' pool code.
Record one line per wrapper and entry point (`wrapper | entry point | reader test | list`) for `clients/ua-c`,
`ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart` and `ua-dart-frb`. For each required entry point of PQP-0115,
name the wrapper's own test that reads its PQP-0119 rows, including each refusal list under RFP-0004.

Only `ua-dart` has a narrower surface ([PQP-0115, Change of 2026-12-14](../specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115)).
It holds no secret. For every struct builder, digest and display check, record its own Dart reader, red-first
test and mutants. For every other pool operation, record `no entry point` for `ua-dart` and name
`ua-dart-frb`'s reader. Also record the test that the package exports no call taking, returning or
deriving a secret and `ua-dart-frb`'s test that its signature verifies over the digest `ua-dart` built.

Report missing calls or readers to L3 Task 23b for `ua-dart` and Task 23 for the other wrappers.
After fixing a missing reader, rerun that task's mutant. Replace one row's outcome in a scratch copy
and require the wrapper's reader to fail.
An app reaches the pool through the SDK's bindings, never through a wrapper (§28.10): no generated surface of
Task 13 names a wrapper's call.

- [ ] **Step 1:** build the record from the tree; run each wrapper's reader test as its CI cell runs it (after
  `dotnet`, `dotnet build-server shutdown`).
- [ ] **Step 2:** G-docs; commit `pqz-pool L6 T14: the wrappers' pool readers, recorded`.

**Closes:** §28.11 row 9 as a checked record.

### Task 15: Refusal codes and exit codes; S6 at this layer (CLI-CMD-0001; CLI-SDK-0013; RFP-0008)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`; Create `runs/2026-12-09-pqz-pool-l6-refusals.txt`

**Waits for:** L4 Task 35 (its table refusal → negative and control); Tasks 4–10.

**Required properties:** from the tree, one record line per refusal of PQP-0116's last column: the code, the
command that shows it through the binary, the exit code, its control; a refusal whose only call is an `EXCLUDED`
row is recorded as "no command (question 3)", not as covered; a code with no line is a finding fixed in the
Part B task that owns the call; the CLI maps no pool code to another name and adds no code of its own for the
pool beyond CLI-CMD-0001's list (`NotConfirmed`, `FileTooLarge`, `FileUnreadable`, `OutputTooLarge`, `Argument`);
a contract error of the pool is printed under its own name (CLI-SDK-0013). S6: the CLI and the bindings read no
refusal list, so no table line of RFP-0008 is theirs; if a task above added a reader of one, it follows RFP-0004
and RFP-0005 and its line is added.

**Restated from the spec (round 2):** PQP-0116's new refusal `ViewKeyCheckUnconfirmed` (verdict P-1) takes its exit code.

**As drafted (2026-12-26).** The record also holds the codes PQP-0116's last column does not name and the drafted
calls return: `ConfirmationMissing`, `PreparedUnknown`, `NoFreeRelayer`, `SubmitPathNone`, `SignerPathUnconfigured`,
`NoFittingPath`, `GasUnquoted`, `PoolIndexRefused`, `PqzOpeningUnsupported`, `VerdictRefused`, `RecipientUnverified`,
`TokenUncatalogued`, `ChainUnknown`, `ChainProfileMismatch`, `AbiMismatch`; `WalletLocked` is `ua-rs`'s name, printed
as the SDK carries it. The list is read from the SDK's code table at the task's base, not from this paragraph.

- [ ] **Step 1:** build the record from the tests; a missing cell goes back to its task.
- [ ] **Step 2:** G-refusals where the script exists; commit `pqz-pool L6 T15: the pool's refusals through the
  CLI`.

**Closes:** PQP-0122's "every refusal a named code and a fixed exit code" as one checked table.

## Part E — what `ua-rs` and the SDK still owe the pool's commands (lane S)

Added 2026-12-26 by controller calls of that day (owner: no, the owner may override each; controller call 7).
§28.8 keeps L6 without logic, and that stands for the CLI and the bindings: these tasks are work below
them, done in this round because the L4 round's second pull request left them and this round's commands and rows wait
for them. They follow the [L3 plan](2026-12-09-pqz-anonymity-l3.md)'s and the
[L4 plan](2026-12-09-pqz-anonymity-l4.md)'s global constraints and review focus and this plan's G-low, not
Part B's frame. Stated once for all of them:

- **Lane S and its files.** One agent, beside the CLI's and the bindings' tasks: the pool facade of
  `clients/ua-rs` with its tests, `clients/scaas-sdk/src` but the files Task 13 names, and the generator and
  vector file Task 22 names. No other task of this plan writes them. One line outside: a call that becomes public
  is red in the SDK's own binding scan, so its name enters `PQZ_POOL_UNTIL_L6` of
  `clients/scaas-sdk/tests/binding.rs` in the task's commit (the count old → new in the commit body), a file with
  no other writer until lane S has ended; Task 13 drains it. The CLI's scan is met at the join: lane S joins
  through the agent that holds `calls.rs`, whose join commit carries the call's command, or Task 2's temporary
  `EXCLUDED` row until its command's task.
- **`ua-rs` first.** A task reads what the pool facade offers at its base, builds what is missing there with its
  tests, and only then the SDK's part. A byte another signer reads (a wire form, a signed struct's row) moves in
  every reader in the same round (AGENTS.md "Clients and vectors"): the task's record names them, and a wrapper's
  reader is built as the L3 plan's Tasks 23 and 23b built theirs.
- **No signature written here.** A task states what its call must hold. The call's shape is its writer's, under
  CLI-SDK-0012 (named records and fields, no packed value, a secret never an input) and PQP-0115's surface.
- **A property no rule gives is a row for the controller**, with the case, before any code that would decide it.
- **Steps:** tests first (red), `ua-rs`, the SDK, green, G-low, the task's mutants through
  `scripts/mutant_guard.py` (Task 1's runner, so Step 5 waits for Task 1 joined), the commit. Everything
  cryptographic stays **UNAUDITED**.

### Task 20: An `msig` as a depositor and as the pool's ASP (PQP-0024; PQP-0038; PQP-0090; PQP-0112; ARCH-POS-0018)

**Files:** the pool facade of `clients/ua-rs` where its base lacks a call; the SDK's deposits, ragequit and ASP
root under `clients/scaas-sdk/src/confidential/pqz_pool/` and `src/admin/`, with their unit tests.

**Waits for:** the L4 round's second pull request merged (the calls that sign as the depositor or the ASP; which of them
answer `Argument` for an `msig` is read at the task's base). The `msig` cells of Tasks 6, 8 and 10 wait for it.

**Ruling** (controller call 2026-12-26, as the Zether pool's group custody). A PQ-eligible `msig` is a holder of
[CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012), the token takes its pool signature, and
[ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) leaves no kind out: the `Argument` the calls answer for it
ends here. **A native key and a Zether key stay `Argument`:** neither is a holder, the token refuses their pool
signature (`UAPqzHolder`), and no call is built for a signer the contract does not take. A stored external key
stays `Argument` with them (controller call 2026-12-26).

**Required properties:**

- **The two custody calls are public** under PQP-0116's names, `pqz_anon_custody_attest` and
  `pqz_anon_custody_check` (at the base both are the SDK's own; review row PP-4), as the Zether plan's Task 24.
- **A deposit by an `msig`**, hidden and public, for a request, for a payee UA alone and for the `msig` itself.
  The building member builds the deposit and its attestation (role 1; PQP-0090, PQP-0112). Each cosigner runs the
  custody check on the deposit it is asked to approve, with the payee it is shown, before it signs, and signs
  the deposit only after the check of the attestation holds, never a struct it could not rebuild. **A cosigner's
  slot is signed through `ua-rs`'s built cosigner calls, which take the verified attestation:** no call that
  takes none signs a member's slot of a pool deposit. Who can spend, recover and ragequit the note is shown as
  PQP-0090 has it. The deposit lands under the `msig`'s signature at its current structure.
- **A root posted by an `msig` that is the pool's `aspUA`.** Each member is shown PQP-0114's row before it signs;
  a root holds no note, so no custody role is asked. The root lands under the `msig`'s signature at its current
  structure.
- **An `msig` that deposited can leave.** Its ragequit and its signature of a cooperative exit are signed by its
  members as its deposits are, each shown PQP-0114's row.
- **The structure is the registry's.** The `msig`'s structure, version and members' keys are those of the registry
  at one final block under the node-list rule ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), as the custody
  check takes them. A structure that changed between two members' signatures is refused before any send.
- **Refused with nothing signed and zero sends:** an `msig` that is not PQ-eligible (`UAPqzHolder`'s case, met
  before a signature); a cosigner shown another payee than the building member's, an attestation made for
  another deposit, and one by a key that is no member (`CustodyAttestationRefused`); a view handle
  (`AnonTierRefused`); a native key (`Argument`, the control that the refusal stayed).
- Tests, in `ua-rs` for what the facade gains and on the SDK tests' fake chain with L4's pool state and an `msig`
  of two seeds: `pqz_anon_deposit_by_msig_lands` (hidden and public, the three payee forms); `…_cosigner_checks_first`
  (the
  refusals above, each beside the deposit that lands); `pqz_anon_ragequit_by_msig_lands` (the deposit above,
  left by its ragequit); `pqz_anon_ragequit_sign_by_msig` (the cooperative exit of a note the `msig` deposited,
  signed by its members, each shown the row); `pqz_anon_asp_root_by_msig_lands`, with a withdraw that
  proves against the posted root; `pqz_anon_pool_signer_not_a_holder` (the `msig` that is not PQ-eligible and
  the native key); `…_structure_changed` (the changed structure).

- [ ] **Step 1: tests** as above. Red: `Argument`.
- [ ] **Steps 2–4:** `ua-rs`; the SDK; green; G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `msig-deposit-cosigner-unchecked` (a cosigner's slot signed by a call
  that takes no verified attestation), `msig-custody-payee-not-compared`, `msig-structure-from-an-earlier-read`,
  `pool-signer-holder-check-dropped`, `asp-root-row-not-shown`, `msig-ragequit-still-argument`, each killed by its
  test.
- [ ] **Step 6: Commit** `pqz-pool L6 T20: an msig as a depositor and as the ASP`.

**Closes:** the `msig` half of the as-built note "Who signs as a depositor and as the ASP" of the
[L4 SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md). Its commands' cells: Tasks 6, 8 and 10.

### Task 21: The payer's resend (PQP-0039; PQP-0116's replacement-opening row; PQP-0092)

**Files:** the pool facade of `clients/ua-rs` (the sealing call) with its tests; the SDK's call under
`clients/scaas-sdk/src/confidential/pqz_pool/` with its unit tests; the list line of this part's frame.

**Waits for:** Task 20 (one lane). Task 8's resend command and Task 13's row wait for it.

**Rule.** PQP-0039 and PQP-0116's row, as written: the code follows them. `ua-rs` reads and imports a resend
(`poolResendRead`, `poolImport`) and seals none, so `pqz_anon_resend_opening` was not built.

**Required properties:**

- **`ua-rs` seals an own payment's opening again**, to the `pqz-pool` payment KEM version the original request
  named and to no other key (PQP-0039), with the payee's key **kept from the paid payment request and never read
  again**, in the resend's wire form as its vector rows hold it (PQP-0115). It seals only the opening of a
  payment this seed made, rebuilt from the seed and the payment's kept terms: for another's, or for terms it
  cannot rebuild, `Argument` and nothing sealed.
- **`pqz_anon_resend_opening`** takes the token and the own payment by its delivery's position (a hidden deposit
  by its number), never an opening, and returns the bytes for any off-chain channel. The SDK sends them nowhere, and
  the call makes no request for the
  payee's key and none that depends on the opening. It is on the confirm side and refused on a view handle
  (`AnonTierRefused`).
- **The payee's import closes the loop.** `pqz_anon_import_opening` of the bytes gives the merged note the
  delivery would have given; `OpeningRefused` stays local (PQP-0092).
- Tests: `pqz_anon_resend_round_trip` (a payment whose delivery record does not open; the payer's resend; the
  payee's import; the note spendable), also for a hidden deposit still in the sink; `…_uses_the_kept_key` (the
  payee published a later KEM version after the payment: the resend is sealed to the request's version, and the
  call's request trace holds no read of the payee's key); `…_only_an_own_payment`; `…_view_handle_refused`.

- [ ] **Step 1: tests** as above. Red: no such call.
- [ ] **Steps 2–4:** `ua-rs`; the SDK; green; G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `resend-key-read-again` (the payee's key taken from a registry read),
  `resend-latest-version` (sealed to the UA's latest version), `resend-foreign-opening` (an opening that is not
  rebuilt from the seed is sealed), `resend-sent-by-sdk`
  (one request added), each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T21: the payer's resend`.

**Closes:** PQP-0116's replacement-opening row on the payer's side. Its command: Task 8; its list row: Task 13.

### Task 22: The bytes of a `NAMED_ASP` list as a vector row (PQP-0038 "The list's bytes"; PQP-0092)

**Files:** Modify `clients/clientkeys/scripts/pqz-pool-vectors.mjs` and, by that generator alone,
`smartcontracts/vectors/pqz-pool/<set>/trees.json`; `scripts/vector_refusals.py` and
`scripts/test_vector_refusals.py` (the new list's line); the test of the SDK's list reader under
`clients/scaas-sdk/src/confidential/pqz_pool/`.

**Waits for:** nothing of this plan; it may run beside Tasks 20 and 21 only as the same agent's next task (one
lane).

**Required properties:**

- **The rows are a list of their own** in `trees.json` (`aspFile`; review row PP-3). The `asp` list, its rows and
  its count stay as they are: every signer reads it row by row and pins its count, and a partial record has no
  form there. Each new row holds a list in PQP-0038's byte form (one record a leaf, `u32be(position) ‖ label`, 68
  bytes, no header) with its root. Accepted rows hold a list in ascending order and the same list in another
  order, with one root. Each refused form has its row beside its accept twin: an empty list, a length that is no
  whole number of records, a label word that is not below `q`, a position named twice.
- **The refusal list knows the new list.** `scripts/vector_refusals.py` gains its line, per pool set, with the
  readers that exist at the task's base (the SDK's reader; a signer that has no entry point for the bytes is
  named so), and `--check` and the script's self-test are green.
- **Generated, never edited by hand**, by the generator that writes the file, at every pool set it writes;
  `--check` is green on an unchanged tree and red on a row edited by hand.
- **Read by every reader of the bytes.** The SDK's list reader parses each row and rebuilds the row's root, and
  refuses each refused row as `AspListRefused`. A reader of the bytes in another client reads the same rows in
  the same commit; the task's record says which readers exist at its base.
- **The gate.** The file is among those the PQZ gate's vector steps and CI's `pqz` job read. No path that asks
  for the full gate moves (`pqzl`, `pqzh/ligero/src`, `stmt`, `ffi/src`, set parameters), so the task runs the
  affected steps (AGENTS.md "Cryptography"): G-ck, and each `--check` of the vectors job that reads the file,
  named in the task's record with its result.

- [ ] **Step 1: the reader's test** over the rows. Red: no such field.
- [ ] **Steps 2–4:** the generator; the regenerated files; green; G-low and the affected gate steps.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`), in the SDK's reader: `asp-list-duplicate-position-accepted`,
  `asp-list-partial-record-accepted`, `asp-list-label-not-reduced-accepted`, `asp-list-order-required`, each
  killed by its row.
- [ ] **Step 6: Commit** `pqz-pool L6 T22: the ASP list's bytes as a vector row`.

**Closes:** PQP-0038's "no vector row holds the form yet".

### Task 23: An auditor's read of a balance entry (ABS-0017; ARCH-POS-0013; CLI-UAL-0030)

**Files:** Modify `clients/ua-rs/src/facade/pqz.rs`, `src/facade/pqz/`, `src/pqz3k/handle/` and their tests,
only for a reader that is missing; Create the call's file under `clients/scaas-sdk/src/confidential/` with its
unit tests; the frame's one line in `tests/binding.rs`. It is no pool call: no file under `pqz_pool/` changes
but the one arm of the scan that the pool's cell below names (`pqz_pool/audit.rs`, lane S's file).

**Waits for:** Task 22 (one lane). The cells of an entry recorded to a list auditor wait for the
[auditor-by-sender plan](2026-12-24-auditor-by-sender.md)'s Task 4, the reader that takes such an entry; this
task does not build it. Its command: Task 10; its list row: Task 13.

**Ruling** (controller call 2026-12-26). An auditor reads every balance entry it is named for through one SDK
call, on PQZ as on the Zether route, each under its own rule: here
[ABS-0017](../specs/2026-12-24-auditor-by-sender.md#ABS-0017), which gives the call its properties. This task
adds none.

**Required properties:**

- **`ua-rs` first: one reader for each entry and token class.** Step 1 records, at the task's base, which cell
  has a reader: op 1 and the taxed payment, each on a registry-key token, on an own-key token without the opening
  and on an opening token, and op 7 on the two classes without the opening (an opening token has no op 7,
  [CTR-PQZ-0039](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0039)). "A token without the opening" is two key
  classes, and the registry key is handed no word of an own-key token (review row PP-1). A cell without one gets it in
  `ua-rs`,
  under the rule its built siblings hold: the entry's record decides the auditor and the version, an entry that
  is not the handle's is refused before the key is used, a copy that does not pass is unreadable and never a
  number. A reader that needs a relation, a transcript or a byte form no rule gives is a row for the controller,
  not built.
- **One more cell, the pool's** (controller call 2026-12-26; PQP-0035, PQP-0116 "The auditor's scan"): a hidden
  payout of the pool on an opening token. `ua-rs` gets the scoped handle's reader of the opening `O_a` in the
  payout's blob (PQP-0027's layout, which has no sender leg; the auditor from the nullifier record's epoch,
  the version from the blob's tail), under the rule the sink credit's reader holds: `O_a` alone is opened, the
  ciphertexts are compared and never decrypted, the PQZ key is unused, another token's or version's blob is
  refused before any key use, and a copy that does not pass is unreadable and never a number. The pool's scan
  then answers that amount where it answered `NoRead`. It is the scan's own read (ABS-0009), not ABS-0017's
  call, and it adds no public call.
- **The token's own key on the caller's word** (ABS-0017, controller call 2026-12-26). The cells of an own-key
  token without the opening read only with the acceptance of that key's exposure, which the caller passes as a
  named parameter of the read, for the token it names; the SDK has no path that makes it, by a default, a
  setting or an earlier call. Without it: a named refusal, the key not derived. With it: the answer says the
  exposure. On a token of another class it accepts nothing.
- **The call** holds each bullet of ABS-0017: what the caller names; the read at one final block by storage
  words and code hashes; the key and the version from the entry's record; what it returns for each leg; no
  request after a reader has run.
- **No kind and no leg from the caller,** and no word: the same location read on an op 1, an op 7 and a taxed
  entry answers each as what it is.
- **Nothing kept and nothing printed:** no row, record or cursor in the store; no amount, reference or key
  version of the result in a log line, an event or a `Debug` output (CLI-SDK-0002).

- [ ] **Step 1: the record of the cells,** then tests first (SDK, against the local chain with the verifier
  fake where the token asks for it): `pqz_audit_read_opens_the_named_entry` (each of the cells: op 1; op 7
  with a decoy, every leg and the decoy's 0; a taxed payment with a hidden fee, `N`, `T`, `F`, on an opening
  token with the reference; and an entry made before the auditor's key rotated, read under the version its blob
  names); `pqz_audit_read_refuses_before_the_key` (mode NONE; the auditor off; an entry recorded to another
  auditor; a registered record at the blob's version that is not the caller's key; a record word withheld; an
  own-key token's entry read with the registry key of the same seed; a contract the factory does not catalogue
  whose words name this auditor: each refused with the key-use counter at 0; the control reads);
  `pqz_audit_read_unreadable_is_reported` (one copy made not to pass: unreadable at its place, the other legs
  returned, never 0); `pqz_audit_read_same_requests` (the request traces of an entry that reads, of one with an
  unreadable copy and of one refused at the key are equal, and none has a request after a reader ran);
  `pqz_audit_read_final_block_only` (an entry not final at the block; a word served by a view: refused, nothing
  decrypted); `pqz_audit_read_takes_no_words` (a source check: the call's request record has no field that holds
  a blob, a ciphertext or a storage word); `pqz_audit_read_own_key_needs_the_acceptance` (an own-key token
  without the opening: without the parameter refused by name, the key's derivation counter at 0; with it the
  entry reads and the answer says the exposure; the parameter given for a registry-key token and for an opening
  token changes nothing of their answers). Red: no such call. The pool's cell:
  `pqz_anon_audit_scan_reads_an_opening_payout` (a hidden payout on an opening token: its amount, a genuine 0
  too, with the PQZ key's use counter at 0; a payout whose `O_a` does not open, or whose copy is not the leg's
  re-encryption: unreadable at its place, the other spends read; another epoch's auditor: not this key; the
  control: a `PRECOMPILE` token's payout reads as before). Red: `NoRead`.
- [ ] **Steps 2–4:** `ua-rs`; the SDK; green; G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`): `audit-read-present-auditor` (the token's present auditor in the
  place of the entry's record), `audit-read-version-not-compared`, `audit-read-unreadable-as-zero`,
  `audit-read-word-from-a-view`, `audit-read-request-after-the-reader`, `audit-read-leg-from-the-caller`,
  `audit-read-key-class-not-the-token's` (the class taken from the blob or from the caller's key),
  `audit-read-token-not-catalogued` (the catalogue read dropped), `audit-scan-payout-decrypted` (the opening
  token's payout read with the PQZ key), `audit-scan-payout-unreadable-as-zero`,
  `audit-read-accepts-the-exposure-itself` (the read of an own-key
  token goes on without the parameter), `audit-read-exposure-not-said`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T23: an auditor's read of a balance entry`.

**Closes:** ABS-0017 for the cells a reader exists for; the list auditor's cells with the auditor-by-sender
plan's Task 4; PQP-0035's read of a hidden payout on an opening token.

### Task 24: The pool's scan for the two auditors it refuses and for a taxed payout (PQP-0035; PQP-0116 "The auditor's scan"; MOK-0014; CTR-PQZ-0037; PPX-0044)

**Files:** Modify `clients/ua-rs/src/pqz3k/handle/`, `src/facade/pqz_pool/` and their tests, only for a reader
that is missing; `clients/scaas-sdk/src/confidential/pqz_pool/audit.rs` with its tests. No new call: no line in
`tests/binding.rs`.

**Waits for:** Task 23 (one lane; the payout's reader and ABS-0017's parameter are its). The taxed payout's
cell waits for the taxed payment from the pool in the SDK
([PPX](../specs/2026-12-22-pqz-pool-taxed-payment.md)); where that is not in at this task's base, the cell is
split off as a task of its own and the scan keeps `NoRead` there.

**Ruling** (controller call 2026-12-26). The pool's auditor is promised its reads whatever its kind and the
token's key class (PQP-0035). Two auditors have no three-key handle and are refused by the scan until this
task: an `msig` auditor of a token whose keys are a scope's, and the auditor of an own-key `OFFCHAIN` token
without the opening (the refusals are the [L4 plan](2026-12-09-pqz-anonymity-l4.md)'s Task 33). This task
builds both reads, and a third: the amounts of a taxed payout, which the scan answers `NoRead` until then.
**If the `msig` cell needs a change of the key facade** (how
a held key reaches the scan), it is split off as a task of its own and that change is a row for the
controller, with the case, before any code.

**Required properties:**

- **Until each cell is built the scan refuses as a whole,** under a name the SDK has: no row, never a 0 and
  never a sum over the part it could read. `PqzOpeningUnsupported` for the token's class; `Argument` for an
  `msig`, the only name there is.
- **The `msig` cell.** The scan reads with the group's held key, the one its record was made from (MOK-0014),
  never with a handle derived for the `msig`'s UA; every check of the derived handle's reads holds unchanged
  (the entry's epoch and version decide, another token's or version's blob is refused before any key use, a
  copy that does not pass is unreadable and never a number, the PQZ key is unused on an opening token).
- **The own-key cell.** The scan reads with the token's own key only on the caller's word, the named parameter
  ABS-0017 gives the balance read, with the exposure said in the answer; the SDK never makes it. An
  `OFFCHAIN` token's link is read only after its own proof verified (PQP-0036), with this key too.
- **The taxed payout's cell.** For a spend of event 6 the scan reads `N`, `T` and the hidden `F` by the path
  PPX-0044 gives the auditor (the spend's nullifier record, its blob, the blob record whose `auditorEpoch`
  says whether it is this auditor's, the fee group by `other`), with the key class of the token as every
  other cell. Decided from the event, never by handing a taxed blob to the untaxed reader. A copy that does not
  pass is unreadable at its place, never a number and never `NoRead`; until this cell is built the answer is
  `NoRead`, never `Refused`.
- **Nothing else moves:** the same pages and requests as the scan of any other auditor, no request after a key
  was used, no amount, deposit number or key version in a log line (CLI-SDK-0002).

- [ ] **Step 1: the record** of what the key facade and the pool facade offer each cell at the task's base,
  then tests first (SDK, the local chain with the verifier fake): `pqz_anon_audit_scan_msig_auditor` (deposits,
  hidden payouts and links of a scoped token read by an `msig` auditor's held key; a handle derived for the
  `msig`: refused, nothing read; the control: a single-key auditor's scan of the same pool gives the same
  rows); `pqz_anon_audit_scan_own_key_token` (without the parameter: refused by name, no row, the key's
  derivation counter at 0; with it: the rows read and the exposure said; a link whose proof does not verify
  stays unread, the key unused); `pqz_anon_audit_scan_taxed_payout` (`N`, `T` and a hidden `F` of a taxed
  payout, on a registry-key token and on an opening token; a copy made not to pass: unreadable at its place,
  the other amounts read; another epoch's auditor: not this key). Red: the refusals and the `NoRead` that the
  L4 round's Task 33 builds.
- [ ] **Steps 2–4:** `ua-rs`; the SDK; green; G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=24`): `audit-scan-msig-derived-handle` (the scan derives a handle for the
  `msig`), `audit-scan-accepts-the-exposure-itself`, `audit-scan-refusal-as-partial-rows` (a refused reader gets
  the rows it could read), `audit-scan-taxed-unreadable-as-no-read`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T24: the scan of an msig auditor and of an own-key token's auditor`.

**Closes:** PQP-0035 for the two readers PQP-0116 "The auditor's scan" names as refused, and for a taxed
payout's amounts.

### Task 25: The taxed payment from the pool in the SDK (PPX-0060; the taxed plan's Tasks PE1 to PE3; controller call 9)

**Lane S**, after Task 27. **Files:** Part E's frame; the files the [taxed plan](2026-12-22-pqz-taxed-payment.md)
names for its Tasks PD0 to PD3 and PE1 to PE3.

**What it is.** The taxed plan's Tasks PE1, PE2 and PE3 waited for the pool's L4 round. They run here, with the tasks
they need below them wherever those are not in the round's base (its Tasks PD0 to PD3 in `ua-rs`, E3 and E5). Their
required properties, tests and mutants are that plan's and are not written a second time. A difference between that
plan's text and the SDK as merged is a row for the controller, not a change made in this task.

**Required properties this plan adds:**

- The operation is public calls of the SDK in PQP-0116's pattern: one entry point an operation, named records, no
  secret an input (CLI-SDK-0012). Each call has its row in the SDK's surface table, as the taxed plan's Task E2 enters
  part 1's call.
- Each call made public enters `PQZ_POOL_UNTIL_L6` of `clients/scaas-sdk/tests/binding.rs` in its commit, the count
  old → new in the body (Part E's frame); Task 13 gives it its binding row, Task 26 its command.
- Task 24's cell for a taxed payout's amounts, where it waited for this operation, is closed here: its `NoRead` goes
  with the test that reads `N`, `T` and a hidden `F`.
- The taxed payout takes the own account as Task 27 built the rule: its step A is a first spend, its taxed step B goes
  with no fee leg, the choice is in the request and confirmed before the scan. The spec's test (1) for a taxed payout
  and the mutant `own-account-pays-a-fee` on its step B run here. Its step A is a first spend under the gas check
  before the pages; its taxed step B keeps the taxed plan's own fit rule (PTX-0041) and is not checked twice.

**Waits for:** Task 27 (one lane); the taxed plan's part 1 and its contract tasks of Part P (PC1 to PC6) in the
round's base. Where they are not there this task does not run in the round, as Task 28 has it for its own wait: no
call of it enters the public surface or `PQZ_POOL_UNTIL_L6`, Task 26's `T26-2` and Task 13's rows for it are not
written, and the task after that merge adds the calls, the command and the rows together. Nothing else waits for it:
Task 28 goes ahead of it in the lane, Task 13 starts from the join of lane S's last task that runs, and Task 29's
`T29-0` does not wait for the taxed payout.

**Steps:** Part E's steps, a commit a task of the taxed plan under that plan's commit names. **Closes:** PPX-0060 at
the SDK, with that plan's list for its three tasks.

### Task 27: The own account sends every pool entry (PQP-0093 "The own account"; controller call 13)

**Lane S**, after Task 24 and before Task 25 (controller call 2026-12-28: the unconfirmed `Auto` send does not wait
for the taxed payout). **Files:** Part E's frame: `clients/scaas-sdk/src/op/pool_door.rs`, `src/op/quote.rs`,
`src/op/submit.rs`, the pool's calls under `src/confidential/pqz_pool/` and `src/admin/`, with their tests; for the
review's lines the Zether pool's files that build an own-account review (`src/confidential/pool_withdraw.rs`,
`pool_deposit.rs`, `pool_ragequit.rs`, `pool_tax.rs`) with their tests. The three files under `src/op/` serve the
Zether pool too: its tests stay green, and nothing of its rule moves here but those lines.

**Ruling.** The spec's paragraph ["The own account"](../specs/2026-11-30-pqz-anonymity-sdk.md#own-account) is this
task's contract, with the paragraph after it,
["The gas check before the pages"](../specs/2026-11-30-pqz-anonymity-sdk.md#gas-before-pages): their tables say what
moves, their tests and mutants are this task's, at the SDK. Read at
`2977dd645`, the code differs from it in these places:

1. `Auto`'s payer sends step 1 where the chain profile lists no gateway, and step 2, the public deposit, the ragequit
   and the ASP's root where no gateway lists the entry (`pool_door::self_relays`;
   `a_signed_direct_entry_has_three_paths_or_none` holds that today and moves, old → new in the commit).
2. A hidden deposit's `payer` counts as step 2's path with no display.
3. None of those five entries asks the confirmation that names the account: `pool_door::admit` asks it of the Zether
   pool's alone, and `Op::submit_linked` answers `Argument` for step 2, the public deposit, the ragequit and the ASP's
   root.
4. A first spend refuses a missing display only after its scan (`pqz_pool/spend.rs`).
5. The linked `resend` is the Zether pool's alone, and the generic `Op::resend` moves step 2, a public deposit, a
   ragequit and an ASP's root from a gateway to a payer's account with no question.
   For a row that names its relayer `Op::resend` answers `Argument` on the own account's path, which stands; but a PQZ
   row on the self path is taken as its own sender's whatever account asks (`resend_with`'s `same` is true for every
   row that is not the Zether pool's), so a second own account is not told apart from the first (read at `465271619`).
6. CLI-SDK-0042's check before the pages is built for no entry of this pool, on any path: no call of `Reads::fits`
   under `pqz_pool/`; the spec's table says, entry by entry, where today's check stands (`Fit::takes`, `fit.exit`:
   after the scan or the notes, mostly on an `OFFCHAIN` token alone, none in the holder's half).
7. The ragequit and step 2 have no field for the choice: the ragequit proves in its `prepare` and answers
   `SubmitPathNone` at the submit.
8. The own-account review has two builders: `pool_door::Way::lines` for the Zether pool, a `self-relay` line of its
   own in the PQZ pool's withdraw; neither holds the spec's lines.
9. A relayer that refused an attempt at its intake is free for the next one at once (`pqz_pool/relay.rs` `next`:
   `Job::Refused` holds nothing; read at `465271619`), and the list is gone round to it again while that attempt
   can still land.

**Required properties:**

- **The choice** is explicit, for one operation, and names the account: never `SubmitPath::Auto`, never a fallback
  after `SubmitPathNone`, `NoFreeRelayer`, a refusal or a timeout. Step 1 of a hidden deposit is a pool entry for this
  rule. A hidden deposit's choice says which of its two steps the account sends, and the account counts as step 2's
  path before step 1 only so chosen, confirmed, and with a quote that passes both caps.
- **The choice is in the request** of every call whose `prepare` proves or reads the pool's pages for the entry, as a
  field that names the account with its confirmation (the Zether pool's `own_account` is the twin); with no gateway
  that takes the entry and no such field `prepare` answers `SubmitPathNone` before any proof. The path alone carries
  it for the public deposit and the ASP's root, through the linked submit.
- **The confirmation** names the sending account and comes before any read of the pool where the request carries the
  choice, and before anything is signed or leaves the device for the public deposit and the ASP's root. An entry that
  names no sender is sent again by any account that has not sent it, the own account after a gateway among them, only
  through the linked resend with the confirmation that names it; the generic one answers `ConfirmationMissing`.
- **The review's lines, one builder for both pools:** the general line on a deposit and its withdrawal, the named
  deposits from the SDK's own operation rows with no request, the lines of an attempt made while an earlier one may
  still land with that attempt's last block, and on an `OFFCHAIN` token the verifier service. The Zether pool's
  reviews gain them in this task, through the same builder where the code allows it (`pool_door::Way::lines` today);
  where it does not, the reason is in the task's record.
- **The gas check before the pages,** as the spec's paragraph has it, for a first spend, the ragequit, both halves of
  a cooperative exit, what a spend owes and step 2, on a gateway's path and on the own account's: `GasAboveTxCap`,
  zero proofs, nothing opened. The figure is the row without its margin on every path, as `Fit` computes it and as
  CLI-SDK-0009's Change of 2026-12-27 has the quote hold it; a row under the cap whose figure with the margin is
  above it is built on both paths and lands self-relayed (the code of that Change comes with branch
  `pool-quote-fix`: Step 0 notes whether it is in the task's base, and the test is red until it is). On an `OFFCHAIN` token the entry's built `Fit` check moves before the pages
  under its own name and nothing is asked twice; step 2 takes the figure step 1's look ahead priced. The row's shape
  from the request, the key and the token's words read before the pages; the owed step from the public record in the
  committed pages or the wallet's own row; never a note, never a read keyed by a nullifier or a deposit number. The
  check stands after the "landed" and "waits" answers. An owed link, step B or step 2 refused so stays owed and the
  refusal says it. This is the one thing that moves on a gateway's path.
- **The resend's answers are the spec's four cases** (`resend`, "Which answer, case by case"), for the generic, the
  imported and the linked resend, at the quote as at the submit. What is built for it: `Op::resend_linked` takes a
  PQZ pool row. An entry that names no sender (step 2, the public deposit, the ragequit, the ASP's root, a
  continuation at `relayer = 0`) is sent on the confirmation that names the account, and without it, or by the
  generic resend from a gateway's row or from another own account's, is `ConfirmationMissing`. A row that names the
  asking account as its relayer is sent again, by either call, with nothing more asked. A row that names another
  relayer, a gateway or another own account, is `Argument` from each of the three calls, before anything is asked or
  signed, its detail naming the next attempt. `pool_door::resent_by` is the Zether pool's form of the same decision:
  one function for both pools where the code allows it, else the reason in the task's record.
- **A relayer given an attempt holds it while that attempt can still land** (the spec's rule beside PQP-0093's
  relayers, one with ZAP-0060): `relay::next` takes no relayer that was sent an attempt of the operation which is
  still live, one it refused at its intake among them; with none, `NoFreeRelayer`, its detail naming the first block
  at which one is free and the own account as the other way. The Zether pool's `Group::free` has the rule and does
  not move. Task 7's test of the list gone round after refusals moves, old → new in the commit.
- **The Zether pool's resend takes the PQZ form:** a ragequit or an ASP root given to a gateway is resent by the own
  account through the linked resend, asked (one arm of `pool_door::resent_by`, `Argument` today; its test old → new).
  Where Step 0 finds that more than that arm moves, the difference is stated in both specs and is a row for the
  controller. The linked resend's review, in both pools, says that the gateway may still land the entry first.
- **What is built does not move for a first spend** (`relayer` the account, `fee = 0`) nor for what it owes. Step 1
  goes at an envelope fee of 0 with nothing bound; the taxed payout is Task 25's, which follows this task.
- **An own-account entry on another path** is `Argument` at the quote and at the submit alike; for every pool entry
  and path the two give one answer.
- **Nothing else moves,** but the gas check above. A gateway stays the default; a job-API submitter keeps its path; an
  operation outside the pool keeps CLI-SDK-0009's `Auto`; the registry writes and the exclusion are not touched.
- **A record or call that moves** in the public surface is lane B's row (Task 13): named in the task's record, not
  written here. A call made public enters `PQZ_POOL_UNTIL_L6` as Part E's frame has it.

- [ ] **Step 0:** read the review builders of both pools and, for each row of the gas table, the reads its shape
  needs; record what is reused. A row whose shape needs a word the spec does not name, and any departure outside the
  nine above, is a row for the controller.
- [ ] **Step 1: tests,** red first: the spec's (1) to (8) and (10) on the SDK tests' fake chain with a `PRECOMPILE`
  token, (1) without the taxed payout, which is Task 25's; (5) and (10) for the Zether pool too; (9) runs with Task
  16's `OFFCHAIN` steps and is recorded as waiting where they are not in the round. Red: `Auto` with a payer sends
  each of the five entries; a hidden deposit names a payer and step 1 goes out with no choice; an own-account withdraw
  without its display is refused after the pool's pages were read; a ragequit given to a gateway is resent by a
  payer's account unasked; the linked resend of a continuation at `relayer = 0` and of a ragequit is `Argument`; a
  second own account's resend of an own-account first spend is sent as the first's; every relayer of the list
  refused an attempt that can still land and the next attempt is built for the first again; each of the five kinds
  above the cap is refused only after its scan or its notes, or not at
  all. The gas paragraph's tests, per kind, on both paths.
- [ ] **Steps 2–4:** the code; green, the Zether pool's own-account tests among them (those that read a review move
  with its new lines, old → new in the commit); G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=27`), the spec's, one change each: `own-account-by-auto`,
  `own-account-after-none`, `step-two-payer-unchosen`, `own-account-link-not-asked`, `own-account-link-after-scan`,
  `own-account-reads-an-announce`, `own-account-pays-a-fee`, `first-spend-at-relayer-zero`, `own-account-quote-only`,
  `proof-before-path-none`, `own-account-resend-not-asked`, `own-account-next-review-silent`,
  `own-account-review-without-the-tie`, `linked-resend-of-a-bound-row`, `second-own-account-as-the-sender`,
  `refused-relayer-free-at-once`; the gas paragraph's, one a kind: `gas-after-scan-first-spend`,
  `gas-after-scan-ragequit`, `gas-after-scan-ragequit-sign`, `gas-after-scan-ragequit-prove`, `gas-after-notes-owed`,
  `gas-after-credit-step-two`, `owed-dropped-on-gas`, `gas-margin-on-a-path` (the margin added on either path), `gas-before-landed`; each killed by its
  test.
- [ ] **Step 6: Commit** `pqz-pool L6 T27: the own account sends every pool entry`.

**Closes:** the spec's paragraph at the SDK, the taxed payout's part with Task 25; its commands are Task 29's. **Waits
for:** Task 24 (one lane).

### Task 28: A landed link proved again (PFS-0030; PQP-0116's row; controller call 14)

**Lane S**, after Task 27, the lane's last task. **Files:** Part E's frame: the pool facade of `clients/ua-rs` only
where the read below finds a check missing (the prover is built: `PqzPoolSpend::prove_link`); the call's file under
`clients/scaas-sdk/src/confidential/pqz_pool/` with its tests; one test in the pool's forge tests
(`smartcontracts/evm/test/pqz/pool/`) and one in the prover's pool tests (`pqz-core/pqzh/ligero/tests/`), tests alone:
no contract and no file under `pqzh/ligero/src` moves, so no full gate, the prover's affected step.

**Ruling.** The spec's paragraph ["A landed link proved again"](../specs/2026-11-30-pqz-anonymity-sdk.md#link-again)
is this task's contract. Nothing of `pqz-core`, no statement, no vector and no contract moves: the proof is op 14's,
over the record's own words.

**Required properties:**

- **One call,** for the spend handle, its inputs the token and the nullifier of an own spend. No secret, no
  ciphertext, no key and no number is an input.
- **Rebuilt from the committed scan and the seed alone:** the call runs the pool's scan on to a final block as ordered
  pages and takes the record's words, the stored ciphertext, the auditor of the record's epoch and its key at the
  recorded version from what that scan committed (`Kept::key`, the pointer cache; each is kept at `2977dd645`); `ρ_l`,
  the encryption seed, the nullifier and `n` from the seed and that scan. No read keyed by the nullifier, no pointer
  read and no key read of its own: the requests are the same whichever own nullifier is named. A key the scan has not
  been given makes the call wait, nothing proved. A wallet restored from its seed makes the item after a scan, with
  nothing kept from the first proof.
- **Held before the proof:** the link landed; the token is `OFFCHAIN`; the derived commitment is the record's; the
  ciphertext made again equals the stored bytes. Each failure is the spec's named refusal with zero proofs.
- **The item:** another proof with fresh randomness over a `PqzPoolLinkOpen` whose relayer and fee recipient are 0 and
  whose last block is 0, in an export of the auditor's kept evidence of PFS-0030's form. Nothing is sent.
- **No decryption:** no key is applied to a ciphertext in the call; `n` is never searched for; the requests of the
  call are the same whatever its outcome (CLI-SDK-0010).
- **The review before the proof** says what handing the item over shows, and a declined review proves nothing.

- [ ] **Step 0:** read `prove_link` and the SDK's `owed` build of a link at the task's base, which takes its words
  from the committed pages already, and record what this call reuses; a property the spec does not give is a row for
  the controller.
- [ ] **Step 1: tests,** red first, the spec's: the item after a restore, imported, verified and read by the auditor's
  reader with `n` equal to the landed read's and shown as not the landed one; two calls, two proof hashes, one
  ciphertext; after the auditor's rotation; two own nullifiers from one committed position, one request trace, no read
  keyed by a nullifier; the key-use count; each refusal with zero proofs. At the token, one forge test: `mtxPoolLink`
  with a last block of 0 on a link not yet landed reverts `PoolExpired`, and with the current block lands (the
  control). At the prover, one test: one random seed and one witness with two context words give unrelated first
  commitments on op 14.
- [ ] **Steps 2–4:** `ua-rs` first where a check is missing, then the SDK; green; G-low.
- [ ] **Step 5: Mutants** (`POOL_TASK=28`): `link-proof-sender-from-caller`, `link-proof-landable`,
  `link-proof-current-key`, `link-proof-ciphertext-unchecked`, `link-proof-before-landing`, `link-proof-searches-n`,
  `link-proof-on-view-handle`, `link-proof-fixed-randomness`, `link-proof-read-by-nullifier`, each killed by its
  test.
- [ ] **Step 6: Commits,** each test a commit of its own, in this lane (controller call 2026-12-28): `pqz-pool L6
  T28-0: a pool link's last block of 0 is expired` (the forge test), `T28-1: the prover's hedge over two context
  words` (the test under `pqzh/ligero/tests/`), then `T28: a landed link proved again`. The two tests pin built code
  and do not wait for Tasks E1 to E3: they go first, also where the call does not run in the round.

**Waits for:** Task 27 (one lane; not Task 25, which it passes where that one does not run). The two tests (`T28-0`,
`T28-1`) wait for nothing else. The call (`T28`) waits for the
[payment-from-state plan](2026-12-27-payment-from-state.md)'s Tasks E1, E2 and E3 in the round's base: the record's
proof hash, the item's form and the reader that imports a replacement. Where they are not there the call does not run
in the round: nothing of it enters the public surface or `PQZ_POOL_UNTIL_L6`, Task 29's `T29-1` and Task 13's row for
it are not written, and the task after that merge adds the call, its command and its list row together, under this
task's properties. **Closes:** PFS-0030's replacement on the withdrawer's side; its command is Task 29's, its list row
Task 13's.

## Part F — the tax commands (lane C)

### Task 26: The tax commands: a record with a `salt` or a secret from a file, their tests through the binary, the pool's taxed payout (controller calls 9 and 10)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/main.rs`, `src/flex.rs`, `tests/cli.rs`.

**As built** (read at `41467b71c`; these are not the pool's and are not in the draft alone). Eight PQZ tax commands
from a balance have rows in `calls.rs` (`confidential prepare-pqz-tax-payment`, `pqz-tax-fit`, `pqz-invoice-offer`,
`pqz-tax-reread`, `pqz-tax-confirm`, `pqz-tax-sent`, `pqz-tax-received`, `pqz-tax-seller-match`), take their records
inline, and have no test through the binary (a search of `clients/scaas-cli/tests` at `6b287242d` found none of
their names; `pqz-tax-sent`, the holder's list of its own taxed payments, PTX-0045, is new since).

**Required properties:**

- **One frame for both families.** The file form of a record input is the Zether plan's ("A `salt` is never a flag's
  value", its Part E frame and its Task 19 Step 0): the record from a file the user names or from standard input, in
  the SDK's named fields, an unknown field refused, within the CLI's file bound, handed to the call unchanged; an
  inline value that holds a `salt` at any depth is `Argument` before any read, the value not echoed. The round that
  runs first builds it and the other adds its commands to it; no second reader is written.
- **PQZ's inputs under it:** a payment that pays an invoice, an issued invoice, a received record, a match's invoice
  and its opened record. **No record holds an opening today.** At the draft (`33d252772`) no input of the seven
  commands carried one, and `PqzTaxSentRequest`, the eighth's, has none at `41467b71c`: `PqzTaxPayment`,
  `PqzTaxReceivedRequest`, `TaxReceived` and `TaxInvoice` have no such field,
  `TaxOpened` is `net` and `tax`, and the fit's `opening` is a `bool`. So this task has no test and no mutant for an
  opening. The rule stands (an opening is a secret: from a file or standard input like a `salt`, never inline, in no
  output or log line; a sealed opening is a ciphertext and stays an ordinary value), and its four cases and its
  mutant come back with the task that first gives a command's record such a field, named by that field. No seed,
  view key or opening is a flag of any command (CLI-SDK-0012), which `no_secret_flag_exists` holds.
- **The file and the sink** are the Zether plan's too: a file readable by group or others is refused before it is
  read (its Task 9's check), standard input has no such check, and an answer that holds a `salt` is written as its
  Task 20 writes an invoice: to a new owner-only file the caller names, or to standard output only when asked for
  by name.
- Amounts and `pay_no` stay flags, and the help text of each such flag says that the process list shows it.
- **The holder's own list** (`pqz-tax-sent`; as built at `41467b71c`): its request's fields are its flags (`signer`,
  a key reference; `chain`, `token`, `from`); `payments` (at most 64 counters a call), `refused` (counters, never a
  value), `next`, `complete`, `block` and `block_hash` are given unchanged; `--from` is the caller's count, kept and
  defaulted by nobody; a payment's `amounts` that are absent are printed as absent, never as 0; its `reference` is
  printed in the SDK's word (no envelope, not opening again, or opened), and since an opened one holds the `salt`
  the answer goes to the sink named above; a token with its own key and no opening is `PqzOpeningUnsupported`
  with the request record empty; after the read the command makes no request, the record equal for a payment whose
  reference opens and one whose does not.
- **The review and the build's confirm carry a `salt` too** (controller call 2026-12-27; the Zether plan's Part E
  frame the same). The PQZ review's fields hold `reference.salt` (`pqz_tax.rs`), and the build's confirm shows them
  again: both print every field but the salt and say that there is one; the whole answer goes to the sink named
  above, or to standard output when asked for by name; with neither it is written nowhere, which is no refusal.
  What is signed does not change. Mutants `review-prints-the-salt`, `confirm-prints-the-salt`,
  `review-salt-in-json`, each killed by a test that finds the salt's hex only in the sink asked for, beside the
  control that the signed bytes are equal with a sink and without one.
- **A reference already paid** (as built at `41467b71c`): the review's `paid` names the operations, the prepare is
  `PayIdPaid` naming them until the payment's `paid_confirmed` holds each, and the CLI passes the list the caller
  gives in the record and fills none itself. Zero proofs and sends on `PayIdPaid`.
- **The pool's taxed payout** has its command only after Task 25 is joined: named from the SDK call by CLI-SDK-0017,
  on Task 2's list by its class, under the same frame, its one confirmation (PPX-0060) shown before step A and nothing
  sent without it.

**Tests** (`tests/cli.rs`, on the SDK tests' fake chain, red first):

- `salt_never_in_a_flag` over the PQZ commands (the Zether round's test extended, or its twin where that round has not
  landed): inline with a `salt`, `Argument`, the request record empty, the value in neither output; the same record
  from an owner-only file and from standard input runs; the file made readable by group, and by others, refused
  with the request record empty; a file above the bound, `FileTooLarge`; standard input with a confirm and neither
  `--yes` nor a terminal, `NoTerminal`.
- `amount_flags_name_the_process_list` over the PQZ commands.
- One run through the binary for each of the eight: the six that read answer the SDK's value unchanged (the list
  over two pages, `--from` the first page's `next`, with a refused counter beside a good one);
  `prepare-pqz-tax-payment` under a paid reference is `PayIdPaid` with the operations printed, and runs once the
  record names them;
  `prepare-pqz-tax-payment` is reviewed, quoted, confirmed and submitted in `review_and_quote_before_submit`'s frame
  and sends nothing without the confirm; `pqz-tax-confirm` with another `confirm` word sends nothing. No secret of an
  input is in either output or in the trace.
- The pool's command: its review, the one confirmation before step A, zero sends without it, its class on Task 2's
  list.

**Waits for:** Task 3; its last step for Task 25 joined into lane C. **Mutants** (`POOL_TASK=26`): an inline `salt`
accepted; the refusal echoing the value; a group-readable file read; standard input answering the confirm; the
list's `--from` defaulted in the CLI; `paid_confirmed` filled by the CLI from the review; the pool's command sending
step A before its confirmation. **Commits** `pqz-pool L6 T26-0: a record input from a file, no salt
in a flag`, `T26-1: the tax commands through the binary`, `T26-2: the pool's taxed payout`.

**Last step, with `T26-2`** (the one end of L4's exception; Task 2, Task 10 and controller call 8 point here; since
2026-12-28 it is made as Task 29's last step says, with the lane's last command commit):
`PQZ_POOL_UNTIL_L6` in `tests/cli.rs` is empty and deleted, and `one_command_per_sdk_call_both_ways` is green with
no pool file left out of `sdk_calls`. The lane's order puts Tasks 10 and 16 before it and Task 25's call enters the
constant only with its join, so nothing can enter after. Where Task 16 has not run in the round (controller call
11), its names alone stay, each with that reason, and Task 16's last step deletes the constant.

### Task 29: The own account's option on every pool command; the link's command (controller calls 13 and 14)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `src/main.rs`, `tests/cli.rs`.

**Waits for:** `T29-0`: Tasks 6, 7, 8 and 10 (the commands it changes) and Task 27 joined into lane C; not the taxed
payout, whose command takes the option in whichever of `T26-2` and `T29-0` comes second. `T29-1`: Task 28 joined, so
the payment-from-state plan's Tasks E1 to E3 in the round's base; where Task 28 does not run, neither does `T29-1`.

**Required properties:**

- **One way a command, no new global option** (the Zether plan's Task 26, one frame for both pools): where the SDK's
  request carries the choice, which is every command whose call proves or reads the pool's pages, the flag derived
  from that field; where the path alone carries it, the public deposit's and the ASP root's commands, the built
  `--path` naming the account and no second flag. A relayer option beside it is the SDK's `Argument`. A resend on the
  own account of an entry a gateway was given goes through the linked resend's command and its prompt.
- **The CLI adds no logic.** It prints the SDK's review line that names the account and what the chain ties to it,
  asks apart from the review's confirm, and passes the printed address and no other (Task 7's linked calls, for every
  entry now). `--yes` answers that prompt as Task 7 has it, until question 1 is answered. On `SubmitPathNone` it
  prints the SDK's detail with the two ways by name and sends nothing: it never chooses the own account and never
  retries on it.
- **A wallet with gateways and no option behaves as before this task:** the tests of Tasks 6, 7, 8, 10 and 26 stay
  green, but those that sent by `Auto`'s payer, which move with Task 27's (old → new in the commit).
- **The link's command** is named from the SDK call (CLI-SDK-0017) and stands on the confirm side of Task 2's list: it
  proves. Its inputs are the token and the nullifier, both public. It prints the SDK's review, asks, and at `n` runs
  no proof job; its output is the item's bytes, to a file the caller names or to standard output, and the CLI sends
  them nowhere. Each refusal by its name with the exit code of a refusal.

- [ ] **Step 1: tests,** red first, in `tests/cli.rs` on the fake chain with no gateway: each pool command with its
  option lands after `y` at the account's prompt and sends nothing after `n`; the address passed is the printed one;
  the SDK's review lines are printed whole before the prompt; without the option `SubmitPathNone` by name, the two
  ways printed, zero sends and zero proofs; the option beside a relayer, `Argument`; a hidden deposit with the account
  chosen for step 2 alone; a ragequit and a continuation at `relayer = 0` given to a gateway and resent on the own
  account: `op resend` answers `ConfirmationMissing` and sends nothing, `op resend-linked` prints the SDK's line that
  names the account, asks, sends nothing after `n` and sends after `y`; a withdraw built for a gateway: the three
  resend commands answer `Argument` unasked (Task 11's test, kept), and `withdraw-next` with the option makes the
  own account's attempt after `y`, which `op resend` then sends again with no prompt; every listed gateway refused
  an attempt that can still land: `withdraw-next` without the option answers `NoFreeRelayer` with the SDK's detail
  and the CLI does not go to the own account; under `--json` the same codes.
  The link's command (`T29-1`): `n`, zero proofs and no output; `y`, the item, which the audit
  import's command reads; a view handle and a link not landed, each by its name.
- [ ] **Steps 2–4:** the code; green; G-cli.
- [ ] **Step 5: Mutants** (`POOL_TASK=29`): `cli-own-account-not-the-printed-one`, `cli-own-account-on-none` (the CLI
  adds the option itself after `SubmitPathNone` or `NoFreeRelayer`), `cli-own-account-prompt-skipped`,
  `resend-link-not-printed` (the link line dropped from a linked resend's review; from Task 11),
  `cli-link-proof-before-the-answer`, `cli-link-proof-sent`, each killed by its test.
- [ ] **Step 6: Commits** `pqz-pool L6 T29-0: the own account's option`, `T29-1: the link's command`.

**Last step, with the lane's last command commit.** Task 26's last step is made with whichever of `T26-2`, `T29-0` and
`T29-1` the round runs last: by then every name lane S entered into `PQZ_POOL_UNTIL_L6` has left with its command, the
constant is empty and deleted, and every pointer to "Task 26's last step" reads so. A call of Task 25 or Task 28 that
does not run in the round is not public and never entered the constant, so nothing stays for it. **Closes:** both
rules at the CLI. Task 18's run sends by the own account, chosen and confirmed. Task 17 moves the component docs'
lines with the built code.

## Part D — what waits for the verifier service, docs, the round

### Task 16: After the verifier-service round: the submitter's handoff and the `OFFCHAIN` cells (owner 2026-12-09, Q14)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `tests/cli.rs`, `clients/scaas-sdk/src/binding_list.rs` and
the surfaces Task 13 names, `tests/binding.rs`

**Waits for:** the verifier-service round and L4 Part F (Tasks 21 … 25), merged and reviewed clean. It does not
hold the round of Tasks 1 … 15: until then `pqz_anon_request_auth` is absent from the SDK's source or carries
Task 2's temporary reason, whichever L4's first merge leaves. If L4 Task 24 added the call later, remove
its temporary CLI and binding exceptions and FRB exclusion with this task's rows. Verify both scans fail
by name without the rows and pass with them.

**Required properties:** `pqz_anon_request_auth` gets its side of the class list, then its command or, by Task 3's
test, its `EXCLUDED` row (its input holds a handed-over proof: the SDK's handoff type as built, the step-2 struct, the
statement and the
proof with their hashes, the verifier and its epoch, the signers, the last `verdictValidUntil` and the job's origin,
with no field for the family, the registry, the release, the set or the class), and its list row or Rust-only row
with the reason;
`HandoffMismatch` and `ProofNotValid` by name through the binary if it is a command; the commands of Tasks 6–8
are run once more on an `OFFCHAIN` token of the fake chain with L4's fake verifier: the review prints PQP-0114's
verifier-request row where the SDK gives it, §20's refusals are printed under the SDK's codes, and a verdict's
state (`VerdictCommitted`) is printed as the SDK names it; no command is added for §20: the CLI has no call of its
own toward a verifier.

**As drafted (2026-12-26).** `pqz_anon_request_auth` is in the draft with its two records: the handoff as the text
lists it and the answer, the fields the submitter attaches with its own job's name given back. So its class is Task
2's, its limit row Task 3's and its list row Task 13's. This task keeps the call's command where Task 3 leaves it one,
its refusals through the binary (`HandoffMismatch`, `ProofNotValid`, `VerdictRefused`, `RecipientUnverified`,
`PqzOpeningUnsupported`, `Argument` for no signer or one that is no single key), and the `OFFCHAIN` cells of Tasks
6–8, with two the text does not name: `SignerPathUnconfigured` under a chain profile that names no path to any of the
verifier's signers, and `NoFittingPath` with paths below the threshold, each with zero sends, zero requests to a
signer and nothing proved, beside the same command under a profile that reaches the threshold (PQP-0097, PQP-0098). If
the merged L4 carries the `OFFCHAIN` steps, as the draft does, the wait above is met at the round's start and this
task runs in lane C after Task 8.

- [ ] **Step 1: tests:** the class, the limit and the both-ways tests with the call present; the `OFFCHAIN` cells.
  Red: the call has neither row.
- [ ] **Steps 2–4:** the rows; green; G-cli, G-list, G-bind.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `request-auth-unlisted`, killed by the class test; one `OFFCHAIN`
  review line dropped, killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L6 T16: the submitter's handoff and the OFFCHAIN cells`.

**Closes:** PQP-0122 and PQP-0125 for the calls and steps that wait for §20.

### Task 17: Component docs and status tags

**Files:** Modify `docs/clients/scaas-cli.md` (the pool's commands under CLI-SDK-0017's table of excluded calls and
its command groups), `docs/clients/scaas-sdk.md` (CLI-SDK-0012: the pool's rows and the Rust-only reasons; what an
application over the JS binding calls after a `prepare` error and when the holder cancels a preview, never at
`prepare`'s return: BCF-0006), the L6 spec's status line and §28.8's table, the
overview's layer table, `docs/superpowers/specs/README.md`

- [ ] **Step 1:** BUILT only where code and tests exist, with the commit; what Task 16 holds stays SPECIFIED until
  it is built; the questions of §28.12 still open stay listed as open, question 5 marked answered (owner
  2026-12-09) and question 3 answered for the ASP lists (controller call 2026-12-13); `docs/clients/scaas-cli.md` states the view key's exception to "one line, at most
  4,096 bytes" (raw bytes bounded by the wire form) and that a key on descriptor 0 is confirmed by `--yes` or on the
  terminal (round-3 reread P3-3); the browser stays PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md); no claim about a
  pool proof on wasm32 is written.
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `pqz-pool L6 T17: docs`.

### Task 18: The local end-to-end through the binary (what CI does not run)

**Files:** Modify `clients/scaas-cli/tests/e2e.rs` (ignored tests, as today's)

**Waits for:** Tasks 1 … 15; L4 Task 36 (its runner and local chain: forge and anvil skip EIP-7825's cap and have
no PQZ precompile, so the pool's entries need the local Nethermind copy).

**Required properties:** on the local chain L4's landing runner starts (Docker with `--memory`), with the
`PRECOMPILE` pool token it deploys, through `scaas` alone: `pqz-anon-availability`; a public deposit stopped on
`n` (nothing sent) then sent on `y`; the payee's scan and notes; a hidden deposit to its step 2; a withdraw
followed by `op state` to its chain fact; a view-key export to a file and its import in a second profile whose
notes print as the tier's display. By the own account, chosen and confirmed (Task 27); through a gateway only where a
built node serves the pool's door
(the node's round), and the summary line says which. A step whose command Task 3 excluded runs through the SDK in
the same test, and the summary line names it (review P-9). The `OFFCHAIN` token's run is added with Task 16.

- [ ] **Step 1:** write the ignored tests; run them alone (no other heavy job beside them; ask the owner before
  the run if other sessions are busy). No timing is read from the run.
- [ ] **Step 2:** record `step | commit | rc | counts`; commit `pqz-pool L6 T18: local e2e through the CLI`.

### Task 19: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; G-deps; G-bind for every language; G-refusals;
  the whole mutant list once more (`POOL_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/`, JSON and the generated surfaces included, read the hits, then push by
  explicit SHA): `gh workflow run ci.yml --ref pqz-pool-l6 -f full=ci-full` (`scaas-cli`, `scaas-sdk` in every
  cell, `scaas-sdk-wasm`, every cell of `scaas-sdk-bindings`, the `ua-*` jobs, the app cores, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: Task 18.
- [ ] **Step 4:** record `runs/2026-12-09-pqz-pool-l6-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the CLI, one for the bindings, a cross-layer area (L4 ↔ L6: each call's inputs and refusals against its command
  and its list row; L3 ↔ the wrappers), a cryptography area (the view key's custody; nothing else new) and an
  adversarial area: a script under `--yes`, a hostile terminal, another user of the machine reading the file, a
  payer who chose a delivery and watches the CLI's requests), looped until no P0, P1 or P2 is open; each P0–P2
  verified before it is fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Until an AI audit round covers
  it: **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`. L7 starts once this layer is merged and reviewed clean
  (PQP-0107). Task 16 then runs as a second, small round with its own matrix.

---

## Execution notes

- **Order, lanes and the Zether round.** [§ Lanes](#lanes) says what each task waits for, what may run beside it and
  which files it owns; [§ One surface for both pools](#one-surface-for-both-pools) says what the two rounds build once
  and that they never write one file at the same time.
- **Gate once on the final tree:** the full matrix runs at Task 19 only.
- **A call the CLI needs and the SDK lacks** (a second confirmation it cannot reach, a state it cannot read, an
  input that is not a named field) is an L4 finding: it goes back with its property and test; the CLI grows no
  logic to bridge it (§28.8).
- **Counts in existing tests** (`every_command_declares_its_confirm_class`'s floors, `no_secret_flag_exists`'s
  descriptor floor, the generated surfaces' drift checks) move with the commit that moves them, old → new in the
  commit body.
- **The generators are heavy and pinned.** One language per run through `scripts/capped`; a generator's version
  is not moved by this plan.
- **No PQZ gate, no forge suite, no `proofSystemId` moves; no vector moves but Task 22's rows,** with the steps it names.

### Lanes

Three lanes, one agent each, at most three writing at a time: lane S starts with the round, beside lane C; lane B's
agent writes the wrappers' record first and takes Task 13 when lane S has ended. Each lane has its own worktree and
branch off `pqz-pool-l6` (`scripts/vendor.sh link`, then `check`; its own `capped` slot), so a mutant run, which edits
a source file, touches one agent's tree. The controller merges a lane into `pqz-pool-l6` where a row says "joined". A
lane's files have one writer: an agent that needs a line in another lane's file reports it to the controller and does
not write it. No two tasks of one lane run at once.

| Lane | Owns | Tasks, in this order |
|---|---|---|
| **C**, the CLI | `clients/scaas-cli/src/calls.rs`, `src/main.rs`, `src/config.rs`, `src/flex.rs`, `tests/cli.rs`, `tests/e2e.rs`; the runner `runs/2026-12-09-pqz-pool-l6-mutants.py`, the baseline, the refusal record | 1, 2, 3; 5, 9; 4, 6, 7, 8, 10; 11, 12; 16; 26; 29; 15; 18 |
| **B**, the bindings and the wrappers' record | `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`, `src/wasm/js.rs`, `ffi/`, `bindings/`; `tests/binding.rs` once lane S has ended; `runs/2026-12-09-pqz-pool-l6-wrappers.txt` | 14; 13 |
| **S**, below the CLI and the bindings | what Part E's frame names: the pool facade of `clients/ua-rs` with its tests, `clients/scaas-sdk/src` but lane B's files there, Task 22's generator, its vector file and that file's line in `scripts/vector_refusals.py`; Task 28's two test files (one under `smartcontracts/evm/test/pqz/pool/`, one under `pqz-core/pqzh/ligero/tests/`); until it ends, the lines of its own calls in `tests/binding.rs`'s `PQZ_POOL_UNTIL_L6` | 20, 21, 22, 23, 24, 27, 25, 28 |

Every task owns its own `runs/mutants/pqz-pool-l6/<n>.py` and its record. Task 1 writes in two lanes' files
(`tests/cli.rs` and `tests/binding.rs`): it is joined before lane S's first commit that names a call in
`tests/binding.rs`. Tasks 17 and 19 run after the three lanes are joined, by one agent. After each join the controller
runs both source scans on `pqz-pool-l6` (the both-ways tests of `tests/cli.rs` and of `tests/binding.rs`): a red there
goes back to the lane that owns the file.

**Lane S joins through lane C.** A call made public is red in the CLI's scan until it has its command or its name in
lane C's `PQZ_POOL_UNTIL_L6`. So the controller merges a finished task of lane S into lane C's branch at a task
boundary, never into `pqz-pool-l6` itself; lane C's first commit on it adds the call's name to its list (the count old
→ new), and the name leaves with its command (Tasks 4, 8, 10, 26). `pqz-pool-l6` receives lane S's code with lane
C's next join, and Task 13 starts from the join that carries lane S's last task of the round (Task 28; Task 25
where Task 28 does not run, Task 27 where neither does).

| Task | Lane | Waits for, in this plan | May run beside |
|---|---|---|---|
| 1 | C | L4 in `dev` (open point 1) | 20 up to its first commit, which names a call in `tests/binding.rs` and so waits for Task 1 joined; 14 |
| 2 | C | 1 | lane S; 14 |
| 3 | C | 2 | lane S; 14 |
| 5, 9 | C | 3; one at a time, in the lane's order | lane S; 14 |
| 4 | C | 3; the custody check's command alone: 20 joined into lane C | lane S or 13; 14 |
| 6 | C | 3; the cells of an `msig`'s deposits alone: 20 joined, and the commands of 4 and 8 | lane S or 13; 14 |
| 7 | C | 6 | lane S or 13; 14 |
| 8 | C | 3; an `msig`'s ragequit and the attestation's command: 20 joined; the resend's command: 21 joined | lane S or 13; 14 |
| 10 | C | 3; a root posted by an `msig`: 20 joined; the balance entry's command: 23 joined; the acceptance input and the scan's three cells: 24 joined; the lane's last command task but Task 26's last step, which ends the missing-row exception | 13 |
| 11 | C | 6, 7, 8 | lane S or 13 |
| 12 | C | 6, 7, 8 | lane S or 13 |
| 16 | C | 6, 7, 8; the `OFFCHAIN` steps in the merged L4, else the later merge its text names | lane S or 13 |
| 26 | C | 3; the file form where the Zether round has not built it; `T26-2`: 25 joined into lane C | lane S or 13 |
| 29 | C | `T29-0`: 6, 7, 8, 10 and 27 joined into lane C; `T29-1`: 28 joined, so the payment-from-state plan's Tasks E1 to E3 in the round's base; the lane's last step goes with the last of `T26-2`, `T29-0`, `T29-1` the round runs | lane S or 13 |
| 15 | C | 4–10, 16 where it has run, 26, 29 | 13 |
| 14 | B | L3 Tasks 23 and 23b merged | lanes C and S |
| 13 | B | 1 joined; lane S ended, its code in `pqz-pool-l6`; the link's row: 28 has run, else no row; open point 5 for the JS build alone | lane C |
| 17 | — | every lane joined | — |
| 18 | C | 1 … 15; L4 Task 36 | nothing heavy on the machine |
| 19 | — | every task | — |
| 20 | S | nothing of this plan to start; its commit and its Step 5 after Task 1 is joined (`tests/binding.rs`, the runner) | lanes C and B |
| 21, 22, 23, 24 | S | the task before it (one lane) | lanes C and B |
| 27 | S | 24 | lanes C and B |
| 25 | S | 27; the taxed plan's part 1 and its Tasks PC1 to PC6 in the round's base, else it does not run in the round | lanes C and B |
| 28 | S | `T28-0`, `T28-1` (the two tests): 27; the call (`T28`): 27 and the payment-from-state plan's Tasks E1, E2 and E3 in the round's base, else the call does not run in the round | lanes C and B |

Every task waits for L4 in `dev` (PQP-0107; owner 2026-12-09, Q1), which on 2026-12-26 it is not: the draft is a
branch, and on 2026-12-27 it still is. Task 26's commits `T26-0` and `T26-1` read only what `41467b71c` holds (the
eight commands, the CLI's file bound and the fake chain) and nothing of the pool, and still they do not start early
(controller call 2026-12-27): they follow the Zether plan's Task 19 Step 0, which builds the frame they add their
commands to. Lane S starts with the
round, since lane C's last cells run through it: 20 before the custody check, the attestation and every cell of an
`msig`; 21 before the resend's command; 23 and 24 before Task 10 ends. While a cell of lane C waits for lane S, the
lane goes on with its next task and returns to the cell at the join. With the Zether pool's round:
[§ One surface for both pools](#one-surface-for-both-pools).

## What belongs to L7

Named so that no task above grows into it: every screen and its wording (PQP-0123), the availability on the
token's view and the deposit screen, the choice of which note states are summed into a figure, notifications, when
a client scans, the view key's target on a device without a file picker, the `OFFCHAIN` line on a token's view
(the L7 spec's §28.16).

## Open points for the owner

§28.12's six questions are the spec's own; this plan decides none. Listed here with what each holds back, then the
points the plan found.

**The spec's questions (§28.12):**

- **Q1 `--yes`** for the view-key export, the self-relay's link confirmation and a rebuild at a new fee. Until
  answered: today's (`--yes` answers them); Tasks 7 and 9 pin that in one test each.
- **Q2 the call names** (`pqz_anon_*` or `prepare_*`): L4's to settle; its plan keeps PQP-0116's names. Task 2's
  list holds under either.
- **Q3 values longer than one argument:** a file form for a public value. **Answered for the ASP lists**
  (controller call 2026-12-13, the owner may override; review P-7): one file per posted root's whole leaf list,
  Task 4. For the handoffs and the auditor's import: Task 3's `EXCLUDED` rows until answered. The dedications are
  answered (controller call 2026-12-27): no file form, their calls are commands.
- **Q4 the view key's file:** PQP-0122 now refuses an existing path and a symlink (review P-1), built by Task 9;
  the question left is whether an explicit option may allow overwriting.
- **Q5 the wrappers without PQZ key code:** **answered** (owner 2026-12-09, Q3): all eight; `ua-dart` with no secret in Dart, its
  derivations, delivery and signatures through `ua-dart-frb` (owner 2026-12-14).
  Task 14 records it.
- **Q6 the browser:** measure with the L4 build, or leave the pool out of the web build until bridge mode. Open
  point 5 below.

**Points this plan found:**

1. **Which merge opens L6, and whether L5 comes first** (PQP-0107 and Q1 against Q14 and the spec's "Build
   when"). (a) L4 closes on `PRECOMPILE` first and on `OFFCHAIN` after the verifier-service round. Reading A
   (planned): L6 starts after L4's first merge, reviewed clean, and Task 16 follows the second. Reading B: L6 waits
   for the whole of L4. (b) PQP-0107 orders "the SDK, the app cores, the CLI and bindings"; the L6 spec says
   "Build when: L4 is merged". Reading A (planned): the spec's line; L5 offers nothing above and may run beside.
   Reading B: L6 waits for L5's merge too.
2. **§28.12: "Question 1 is answered before the L6 plan."** It is not. Reading A (planned): the same paragraph's
   fallback, "left open, the built behaviour is today's", and one pinned test in each of Tasks 7 and 9. Reading B:
   Tasks 7 and 9 wait for the answer.
3. **Q13 against S4 §6's CLI row.** Q13: build only what binds today. The CLI's trace row is PROPOSED; ARCH-POS-0013
   and §28.9's last row ("the CLI makes no request that depends on it") bind today and are what the paired trace
   checks. Reading A (planned, Task 12, as the Zether L6 plan): the test is built on those rules, for the two
   outcomes they cover (a refused preview; a successful one answered `n`), and CLI-SDK-0038's ruling adds
   outcomes. Reading B: Task 12 waits whole for the ruling of CLI-SDK-0038.
4. **§28.9's limits against a usable CLI.** The scan is no longer one of them: it takes the ASP lists from files
   (§28.9 "The ASP lists", controller call 2026-12-13; review P-7). A handoff's proof alone (186,808 B or more) is
   over one argument, so the cooperative exit's `…_sign` and the submitter's handoff are excluded, and so is the
   auditor's import if Task 3 finds its value over the limit. Reading A (the spec as written, planned): excluded,
   the cost stated in Task 3's commit. Reading B: the limit excludes a call only for inputs that need the long
   value, which makes the list differ by input, not "the same in every build".
5. **§28.8's JS build against Q6.** The JS binding links `pqz` today and `wasm_exports_every_binding_call` holds
   the wasm export set equal to the list. Task 13 must pass the custody check before adding rows that
   expose the pool to JS. Reading A (planned): they are exported, with no claim that a pool proof runs in a browser (§28.10).
   Reading B: the pool is left out of the web build until bridge mode, which needs a guard the pool does not have
   (it is under `pqz`, with no feature of its own: the L4 plan's controller call 1) and so a change at L4.
6. **The auditor's export through the CLI** (PQP-0116's auditor row; §28.9 names only the view key as a secret).
   The spec does not say whether `pqz_anon_audit_export`'s value is a secret. Reading A (planned, Task 10): the
   command follows the type L4 gives it; if that is `SecretBytes`, it goes through the view key's file path and
   the point returns to the owner as a spec line to add. Reading B: an ordinary value, printed.
7. **Source scans (resolved).** See the [L4 handoff](#prerequisites-what-l6-waits-for) and Tasks 2 and 13.
8. **§28.11 row 3, the cooperative exit's owner proof.** Row 3 now counts what is sent, signed or released, and
   local proving for a preview is OPL-0007's (review P-5); only the owner proof of `pqz_anon_ragequit_prove` must
   not run before its own `y`. The CLI can count sends on the fake chain; a proof that ran is visible only through
   the SDK (its heavy-job count, a test's value the bindings keep Rust-only). Reading A (planned): the test reads
   that count in process, on the same command path the binary runs, for that call. Reading B: none other; listed so
   the count's source is stated.
9. **S4 §6's CLI row for the classes that exist today** (controller call 3). No CLI trace test exists for the
   tokens' debits. Reading A (planned): the first L6 round builds the recorder and those rows with its own.
   Reading B: the tokens' rows are a round of their own, and Task 12 builds the recorder for the pool's classes
   only.

**Points found against the draft (2026-12-26), for the controller:**

10. **The CLI's exception list is short of the draft's calls.** Eighteen pool calls have neither a command nor a name
    in `tests/cli.rs`'s `PQZ_POOL_UNTIL_L6` ([§ The SDK as drafted](#the-sdk-as-drafted)); read, not run. L4's.
11. **The draft renames what the Zether pool's L4 named in `dev`** (`ZetherAnonReceive` and six records lose their
    prefix, [§ One surface for both pools](#one-surface-for-both-pools)). Ruled 2026-12-26 (controller call 12): the
    Zether L6 round renames its commands, rows and generated surfaces in one commit.
12. **The taxed payout from the pool had no SDK call.** Ruled 2026-12-26 (controller call 9): the call is Task 25, its
    command Task 26, and no command exists before the call.
13. **"L4 closes twice" against the draft.** The draft holds the `OFFCHAIN` steps and `pqz_anon_request_auth`.
    Accepted 2026-12-26 (controller call 11): Task 16 runs in this round, in lane C, if the merged L4 carries them;
    the owner's rule (Q14) is not changed by that, and open point 1 still asks which merge opens the layer.
14. **Task 2 keeps L4's constant** in the place of a temporary `EXCLUDED` row a call, as the Zether plan does.
    Controller call 8 (2026-12-26).
15. **The PQZ tax commands from a balance took a `salt` inline and had no test through the binary.** Ruled 2026-12-26
    (controller call 10): Task 26.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| PQP-0122 one command per call, named after it, named inputs, `--json` | 4–10, 16, 26 | names: controller call 1 |
| PPX-0060 the pool's taxed payout as one operation, and its command | 25, 26 | the taxed plan's Tasks PE1 to PE3 run in lane S; controller call 9 |
| PQP-0122 refusals and exit codes | 4–10, 15 | |
| PQP-0122 no secret on the command line; the view key's file | 9 | Q1; Q4 (overwrite only) |
| PQP-0122 the excluded list | 3 | Q3 (open but for the ASP lists); open point 4 |
| §28.9 the ASP lists from files | 4 | controller call 2026-12-13 |
| §28.8 the three builds, one set | 1 | no feature added |
| §28.9's rows: the name, confirm classes, secrets, files, the send, no oracle | 2, 4–10, 9, 9, 11, 4 and 12 | in the table's order |
| PQP-0125 every call bound or Rust-only | 13, 16 | |
| PQP-0125 CLI-SDK-0012 unchanged: named records, `SecretBytes`, codes, the load check | 1, 13 | |
| §28.10 the wrappers | 14 | built by L3 Tasks 23 and 23b; Q5 answered |
| §28.10 browser custody | 13 | Q6 and open point 5 concern timing and inclusion |
| §28.11 rows 1–10 | 10, 2, 4–10, 9, 9, 4, 5, 13, 14, 13 | in the table's order |
| PQP-0116's refusals through the binary | 15 | |
| PQP-0093 the wallet rules at the CLI | 7 | the rules are L4 Task 31's |
| S3 (states, one row per attempt, no cancel, `resume`) at the CLI | 11 | the machine: L4 Tasks 2 … 4, 26 |
| S4 BCF-0001, -0003, -0005 at the CLI | 12 | CLI-SDK-0038 open; `--yes` per S4 §9 point 1 |
| S4 BCF-0006 (`Op::end_preview`) | 13, 17 | built by L4 Task 5; bound and documented here |
| S6 | 14, 15 | the CLI and the bindings read no refusal list |
| §20 and `OFFCHAIN` through the CLI | 16 | after the verifier-service round |
| An `msig` as a depositor and as the ASP: PQP-0024, PQP-0038, the hidden deposit and the ragequit (PQP-0090, PQP-0112; ARCH-POS-0018) | 20, 6, 8, 10 | controller call 2026-12-26 |
| PQP-0116's replacement opening on the payer's side (PQP-0039) | 21, 8, 13 | controller call 2026-12-26 |
| PQP-0038 "The list's bytes" as a vector row | 22 | controller call 2026-12-26 |
| PQP-0093 "The own account": every pool entry by the user's own account, chosen and confirmed | 27, 29, 13 | controller call 13 |
| PFS-0030's replacement on the withdrawer's side: a landed link proved again | 28, 29, 13 | controller call 14; the call waits for the payment-from-state plan's Tasks E1 to E3, its two tests do not |
| ABS-0017 an auditor's read of a balance entry | 23, 10, 13 | controller call 2026-12-26; a list auditor's cells with the auditor-by-sender plan's Task 4 |
| PQP-0035 the pool's scan: a hidden payout on an opening token; an `msig` auditor; an own-key token's auditor; a taxed payout's amounts | 23 (the payout), 24, 10 | controller calls 2026-12-26; the refusals until then are the L4 plan's Task 33 |
