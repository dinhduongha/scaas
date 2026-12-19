# Zether anonymity, L6 (CLI and bindings) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09). The spec is SPECIFIED; nothing here is built.
Reviewed: the L5–L7 round ended with no P0–P2 at `1ea979f9d` (re-read 12, 2026-12-13); the later diff carrying the
owner's rulings of 2026-12-14 was re-reviewed (area L6) to no P0–P2 and reached `dev` in PR #108. Everything cryptographic below this layer is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool;
the PQZ pool's L6 has its own plan.

**Goal:** build layer L6 of the Zether anonymity design: the SDK's feature `zether-anon` in the three builds that
link the SDK for others (`clients/scaas-cli`, `clients/scaas-sdk/ffi`, `clients/scaas-sdk/bindings/js`), one `scaas`
command per pool call of ZAP-0077 or its `EXCLUDED` row (ZAP-0082), every pool call in the bindings' one list or in
its Rust-only list (ZAP-0086), the tests of §23.11, and what the cross-layer specs ask of the CLI: S4's paired
request traces through the CLI's commands and S3's states printed as the SDK gives them.

**What it does not build:** no logic (§23.8: "L6 holds no logic"): no check, read, record, digest or proof; no SDK
call (a call the CLI or a binding lacks is an L4 finding); no signer wrapper code (L3 Tasks 25 and 25b);
no screen (L7); no file form for a public value but the ASP lists' files (§23.9 "The ASP lists",
controller call 2026-12-13), no reference string from a file. Browser work covers the list, Task 13's
view-key transfer and custody tests, and Task 16's feature switch (§23.12's question 4 for the dedications,
question 6 and the timing in question 8 remain open). Payment requests carried as PqChat messages or QR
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
| `zether_anon_publish_kem`, the first receive | 11 | 5 |
| `zether_anon_dedications_confirm` (at most 1,024 entries) | 12 | 3, 5 |
| `zether_anon_request` | 13 | 5 |
| `zether_anon_publish_request`, `zether_anon_published_request` | 14 | 4, 5 |
| `zether_anon_custody_attest`, `zether_anon_custody_check` | 15 | 4, 8 |
| `zether_anon_view_key_export`, `zether_anon_view_key_import`; the tier refusals from the handle's type | 16 | 9 |
| the quote over the pool's gas rows; the wallet's door, one relayer | 17, 18 | 6, 7 |
| the reference string, fetched and checked by the SDK | 19 | — (§23.10: "L6 adds no second source or pin"; question 6) |
| `zether_anon_deposit_public`, `zether_anon_deposit_hidden` | 20, 21 | 6 |
| `zether_anon_withdraw`, `zether_anon_withdraw_hidden`; the self-relay's confirmation that names the link | 22, 23 | 7 |
| `zether_anon_ragequit`, `zether_anon_ragequit_prove`, `zether_anon_ragequit_sign`; the handoff | 24 | 8 |
| the terminal facts (landed, consumed, expired), read by `Op`'s state calls | 25 | 11 |
| `admin::zether_anon_exclude`, `admin::zether_anon_set_asp_root` | 26 | 10 |
| `zether_anon_audit_scan` | 27 | 4 |
| another relayer: the rebuild at a new fee, both attempts live | 28 | 7, 11 |
| `Op::revise`, the kept withdraw operation's re-confirmation with a revised `change` or `payout` (ZAP-0059; re-review 7, Codex L6-15 = Opus L6-17) | 28 | 7, 13 |
| the paired traces at the SDK; no row before `submit` | 29 | 12 |
| the call that ends a preview without sending (BCF-0006), on an exported object | 30 | 2, 13 |
| the pool's events (an exported type) | 31 | 13 |
| the fake chain's pool token, its request record and its counters (L4's controller call 4) | 4 and after | 6–12 |
| the local e2e's deploy | 34 | 17 |
| L4 merged into `dev` and reviewed clean | 35 | every task |

**What L4 leaves at the two source scans.** Follow [L4's coverage procedure](2026-12-09-zether-anonymity-l4.md#coverage-until-l6).
Task 1 inventories the exact temporary exceptions alongside the unfiltered calls. Task 2 removes this
pool's CLI exceptions. Task 13 removes its binding exceptions and temporary FRB exclusions. Each task
also replaces the shared `Op::end_preview` and `Op::revise` exceptions as specified in L4, or checks the coverage already
in place. Test both scans without those exceptions. L4 Task 10's registration is already covered.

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
  that test's failure text; "killed elsewhere" is a survivor.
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
- **G-list** (Tasks 1, 13): from `clients/scaas-sdk`, `cargo test --locked --test binding` in its CI cells (its
  `[[test]]` row's features, with and without `sync-api`), `--test feature_tree`, and CI's `scaas-sdk-wasm` line
  and the JS binding's clippy line.
- **G-bind** (Tasks 13, 16): for every language of `clients/scaas-sdk/bindings/langs`, `SCAAS_GEN=<lang> bash
  clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh --check`; a surface that moved is regenerated in the same
  commit; that language's own test line as CI's `scaas-sdk-bindings` cell runs it.
- **G-ffi** (Tasks 1, 13): in `clients/scaas-sdk/ffi`, clippy with `--features sync-api` and with `--features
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

## File Structure

Roles are the spec's; names are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `clients/scaas-cli/Cargo.toml`, `Cargo.lock`; `clients/scaas-sdk/ffi/Cargo.toml`, its lock; `clients/scaas-sdk/bindings/js/Cargo.toml`, its lock | feature `zether-anon` in the three builds | 1 (the JS build: 16) |
| `clients/scaas-cli/src/calls.rs` | the pool's rows of `calls!` and of `EXCLUDED` | 2–10 |
| `clients/scaas-cli/src/main.rs`, `src/config.rs` | only what a pool command needs of the shared path: the view key's file, a second confirm where the SDK asks for one | 7, 9 |
| `clients/scaas-cli/tests/cli.rs` | §23.11's CLI rows; the pool's two-sided class list; S4's paired traces through the commands | 1–12 |
| `clients/scaas-sdk/src/binding_list.rs`, `src/binding.rs`, `src/wasm.rs`, `src/frb.rs`, `ffi/src/` (generated), `bindings/<lang>/` (generated) | the pool's list rows and the regenerated surfaces | 13 |
| `clients/scaas-sdk/src/wasm/js.rs`, `bindings/js/run.sh`, `bindings/js/test/` | browser custody, sealed transfer and production export tests | 13 |
| `clients/scaas-sdk/tests/binding.rs`, `tests/feature_tree.rs` | §23.11's binding rows; the Rust-only rows with their reasons | 1, 13 |
| `runs/2026-12-09-zether-pool-l6-wrappers.txt` | the wrappers' record (entry point ↔ reader) | 14 |
| `scripts/vector_refusals.py` (its table lines, when it exists) | nothing unless a list gains a reader here | 15 |
| `clients/scaas-cli/tests/e2e.rs` | the local e2e through the binary (ignored tests) | 17 |
| `docs/clients/scaas-cli.md`, `docs/clients/scaas-sdk.md`, the L6 spec's status line, `docs/superpowers/specs/README.md` | the pool's commands and rows written in, status tags | 16 |
| `runs/2026-12-09-zether-pool-l6-*` | the mutant runner, its records, the baseline, the summary | every task |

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

---

## Part A — the frame

### Task 1: Baseline: `zether-anon` in the builds, and the two scans (§23.8; §23.11 "The feature")

**Files:** Modify `clients/scaas-cli/Cargo.toml`, `clients/scaas-sdk/ffi/Cargo.toml`, their locks,
`clients/scaas-cli/tests/cli.rs`, `clients/scaas-sdk/tests/feature_tree.rs`; Create
`runs/2026-12-09-zether-pool-l6-baseline.txt`

**Waits for:** L4 Task 1; open point 1 for how the CLI has a build without the feature.

**Required properties:** the CLI and the reference library link the SDK's `zether-anon`, and the load check's
feature bits include its bit (a library built without it is refused `AbiMismatch` when the caller asks for the
bit); a build without `zether-anon` lists no pool command (`scaas commands` names none, and a pool command's name
answers `UnknownCommand`, exit 2) and exports no pool call (ZAP-0077); the baseline records, from the tree at L4's
merge, the pool calls the two source scans see, what L4 left there to stay green (§ Prerequisites) and the size of
the `scaas` binary and of the reference library before and after the feature (the method of
`clients/scaas-sdk/runs/2026-11-17-scaas-sdk-t42-evm-size.sh`), old → new.

- [ ] **Step 1: tests:** the feature row of §23.11 in `tests/cli.rs` (the command list against
  `scaas_sdk::features()`'s bit, both ways) and in `feature_tree.rs` (L4 Task 1's row, read; extended only if it
  does not cover "exports a pool call"). Red: the CLI's build has no such bit.
- [ ] **Steps 2–4:** the feature in the two manifests; green; G-cli, G-list, G-ffi, G-deps.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=1`): `cli-pool-command-without-bit` (one pool command's row left outside the
  feature's guard), killed by the feature test in the cell without; `ffi-bit-not-asked` (the load check's asked bits
  without the pool's), killed by the load-check test.
- [ ] **Step 6: Commit** `zether-pool L6 T1: zether-anon in the CLI and the reference library, baseline`.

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
commit; an `EXCLUDED` pool call is on a side too (its class is known when its command is added). Whatever L4 left
at `sdk_calls` to keep `one_command_per_sdk_call_both_ways` green is removed here, so from this commit on a pool
call needs a command or an `EXCLUDED` row. The shared `Op::revise` lives outside the pool sources, so the
test names it on the confirm side with class `op`, once across both rounds (the first round to reach this task adds
it); mutant `revise-class-not-op` (its class mark changed), killed by it (re-review 8, Codex L6-19).

**Restated from the spec (round 2):** ZAP-0082 and §23.11 row 2 (round-2 reread Z2-3): `zether_anon_view_key_check_confirm` is on the "needs a confirm" side of the test's two-sided list. So is `zether_anon_view_key_import` (round-3 reread P3-2), and the mutant `class-pool-call-moved` is run for it too.

- [ ] **Step 1: test:** the two lists and the three failures above. Red: every pool call is on neither side and
  has no command.
- [ ] **Steps 2–4:** the lists; the test stays red on "no command" until Tasks 3–10 land their rows, so this task's
  commit carries the lists and a temporary `EXCLUDED` row per pool call with the reason "command lands in L6 Task
  n"; each later task removes its rows; Task 10's last step asserts no such reason is left. G-cli.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=2`): `class-pool-call-moved` (a proving call moved to the read-only side),
  `class-pool-call-unlisted` (one call removed from both sides), `class-by-name` (the pool's class taken from
  `confirm_class`), each killed by the test with the call named.
- [ ] **Step 6: Commit** `zether-pool L6 T2: the pool's confirm classes`.

**Closes:** §23.11 row 2.

### Task 3: The two limits decide the `EXCLUDED` rows (§23.9 "Two fixed limits"; §23.12 question 4; review R2-6)

**Files:** Modify `clients/scaas-cli/tests/cli.rs`, `clients/scaas-cli/src/calls.rs` (`EXCLUDED`)

**Waits for:** L4 Task 12 (the bound the rule gives: 1,024 dedication entries); Task 2. An ASP root's leaf list is
not among the values: the scan takes it from files (§23.9 "The ASP lists", Task 4).

**Required properties:** one test decides, for every pool call, whether it is a command or an `EXCLUDED` row: a
call is `EXCLUDED` when a value its rule allows cannot pass a limit (one command-line argument of 131,072 B; 1 MiB
of output), and only then or for a reason `EXCLUDED` already uses for today's calls; the test computes each bounded
input's largest allowed size from the rule's bound (the SDK's constant, not a number written in the test) and
fails both ways: a call whose largest allowed value exceeds a limit has a command, or a call excluded "by the
limit" whose values all fit. The list is the same in every build. An output with no rule's bound (a wallet's notes)
is not a reason to exclude: it keeps `OutputTooLarge`, nothing printed. Each excluded row's reason names the value
and question 4.

- [ ] **Step 1: test** as above, with its control (a bounded call that fits has its command). Red: the call
  carrying the dedication entries is neither.
- [ ] **Steps 2–4:** the rows; green; G-cli. The task's commit body lists the excluded calls and each value's
  largest size, so the owner sees what question 4 costs (open point 2).
- [ ] **Step 5: Mutants** (`ZPL6_TASK=3`): `limit-row-dropped` (one limit-excluded call given a command),
  `limit-row-unneeded` (a fitting call excluded by the limit), each killed by the test.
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
first (red: `UnknownCommand`), the rows, green, G-cli, the task's mutants, the commit; the temporary `EXCLUDED`
rows of Task 2 for these calls are removed in the same commit.

### Task 4: The reading commands (ZAP-0082; ZAP-0077's scanning, auditor and read rows)

**Files:** Modify `clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/tests/cli.rs`

**Waits for:** L4 Tasks 7, 8, 9, 14, 15, 27; Tasks 2, 3.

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

- [ ] **Step 5: Mutants** (`ZPL6_TASK=4`): `asp-file-unbounded` (the size check removed), killed by the oversized
  test; `asp-bad-file-stops-scan` (the command
  returns at the first refused file), killed by the three older-root cases; `import-follow-up-read` (one read added after a merged import), killed
  by the equal-record test; `notes-unknown-as-zero` (the `unknown` state printed as 0), killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T4: the pool's reading commands`.

### Task 5: Requests, the KEM record, the dedications, the registration's switches (ZAP-0077's rows; ZAP-0087)

**Waits for:** L4 Tasks 10–14; Tasks 2, 3.

**Required properties:** commands for `zether_anon_request`, `zether_anon_publish_request`,
`zether_anon_publish_kem` and the dedications' confirm (unless Task 3 excluded it); the registration command that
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

- [ ] **Step 5: Mutants** (`ZPL6_TASK=5`): `first-receive-no-confirm` (the KEM record sent before the answer),
  killed by row 3's test; `register-switch-default-off` (a switch defaulted in the CLI), killed by a test that
  compares the command's default against the SDK's; `register-signs-before-confirm` (`prepare_register` called
  before the answer), killed by the signature count; `later-n-says-nothing-sent` (the shared "nothing was signed or
  sent" detail after the KEM record was sent), `register-later-n-loses-ops` (the loop's shared refusal at a later write),
  `republication-n-warning-dropped`, `register-review-not-the-sdks` (the row built in the CLI), `register-signs-another-review` (a second `review_register`'s value signed, not the one printed), `register-review-omits-a-write` (a `cacheExpandedKey` or `setKemKey` write not printed before the answer), `register-n-says-nothing-signed` (the shared detail after `prepare_register`), `register-n-counts-kem-unsigned` (the detail naming a payment KEM record where none was signed), `register-session-handle-loses-context` (`account submit-registry-write`'s refusal the shared one), `register-session-quote-loses-context` (a refused session quote printed without the registration's detail), `register-fill-only-names-a-signature`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L6 T5: requests, KEM versions, dedications`.

### Task 6: The deposits (ZAP-0077's two deposit rows)

**Waits for:** L4 Tasks 17, 18, 20, 21; Task 2.

**Required properties:** commands for both deposits with the payee as a request, a payee UA alone, or none; the
review shows what the SDK gives, the hidden deposit's fee and beneficiary as the SDK shows them (the L4 plan's open
point 15: no line of the CLI's own); the payer's refusals (`AnonRequestForeign`, `KemHashMismatch`,
`AnonRequestNone`, `AnonRequestUnverified`) by their names with zero sends.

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

- [ ] **Step 5: Mutants** (`ZPL6_TASK=7`): `self-relay-link-not-printed`, `rebuild-fee-not-asked`, each killed by
  its test (`n` at that prompt: zero sends of that build; `y` as the control); `rebuild-n-says-nothing-sent`, killed
  by the test that reads the live first attempt's id and state.
- [ ] **Step 6: Commit** `zether-pool L6 T7: the withdraw commands`.

### Task 8: The ragequit, the cooperative exit, the resend, the custody attestation (ZAP-0077)

**Waits for:** L4 Tasks 9, 15, 24; Task 2.

**Required properties:** commands for `zether_anon_ragequit`, `zether_anon_ragequit_prove` (the two shown terms
among its inputs; its output the handoff's named fields and the proof), `zether_anon_ragequit_sign` (the handoff an
ordinary value; `HandoffMismatch` by name before anything is signed), `zether_anon_resend_opening` and
`zether_anon_custody_attest`; each on the confirm side; a handoff that passes one argument's limit is not excluded
(Task 3's test covers it).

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
test-only memory probe under `bindings/js/test/`. Regenerate `ffi/src/` and `bindings/<lang>/` by the generator.

**Waits for:** L4 Tasks 7–16, 20–27, 30, 31; Task 1; open point 3 for the JS build.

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
  G-bind, G-ffi.
- [ ] **Step 5: Mutants** (`ZPL6_TASK=13`): `list-pool-call-dropped` (one row removed), killed by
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

- [ ] **Step 1:** build the record from the tests; a missing cell goes back to its task.
- [ ] **Step 2:** G-refusals where the script exists; commit `zether-pool L6 T15: the pool's refusals through the
  CLI`.

**Closes:** ZAP-0082's "every refusal a named code and a fixed exit code" as one checked table.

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

- **Order.** 1 → 2 → 3. Part B after 3: 4, 5, 6, 8, 9 and 10 side by side in `calls.rs` only if one agent holds
  the file (one writer per file: otherwise in the order written); 7 after 6; 11 after 6–8; 12 after 6. Part C: 13
  beside Part B once 1 is in (other files); 14 whenever L3 Tasks 25 and 25b are merged; 15 after Part B. Part D last: 16, 17,
  18.
- **Gate once on the final tree:** the full matrix runs at Task 18 only.
- **A call the CLI needs and the SDK lacks** (a second confirmation it cannot reach, a state it cannot read, an
  input that is not a named field) is an L4 finding: it goes back with its property and test; the CLI grows no
  logic to bridge it (§23.8).
- **Counts in existing tests** (`every_command_declares_its_confirm_class`'s floors, `no_secret_flag_exists`'s
  descriptor floor, the generated surfaces' drift checks) move with the commit that moves them, old → new in the
  commit body.
- **The generators are heavy and pinned.** One language per run through `scripts/capped`; a generator's version
  is not moved by this plan.
- **No PQZ gate, no forge suite, no vector moves, no `proofSystemId` moves.**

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
  Task 4. For the dedications: Task 3's `EXCLUDED` row until answered.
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
   lists", controller call 2026-12-13; review Z-6). The dedications' call stays an `EXCLUDED` row, its cost stated
   in Task 3's commit.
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

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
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
