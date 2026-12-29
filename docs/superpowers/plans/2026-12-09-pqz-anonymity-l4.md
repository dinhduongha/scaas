# PQZ anonymity, L4 (the SDK, `scaas-sdk`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build layer L4 of the PQZ anonymity design: in `scaas-sdk` (through `scaas-rpc` and the `ua-rs` facade),
the pool's reads and scan, its records, the payment requests and their keys, the pricing made before the first
irreversible step, the client side of the verifier service, and one call per step of PQP-0116 with its named
refusals; with them, the SDK's part of four cross-layer specs (the operation lifecycle, before confirmation, the
verdict wire fixture, refusal parity).

**Architecture:** one new module of the SDK's `confidential` module, `clients/scaas-sdk/src/confidential/pqz_pool/`,
under the existing feature `pqz` and one `pqz-set-<set>` per build. Every secret stays in `ua-rs`: the SDK holds
handles, raw words, public outputs and, on a handle that returns it, a nullifier. Reads go through `scaas-rpc`'s EVM
endpoint list under [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md); a pool operation is an operation of
`src/op/` (quoted, confirmed, written ahead, sent, ended on a chain fact), never a path of its own. Records live in
the open profile's sealed store. The verifier service and the node are reached as a client, by the calls the SDK
spec names; this plan builds neither.

**Tech Stack:** Rust 1.100.1 (root `rust-toolchain.toml`), alloy 2.6 through `scaas-rpc`, tokio; Python 3 stdlib
(the gas generator, the mutant runner); a local Nethermind copy with the PQZ plugin for the landing tests (Task 36).

**Spec:** [L4 SDK](../specs/2026-11-30-pqz-anonymity-sdk.md) (the authority: §10's pricing, PQP-0091 with its
Change of 2026-12-08, PQP-0092, PQP-0093, PQP-0096 … PQP-0105, PQP-0116 … PQP-0118), the
[overview](../specs/2026-11-30-pqz-anonymity.md) (PQP-0107, §13 privacy, PQP-0119, PQP-0120), the layer below
([L3 `ua-rs`](../specs/2026-11-30-pqz-anonymity-ua-rs.md)) and [docs/clients/scaas-sdk.md](../../clients/scaas-sdk.md)
(CLI-SDK-0001, CLI-SDK-0008, CLI-SDK-0009, CLI-SDK-0010, CLI-SDK-0011, CLI-SDK-0013, CLI-SDK-0018, CLI-SDK-0019).
Four cross-layer specs, final and not reviewed again:
[operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3, `OPL-n`),
[before confirmation](../specs/2026-12-08-before-confirmation.md) (S4, `BCF-n`; the draft
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)),
[verdict wire fixture](../specs/2026-12-08-verdict-wire-fixture.md) (S5, `VWF-n`),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6, `RFP-n`). Two side services are separate plans and are
read here only for the SDK-side calls the SDK spec names: the
[verifier service](../specs/2026-11-30-pqz-verifier-service.md) (`VS-n`) and the
[PQZ node](../specs/2026-12-08-pqz-anonymity-node.md) (PQP-0128 … PQP-0131). The specs are not reopened here: a task
cites a rule by its id and restates only the values a test asserts.

**Status:** PLAN, not started (2026-12-09). Reviewed: the Codex rounds of 2026-12-12 to 2026-12-16 with their re-reviews ended with no P0–P2; the fixes
reached `dev` in PR #108. Nothing of L4 is built. Everything this plan builds that touches a key, a proof or a
verdict is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: the Zether pool's SDK
layer has its own plan; what the two share is named in controller call 2.

**Branch:** `pqz-pool-l4`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`,
then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` (`rtk proxy git …` where the
hook rewrites), `git diff --cached --name-only` read before each commit, the session's attribution lines, no
`Signed-off-by`. No push and no merge: the owner says so.

**What it builds, and what it does not.**

| Builds | Does not build (the layer that does) |
|---|---|
| the pool's reads: whole ordered pages at a final block, the head root, pointer bounds, checkpoints, caches (PQP-0092) | the views and pages themselves (L2); the per-record opening, the leaf rebuild, the sink check (L3's `poolScan`, `poolRecover`, `poolImport`) |
| the traversal, note states, tiers' displays, the records in the sealed store (PQP-0091, PQP-0117) | the derivations, the key tiers, the view key's wire form (L3) |
| choosing a payment request, paying by UA, the dedication list and its refusals, the late republication (PQP-0092, PQP-0116) | the issuance check, the payer's checks, the published-request check (L3 Tasks 6, 7) |
| §10's pricing: the proof budget, the admissible signing lists, both sides, the availability | `max_proof_len`'s rows (L0); the gas pins and rows (L2 Task 26) |
| the client side of the verifier service: paths, requests, results, lifetime, renewal by class (PQP-0096 … PQP-0105) | the service and its wire (the verifier-service round); `PqzVerifyRequest`'s signature and PQP-0099's assembly function (L3 Task 21) |
| one call per step of PQP-0116, each an operation of `src/op/`; its terminal facts; its events | the entries (L2); proving and signing (L3 Tasks 11 … 15, 20); the node's door, jobs and waiting reasons (the node's round) |
| the SDK's part of S3 (OPL-0002 … OPL-0009), S4's two rulings, S5's readers (VWF-0006 … VWF-0008) | S5's file and generator (the service); S6's script and table (S6's round); BCF-0004's tests of the layers above (L5 … L7) |
| the SDK's readers of PQP-0119's rows | generation of pool vectors (see Global Constraints) |
| the account module's registration: its list row, twin, two commands and regenerated surfaces (Task 15's one exception) | the pool's generated bindings and the CLI's pool commands (L6, PQP-0122, PQP-0125); app cores (L5, PQP-0121); clients (L7) |

## Prerequisites

**The rule as stated** (PQP-0107, build order (b); the L4 spec's "Build when: the `ua-rs` layer is merged"): L4 is
built once L3 is merged and reviewed clean. L3 is the [L3 plan](2026-12-09-pqz-anonymity-l3.md) (not started); it
waits for L2, the [L2 plan](2026-12-05-pqz-anonymity-l2.md) (its Part S in `dev`, the rest not built), which waits
for L0, L1 and the calibration. Task 0 checks each line below in the merged code; none is assumed.

**What L4 consumes, by source.** L3 outputs are named as the L3 plan's "Builds" table and File Structure name them.

| Artefact | From | Used by |
|---|---|---|
| the three handle tiers and what each refuses at the command door | **L3** Tasks 2, 22 | Tasks 10 … 17, 26 … 33 |
| `poolViewKeyExport`, `poolViewKeyImport`, the dedication entries carried and their count and form check | **L3** Task 3 | Tasks 13, 16 |
| the family-2 payment KEM key; `registration_args` with `attrs.paymentKems`; the `setPaymentKemKey` / `setPaymentRequest` rows of `wallet/entries/registry.rs` | **L3** Task 4; L2 Part S Task 25 (in `dev`) | Tasks 14, 15 |
| the wire forms (payment request, payout-key bundle, resend), length before parse | **L3** Task 5 | Tasks 12 … 14, 27, 30 |
| the issuance check, the payer's checks, the published-request check | **L3** Tasks 6, 7 | Tasks 13, 14, 27, 29, 30 |
| the delivery's seal and open, the creator memo | **L3** Task 8 | Tasks 10 … 12, 27, 29, 30 |
| the custody attestation: digest, signing, the cosigner's check | **L3** Task 9 | Task 17 |
| the public tree calls (leaf tree, association tree, an ASP list's root) | **L3** Task 10 | Tasks 7, 8, 10 |
| the typed builders, digests and signatures, the terms checked before each | **L3** Tasks 11, 20 | Tasks 27, 29, 32 |
| the proving commands for ops 1 (to the sink), 8, 9, 10, 11, 12, 14; the salt rule | **L3** Tasks 12 … 15 | Tasks 27, 28, 30, 32 |
| `poolScan`, `poolRecover`, `poolImport`, `poolLinkRead`, the pool payout's location | **L3** Tasks 16 … 19 | Tasks 10 … 12, 28, 33 |
| the `PqzVerifyRequest` signature after PQP-0104's check; PQP-0099's assembly as a pure function | **L3** Task 21 | Tasks 22, 24 |
| individually sealed entries for received notes and replacement openings (PQP-0112's Change of 2026-12-14) | **L3** Tasks 16, 18 | Tasks 6, 12 |
| PQP-0042's views, ordered pages and events; the layout of `scaas.pqz.pool` | **L2** Tasks 5, 21 | Tasks 7 … 11 |
| the entries and their ABI, `poolWithdrawForm()`, `poolAssocStep()`, the delivery record's stored form | **L2** Tasks 7, 10 … 17, 12 | Tasks 26 … 32 |
| the exclusion and `NAMED_ASP` entries; the router's `mtxPqzPoolExclude` (Part S Task 2, in `dev`) | **L2** Tasks 18, 19 | Tasks 10, 29 |
| the relay table (`mtxSelectors()`, `_uaAllowed`) | **L2** Task 22 | Tasks 27, 31 |
| the `OFFCHAIN` token and the opening token, every entry | **L2** Task 24 | Tasks 19 … 25, 36 |
| `vectors/pqz-pool/<set>/{entries-fixture,entries}.json` | **L2** Task 9 | the fake chain's pool state, Tasks 7 … 12, 26 … 33 |
| the pool gas rows of PQP-0120 in the reference table and `test/vectors/sdk_gas` | **L2** Task 26 | Task 18 |
| the deploy scripts and the local deploy e2e | **L2** Tasks 27, 28 | Task 36 |
| `vectors/pqz-pool/<set>/max-proof-len.json`, `stmts.json`, `proofs/`, `notes.json` | L0 Tasks 18, 20 | Tasks 19, 24, 35 |
| `smartcontracts/vectors/pqz/verdict_wire.json` with today's route (VWF-0001 … VWF-0005) | the verifier service (no plan yet) | Task 1 |
| the lean service's routes, both encodings, a store adapter, and their rows in the same file (VWF-0012, VS-0001, VS-0007, VS-0010, VS-0020, VS-0036) | the verifier-service round (no plan yet) | Tasks 21 … 25 and every `OFFCHAIN` step of Part G, which wait for that round (ruling 14) |
| the durable door, the announce's `pool_tokens`, the door-A identity, the second post, the status `reason` (PQP-0128 … PQP-0131) | the PQZ node's round | the relay steps of Tasks 27, 28, 30, 31 |
| the precompile's ops 8 … 14 on a local Nethermind copy | L1 | Task 36 |

**No early start** (owner 2026-12-09, ruling 1): no task of this plan starts before L3 is merged into `dev` and
reviewed clean, Part B included, whatever it consumes; the plan starts at Task 0 after L3. The owner's rulings of
2026-12-09 on this plan's open points are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)); the
specs are read with their Changes of that day (branch `specs-l2-l7` at `11fbe1b27`).

**What waits for the verifier-service round** (ruling 14; the L4 spec's "Build when", Change of 2026-12-09): Part F
(Tasks 21 … 25) and every `OFFCHAIN` step of Part G. The `PRECOMPILE` steps do not wait: L4 closes on `PRECOMPILE`
tokens first and on `OFFCHAIN` tokens after that round.

**The relay tasks and the node** (the node spec's "Build when": its round "runs beside L3 and L4 and ends before the
L4 build's relay tasks"): L4 builds its client against the fake gateway (controller call 10); every step marked
**(door)** is a run against a built node and waits for the node's round. Until then the same task's other
steps run against the SDK's fake gateway (`tests/common/fake_http.rs`), which answers only what
[docs/node/gateway.md](../../node/gateway.md) and the node spec state.

**What waits for this plan:** L5 (the app cores), then L6 and L7 (PQP-0107).

## The cross-layer specs: what lands in L4

| Spec | In `scaas-sdk` and `scaas-rpc` | Left to its layer |
|---|---|---|
| S3 operation lifecycle | OPL-0002 … OPL-0004, OPL-0005 (a), OPL-0006 … OPL-0009 on the core classes of S3's §2 (Tasks 2 … 5); OPL-0005 (b), the state Committed, with the authenticated request (Task 25); OPL-0001 for the pool's classes with its Change of 2026-12-09 (Task 26, ruling 5) | the node's handling of a job |
| S4 before confirmation | what binds today: §2's built rules stay green; §9 ruling 2, the wasm32 pause of the watch (Task 5); §9 ruling 1 asks no code of the SDK. The paired traces of the pool's operations (Task 34) by the rules §2 already holds. The classes compared are ruling 7's (OPL-0007's Change of 2026-12-09). Of what is PROPOSED, only BCF-0005's SDK test is built, as a test of today's behaviour (ruling 13); the rest of BCF-0001 … BCF-0005 beyond §2 waits for the owner's ruling of CLI-SDK-0038 | the CLI's trace test, the app cores' and clients' (L5 … L7) |
| S5 verdict wire fixture | VWF-0006, VWF-0007, VWF-0008: the SDK's request equals a request row, its reader yields every answer row's values, its fake verifier answers from the file (Task 1); VWF-0012's rows of the lean routes read the same way (Task 21) | the file and its generator (VWF-0001 … VWF-0005, the service); the node's readers (VWF-0009, VWF-0010) |
| S6 refusal parity | the reader's side, wherever an SDK test reads a refusal list (Tasks 1, 35): every row, the list's count asserted, the outcome taken from the row, no outcome table in the test (RFP-0004, RFP-0005). Controller call 5 for the table's lines | `scripts/vector_refusals.py`, the lists' outcome fields: S6's round |

## Global Constraints

- Sets by name: pool sets `n2048-kmax1024`, `n2304-kmax4096` (the default build), `n2560-kmax16384`;
  `n2816-kmax65536` has no pool.
- **`ua-rs` is the one signer and the one prover** (CLI-UAL-0001, CLI-SDK-0001). The SDK derives no key, opens no
  delivery, builds no leaf, computes no root (PQP-0092: "never by SDK code") and signs nothing itself. A task that
  finds it needs a call `ua-rs` does not offer stops and reports it: that call is L3's.
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). Every read that feeds a
  decapsulation, an acceptance or a recovery follows the decryption-read rule (CLI-SDK-0010, PQP-0092). A record
  that does not open or match is dropped locally: no request, no log line and no event differs for it. After a
  facade call that decrypts and proves, `prepare` sends nothing (CLI-SDK-0010's order).
- **The contract is the authority** (owner 2026-12-01; PQP-0116). The SDK pre-checks nothing the contract enforces
  and refuses on its own, with zero sends, only the refusals PQP-0116's last column and §20 name. A task adds no
  refusal, no state and no setting the spec does not name.
- **Zero sends is asserted, not assumed:** on a counting gateway and a counting RPC list (PQP-0118's Tests), the
  positive control first.
- **Explicit parameters:** named, typed fields in every call and record; only a proof, a ciphertext, a key and a
  signature stay bytes. No figure of gas in SDK code (CLI-SDK-0009): rows or the estimate rule.
- **Interfaces are stated as properties and their tests.** No task fixes a function signature; the call names are
  PQP-0116's.
- **Every RPC consumer takes a list** (ARCH-POS-0015). Fail over by default without mixing nodes within a read.
  Require a strict majority when the client selects it or the spec requires it, including Task 14's payments
  by UA. Discovered nodes feed a decryption only under the majority option with at least three nodes.
- **Vectors:** the SDK writes no pool vector row. Its figures (§10's floors, the result sizes) are pins of SDK tests,
  computed by the SDK's own pricing code from L0's and L2's rows and compared with the spec's numbers. A figure that
  differs from the spec is a finding: stop and report it with both numbers; never edit the pin to go green. If a
  task shows a row is needed after all, it is added by its layer's generator (`clientkeys`'
  `pqz-pool-vectors.mjs`, or `pqz-core`'s), named there with every reader, in that layer's own commit.
- **No edit under `pqz-core/`, `smartcontracts/evm/src/`, `clients/ua-rs/` or `scaas-node/`.** L6 owns pool
  commands and binding rows. L4 updates the coverage tests, regenerates changed exports under G-bind and
  ships the shared account registration with its commands and bindings in Task 15.
- Heavy commands (`cargo`, `forge`, `anvil`, `npm`) through `scripts/capped`, foreground, never inside `timeout`;
  no `sleep` or `until` loop; Docker with `--memory` and limited build jobs (Task 36).
- Mutants: one runner, `runs/2026-12-09-pqz-pool-l4-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in `runs/mutants/pqz-pool-l4/<task>.py`
  selected by `POOL_TASK=<n>`, record `runs/2026-12-09-pqz-pool-l4-<n>-mutants.txt`. Each mutant names the test
  that must kill it; "killed elsewhere" counts as a survivor.
- **Order of Steps 5 and 6 in every task:** Step 6's commit (code, passing tests, the task's mutant list) is made
  first; the mutants run against that SHA; a survivor's fix is committed and the mutants run again; the last commit
  of the task holds the mutant record only.
- Negative tests can fail: the positive control first, one change per negative.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file; full output in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- No timing run and no gas calibration (AGENTS.md): Task 36 records gas from landed transactions, no durations.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Coverage until L6

`clients/scaas-sdk/tests/binding.rs` and `clients/scaas-cli/tests/cli.rs` read Rust source across feature
guards. Keep `exported`, `sdk_calls` and the typed `ENTRY_POINTS` inventory complete. In each task that adds a
public call, first show that the appropriate binding check and `one_command_per_sdk_call_both_ways` fail by
name. For calls awaiting L6, record temporary exceptions by exact object and call in the two tests. Apply
them only to the missing-row checks, including `every_typed_entry_point_is_listed` for typed calls. Preserve
the reverse checks and the SDK's completeness tests. A stale exception, one for an already covered call or
an unlisted extra method in the same file must fail. Keep deferred calls out of FRB generation until bound.

Keep separate inventories for each pool's `Confidential` and `Admin` calls and one shared entry each for
`Op::end_preview` (BCF-0006) and `Op::revise` (PQP-0093's revision, Task 31; re-review 7, Codex L6-15). The first
L4 task to add a shared call records it once. Each L6 Task 2 removes
its pool's CLI exceptions as commands or reasoned `EXCLUDED` rows take over. Task 13 removes the binding
exceptions and temporary FRB exclusions as exports or justified Rust-only rows take over. At each step the
first pool to reach it also replaces the shared exceptions. For the native CLI record `Op::end_preview`'s reason
in `EXCLUDED` under CLI-SDK-0017 (only wasm32 pauses the watch); `Op::revise` is never excluded: it stays covered by
Task 31's exception until L6 Task 7's `op revise` takes over (re-review 8, Codex P4-38). Bind both calls in every
surface. The second
pool checks the existing coverage. Never reinstate a removed exception. Registration stays covered in
full from its first change.

Task 35 checks the PQZ inventory against the built PQP-0116 calls, including the router entry from Task 29.
If Task 24 adds `pqz_anon_request_auth` after the first L6 phase, defer only that new call in both tests to
[L6 Task 16](2026-12-09-pqz-anonymity-l6.md). Keep the earlier calls fully covered.

### Gate recipes

Follow [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md). For each implementation task run its tests red
first and put the failing line in the commit. Run its own tests green, build the affected crates and run the
applicable size gate. A crossed size limit stops the task. Kill every task mutant locally against the committed
code as above. Expose the implemented mutant lists in the runner's module-level `TASKS` for CI.

Close each group once, after all its members commit, including parallel work.

- **Tasks 2–20 and 26** close before Tasks 27–33 start. Keep Task 26's split order in [Execution notes](#execution-notes).
- **Tasks 27–35, PRECOMPILE** close after Task 35's first surface check, before Task 36's first landing tests.
- **Task 1, Tasks 21–25 and the deferred OFFCHAIN work of Tasks 27–35** close after Task 35 checks the full
  surface, before the OFFCHAIN landing tests. Task 1 waits for S5's file without blocking PRECOMPILE.

At each group end run every suite the changes reach at the default set, then G-sets. Include the applicable
recipes below, broad Clippy, G-tree, G-feat and G-fmt. Commit all moved pins separately with old → new values.
Fix each failure in its own commit tracing it to the responsible task's SHA. The full matrix and whole-list
mutant sweep run on CI at Task 38.

- **G-sdk** runs in `clients/scaas-sdk` with `--features vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin`.
  Per task use `../../scripts/capped cargo test --locked` with those features and the task's test files or
  filtered library tests, then build with the same features. At group end run the affected suites in full
  and `../../scripts/capped cargo clippy --locked --all-targets --features <the same> -- -D warnings`.
  Include the account, account operations and admin suites where touched.
  Keep this cell without `user-profile` for Task 6's plain-store test and its mutant.
  For profile tests add a second cell with the same features plus `user-profile,test-hooks` (debug only).
  In mixed test files gate only the profile cases on these features so the plain-store control still runs.
  Run Task 2's export tests and their mutant with `--test user_profile` and Task 6's profile cases and their
  mutants with `--test pqz_pool_records` in that cell. Run Task 8's profile checkpoint failures and
  mutants there with `--test pqz_pool_checkpoint`. At group end run the affected suites in full and
  Clippy there too. Keep `test-hooks` out of release and binding builds.
  For Task 15 also test and build with `--features vault,account,wallet,pqz,pqz-set-n2304-kmax4096,admin`.
  In this build without `zether`, run `--test pqz_pool_registration registration_with_a_family_without_its_signer_refused`
  red then green and use the same features and filter for `missing-signer-family-dropped`. Assert the test ran.
  Keep `default_registration_carries_both_families` in the build with both signers.
- If Task 6 builds the shared profile backend, run the full checks in
  [profile storage tests](#profile-pool-tests) once at the close of Tasks 2–20 and 26, before Task 27 starts.
- **G-sets** runs only at group ends. Run all built pool tests at `n2048-kmax1024` and `n2560-kmax16384`
  with `--no-default-features --features vault,account,wallet,pqz,pqz-set-<set>,admin`. Apply G-sdk's
  additional profile features only to the profile tests at each set.
- **G-op** runs at group end for changes to `src/op/` or `src/confidential/{mod,pqz,pqz_debit,verdict}.rs`.
  Run `--lib op::tests` and the `confidential`, `confidential_pqz`, `wallet_ops` and `handoff` test suites.
- **G-rpc** runs the task's own tests and build in `clients/scaas-rpc` with all features. At group end run
  `../../scripts/capped cargo test --locked --all-features` and the CI header's Clippy line.
- **G-gas** (Task 18): from `clients/scaas-sdk`, `python3 gas/generate.py --check`, `python3 gas/test_generate.py`.
- **G-wasm** (Task 5 and any task that edits `src/watch.rs` or `src/wasm/`): `../../scripts/capped cargo check
  --locked --target wasm32-unknown-unknown --no-default-features --features vault,account,wallet,evm`.
  Also check with `pqz,pqz-set-n2304-kmax4096` added. Execute Task 5's three fake-clock cases and pause
  mutants through the wasm32 scheduling path in G-sdk's pool build. Assert all three cases ran.
- **G-tree:** `../../scripts/capped cargo test --locked --test feature_tree --test completeness`.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`.
  **G-feat:** `python3 scripts/check_test_features.py`.
- **G-bind** (CLI-SDK-0012, CLI-SDK-0017). Per task run the focused coverage tests in **Coverage until L6**
  red then green. Regenerate changed exports (including errors, events and registration) in that commit with
  `bash clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh`. At group end run the SDK's `cargo test --locked
  --test binding` in CI's `uniffi,user-profile` and `sync-api,user-profile` feature cells and the CLI's
  `cargo test --locked --test cli`, each through `scripts/capped` in its crate. Check the group's final exports with
  `SCAAS_GEN=<lang> bash clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh --check` from the root for each
  enabled generator in `clients/scaas-sdk/bindings/langs`. For JS run its CI wasm Clippy line and `bash run.sh`
  in `clients/scaas-sdk/bindings/js`.
- **G-round:** Task 38.

## Review Focus

1. **A send before the fit is known.** A step 1, a first spend or a step A sent while a mandatory continuation
   was priced with a measured proof, a registry budget or a minimal signing list: Tasks 19, 20, 27, 30.
2. **A read keyed by the wallet's own match.** Any read by nullifier, deposit number, label, leaf or change index
   of an own note, a page chosen around an own position, a pointer or a key fetched only for a match: Tasks 7 … 11.
3. **An outcome that reaches a node.** A request, an event to a remote sink or a retry whose existence or timing
   depends on whether a record opened, a note matched or a preview succeeded: Tasks 5, 10, 12, 34.
4. **A verdict taken on trust.** A result used without the expected-verdict equality and the `requireAuthorized`
   call, parts of two digests combined, a refusal that makes the client re-prove or drop its proof: Tasks 22, 23.
5. **A request signed for a proof nobody checked.** A handed-over proof signed without the length bound and
   `pqz-offchain`'s verification, or a statement not rebuilt: Task 24.
6. **An operation shown ended without its chain fact.** A pool operation shown landed, failed or cancelled from a
   gateway's status; a `CREATOR` withdraw consumed by a ragequit shown paid: Tasks 26, 31.
7. **A view handle that sends.** Any call of PQP-0116's last row reaching a proof, a signature or a seal from a
   view handle through the SDK: Task 16.

## File Structure

`P` = `clients/scaas-sdk/src/confidential/pqz_pool/`, `T` = `clients/scaas-sdk/tests/`, `R` =
`clients/scaas-rpc/src/`.

| Path | Responsibility | Task |
|---|---|---|
| `P/mod.rs` | the module; the `pqz_anon_*` calls on `Confidential`, each a thin entry that checks the handle's tier first | 10 … 17, 26 … 33 |
| `P/records.rs` | PQP-0117's kept records as sealed items of the open profile; one reader and one writer | 6 |
| `P/pages.rs` | the ordered-page reads, the block rule, pointer bounds, the head root | 7 |
| `P/checkpoint.rs` | checkpoints, the completion log, the association-tree compare, the cache and its drop on a non-canonical checkpoint | 8 |
| `P/keys.rs` | the key reads as a function of the pages and the token's configuration | 9 |
| `P/scan.rs` | the per-record call into `poolScan`, label checks, `NAMED_ASP` lists, the note states | 10 |
| `P/lines.rs` | the traversal of a note's line, both traversals, note recovery, the displays by tier | 11 |
| `P/wallet.rs` | the holding rules of PQP-0093 (revocable, unrequested, a duplicate nullifier); a replacement opening | 12 |
| `P/request.rs` | the payment request, the dedication list, the published request, paying by UA | 13, 14 |
| `P/viewkey.rs`, `P/custody.rs` | the view-key calls and the tier gate; the custody calls | 16, 17 |
| `P/price.rs` | the proof budget, the admissible lists, both sides, the availability, the countable signers | 19, 20 |
| `P/verifier.rs` | PQP-0097 … PQP-0105: paths, the request, the expected verdict, the action per answer, the lifetime, renewal | 21 … 25 |
| `P/ops.rs` | the pool's operation classes, their rows and terminal facts | 26 |
| `P/deposit.rs`, `P/withdraw.rs`, `P/ragequit.rs`, `P/audit.rs` | the calls of those steps | 27 … 30, 32, 33 |
| `P/relay.rs` | the relayer list, the announce, the self-relay confirmation, another relayer, the committed-fee state | 31 |
| `clients/scaas-sdk/src/confidential/mod.rs` | `pub mod pqz_pool` under `pqz` | 6 |
| `clients/scaas-sdk/src/op/{state,submit,follow,handoff,quote,gas}.rs`, `src/confidential/verdict.rs`, `src/user_profile/` (the export) | S3's rules; the pool classes' rows; the `variant` key | 2 … 4, 18, 25, 26 |
| `clients/scaas-sdk/src/watch.rs`, `src/wasm/`, `src/lib.rs` (`heavy`) | the wasm32 pause and the call that ends a preview | 5 |
| `clients/scaas-sdk/src/account/register.rs`, `src/account/sponsor.rs` | the payment KEM entries at registration; first receive | 15 |
| `clients/scaas-sdk/src/admin.rs` | `admin::pqz_anon_exclude`, `admin::pqz_anon_post_asp_root` | 29 |
| `clients/scaas-sdk/src/{error,events,config,surface}.rs` | the named refusals appended; the pool's events; the signers' paths, `sig_max`, the caps, the verdict margin; the entry points | 3, 13 … 35 |
| `clients/scaas-sdk/gas/generate.py`, `gas/test_generate.py`, `gas/reference/` | the `variant` key of a pool row, if L2 Task 26 left it to the SDK (controller call 4) | 18 |
| `R/evm.rs`, `R/pool.rs` | the page reads at one block on one node, the bounded pointer read | 7 |
| `R/node.rs` | the fixture-driven readers of today's verifier client; the lean routes, both encodings, the result bounds, the store interface as a client; the announce's pool fields and the status `reason` | 1, 21, 31 |
| `T/pqz_pool_<part>.rs` (one file per task), `T/common/{fake_chain,fake_http}.rs`, `T/common/fake_verifier.rs` | the tests; the fake chain gains the pool's views from L2's fixture; the fake verifier answers from S5's file | 1 … 35 |
| `T/confidential.rs`, `T/confidential_pqz.rs`, `src/op/tests.rs` | S3's cell, interruption and trace tests beside the built ones | 2 … 5 |
| `clients/scaas-sdk/runs/` (the landing runner), `runs/2026-12-09-pqz-pool-l4-landing.txt` | §10's landing tests on a local Nethermind copy | 36 |
| `.github/workflows/ci.yml` | the `scaas-sdk` job with G-sdk's two cells and one cell per other pool set, and its header | 35 |
| `docs/clients/scaas-sdk.md`, `docs/clients/scaas-rpc.md`, `docs/decisions/`, the specs' status lines | the built rules, tagged BUILT, **UNAUDITED** | 37 |
| `runs/2026-12-09-pqz-pool-l4-mutants.py`, `runs/mutants/pqz-pool-l4/` | the runner and the lists | 1 … 35 |

## Controller calls (the owner may override each)

1. **One home for the pool code:** `src/confidential/pqz_pool/`, a child of the `confidential` module PQP-0116
   names, compiled under `pqz`. No new crate and no new feature. The two issuer calls sit in `src/admin.rs` under
   `admin`, as PQP-0116's row names them (`admin::…`).
2. **Shared with the Zether design, built once.** Part B (S3, S4's ruling, S5's readers) is about the core
   classes of both designs and is in neither pool. ZAP-0077's registration row is "one row for both families"
   (Task 15). If the Zether pool's SDK plan built one of them first (Task 0 looks), the task here adds PQZ's rows
   and tests and no second implementation; if this plan is first, it builds them for both.
3. **Who calls a retry.** S3: "`resume` is the app's call; the SDK runs no loop of its own." PQP-0091's "retried
   with no deadline" and the renewal "on its next session" are therefore steps of `resume` and of
   `pqz_anon_deposit_complete`, never of a background task. The scan is `pqz_anon_scan`, called by the app or by
   the watch's existing schedule if the app registers the token there; this plan adds no schedule.
4. **The gas row's `variant` key.** PQP-0118: the key field "is CLI-SDK-0009's format's to carry, added with the
   pool's gas rows". L2 Task 26 writes the rows. If Task 0 finds the field already in the format (the generator,
   the table, `config.rs`'s reader), Task 18 only reads it; if not, Task 18 adds it to all three in one commit.
5. **S6's table.** If `scripts/vector_refusals.py` exists at Task 0, each task whose SDK test reads a refusal list
   adds its reader's name on that list's line (RFP-0008: "a list whose readers are not signers names them on its
   line") in the same commit. If not, Task 37 writes the lines into the round's record for S6's round.
6. **The fake verifier is one file,** `tests/common/fake_verifier.rs`, used by the SDK's tests and included by
   path in `scaas-rpc`'s (VWF-0008 names both). It holds no shape of its own: every body is a row of S5's file
   with only the values a test must vary replaced.
7. **The call that ends a preview** (BCF-0006: "the plan names it"): `Op::end_preview`. Properties in Task 5.
8. **The default of the verdict margin** is 180 s (owner 2026-12-09, ruling 17; OPL-0003's Change of that day; this
   plan had 60 s as a controller call), a `Limits` value; the contract compares with the block's time and a
   request's times are multiples of 60 (PQP-0105).
9. **Committed's row detail** (S3's §3: "the plan names the detail"): `VerdictCommitted`. Calls 7 and 9 stand as
   named (owner 2026-12-09, ruling 17).
10. **The node's door: L4 builds against the fake gateway** (`tests/common/fake_http.rs`) serving the fields of
    PQP-0128 … PQP-0131; a run against a built node (the steps marked **(door)**) is done by the round that lands
    second (2026-12-09).
11. **The verdict-only rules of S3 are this plan's** (OPL-0003 … OPL-0006, OPL-0008, OPL-0009; Part B and Task 25):
    the Zether pool has no verdict and its L4 plan builds none of them (2026-12-09).
12. **The named call is the prepare.** `pqz_anon_withdraw` and its siblings are the prepare of their class and
    answer the prepared value, which is reviewed, quoted and submitted as every operation (2026-12-09).
13. **The registration carries both KEM families by default** (PQP-0115's "both by default"), the row built once
    (controller call 2) (2026-12-09).
14. **The group id's name** (OPL-0001's Change of 2026-12-09) is this plan's, a public field of the row.
15. **A relayer-bound row is never resent elsewhere** (2026-12-25; S3's revision 9, §9 point P, answers 5 and 6).
    A `resend` of a row whose entry names `relayer ≠ 0` to another gateway or to another path, and a `resend` that
    asks any pool row for a path its class does not have, answer `Argument` with zero sends. A self-relay of such
    an operation is a build of its own, made by the next attempt's call, `Op::revise`, with the user's own address
    as `relayer` and fee 0, after PQP-0093's display; it keeps the gates of a job read `dead` and of a landed
    attempt, and is not refused `NoFreeRelayer`: the user's own address is no relayer of the list.

## Part A — entry

### Task 0: The entry gate

Changed by Task 8 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `runs/2026-12-09-pqz-pool-l4-entry.txt`.

- [ ] **Step 1:** on the branch's base: L0 … L3 merged into `dev` (their merge SHAs recorded), each reviewed
  clean per its plan's round end.
- [ ] **Step 2:** every artefact of "What L4 consumes" present: one line per row, the file or symbol and the
  commit that added it. A missing L2 or L3 row stops the tasks that name it; the three side rows (S5's file, the
  lean service, the node's door) are recorded present or absent and stop only their own tasks and steps.
- [ ] **Step 3: Inventory, no decision.** (a) What the Zether pool's SDK plan already built of controller call 2;
  (b) whether the gas format carries `variant` (controller call 4), and where the reference table lives (the L2
  plan names `gas/reference.json`; the tree has `gas/reference/<Contract>.json` and `table.json`); (c) whether
  `scripts/vector_refusals.py` exists (controller call 5); (d) which of S3's §7 rows already have a test (S3 was
  written at `ff4fe85ce`); (e) the open points still open, each recorded as ruled or open; (f) the form of L3's
  sealed entries and the bounds per command (L3 controller call 11), as built; (g) each set's `HAS_POOL`, `POOL_MERGED_WITHDRAW`.
- [ ] **Step 4:** record the base SHA and available baseline suite counts from CI.
- [ ] **Step 5: Commit** `pqz-pool L4 T0: entry record`.

### Task 26, Step 1: Specify the pool classes before implementation (OPL-0001)

- [ ] After Task 0, before building any pool operation, add each PQP-0116 class to
  [S3](../specs/2026-12-08-confidential-op-lifecycle.md), including the KEM and request publications and
  republication of Tasks 14 and 15. Give each its §2 row with the decryption flag (ruling 7), states from §3,
  §4 columns and §5 cells. Apply ruling 5 and Task 26's group and attempt properties. Fable writes the change
  and a fresh Fable agent reviews it ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)). Run G-docs.
  Complete the review before Part D or the implementation steps of Task 26 start.

## Part B — the cross-layer rules on the built core

No pool output is consumed here. Each task is controller call 2's "built once".

### Task 1: The verdict fixture's readers and the fake verifier (VWF-0006, VWF-0007, VWF-0008)

**Waits for:** `smartcontracts/vectors/pqz/verdict_wire.json` (the service's round, VWF-0004).

**Files:** Create `T/verdict_wire.rs`, `T/common/fake_verifier.rs`, `clients/scaas-rpc/tests/verdict_wire.rs`;
Modify `T/common/fake_chain.rs`, `T/confidential_pqz.rs` (the hand-built answers leave), `R/node.rs` only if a
reader is found wrong.

**Interfaces:**
- Consumes: the file's four sections and their counts; `confidential/verdict.rs`'s request builder and answer
  reader; `scaas-rpc`'s `VerifierClient`.
- Produces: for every request row whose entry the SDK builds, the body `submit` would send equal to a request row
  of that meaning (keys at every level, JSON types, values); a row whose entry the SDK does not build counted and
  named, never skipped; every answer row read to the row's typed values; every error-body row read as a refusal
  with the row's code; a fake verifier that accepts only a body equal to a request row and answers only rows' text.

- [ ] **Step 1: Write the failing tests:** `sdk_request_equals_a_request_row` (per entry), `entries_not_built_are_named`,
  `section_counts_asserted`, `answer_rows_read_to_their_values`, `error_body_rows_read_as_their_code`,
  `fake_verifier_refuses_a_refusal_rows_body_with_its_code`, `no_hand_written_answer_in_tests` (a source scan of
  `T/` for an answer literal outside `fake_verifier.rs`); the refusal rows read as RFP-0004 states.
  Require a built request with numeric `op.args.p` and an answer with a hex `chainId` (S5 §1). Exercise the
  fake with the accepted request first, then its paired refusal, asserting both status and code. Check each
  section against its expected count independently of the rows read from the file.
- [ ] **Steps 2–4:** red (the fake still answers its own shape); move the fake and the tests to the file; G-sdk, G-rpc.
- [ ] **Step 5: Mutants** (`POOL_TASK=1`; S5's §8): `sdk-sends-p-as-string` killed by
  `sdk_request_equals_a_request_row`; `reader-chainid-number-only` killed by `answer_rows_read_to_their_values`;
  `fake-accepts-any-body` killed by `fake_verifier_refuses_a_refusal_rows_body_with_its_code`; one request row
  removed from a scratch copy killed by `section_counts_asserted`.
- [ ] **Step 6: Commit** `pqz-pool L4 T1: verdict wire readers and the fake verifier (VWF-0006 … VWF-0008)`.

### Task 2: Calls by state, what the holder sees, the export (OPL-0002, OPL-0008, OPL-0009)

**Files:** Modify `src/op/{submit,handoff,state}.rs`, `src/events.rs`, the export of `src/user_profile/`,
`src/op/tests.rs`, `T/confidential_pqz.rs`, `T/user_profile.rs`.

**Interfaces:**
- For the core classes of Part B (Task 26 covers the pool), every cell of S3's §5 that is not "—" and
  every "—" a caller can reach has one test asserting the
  outcome and the number of requests (zero for a refusal). The operation's public state carries, for a Pending
  row, that nothing that can land it has left, the reason's code, its deadline and that `drop_unsent` ends it; for
  a Ready row whose new verdict request was refused, the reason's code recorded at `resume`; for a row past its
  commitment point, that it may still land. An export holds no Pending row.

- [ ] **Step 1: Write the failing tests:** `cell_<call>_<state>` per cell of §5 (the built ones are named there and
  are kept); `ready_row_refused_renewal_records_its_reason`; `pending_state_names_drop_unsent_and_deadline`;
  `export_carries_no_pending_row` with `export_carries_a_ready_row` as its control.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`; S3's §7): `drop-unsent-accepts-ready` killed by
  `cell_drop_unsent_ready`; `export-keeps-pending` killed by `export_carries_no_pending_row`;
  `resume-records-nothing-for-ready` killed by `ready_row_refused_renewal_records_its_reason`.
- [ ] **Step 6: Commit** `pqz-pool L4 T2: calls by state, the holder's view, the export (OPL-0002, 0008, 0009)`.

### Task 3: Deadlines by the chain, the payer's transaction (OPL-0003, OPL-0004)

**Files:** Modify `src/op/submit.rs`, `src/confidential/verdict.rs`, `src/config.rs` (`Limits`: the verdict
margin, default 180 s, controller call 8), `T/confidential_pqz.rs`.

**Interfaces:**
- Produces: an attached verdict holds while `validUntil ≥ head time + margin`, the head's time the one read for
  that step from the chain profile's endpoints, never the device's clock and never a figure of the answering
  endpoint; after every attach the row's stored payer transaction is the one signed over the row's calldata, and
  the previous one is not sent again by this SDK.

- [ ] **Step 1: Write the failing tests:** `verdict_judged_by_the_head_time_device_behind` (a verdict past the
  head's time is asked again, not sent), `…_device_ahead` (no needless request), `margin_added_to_the_head_time`,
  `stored_payer_tx_calldata_equals_the_rows_after_each_attach` (first attach, an expired verdict, a path change).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `verdict-holds-by-device-clock` killed by
  `verdict_judged_by_the_head_time_device_behind`; `attach-keeps-previous-payer-tx` killed by
  `stored_payer_tx_calldata_equals_the_rows_after_each_attach`; `margin-subtracted` killed by
  `margin_added_to_the_head_time`.
- [ ] **Step 6: Commit** `pqz-pool L4 T3: verdict deadline by the head, one payer transaction per row (OPL-0003, 0004)`.

### Task 4: A Pending row holds nothing; every interruption has a test (OPL-0005 (a), OPL-0006)

**Files:** Modify `src/op/{state,submit,handoff}.rs`, `src/op/tests.rs`, `T/confidential_pqz.rs`.

**Interfaces:**
- Produces: the write that stores a new row on a lane and nonce (`submit`; `hand_off` of a public operation)
  removes the Pending rows of that lane and nonce in the same write; a lane is the chain, the contract, `from`,
  `batch` and, where the nonce view takes one, `target`; a call that held a removed row in memory writes and
  sends it only if it is still in the store; a retry of the same message answers the first row's id and writes
  nothing. From an operation's commitment point until a chain fact ends it, no other operation is prepared on its
  lane and nonce. Each row of §5's crash table has a test that stops the SDK there, calls `resume` and asserts the
  requests and the row's state.

- [ ] **Step 1: Write the failing tests:** `submit_removes_the_pending_row_of_its_lane_and_nonce`,
  `hand_off_removes_it_too`, `pending_row_of_another_chain_or_contract_is_kept` (the control),
  `resume_holding_a_removed_row_neither_writes_nor_sends` (after a `submit` and after a `drop_unsent`),
  `same_message_retry_answers_the_first_id`, `prepare_on_a_committed_lane_and_nonce_refused`; the crash rows:
  `stop_after_the_attach_in_memory`, `stop_after_a_send_before_the_sent_write` (the two S3 names as missing) and one
  per other row not yet covered (Task 0's inventory (d)).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `submit-leaves-earlier-pending` and `handoff-leaves-earlier-pending`
  killed by their tests; `removal-ignores-chain-and-contract` killed by the control;
  `resume-writes-a-removed-row` killed by its test; `resume-sends-without-asking-after-attach-stop` killed by
  `stop_after_the_attach_in_memory`; `prepare-on-committed-nonce-allowed` killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T4: Pending rows of a lane and nonce, interruption tests (OPL-0005 (a), 0006)`.

### Task 5: The trace per class and step; the wasm32 pause (OPL-0007; BCF-0006 as ruled in S4's §9)

**Files:** Modify `T/confidential_pqz.rs`, `T/confidential.rs`, `src/watch.rs`, `src/wasm/js.rs`, `src/lib.rs`
(`heavy`), `src/op/mod.rs`; Create `T/preview_pause.rs`.

**Interfaces:**
- Cover each decrypting core class of S3's §2 in both paired-trace tests (`prepare` and review quote).
  Add the two PQZ debits missing from `review_quote_requests_equal_for_every_outcome`. Task 34 covers the
  pool classes. On wasm32 the watch issues no read from the start of a preview until the holder acts
  and the application calls `submit` or
  `Op::end_preview` (controller call 7), which ends a preview without sending, also acknowledges a refused
  preview and does nothing when no preview is paused. The pause never ends at `prepare`'s return, at the prepared
  value's expiry or on a timer. Natively nothing changes.

- [ ] **Step 1: Write the failing tests:** the two missing rows of the review-quote trace; on a fake clock with
  the wasm32 scheduling path selected, S4's §6 three cases: `no_watch_read_during_a_refused_preview_until_acknowledged`,
  `no_watch_read_during_an_unanswered_successful_preview_past_expiry`, `reads_resume_after_each_acknowledgement`;
  `end_preview_without_a_preview_does_nothing`; `native_watch_schedule_unchanged` (the control).
- [ ] **Steps 2–4:** red; implement; G-sdk, G-wasm, G-bind for `Op::end_preview`.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`; S4's §6): `pause-removed`, `pause-ends-at-prepare-return-when-refused`,
  `pause-ends-at-expiry` each killed by its case; `one-request-after-a-successful-proof` (S3's §7) killed by the
  trace rows.
- [ ] **Step 6: Commit** `pqz-pool L4 T5: trace rows per class, the wasm32 preview pause (OPL-0007, BCF-0006)`.

## Part C — records, reads, the scan

Waits for L2 Tasks 5, 21 and L3 Tasks 10, 16 … 19. The fake chain serves the pool's views from L2's
`entries-fixture.json` and `entries.json`; no test writes a pool word by hand.

<a id="profile-pool-tests"></a>
### Profile storage tests for both L4 plans

The first record task (PQZ Task 6 or Zether Task 5) implements
[CLI-UPR-0019's paged index](../../clients/scaas-sdk.md#pool-manifests) in `clients/scaas-profile`
(store, re-seal and tests). The other reuses it. When changing the backend, pin page and root
formats with the `clientkeys` profile generator and the existing profile readers. The manifest
without roots must stay byte-identical.

In the task that builds the backend, add `pool_roots_survive_split_and_reseal` in `scaas-profile`.
Seed one sealed `sdk` manifest with separate PQZ and Zether roots using distinct fixture values
under each root. This backend test needs neither pool SDK. Read both sets as a control. Force a
split in just one tree, reopen and retrieve both sets. Re-seal, reopen and retrieve both again.
Check every name and value after each reopen. Repeat from the initial fixture with the other tree
splitting. Kill omission of the untouched root at split publication and at re-seal separately.

Each record task runs the following cases with its own records and profile feature cell. Keep the
ordinary store control without `user-profile`.

- In `pool_records_cross_manifest_limit` seed a valid sealed profile with 65,535 ordinary names
  including a tombstone. Add one ordinary name. A further new ordinary name must fail
  `ProfilePartFull`. With this list full, store 65,537 distinct live pool entries. Use a bulk
  fixture for the prefix, then the production store for entries 65,536 and 65,537. Force a page
  split with a tombstone present and a separate split on bytes. Reopen, walk the tree once to check
  all identities and revisions and retrieve the first and last values through the SDK. Check the
  tombstone and an ordinary item. Re-seal, reopen and check the live entries again.
- Interrupt a split before root publication and reopen the previous tree. Retry successfully.
  Remove a referenced page and restore an older page in separate runs. Require `ProfileDamaged`
  and `ProfileRollback` respectively, with the intact tree as control. Substitute a different
  authenticated page with the same identity and revision from a divergent copy of the profile.
  Require `ProfileRollback`. Kill indexing pool names in the flat list, eviction on split and
  skipping the child hash check with the boundary, reopen and substitution tests respectively.

For a backend change, run only the task's focused tests red then green, its mutants, the build
and the applicable size gate during the task. At the close of the group containing that change,
run the full profile vector checks once and CI's full `scaas-profile` tests and Clippy once each
with default features and once each with `test-hooks`.

### Task 6: The records (PQP-0117 "Kept")

Changed by Task 4 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/mod.rs`, `P/records.rs`, `T/pqz_pool_records.rs`; Modify `src/confidential/mod.rs`.

**Interfaces:**
- Consumes: the `SecureStore` the SDK was opened over, a profile's or any other (ruling 2; PQP-0117's Change of
  2026-12-09); L3's sealed entries (L3 Tasks 16, 18).
- Produces: each kind of PQP-0117's list kept as a sealed item, never in clear: own deposits (deposit number,
  salt, step state, the step-2 `proofHash` with its statement), outgoing deposits for another owner, notes with
  their lines, pending obligations with what re-proving needs, verifier requests with their verified parts,
  the auditor's link evidence, checkpoints and caches, unrequested notes apart, the dedication entries with their
  display data, pending `setPaymentRequest` records, approved role-2 attestations. The sealing is `ua-rs`'s: the
  SDK holds no sealing key and passes sealed openings back to the facade unchanged. No pool call needs
  feature `user-profile`. A restore from the seed alone lacks the items outside seed-only recovery and
  reports that by state.
- [CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004) applies throughout. For a hidden set keep
  all entries, public identities, confirmations and operation rows in the session alone. List in-flight
  operations to the holder at lock, then discard the session. Reopening follows seed-only recovery and
  requires dedication confirmation again. Keep no log, event, watch cursor or profile export of this activity.
- Apply PQP-0117's Change of 2026-12-14 and [L3 controller call 11](2026-12-09-pqz-anonymity-l3.md#controller-calls-the-owner-may-override-each).
  Store each sealed entry separately by its public identity and mark. Write back the entries the facade creates
  or changes. Use [CLI-UPR-0019's PQZ tree](../../clients/scaas-sdk.md#pool-manifests) in a profile.
  Follow the [checkpoint commit rule](../../decisions/ARCH-POS-0031.md#delivery-coverage). Select only
  the entries of the requested line or delivery identities and the heads to follow, within L3's length and count
  bounds per command. Process additional lines in further calls over the same pages. Keep a sealed head without
  a value for a line of unknown value and exclude it from proving.

**Restated from the spec (round 2):** PQP-0117: an imported view handle's `check` confirmation (PQP-0126, verdict P-1) is kept with the handle, absent until `pqz_anon_view_key_check_confirm`.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0117 (A-4): every kept item that is no opening takes L3's record form (L3 Task 16), which `ua-rs` opens to the SDK; a record of the UA as a whole (the dedication list, a role-2 attestation, the `check` confirmation) is sealed under the UA's scope. Test: `role2_attestation_read_back_after_restart_over_a_plain_store`.

- [ ] **Step 1: Write the failing tests:** `each_kind_round_trips_sealed`, `nothing_in_clear_in_the_profile_directory`
  (a byte scan for a known deposit number and salt), `two_handles_of_one_profile_see_one_record_set`,
  `seed_only_restore_has_no_vault_only_items`, `a_closed_profile_refuses_every_record_call`,
  `pool_records_without_user_profile` (an `Sdk` over a plain `SecureStore`, built without `user-profile`: every
  kind and individual entry written, reopened and read back), `pool_records_with_user_profile` (repeat the
  same cases over a profile's store in G-sdk's profile cell),
  `sealed_entries_survive_reopen` (store more lines than one command takes, reopen and retrieve the first and
  last entries separately), `only_requested_entries_per_call` (record each selection, including a second batch
  over the same pages, and check every identity and bound). With the original delivery withheld after reopen,
  the facade still finds the entry for proving against the canonical words. Task 11 tests recovery.
  For a hidden account repeat with a pending operation, assert zero disk writes including `sdk.state`,
  check the lock listing and empty reopened session. Ordinary records persist as the control.
  Include the [profile storage tests](#profile-pool-tests) above. Task 8 tests checkpoint publication.
- [ ] **Steps 2–4:** red first, implement the profile changes above where needed, then the SDK records.
  Run G-sdk's task checks and the focused profile checks above. Leave the full sweeps to group close.
- [ ] **Step 5: Mutants** (`POOL_TASK=6`): the profile storage mutants above, `records-written-plain` killed by the byte scan;
  `unrequested-merged-with-notes` killed by `each_kind_round_trips_sealed`'s apartness assertion;
  `evict-oldest-entry` killed by `sealed_entries_survive_reopen`,
  `pass-whole-store` by `only_requested_entries_per_call`, `store-needs-profile` killed by
  `pool_records_without_user_profile`. Kill persisting a hidden entry or row with the disk-write count.
- [ ] **Step 6: Commit** `pqz-pool L4 T6: pool records in the sealed store (PQP-0117)`.

### Task 7: The page reads: order, block, bounds (PQP-0092 "Reads", "Which block", "Bounds", "Privacy")

Changed by Task 3 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/pages.rs`, `T/pqz_pool_pages.rs`; Modify `R/evm.rs`, `R/pool.rs`.

**Interfaces:**
- Produces: whole ordered pages from position 0 or the reader's last position for `poolLeaves`, `poolDeliveries`,
  `poolDeposits`, `poolSpends`, `poolCompletions` and the root rings, plus the reads keyed by the reader's own UA;
  never a read keyed by a nullifier, deposit number, label, leaf or change index, never a page chosen around an
  own position; one node per path build, failover between builds, never pages of two nodes mixed; every read that
  feeds a scan, an acceptance, a recovery or a shown balance at one final block under the decryption-read rule;
  the proof's root alone at the head, recomputed by `ua-rs`'s tree call and accepted only against the newest root
  of `poolRoots()` there, never fed to a decapsulation and never shown; on `UnknownRoot` or `POOL_ROOT_STALE` the
  proof rebuilt against the newest root; a pointer's bytes read within the length its record type fixes, refused
  above it before any parse, the read failed over; the bytes of every pointer of every page fetched in position
  order, matched or not.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0092 (B-3; the overview's controller call 293): a proof's association path is built at the same head as its note path (`CHAIN_DERIVED`: the pages and the completion log up to the head against the newest of `poolAssocRoots()`; `NAMED_ASP`: the head's newest root whose verified list includes the label); what is read at the head serves the proof alone; a head with another `assocEpoch` builds no proof; `UnknownAspRoot` rebuilds both paths. Tests: `assoc_root_at_the_head_after_30_inserts` (red on the final block's root), `asp_root_at_the_head_after_30_posts`, `head_with_another_assoc_epoch_builds_no_proof`.

- [ ] **Step 1: Write the failing tests:** `requests_are_whole_pages_in_order` (the recorded request list against
  the expected one), `no_read_keyed_by_an_own_note` (the method allow-list over a full scan of a wallet with
  notes), `two_wallets_with_different_matches_make_equal_reads`, `pages_of_two_nodes_never_mixed`,
  `scan_reads_at_one_final_block`, `head_root_never_shown_nor_decapsulated`, `stale_root_rebuilds_the_proof`,
  `pointer_one_byte_over_refused_before_parse_and_failed_over` beside `pointer_at_the_length_accepted`,
  `discovered_nodes_need_majority_of_three`, `every_pointer_fetched_matched_or_not`.
- [ ] **Steps 2–4:** red; implement; G-sdk, G-rpc.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `fetch-only-matching-pointers` killed by
  `two_wallets_with_different_matches_make_equal_reads`; `scan-at-head` killed by `scan_reads_at_one_final_block`;
  `pointer-bound-after-parse` killed by the pointer test; `failover-mid-page` killed by
  `pages_of_two_nodes_never_mixed`; `read-own-nullifier-view` killed by `no_read_keyed_by_an_own_note`.
- [ ] **Step 6: Commit** `pqz-pool L4 T7: pool page reads (PQP-0092)`.

### Task 8: Checkpoints, the completion log, the cache (PQP-0092 "Checkpoints", "The cache")

Changed by Task 4 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/checkpoint.rs`, `T/pqz_pool_checkpoint.rs`.

**Interfaces:**
- Produces: a checkpoint bound to its block (number and hash), `assocEpoch` and, under `NAMED_ASP`, `aspSeq`;
  every incremental read at one block, a long one in runs of one fixed size and, when the node no longer serves
  that block, on under a newer pin with the whole checked at the last one (PQP-0117's Change of 2026-12-23: no
  history is refused for its length); on a new `assocEpoch` the `poolDeposits` pages reread from 0 at one block
  and accepted only when the association tree they give equals that block's root, every held note reclassified;
  where `poolAssocStep() = 2` the completion log followed from the last position, each entry's association leaf
  inserted unless the record is `excluded`; at every incremental read the held association tree compared with that
  block's root, a difference discarding the read and failing over, one full reread from 0 as the last resort; a
  checkpoint no longer canonical discarded and every list reread from position 0 (owner 2026-12-22; no earlier
  checkpoint is resumed from); every cache entry
  keyed by chain and, for a key, by `(registry, scope, ua, version)`, carrying the checkpoint it was learned
  under, dropped when that checkpoint is discarded, kept while it is canonical.
- Store PQP-0092's delivery coverage and its content evidence in the sealed checkpoint. Apply the
  [replay read policy](../../decisions/ARCH-POS-0031.md#delivery-replay-policy) before reusing any cached input.
  Test rollback with a delivery position reused
  on the new branch. The replacement must be uncovered.
- After a discarded checkpoint withhold every opening from display, balances and use until `ua-rs` rechecks them
  against the replayed pages (PQP-0092, L3 Tasks 16, 18). Supply the canonical counts, deposit record, leaf
  once present and any required sink credit. Keep unmatched entries apart, including those past the new end.
  Missing words below the counts leave an entry unchecked and unusable. Apply this to scanned and imported
  entries alike.

**Restated from the spec (round 2):** PQP-0092 "Checkpoints" (round-2 review P-12; the overview's controller call 292): a reader rereads `poolDeposits` pages behind its cursor, whole pages at the read's block, in two cases and no other: (a) at a completion, before applying the read's completion entries, the pages holding each entry's `depositNo`, taking `excluded` and `status` from the reread and inserting no leaf for an excluded record; (b) the sweep, every page holding a record last seen `status = 1`, at the first incremental read 86,400 s or more (block timestamps) after the last sweep (a first scan and a reread from 0 count as one); the display-only lateness and the cost `min(K, ⌈depositCount / 100⌉)` page calls per sweep are stated limits; both keep **Privacy**'s whole-page rule. Pins (PQP-0092's tests): a pending deposit excluded with no epoch change: its completion inserts no leaf, the page reread at that read's block, no failover and no reread from 0 (a reader that skips the reread fails); shown excluded by the first read 86,400 s after the last sweep and by none before, or at its completion when first; on a counting RPC list, three records pending on three pages and fifty reads inside one day with no completion: zero `poolDeposits` calls behind the cursor; one completion among them, of a fourth record (another depositor's, on a page of its own; re-review 4, P4-26): one page; the first read past the day: three pages, once.

- [ ] **Step 1: Write the failing tests:** `incremental_read_at_one_block`, `new_assoc_epoch_rereads_deposits_from_zero`,
  `completion_log_inserts_at_the_old_deposit_no`, `excluded_record_not_inserted`,
  `inconsistent_pages_discarded_and_failed_over`, `reorg_rereads_from_position_zero` (it replaces
  `reorg_resumes_from_the_last_canonical_checkpoint`; the trace holds no read that starts at an earlier
  checkpoint's position),
  `reorged_pointer_bytes_fetched_again` beside `canonical_entries_not_fetched_again` under an unchanged policy
  with the same sources covering the complete read,
  `key_cache_keyed_by_registry_and_scope`, `replay_withholds_openings_until_rechecked` (a changed leaf and
  an unchanged leaf with a changed deposit record, beside a matching replay). Task 12 repeats this through import.
  In `checkpoint_survives_store_failure` reuse Task 6's boundary fixture on a plain store and a profile.
  Fail entry 65,537 and, separately, the checkpoint write just before publication. Reopen on the prior
  revision. Then inject a directory sync error after the plain store's checkpoint rename and an anchor
  write error after the profile manifest is published. Leave the published files in place and verify
  the new revision on reopen, including anchor recovery under [CLI-UPR-0028](../../decisions/CLI-UPR-0028.md).
  Each failure must return the injected error, no partial results and zero sends. Compare entries,
  completion cursor and key coverage including content evidence against the same complete revision. Test
  each retry twice from separate fixtures, once after reopen and once in the same SDK session.
  Count checkpoint publications across failure and retry. Require exactly one for the range, before
  the error if the new revision survived and on retry otherwise. Match the successful scan's results
  with no duplicates and zero sends. After the same-session retry of the anchor write failure, before
  any reopen or other write, assert that the file anchor and the configured keychain anchor match the
  surviving manifest (CLI-UPR-0028; re-review 4, Z-17, Z4-31).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `cache-survives-reorg` killed by `reorged_pointer_bytes_fetched_again`,
  `trust-opening-before-replay` by `replay_withholds_openings_until_rechecked`,
  `completion-log-skipped` killed by its test; `assoc-root-not-compared` killed by
  `inconsistent_pages_discarded_and_failed_over`; `key-cache-ignores-scope` killed by its test.
  The failed-write cases kill early checkpoint publication, exposing an uncommitted entry and retrying
  from the old cursor after the new checkpoint survives. The same-session anchor assertion kills
  `retry-skips-anchor-reconcile` (the checkpoint reloaded without applying the anchor rule).
- [ ] **Step 6: Commit** `pqz-pool L4 T8: checkpoints, completion log, cache (PQP-0092)`.

### Task 9: The key reads are a function of the pages (PQP-0092 "Which keys")

Changed by Task 5 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/keys.rs`, `T/pqz_pool_keys.rs`.

**Interfaces:**
- Produces: for every scanned page, the whole PQZ key-version list of every UA the page names publicly as a
  hidden-payout recipient (a ragequit's depositor included) and of every auditor epoch's UA, and the key bytes of
  every `(ua, version)` those blobs record, in position order, matched or not; for every pending obligation the
  pages show, the current key record of its recipient and of its epoch auditor at the token's scope, at every
  incremental read while it pends; at every incremental read the active auditor's current record at the token's
  scope. A destination is never looked up during a build.

- [ ] **Step 1: Write the failing tests:** `key_reads_equal_for_two_wallets_over_the_same_pages`,
  `pending_obligation_reads_the_current_record_every_read`, `active_auditor_read_without_a_blob_naming_it`,
  `build_after_auditor_rotation_needs_no_read`, `no_read_keyed_by_a_destination_before_submission`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `keys-only-for-matches` killed by the first test;
  `destination-looked-up-at-build` killed by the last; `auditor-read-only-when-named` killed by the third.
- [ ] **Step 6: Commit** `pqz-pool L4 T9: key reads by the pages (PQP-0092)`.

### Task 10: The scan, the label checks, `NAMED_ASP` lists, the note states (`pqz_anon_scan`, `pqz_anon_notes`)

Changed by Task 6 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/scan.rs`, `T/pqz_pool_scan.rs`; Modify `P/mod.rs`, `src/error.rs` (`AspListRefused`).

**Interfaces:**
- Consumes: `poolScan` (it opens, rebuilds the leaf and returns the position, `v`, `β`, `k`, the deposit number
  and, on a handle that returns it, the nullifier), the tree calls.
- Produces: validate each family-2 key's coverage against the read under PQP-0092. For each usable key,
  run `poolScan` on every record beyond the retained prefix, including older pages, with both calls
  where the sink check needs them. Drop a record
  that does not open or match with no trace outside the device. For a hidden deposit still at `status = 1`,
  keep the record with its deposit number, check its commitment at once and watch for its leaf. Before showing
  a note, check its deposit record in the held pages (not `excluded`; under `CHAIN_DERIVED` its label in
  the current association root; under `NAMED_ASP` PQP-0038's spendability). Keep a note failing only that
  check apart with its exit, never shown as money and never dropped. Take a `NAMED_ASP` list as bytes with
  the caller's size limit, read within it before parsing, its root rebuilt by the tree call and used for a note's
  state only when it is one of `poolAspRoots()` at the scan's final block, kept for a proof alone when it is one of
  the head's ring only (fix re-read P-4), and in neither ring `AspListRefused` (local, nothing sent); the states of
  PQP-0117 answered by `pqz_anon_notes`.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0092 (A-2): a first-scanned `CREATOR` pass on an opening token takes `poolScan`'s two calls; the second is fed from the held pages and pointer bytes, with no read the returned number chooses (test: the counting RPC list unchanged between the calls). PQP-0092, PQP-0117 (B-4): a note's `NAMED_ASP` state is PQP-0038's over every verified list of the window, a dropped list counting as unavailable; "spendable using an older root" is a shown state with its warning. Test: `rejected_newer_list_beside_usable_older_one_is_spendable_by_older_root`. PQP-0092 (fix re-read P-4) limits the scan to the head's roots for this read and to 30 lists held for proofs alone.

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, C-5).** The facade's ASP root call is sparse (L3 Task 10). Test: `asp_list_at_the_last_position`
(a one-record list at position `2^32 − 1`: used when its root is in the ring, refused when it is not, within the
memory bound of L3's row). Task 30 tests the sparse membership path (fix re-read P-R11).

- [ ] **Step 1: Write the failing tests:** `delivered_note_found_and_shown`, `unopenable_record_leaves_no_trace`,
  `pending_deposit_record_kept_until_its_leaf`,
  `excluded_note_kept_apart_with_its_exit`, `label_out_of_the_association_root_not_shown_as_money`,
  `asp_list_<not_rebuilding_a_root|over_the_limit|duplicate_position>_refused` beside `matching_asp_list_used`,
  `every_state_of_pqp_0117_reachable` (one fixture per state), `each_kem_version_tried`.
  In `unopenable_record_leaves_no_trace`, start each scan at the same checkpoint. Use equal-sized pages
  with the same pointer schedule. At the last position put a matching delivery, then in a separate run
  an unopenable delivery of the same length. Require identical request traces. Only the control yields
  a note. The nonmatch emits no event or log entry. In both runs check separately that the sealed
  coverage for the tested key advances through the last position after the scan succeeds.
  Run PQP-0092's omitted-version case through restart and failover, including interruption before coverage commits. Check
  the pointer trace, a single result per delivery identity and no repeat decapsulation on an unchanged scan. Repeat
  on a spend handle. Run PQP-0092's strict-majority restart on an opening token. Assert whole pages,
  pointer bytes and sink credits per node. With A and B agreeing on the registry but only B and C
  agreeing on the delivery, assert zero replay decapsulations, no new notes and an unchanged checkpoint.
  Retry with B and C agreeing throughout and compare with a fresh scan.
  Run PQP-0092's substituted delivery case. Observe version 1's completed nonmatch before restart
  and a new trial at that position after correction. Vary one condition at a time. Leave both versions
  listed throughout, omit the old evidence of the delivery bytes, or omit version 1 during correction
  and restore it on the next scan. Check the sink credit, one result per delivery identity and the same
  note states as a fresh scan. With the entire prefix verified unchanged, skip repeat trials for version 1.
  Isolate the sink credit (re-review 4, P4-25): on an opening token keep the delivery bytes, pointer, leaf and
  keys identical and let the first node return only an incorrect step-1 sink credit, so version 1's trial
  completes as a nonmatch. On majority replay correct only the credit. Require a fresh trial at that
  position and exactly one recovered note, as on a fresh scan.
  In `head_only_list_kept_for_the_proof_alone`, run Task 7's `asp_root_at_the_head_after_30_posts` through
  `pqz_anon_scan` with the label in the head's newest list alone. Inspect the retained list and its root in
  the test fixture and assert that `pqz_anon_notes` still shows the final block's state. Also test
  `list_in_neither_ring_refused` and
  `head_only_list_dropped_after_its_root_left_the_ring` (the root has left both rings).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `scan-drops-head-only-lists` killed by the retention assertion;
  `excluded-note-dropped` and `label-check-skipped` killed by their tests;
  `asp-list-parsed-before-limit` and `asp-root-not-checked-on-chain` killed by the list tests;
  `unopenable_record_leaves_no_trace` kills `event-on-unopenable-record` and `coverage-skips-nonmatch`.
  Kill a scan starting every key at the same cursor with the omitted-version case.
  The majority restart kills unconditional reuse
  of canonical pointer bytes and agreement counted separately per page. The correction cases kill
  retaining nonmatch coverage on changed or unverifiable bytes. The sink-credit case kills `coverage-evidence-omits-sink-credit`.
- [ ] **Step 6: Commit** `pqz-pool L4 T10: scan and note states (PQP-0092, PQP-0117)`.

### Task 11: A note's line, note recovery, the displays by tier (PQP-0091 "Note recovery", PQP-0117)

**Files:** Create `P/lines.rs`, `T/pqz_pool_lines.rs`.

**Interfaces:**
- Consumes: `poolRecover`, `poolScan`'s nullifier, `poolLinkRead`.
- Produces: the starting points (every own deposit, every received note, spent or not); a line followed only
  with its owner's nullifier material, matched locally in the `poolSpends` pages; a ragequit ends it; the change
  found by the mode's rule; the two traversals (the spender's; the creator's for a `CREATOR` line whose later
  spends are another owner's); a deposit for another owner under `LINEAGE` recorded outgoing by its public
  identity and not traversed, the payee `unknown` without the sealed store; every unfinished obligation of a spend
  kept, zero change or not; the full tier showing what the spend handle shows as watched, never spendable; an own
  hidden deposit's amount `unknown` on a view handle and a later `w` on that line `unverified`; the incoming tier
  "received; this handle does not report spend status", never a balance; an unpassed `CREATOR` delivery shown
  "unpassed".

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, A-2).** PQP-0091: a zero change does not end a line; the traversal ends at a ragequit or at a note
whose nullifier is not in the spend pages. Tests: `line_goes_through_a_zero_change` (a full withdraw, then a spend of
its zero change: both in the restored line); `unspent_zero_change_is_the_live_note`. Mutant:
`line-stops-at-zero-change`, killed by the first.

- [ ] **Step 1: Write the failing tests** (the spec's recovery tests by name): `payee_restore_finds_change_7_after_withdraw_3_of_10`,
  `creator_and_payee_restores_after_a_hidden_partial_spend_of_a_passed_note`, `payee_reproves_its_pending_step_b`,
  `deposit_for_another_owner_restored_outgoing_payee_unknown`, `two_seed_msig_each_member_sees_its_own`,
  `spent_note_never_shown_at_its_old_value`, `full_tier_never_spendable`, `incoming_tier_never_a_balance`,
  `view_handle_shows_own_hidden_deposit_unknown_and_w_unverified`, `unpassed_delivery_shown_unpassed`,
  `obligation_kept_at_zero_change`, `unknown_line_continues_after_reopen_without_a_value` (Task 6's sealed
  head advances across calls and is never selected for proving, with a known-value line as the control).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `line-ends-at-zero-change-dropping-obligation`,
  `incoming-tier-sums-a-balance`, `lineage-outgoing-deposit-traversed`, `spent-note-shown` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T11: lines, note recovery, displays by tier (PQP-0091, PQP-0117)`.

### Task 12: Notes held apart; a replacement opening (PQP-0093's holding rules; `pqz_anon_import_opening`, `pqz_anon_resend_opening`)

**Files:** Create `P/wallet.rs`, `T/pqz_pool_wallet.rs`; Modify `src/error.rs` (`OpeningRefused`).

**Interfaces:**
- Consumes: `poolImport`; the resend's wire form (L3 Task 5); the delivery's seal; only the stored entry at the resend's
  identity, if present. Persist the returned sealed entry before display. A refusal leaves the store unchanged.
- Produces: a received `CREATOR` note shown revocable by its label's named depositor until it has left the pool;
  an unrequested note held apart and never swept with others; on a handle that returns nullifiers, a received
  note whose nullifier equals that of any own note, spent or not, kept apart with the reason and not shown as
  money; an imported opening accepted only against the locally scanned canonical pages, merged with the scan and
  store before display by PQP-0112's delivery identity. Use `(pool, depositNo)` for deposits and `(pool, leafIndex)`
  for changes, with the two kinds distinct. Check a pending deposit's commitment through the facade now and
  its leaf on completion, without re-keying. Keep the opening outside seed-only recovery. Every failure is local
  (`OpeningRefused`): no read keyed by the note, nothing sent back; the payer's resend sealed to the request's
  custody version with the payee's `kemPk` kept from the paid request, never read again.

**Restated from the spec (round 2):** PQP-0092 (round-2 review P-10): the `k` and KEM version `poolImport` returns (PQP-0112) classify the imported note against the requests this handle issued (PQP-0117) as a scanned note's do, also when the original delivery is unreadable; a sealed `k = 0` is refused. Test: an unreadable original delivery and a replacement opening for an issued `k`: the request marked paid by the returned `k` and version; the same opening sealed with `k = 0`: refused, nothing kept.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0092 (A-3): the deposit number, `β` and, on a handle that returns it, the nullifier come back from `poolImport`, so an imported note, a pass among them, gets the label checks, the depositor's name, the unpassed mark and the spend status of a scanned one. Test: `imported_pass_names_its_depositor_and_checks_exclusion`.

- [ ] **Step 1: Write the failing tests:** `creator_note_shown_revocable_with_its_depositor`,
  `unrequested_note_never_selected_with_others`, `duplicate_nullifier_note_kept_apart`,
  `import_<wrong_leaf|wrong_commitment|failed_sink_check>_refused_locally` beside `matching_opening_merged`,
  `pending_imports_complete_in_reverse_order` (two deposits for one payee share `leafIndex = 2^32 − 1`.
  Import both, rescan and complete in reverse order. Assert two distinct deposit keys throughout, each note
  counted once after completion. Separately assert distinct keys for a change at the last leaf and a pending
  deposit),
  `replacement_at_reused_position_kept_apart` (import successfully, reorganise and replay Task 8's cases.
  Only the matching replay allows display, counting or use),
  `import_makes_no_request`, `imported_spent_note_followed_to_its_change`, `resend_uses_the_kept_kempk_and_reads_nothing`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `import-skips-leaf-compare`, `unrequested-swept`,
  `duplicate-nullifier-shown`, `resend-reads-the-registry`, `merge-deposits-by-leaf`, `reuse-unchecked-import`
  each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T12: holding rules, replacement opening (PQP-0093, PQP-0092)`.

## Part D — requests and keys

Waits for the reviewed lifecycle rows of Task 26 Step 1, L3 Tasks 2 … 7, 9, 22 and L2 Part S Task 25 (in `dev`).
Tasks 14 and 15 also need Task 26's group and terminal handling.

### Task 13: The payment request and the dedications (`pqz_anon_request`, `pqz_anon_dedications_confirm`)

**Files:** Create `P/request.rs`, `T/pqz_pool_request.rs`; Modify `src/error.rs`.

**Interfaces:**
- Produces: the request's named fields with `kemPk`, `a_k` for the token's hash instance read from
  `poolConfig()`, and the payout-key bundle when offered, the current version only, matched to the UA's own
  record; the refusals `KemKeyNotOwn`, `PayoutBundleNotCurrent`, `KemVersionDedicated` (both directions),
  `KemDedicationsUnconfirmed` (a wallet restored from the seed, and any handle under a version first seen outside
  its sealed store's versions; on a shared or a full view handle the chain-wide refusal restated below); the confirm call showing the entries, adding them on the spend handle for versions not yet confirmed and keeping nothing on a view handle (PQP-0126's definition; fix re-read 4, P-10; its view-handle test is Task 16's),
  an empty list valid, its `Argument` cases as PQP-0116 lists them (at most 1,024 entries). The dedication point
  after a restore (ruling 16; PQP-0092's Change of 2026-12-09): the wallet reads its own UA's `UAPaymentKemSet`
  log, filtered by that UA, through `scaas-rpc`'s existing log read; display data only, absent when the logs are
  not served, and nothing is refused for its absence; no log query names another UA.

**Restated from the spec (round 2):** PQP-0117 (round-2 review P-11): the next unused `k` of a version is the one above the highest `k` of it kept, or seen in an accepted delivery (a scanned or imported note) or in a published request, on every handle; test: an older box handed back after a request was issued and paid: the next request takes a `k` above the paid one. PQP-0116's request row takes `ViewKeyCheckUnconfirmed` (an imported handle whose `check` is not confirmed) and `KemVersionDedicated` (round-2 review P-9). A shared view handle whose export names no dedication issues with no dedication confirm once its `check` is confirmed. The request record's `kemPkHash` (ZAP-0054, owner 2026-12-13) is L2 Task 25d's prerequisite, restated before Task 14 starts.

**Restated from the spec (owner 2026-12-14, C-1):** PQP-0116's request row, PQP-0126's Change of 2026-12-14: on a
per-version view handle `pqz_anon_request` issues only for a pool that one of the handle's carried entries dedicates
to its version; any other pool is `KemVersionDedicated`, decided from the carried entries before any read, with no
request and no `k` taken. The shared incoming, the full and the spend handle are unchanged. Tests:
`per_version_handle_issues_for_its_carried_pool` (the positive control),
`per_version_handle_refuses_a_pool_it_does_not_carry` (zero requests, the `k` history and the recorded reads
unchanged), `per_version_handle_of_a_shared_version_watches_and_issues_none` (its scan still returns version 1's
deliveries), `shared_and_full_handles_issue_for_a_shared_version_pool` (the control); mutant
`request-skips-the-carried-entry-check`, killed by the second and third.

- [ ] **Step 1: Write the failing tests:** `dedication_point_read_from_own_ua_log_after_restore`,
  `dedication_point_absent_when_logs_not_served` (no refusal), `dedication_log_query_names_only_the_own_ua` (the
  request trace); one negative beside its control per refusal, as PQP-0118's Tests name
  them (`KemKeyNotOwn`: a `kemPkHash` of another seed; `PayoutBundleNotCurrent`: a superseded version;
  `KemVersionDedicated`: another pool under a dedicated version, the dedicated pool under another version;
  `KemDedicationsUnconfirmed`: zero requests before the confirm, one after, an empty list accepted; a shared view
  handle whose export names no dedication issues at once; a version published after the import stops that handle's
  issuing on the chain until a new export, and on the original spend handle is refused until confirmed); the confirm's four `Argument` cases beside an accepted list;
  `request_a_k_differs_per_hash_matrix`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): one per refusal's guard removed, each killed by that refusal's
  negative; `confirm-accepts-1025` killed by its case; `dedication-log-unfiltered` killed by
  `dedication_log_query_names_only_the_own_ua`; `missing-logs-refuse` killed by
  `dedication_point_absent_when_logs_not_served`.
- [ ] **Step 6: Commit** `pqz-pool L4 T13: payment request and dedications (PQP-0116)`.

### Task 14: Publishing a KEM version and a request; paying by UA (`pqz_anon_publish_kem`, `pqz_anon_publish_request`, `pqz_anon_published_request`)

**Files:** Modify `P/request.rs`, `P/records.rs`; Create `T/pqz_pool_publish.rs`.

**Interfaces:**
- Consumes: the registry's `setPaymentKemKey` / `setPaymentRequest` rows; L3's published-request check; Task 31's
  rule for a standalone registry write (a native payer's self-relay, no gateway route: NODE-GW-0003 "A registered
  UA's standalone write", controller call 304; fix re-read 2, P-R12), fee 0 allowed.
- Produces: each publication an operation of `src/op/`; a signed `setPaymentRequest` kept pending until it lands
  or is dead (the token's count passed its `seq`), its display saying anyone may land it; after a dedication of a
  pool with a published or pending request, its republication under the version, confirmed by the user, signed and
  sent only once the version's record has landed (final; ruling 6, ZAP-0077's Change of 2026-12-09: no signed
  republication is held, and it is a row of its own in the same group), shown pending until it lands. Follow
  PQP-0116's [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice) even on refusal or failure.
- Read the payee's published request and key as storage words and SSTORE2 code under the decryption-read rule.
  Bound the pointer list's length word before reading any piece. Under [PQP-0092](../specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0092)
  every payment by UA with three or more nodes requires a strict majority on the whole read at the same
  block hash, including for a single-signature payee. An `msig` payee at any version or a quorum using an
  `msig` member requires at least three nodes. Verify both records with L3's check. Send nothing on
  `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch` or `AnonRequestForeign`.
  The request is note-only. Under ZAP-0054 sign the issuing wallet's family-2 key hash by default,
  zero only by explicit option. Verify the stored key hash and any nonzero signed request hash.

Apply PQP-0116's payment KEM check before publication or reuse. Test `pqz_anon_publish_kem` with a
version dedicated to token T on chain A. Accept the identical dedication. Change only `chainUid` to B
and require `KemVersionDedicated` with zero sends, even with explicit confirmation.

- [ ] **Step 1: Write the failing tests:** PQP-0118's `AnonRequestUnverified` list, one test per item with the
  honest read as its control. Test `AnonRequestNone` on the read and a published request for token A
  refused for token B. Verify an older genuine request's signed address. For a single-signature payee,
  have named node A serve PQP-0118's genuine unlanded request as latest with matching count and registered key.
  A alone returns the verified request. Change only its signature and require `AnonRequestUnverified` with
  zero sends. Restore A's answer and add named nodes B and C after A. Both report count zero at the
  same block hash as A. Leave the client's read settings at their defaults and require `AnonRequestNone`.
  Test the late dedication's sequence (version 1 → 2; the republication signed and sent only after version 2's record
  landed, no signature for it in the store before). Run PQP-0118's notice cases with version 1 published and
  with only its signature pending, including refusal, failure and each landing order. Assert the notice, pending
  warning, verified read and send count. Keep `pending_request_survives_restart`. Inspect both hash
  choices and run PQP-0118's two-seed family-2 records A and B for one version. A request naming A
  verifies with A, fails with B (`KemHashMismatch`), and the zero-hash option accepts either with
  the stated limit shown. Tasks 27 and 29 add actual payments and zero-send assertions.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `msig-payee-read-from-one-node`, `length-word-read-after-pieces`,
  `republication-sent-before-the-record-landed`, `republication-signed-at-confirm`, `published-request-token-not-compared` each killed by its test.
  `pending-shown-as-published` is killed by the count-zero notice. Kill defaulting to zero, ignoring
  the option and skipping the signed hash with the two-record cases.
  The cross-chain case kills `dedication-compares-token-only`. The single-signature disagreement kills
  `pay-by-ua-first-node`, which takes A's request without waiting for agreement.
- [ ] **Step 6: Commit** `pqz-pool L4 T14: KEM and request publication, paying by UA (PQP-0092, PQP-0116)`.

### Task 15: The payment KEM at registration; first receive (PQP-0116's two rows; ZAP-0077's row)

**Files:** Modify `src/account/{register,sponsor}.rs`, `src/account/register_tests.rs`, `src/op/quote.rs`, `src/op/follow.rs`, `src/op/state.rs` (what a split keeps, by chain uid and UA), `P/request.rs`; Create
`T/pqz_pool_registration.rs`. Controller call 2 applies.

**Interfaces:**
- Produces: the default registration carrying the families `paymentKemFamilies()` lists at version 1
  (`payment_kem.pqz_pool`, `true` by default; a group UA none by default); one transaction where it fits
  ARCH-POS-0033's block share, else `register`, `storePqzPop`, then one `setPaymentKemKey` per entry, a restart between the steps resumed from the entries and the proof kept in `sdk.state` by chain uid and UA (CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (5); round-12 reread P12-3; each write confirmed again, none sent on its own), both forms leaving the same state; a registry without the view refused
  `RegistryReleaseUnsupported` with zero sends; a `PaymentKemFamily` simulation refusal registered without the
  entries; a registration blob `v: 1` carrying none; a family left on whose pool signer the build lacks refused
  `FeatureMissing`, zero sends, never left out silently (ruling 8; the row built once, by whichever L4 round comes
  first, controller calls 2 and 13). First receive: on a UA whose family-2 version 1 is absent from `paymentKemAt` (never by `paymentKemCount(ua, 2) == 0`: a dedicated version published first does not count; `pqz_anon_publish_kem` takes this row too; Codex re-read of 2026-12-14, B-5, C-3),
  version 1's `setPaymentKemKey` first, the request prepared and signed only after the record has landed (final;
  ruling 6: nothing signed waits, the second step is a row of its own in the same group, and with the key locked
  it stays pending until the next unlock); for an `msig` or a
  group-key UA only on the group's explicit choice with the custody terms shown first; on a view handle
  `AnonTierRefused`, zero sends.

**Restated from the spec (round 2):** PQP-0116's first-receive row (round-2 review P-9): first, before any send, the sealed store's dedication list is checked: version 1 dedicated to another pool (on any chain) is `KemVersionDedicated` with zero sends. Test: a first receive whose store holds version 1 dedicated to another pool refused, zero sends, and with version 1 undedicated sent (the positive control).


**Added (owner 2026-12-13; round-3 rereads P3-1, Z3-1; round-5 rereads P5-1, P5-2, P5-3, P5-5, Z5-1, Z5-2, Z5-6):** the
registration built unsigned, reviewed, then signed (ZAP-0077's row after the registration's; built once, by
whichever L4 round comes first). `review_register` takes the registration's inputs and returns the unsigned
registration: an opaque value, in memory only, holding the exact payload of every write in order (each missing
`cacheExpandedKey` part, `register`, `storePqzPop`, the `setKemKey` fill, each `setPaymentKemKey`; for a registered
UA what it misses), its fields from `ua-rs`'s `registration_build` (L3 Task 4), the hedged proof made once, here,
each write with its review rows and its quote from the gas table; zero signatures and zero sends; a write without
a gas table row is `GasUnquoted`. `prepare_register` takes that value alone and returns its writes signed by
`registration_sign`: it reads no chain state, builds no payload, makes no proof and compares nothing; a value
signed already, or not this SDK's, is `PreparedUnknown`. Round 3's `Register.plan`, `RegisterPlanMismatch` and
their comparison are not built. A chain that moved after the review is caught by the affected write's simulation
at its quote before its send, and a new review gives what the UA still misses.

**Added (owner 2026-12-13, CLI-SDK-0030's Change of that date; round-6 rereads Z6-1, Z6-3, Z6-4, Z6-5, Z6-7, P6-2,
P6-3, P6-4; round-7 rereads Z7-1 to Z7-4, P7-1 to P7-5; round-9 rereads Z9-1 to Z9-5, P9-1 to P9-6; round-10 rereads Z10-1 to Z10-4, P10-1 to P10-5; round-11 rereads Z11-1 to Z11-4, P11-1 to P11-5; round-12 rereads Z12-1 to Z12-3, P12-1 to P12-3), ZAP-0077's row as it reads now; where it differs from the
paragraph above, this one holds.**
Required properties: (1) **the split:** with a cache part pending the proof goes in `storePqzPop` (CLI-SDK-0030 T1),
otherwise the split is from the table figures and the chain's limits. (2) **Only what the writes carry is signed:**
the PoP only when `register` is among the value's writes, one record signature per `setPaymentKemKey` or entry (a
value without `register`, a registered UA missing a payment KEM record, signs each record by the record's own
signature, L3 Task 4's, with no `registration_sign` call and no PoP), none for `cacheExpandedKey`, `storePqzPop` and the version-0 `setKemKey`. After a restart the payment KEM entries kept signed in `sdk.state` and the kept hedged `pqzPop` are the value's, taken by `review_register` as they are: `prepare_register` places a kept entry's signature unchanged and signs only what is missing and was never signed (round-12 rereads Z12-2, P12-2). The stop detail lists the signatures made, "nothing was signed" when there were none. (3)
**Stored meanwhile is landed, not refused:** a cache part or a proof stored after the review is found by the write's
own landed read, made again at its send quote: no transaction, shown as landed, the next write quoted. (4) **Nothing
signed leaves before the user confirms sending that write** (CLI-SDK-0030's Changes of 2026-12-13, the last a wording
fix; round-8 rereads Z8-1, P8-1): no request made for a write before its confirmation carries a signature. Each
carries the unsigned payload, `pop` and every `sig` holding a placeholder: fresh random bytes, drawn for each field
of each request and never fixed, repeated or shared between two fields (round-8 rereads Z8-2, P8-2), of the
signature's length in the signer's own format (the raw `pop`, the `signature` member of a record's `UASig`): the longest the signer can produce for the kind, the same at the review and at every send quote, taken from the signer's own cap in code and from no vector and no gas table row (a WebAuthn assertion: 1,248 bytes, the canonical encoding at `WEBAUTHN_MAX_ASSERTION`, `authData` and `clientDataJSON` 1,024 bytes together, `clients/ua-rs/src/wallet/webauthn.rs:19`, encoded at `:75-82` as four head words, then each of the two fields with its length word and its padding to a word; the cap is checked on the authenticator's answer, after it signed: a longer answer is refused, `WebAuthnTooLong` in `ua-rs` and `AuthenticatorRefused` from the SDK's external signer, no write built from it and nothing sent; round-10 rereads Z10-2, P10-2; round-11 rereads Z11-2, P11-4). It is never the gas table's
`sig_bytes`, which is the ABI-padded size of a whole `UASig` (P-256: 128 against a 64-byte signature; round-9
rereads Z9-2, P9-2). The placeholder only lets the refusal check run, and no L1 data fee the chain charges beside the signed gas limit and fee fields (a fee on the compressed transaction: an `OpStack` chain profile's) is derived from its bytes. A chain's own estimate over the unsigned bytes that ends inside the signed gas limit or fee fields (an `InEstimate` gas component) stays as its chain profile states it, and a `Linea` chain profile makes no fee request of its own for the registration (round-12 rereads Z12-1, P12-1); the one table of where each chain profile's quote comes from is in [CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13 on the fee sources (round-10 rereads Z10-3, P10-1). Property (9) is the `OpStack` fee.
For `cacheExpandedKey`, `storePqzPop` and the `setKemKey`
fill, which carry no signature, the unsigned call is the real call (refusals and estimate, the quote max(estimate, table) as
built). For `register`, a passkey's `registerWebAuthn` and `setPaymentKemKey` it is a refusal check (the expected
signature revert passes; any other error is the refusal shown) and the quote is the gas table's figure. A stored
key row (a passkey's, a secure element's) carries no PQZ key and no chat KEM key (CLI-SDK-0030 T2) and carries its
payment KEM entries like any other kind, so its `Authenticator` is asked only after the approval, once for the PoP
and once per entry (round-8 reread Z8-4). **After the confirmation** the shared sender works as built for every
operation (CLI-SDK-0009; `src/op/submit.rs`, not edited by this task: the signed row written ahead, simulated, then
broadcast, the same at a restart and at `resend`), with the gas limit and fee fields of the confirmed quote and no
second quote. A simulation refused there (`SimRefused`: a revert, that of a check the contract makes after the
signature's among them, or more gas than the confirmed limit) sends nothing from this device. The stop detail names
the refused operation by its id and `InFlight { SimRefused }`: the sender keeps its signed row and only the user's
`resend` sends it again, while the later writes, never handed to the sender, are not sent: their pending payment KEM entries, with their signatures, and the hedged `pqzPop` stay in `sdk.state` until their write lands (ZAP-0054's row, as ruled; signed calldata kept on the device and not sent is not what the ruling of 2026-12-13 forbids), and after the stop, a restart or that `resend` the registration resumes from them, `storePqzPop` with the kept proof and never a second one, each write quoted and confirmed again and none sent on its own (round-9 reread P9-6; round-10 reread P10-5; round-11 rereads P11-1, P11-2, Z11-1). It
says that the endpoint has seen the signed write only when the write carries a signature (`register`,
`registerWebAuthn`, `setPaymentKemKey`); a `cacheExpandedKey` part, `storePqzPop` and the `setKemKey` fill carry
none and get no such line (round-9 reread Z9-5). The state shown after a send is the SDK's (`src/op/follow.rs`, added to this task's files): the record present at the final block on a decisive read (the first endpoint when it is not a discovered one, or the strict majority, as for every operation) is `Landed` whoever sent it, also when the payer's own transaction reverted because another sender landed the same write first (`UAAlreadyRegistered`), and only `Landed` lets the next write be quoted: a record that only a later endpoint of the list reports leaves the write in flight, asked again (round-10 reread Z10-4). `Reverted` is shown, as sent and reverted and by the operation id, only when the record is absent on a decisive read from the source that gave the payer's failed receipt, at a final block at or after the receipt's; a record read at an earlier final block decides nothing, since another sender's write may have landed between the two reads, and the write stays in flight until that read is made (ARCH-POS-0015; CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (4)). `Consumed` is reported exactly as built, with no block condition: the payer's transaction replaced, its nonce spent by another one (`TxState::Replaced`, which carries no block), and the record absent on the decisive read (round-11 reread Z11-4; round-12 reread Z12-3). `op/follow.rs` reads the record and the receipt apart today, each at its own final block, and is edited for this (round-10 reread P10-4; round-8 reread P8-5; round-9 rereads Z9-4, P9-5). Round 5's estimate after the confirmation, its second quote,
its test and its mutant are not built. (5) **The expected revert is pinned on the contract:** a forge test under
`smartcontracts/evm/test/ua/` (a test file only, nothing under `src/`; run by `forge test --match-path` on it under
`scripts/capped`): for every kind `register` and `registerWebAuthn` take, the entry with a placeholder drawn at random as `pop` (a fuzz test at the kind's longest length in the signer's format, as in (4))
reverts with the error the SDK expects for that kind (the same arguments with the PoP register, the control), and
`setPaymentKemKey` with such a placeholder as `sig` reverts `UAUnauthorized(ua)` (signed: stored, the control). A kind
whose verifier reverts with its own error has that error pinned as its expected one. `registerMsig` is not a write
of this value and not in this test (a classical-dominant `msig` registers with no signature). (6) **The callers that
break (round-6 reread Z6-7):** `clients/pqvault-core/tests/e2e.rs` and `clients/pqchat-core/tests/common/chain.rs`
call `prepare_register(Register { .. })`; this task's commit, part of its one exception, moves both to
`review_register` then `prepare_register`, with `cargo test --no-run` of both crates under `scripts/capped` in this
task's gate. (7) **`setPaymentKemKey` goes to the holder:** it is a key write, its target the holder `holderOf(ua)`
answers on the line (CTR-UA-0065; added to the key-write arm of `line::write_target`, which sends it to the bound
registry today), for a UA this value registers the registration's target; its `UAUnauthorized(ua)` passes the
refusal check only when the write's target is that holder (`isRegistered` also answers for a predecessor's record,
and a generation that does not hold the record refuses with the same error). (8) **A `Linea` chain profile makes no fee request of its own** (CLI-SDK-0033 (170), the one place of this rule; round-12 rereads Z12-1, P12-1: the probe of rounds 8 to 11, its read of the payer's code and its one failover are not built): every write of the registration is quoted as on a chain profile without an L1 fee, and no `linea_estimateGas` request is made for it. Its fee fields are a bid: one below what the sequencer asks for the signed bytes leaves the send rejected or not included, never a charge above the confirmed quote. The chain profile stays `draft` until a registration quoted so is seen included on Linea Sepolia. (9) **On an `OpStack` chain profile the L1 data fee of every write of the registration is a bound computed from its length** (CLI-SDK-0030's Change of 2026-12-13 on the fee bound and its Change on the fee sources after it; round-9 rereads Z9-1, P9-1; it
withdraws round 7's claim that a random placeholder bounds the fee): where the oracle is on Fjord no `getL1Fee` read is made for a write, with a UA signature field or without one: the payer's own signature also changes what the envelope compresses to, so a fee read over the unsigned envelope can be below the signed transaction's; an oracle not on Fjord keeps its `getL1Fee` over N bytes of `0xff`, which carries no byte of the write (CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (1) and its table; round-10 reread Z10-1; round-11 rereads Z11-3, P11-3). The fee is the bound of (2) of the Change on the fee bound, which holds the formula: the oracle's own cost for the largest FastLZ output of any signed transaction of the envelope's length N, the signature fields at the lengths above (an oracle not on Fjord: for N non-zero bytes), so it is at or above the signed transaction's fee whatever its bytes; the oracle's `getL1FeeUpperBound` at the plain length N is not such a bound (`src/op/quote.rs`).

Tests, added to the list below: `prepare_register_signs_only_what_the_writes_carry` (a value of the KEM fill alone
and one of `storePqzPop` alone: signature count zero, the detail "nothing was signed"; one `register` as the
control); `a_part_stored_meanwhile_is_landed`, for a cache part and for a proof, on the fake chain with the
contract's own no-op (zero sends of that write, the next write quoted);
`a_pending_cache_part_puts_the_proof_in_store_pqz_pop` (a registration that fits by the table with one cache part
missing: `cacheExpandedKey`, `register` without the proof, `storePqzPop`; fully cached, one `register`, the
control); `no_signature_leaves_before_the_confirmation` (the fake chain records every request: none made before a
write's confirmation carries a signature byte, for a write that lands, one answered `n` and one refused, at the
first send, at a restart from a signed row and at `resend`, each signature field of those requests holding a
placeholder of the kind's longest length; the sender's simulation and the broadcast after the confirmation carry
the signatures, the transaction at the confirmed gas limit, the control);
`a_refused_simulation_says_the_endpoint_saw_the_write` (refused after the confirmation, once by a revert and once
by gas above the confirmed limit: zero broadcasts, `SimRefused`, the line in the stop detail; a write refused
before its confirmation, no such line, the control; a `setKemKey` fill refused the same way: `SimRefused`, no such
line, "nothing was signed"; the refused operation named by its id with `InFlight { SimRefused }`, its row kept and the user's `resend` broadcasting it, the later writes not sent; after that refusal a restart, then `resend` landing the write: the pending entries and the proof still in `sdk.state` (a store emptied at the stop: the red case), zero sends of a later write until it is confirmed, then the same state as the unsplit registration (a later write sent after the restart without a confirmation: the red case); after `register` landed and a restart, `storePqzPop` carrying the kept proof's bytes when the call brings a second, different proof (the second proof sent: the red case; nothing kept and a second proof, `RegistrationPopInvalid`: the control); a kept signed entry sent as `setPaymentKemKey` with its kept signature's bytes, the signer's call count unchanged across `prepare_register` (the signer asked again for it: the red case; an entry never signed, one call: the control); the same UA split on two chain profiles of one chain id and two chain uids (the vectors' `chainuid/chain_uid.json` rows) and each restarted: each `storePqzPop` carries its own chain's proof and both registrations complete (the proofs kept by the UA alone or by the chain id, the first chain's `RegistrationPopInvalid`: the red case; one chain alone: the control); a restart before `register` lands with one entry kept signed and one never signed: `prepare_register` makes the PoP and one record signature, counted apart, none for the kept entry, placed with its kept bytes (the kept entry signed again: the red case; no entry kept, the PoP and both record signatures: the control; round-13 reread Z13-2)); `a_record_landed_by_another_sender_is_landed` (the
payer's transaction final and failed with the record present: `Landed`, the next write quoted; the record absent: `Reverted`, no later write quoted, the control; the record absent at the first read's final block, then landed by another sender before the block of the payer's failed receipt, finality advancing between the two reads: never `Reverted`, and `Landed` at the next decisive read (the record absent at a final block at or after the receipt's: `Reverted`, the control); the record reported only by a later endpoint of the list: in flight, no next write quoted (reported by the first endpoint: `Landed`, the control); the payer's transaction replaced with the record absent: `Consumed`, no later write quoted (the record present: `Landed`, the control)); `placeholders_are_fresh_random_bytes` (a registration with two
signature fields of one length: no bytes repeated between the two placeholders nor between two quotes of it, one
placeholder in both fields the red case); `placeholder_lengths_are_the_signers` (P-256: `pop` and a record's
`signature` 64 bytes each, the gas table's 128-byte `sig_bytes` row the red case; ML-DSA-65: 3,309; a WebAuthn assertion: 1,248 at the review and at the send quote of a shorter assertion, N equal at both, a length read from a vector shorter than the cap or from a gas table row the red case; an authenticator's answer above the signer's cap: refused, zero sends, one at the cap sent as the control);
`the_l1_fee_bound_holds_for_any_signature_bytes` (an `OpStack` chain profile whose fake oracle runs
op-geth's `FlzCompressLen` and the Fjord cost: for an ML-DSA `register` the quoted L1 fee is at or above the fake's
fee of the signed transaction with the real signature, with the signature field all zero bytes and with it fresh
random bytes, and no `getL1Fee` request carries the placeholders, the control; the oracle's bound at the plain
length N, exceeded by the real and the random signature, the red case; an oracle not on Fjord: the fee of N bytes
of `0xff` at or above the three, a read over an envelope holding zero bytes below, the red case; a `cacheExpandedKey` part, which carries no UA signature: the quoted L1 fee at or above the fake's fee of the payer-signed transaction and no `getL1Fee` request made for it (the fake's `getL1Fee` over its unsigned envelope, below that fee, with a cost cap between the two: the red case); one `register` on each of an `OpStack`, an `InEstimate` and a `Linea` chain profile: and one `cacheExpandedKey` part whose estimate is above the table's figure: the fee requests recorded are that chain profile's cell in CLI-SDK-0030's table and no other (on Fjord a `getL1Fee` request, not on Fjord a `getL1Fee` request carrying a byte other than `0xff`, an `InEstimate` `register` quoted without its read, an `InEstimate` L1 component added to the part's estimate, a `linea_estimateGas` request made for a write of the registration: the red cases; an operation outside the registration asking it on that chain profile, CLI-SDK-0033 (140): the control));
`register_unsigned_call_is_a_refusal_check` (the expected revert quoted at the table's figure; any other
revert the refusal, zero sends; a passkey reviewed as `registerWebAuthn`, zero `Authenticator` calls at the review
and at the quote, after the approval one for the PoP and one per payment KEM entry: three with both families
listed, one with both switched off, the control; a secure-element row's `register` with the same counts); `set_payment_kem_key_goes_to_the_holder` (a line of two generations, a
generation-1 UA through the bound generation 2: the write built for generation 1 and its `UAUnauthorized(ua)`
passed, the control; a target other than the holder: the refusal, zero sends);
`a_payment_only_value_signs_one_record_and_no_pop` (a registered UA missing only a payment KEM record; an
unregistered UA, the PoP and the entry, the control); `a_refusal_past_the_signature_is_refused_by_the_sender` (a family
unlisted after the review and carried in `register`: refused by the sender's simulation after the confirmation,
zero broadcasts, no later write quoted; the same family as a split's `setPaymentKemKey`: refused at its quote,
before any signature leaves, the control; a family unlisted after that simulation: one send, shown as sent and
reverted by its operation id, no later write quoted);
the forge test of (5), red case and control per kind, and a signed `setPaymentKemKey` for a UA a predecessor holds
sent to the later generation, `UAUnauthorized(ua)` (to the holder: stored, the control). Mutants:
`register-signs-unneeded-pop` (a PoP made for a value without `register`), `register-stored-part-resent`,
`register-split-ignores-pending-cache`, `register-quote-sends-signature` (the signed calldata in a request before
the confirmation), `register-any-revert-passes` (the refusal check passing every error), `register-empty-signature-quoted`
(a signature field left empty in the unsigned call), `register-placeholder-repeated` (one placeholder's bytes in two
fields), `sim-refusal-omits-the-endpoint-line`, `reverted-shown-as-not-sent`,
`linea-fee-request-in-the-registration`,  `l1-fee-read-on-the-placeholders`,
`l1-bound-at-the-plain-length`, `placeholder-at-the-padded-length`, `endpoint-line-on-an-unsigned-write`,
`sim-refused-operation-shown-as-dropped`, `l1-fee-read-on-an-unsigned-write`, `placeholder-length-from-a-vector`,  `reverted-from-an-earlier-record-read`, `landed-from-a-fallback-record`, `later-write-sent-after-restart`, `pending-entries-dropped-at-the-stop`, `second-proof-sent-at-resume`, `kept-entry-signed-again`, `pop-kept-by-ua-alone`,  `l1-component-added-to-an-estimate`, `consumed-left-in-flight`, `payment-kem-write-to-the-bound-registry`, `payment-kem-unauthorized-passes-off-holder`,
`passkey-asserts-at-review`, each killed by its test.

**Registration coverage (round-5 reread P5-3).** `Account` is in both source scans and `prepare_register`
is already bound. The task that first builds the shared registration edits
`clients/scaas-sdk/src/binding_list.rs`, `tests/binding.rs`, `clients/scaas-cli/src/calls.rs` and `tests/cli.rs`
and regenerates every language's surface under G-bind: `review_register`'s row with its blocking twin, the
unsigned registration as a bound object beside `RegistryWrite`, `prepare_register`'s changed input, and the two
commands (`account review-register` prints the review and asks nothing; `account prepare-register` reviews, asks,
signs and sends, its texts L6 Task 5's), with any floor count changes in the group's pin commit. L6 Task 13 asserts these rows
and adds none.

Tests, on the fake chain with a counting signer and a prover whose two runs give two proofs:
`review_register_signs_and_sends_nothing` (both counters zero; `prepare_register` after it as the control);
`prepare_register_signs_the_reviewed_bytes` (each write equal to its reviewed payload outside the signature
bytes, `pqzPopHash` and the proof byte-equal, the prover's run count and the request record unchanged across the
call); `review_register_lists_every_write`, one case each: a missing cache part, a hash-committed KEM key, a
split, a registered UA missing its KEM fill, with one `register` as the control;
`review_register_quotes_every_write` (a missing gas table row is `GasUnquoted`, zero signatures);
`review_register_names_an_unlisted_family_left_out` (a listed family as the control; no family listed: no entry,
one signature); `prepare_register_signs_once` (a second call, and a value of another SDK instance,
`PreparedUnknown`, the signature count unchanged); `a_moved_chain_is_refused_at_the_write`, one case each (a
family no longer listed, its entry a split's `setPaymentKemKey`; the UA registered by another sender): the
affected write refused before its send,
zero sends of it, the unchanged chain as the control; the binding test and the CLI's
both-ways test red without the row, the twin or a command. Mutants: `review-register-signs` (a signature made in
the review), `register-reproves-at-sign` (the proof made again in `prepare_register`), `register-rebuilds-at-sign`
(the payloads built again from a chain read), `review-register-unquoted` (a write's quote left out),
`review-register-omits-cache`, `review-register-omits-kem-fill`, `register-signs-twice`, each killed by its test.

**Added (2026-12-22; PQP-0117's Changes of that day).** What is owed is kept as the owed-step record (spec fix): no
signature, no built transaction. **After a restart the owed step is confirmed again before it is signed** (owner
2026-12-22; owner: yes): "pending until the next unlock" above holds for an unlock within the session; after a
restart the step is prepared, quoted and signed only on a new confirmation. A restart is a new process; the first
confirmation is held in memory only and never written (spec fix; owner: no). That an unlock within the session
signs with no new confirmation is the writer's reading (owner: no, the owner may override), not the ruling. Tests,
the Zether L4 plan's Task 11 ones of this day in this pool's terms, each by its name there:
`owed_step_not_signed_after_restart_without_confirmation` (no signature produced and zero sends until the
confirmation, then one new row), `owed_step_signed_after_unlock_in_session` (its control),
`owed_step_record_holds_no_signature_and_no_confirmation`, `owed_step_record_changed_in_one_byte_refused`,
`owed_step_failing_a_check_at_prepare_refused_and_deleted`; mutants: the owed step signed at restart; the
confirmation written to the record. Tasks 10 and 11 take PQP-0117's
"following a line across scans" (the line record with its live nullifier kept sealed, the local match, the named
words, no root input for a kept line, the loop's bound, the checkpoint's `linesDigest`, what a match covers and
its floor, a mismatch and a discarded checkpoint deleting
only line records, the checkpoint with its kept pages and head entries, a discarded checkpoint always rereading
from position 0 (owner 2026-12-22; the cut and the restart of a line at its root are removed, with
`line_restarted_at_its_root_is_matched_from_zero`), and, by the fix after re-review 2, what a scan may read: the
requests a function of public inputs, the leaf and spend pages below the checkpoint kept by rule, no read made
for a line, a short read committing nothing; and "not yet visible is not unmatched": a read behind the
checkpoint changing nothing, an entry at or above the read's leaf count neither handed nor deleted, an imported
or outgoing entry never deleted: proven unmatched it is kept and marked unused, and only a reread from position
0 clears the mark) and PQP-0092's "the
versions a scan tries", with the Zether L4 plan's Task 7 tests of this day in this pool's terms, each by its name
there: `scan_rereads_when_a_line_record_is_behind_its_checkpoint` with its control,
`scan_ends_on_a_line_returned_waiting`, `version_list_above_the_bound_refused_before_any_element` (2,048 scanned,
2,049 refused), `version_of_another_seed_skipped`, and (re-review R1 to R5), each with the control named there,
`waiting_line_resolved_is_matched_through_the_passed_pages`,
`imported_opening_spent_below_the_checkpoint_never_shown_live`,
`later_version_delivery_spent_below_the_checkpoint_shown_spent`,
`gains_below_the_checkpoint_matched_from_kept_pages` (it replaces
`spend_pages_below_the_checkpoint_read_from_zero_or_not_at_all`), `scan_requests_are_a_function_of_public_inputs`
with its planted read, `kept_pages_short_of_the_checkpoint_reread_from_zero`,
`short_delivery_pages_commit_nothing_for_every_reader`, `landed_spend_change_waits_until_matched`,
`entry_above_a_lagging_reads_leaf_count_is_kept`, `read_behind_the_checkpoint_changes_nothing`,
`discarded_checkpoint_rereads_from_zero_with_or_without_lines`,
`imported_entry_proven_stale_is_kept_and_marked_unused` with its control (this pool's opened delivery's entry
deleted and found again), `unused_mark_cleared_only_by_a_reread_from_zero`,
`digest_mismatch_keeps_imported_and_outgoing_entries`, `import_between_scans_needs_no_reread`,
`lines_digest_known_answer`, `version_list_read_under_the_decryption_read_rule` with its default-mode control;
mutants: the digest not compared; a line matched again on an unchanged nullifier; the list's elements read before
its length; a gained nullifier matched from the checkpoint only; a spend page read from a kept ordinal; every
entry dropped at a mismatch; the import's commit without the digest; no spend pages kept; a reread made for a
waiting line; an entry at or above the leaf count dropped; a read behind the checkpoint taken as a discarded
one; a discarded checkpoint resumed from an earlier one; an imported entry deleted when proven unmatched; a
marked entry handed to a call; the mark never cleared. The byte size of a kept spend log position
and of a kept leaf is pinned by a test of this task from PQP-0009's sizes.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0116's first-receive row (B-5, C-3; ZAP-0077's row): version 1 first, then, for a call that names or publishes a dedicated version, that version once version 1 has landed, then only the request the call names. Tests: `first_request_under_a_dedicated_version_registers_version_1_first`, the same for `pqz_anon_publish_request`, `publish_kem_of_a_dedicated_version_registers_version_1_first` (a later version-1 request then issued with no registration; red under the count trigger), `no_second_version_1_send`. A dedicated version already registered is not sent again (fix re-read P-2): `sparse_registry_with_version_7_alone_sends_version_1_only`, one case per call, the fixture holding no published or pending request (re-read 3, P-8): `pqz_anon_request` and `pqz_anon_publish_request`: version 1 the only `setPaymentKemKey`, the request then issued under the held record; `pqz_anon_publish_kem` of the same dedication: version 1 the only write, no request and no republication, then a request under 7 issued as the control (red on a second write of 7, `UAKemVersion`); mutant `first-receive-resends-a-registered-version`.

- [ ] **Step 1: Write the failing tests:** the registration items of PQP-0118's Tests, one each
  (`default_registration_carries_both_families`, `split_and_single_leave_the_same_state`,
  `restart_between_split_steps_resumes`, `cached_mldsa65_splits_on_a_200m_block`, `registry_without_the_view_refused`,
  `payment_kem_family_refusal_registers_without_entries`, `frost_registration_carries_none`,
  `switched_off_family_registered_at_first_request`, `blob_registration_repaired_at_first_receive`,
  `front_run_registration_repaired`), `first_receive_on_a_view_handle_refused`,
  `first_receive_holds_nothing_signed` (between the steps the store searched: no signature and no row for the
  second step), `registration_with_a_family_without_its_signer_refused` (G-sdk's Task 15 build without `zether`).
  With both families listed, switch `zether_pool` off and send family 2 alone. From the same initial state
  with the default switches require `FeatureMissing` with zero sends. Gate the signer cases individually
  so the test file runs in both builds.
  Repeat Task 14's two dedication cases on first receive with version 7 already held and no published
  or pending request, as in the sparse registry test above.
  The conflict must stop even the version-1 write. The identical dedication sends version 1 alone.
- [ ] **Steps 2–4:** red; implement; G-sdk, G-bind.
- [ ] **Step 5: Mutants** (`POOL_TASK=15`): `request-issued-before-the-record-landed`,
  `group-ua-gets-entries-by-default`, `old-registry-sends-anyway`, `second-step-signed-at-confirm`,
  `missing-signer-family-dropped` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T15: payment KEM at registration, first receive (PQP-0116)`.

### Task 16: View keys and the tier gate (`pqz_anon_view_key_export`, `pqz_anon_view_key_import`; PQP-0116's last row)

**Files:** Create `P/viewkey.rs`, `T/pqz_pool_tiers.rs`; Modify `P/mod.rs`.

**Interfaces:**
- Produces: the export after PQP-0114's row is confirmed, with the dedication entries of its scope; the import
  checked against the named chain's registry, under the watched UA the caller names (every read of it
  keyed by that UA; bytes of another UA `Argument` from `ua-rs`, nothing kept; round-3 reread P3-2), its display by scope as PQP-0116's view-key row states (the three-status list for a shared or a full key, a per-version key's own display; below);
  `AnonTierRefused` with zero sends for every call of PQP-0116's last row on a view handle of either tier, and for
  an export above the handle's tier or scope. The gate is one check at each call's entry, before any read.

**Restated from the spec (round 2):** PQP-0116 (verdict P-1): `pqz_anon_view_key_import` shows the `check` `ua-rs` recomputed (all 32 bytes, 64 hex digits) and returns it; the export's PQP-0114 row shows the export's `check`; `pqz_anon_view_key_check_confirm` (the imported handle, once, after the user compared; its inputs the handle and the `check` its display showed; another value `Argument`, nothing kept); without the confirmation the handle scans and reads but issues no request and makes no export (`ViewKeyCheckUnconfirmed`). Tests: PQP-0116's `ViewKeyCheckUnconfirmed` row (an export with `o` replaced, the KEM material genuine and `check` recomputed: its display's `check` differs, zero requests and no export while its scan runs; the genuine export: zero requests before the confirm, one after; another value refused `Argument`).

**Restated from the spec (owner 2026-12-14, C-1):** `pqz_anon_view_key_import`'s display names, for a per-version handle, the pools it issues for (its carried entries), or says that it watches only (PQP-0126's Change of 2026-12-14); test: `per_version_import_display_names_its_pools_or_watch_only`. The three-status list and its notice are a shared or a full import's alone (fix re-read 4, P-11); test: `per_version_import_display_shows_no_unconfirmed_version_and_no_notice` (a second version registered that the bytes do not name: no version shown as unconfirmed, no notice, and the handle issues for its pool).

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0116 (B-1, C-2): `pqz_anon_view_key_export` is refused `KemDedicationsUnconfirmed` while the exporting handle's dedications are not confirmed (the request's gate, read included: a shared or a full export first makes the issuance's read of the UA's `paymentKemVersions`, so a version another device published since the last scan refuses it until confirmed on the spend handle (on a view handle until a new import, below), and a failed read exports nothing; a per-version export makes no such read; fix re-read P-1). Tests: `stale_store_shared_and_full_export_refused_until_the_new_version_is_confirmed` (device B published version 2 dedicated to T, device A did not scan; after the confirm the export carries T → 2 and its import refuses U under version 2; red on a store-only gate), `per_version_export_makes_no_version_read` (the control), `export_with_a_failed_version_read_exports_nothing`; `restored_wallet_exports_nothing_before_the_dedications_confirm` (every tier), `export_after_an_empty_confirm_carries_no_entry`, `export_after_confirming_a_dedication_carries_it`; mutants `export-skips-the-dedications-gate`, `export-skips-the-version-read`.

**Restated from the spec (owner 2026-12-14; controller call 297; fix re-read 3, P-7):** PQP-0126's second Change of
2026-12-14, PQP-0116's request and view-key rows, PQP-0117. Required properties: a shared or a full export hands
`ua-rs` the versions the store knows as `knownVersions`; a shared or a full import keeps the list with the handle's entries, both changed only by a new import; its display gives every listed version one of three statuses (dedicated, shared, unconfirmed)
and, with an unconfirmed one, says that the handle issues nothing on this chain until a new export; a request on a
shared or a full view handle is refused `KemDedicationsUnconfirmed`, for every pool of the chain, when the
issuance's own read of that chain's `paymentKemVersions` lists a version that neither `knownVersions` nor a carried
entry names, nothing issued and no `k` taken (the refusal is raised in Task 13's call; its tests are here, where the
handles exist); the confirm call keeps nothing on a view handle (PQP-0126's definition; Task 13's call) and so does not lift it; the handle's own export (a full handle's, of the shared incoming key) is refused the same way when its read lists such a version, before and after a confirm call, and otherwise carries the `knownVersions` its import carried, byte for byte (fix re-read 4, P-10, P-14); the scan still takes such a version when the root rebuilds its
`kemPkHash`; a per-version handle is unchanged and makes no version read. Tests, each for a shared and for a full
key: `default_wallet_view_handle_issues_on_every_chain` (version 1 shared, zero entries, `knownVersions` = {1}; the
positive control), `version_on_another_chain_alone_refuses_that_chains_pools` (device B publishes version 2 for T
on chain B alone before A's export, read on chain A: issued on A; on B refused for T and U under either version;
red under "taken as shared"), `unconfirmed_version_shown_and_still_watched` (the import display and the scan; a
delivery under version 2 found), `dedications_confirm_does_not_lift_a_view_handles_refusal`, `dedications_confirm_on_a_view_handle_keeps_nothing` (T → 2 and an empty list, on a shared and a full handle that show version 2 unconfirmed, and T → 2 on a per-version handle of version 2 imported with no entry: entries, `knownVersions` and each version's status as before, the per-version handle still watch-only and its request for T `KemVersionDedicated`; the same list on the spend handle added, the control; fix re-read 5, P-18), `stale_full_handle_export_refused_before_and_after_the_confirm` (a full handle alone; the shared incoming key, the read on B: `KemDedicationsUnconfirmed`, no bytes), `full_handle_shared_export_carries_its_imported_known_versions` (a full handle alone, its import carrying `knownVersions` = {1, 3}, version 3 on another chain alone; the read on A, which lists version 1 alone: the export carries {1, 3} byte for byte, red when the list is rebuilt from the read; also the control of the refusal; fix re-read 5, P-19), `re_export_lifts_the_refusal` (A confirms T → 2, exports, the new bytes imported and their `check` confirmed: T
under 2 and U under 1 issued on B), `version_published_after_the_import_refuses_from_the_issuance_read`,
`per_version_handle_issues_with_no_version_read` (C-1 (b), the control), `malformed_known_versions_refused_at_import`
(out of order, a duplicate, 2,049; `Argument`, nothing kept; 2,048 accepted). Mutants:
`view-handle-issues-past-an-unknown-version`, killed by the second; `export-drops-the-known-versions`, killed by the first; `view-handle-confirm-keeps-entries`, killed by `dedications_confirm_on_a_view_handle_keeps_nothing`; `view-handle-exports-past-an-unknown-version`, killed by `stale_full_handle_export_refused_before_and_after_the_confirm`.

**Restated from the spec (spec fix 2026-12-22; owner 2026-12-22 for the notice):** PQP-0126's Change of 2026-12-22,
PQP-0114's view key export row. Required properties: the row `pqz_anon_view_key_export` shows before its
confirmation carries, for each of the three forms (the full key, the shared incoming key, a per-version incoming
key), the publish-step lines: the condition under which the bytes import on a chain, the step that meets it
(`pqz_anon_publish_kem` on the spend handle of the exporting seed, a public and permanent registry write), and that
bytes exported before the step landed give a handle that watches and issues no request until a new export (a shared
or a full handle on that version's chains; a per-version one issues only by its carried entries); when the exporting
handle's sealed store knows no registered version of the export's scope (any version for a shared or a full export,
its own version for a per-version one) the row also shows the notice, worded as what this wallet knows ("if none is
registered, the bytes import on no chain until the step has landed"), and with such a version known it shows none;
the notice is decided from the store alone, with no read, send or refusal added (a per-version export still makes
no version read); the export is never refused for it (owner 2026-12-22: unlike the Zether design's `KemKeyNotOwn`,
ZAP-0087): once confirmed it returns its bytes, which import on no chain until the step has landed and import after
it. Tests: `export_row_names_the_publish_step_for_every_form` (the three forms);
`export_notice_shown_when_the_store_knows_no_registered_version` (each form; the same wallet after its
`pqz_anon_publish_kem` landed shows no notice: the control; a per-version export of version 2 beside a registered
version 1 shows it, the scope's own version deciding); `export_with_no_registered_version_is_made_not_refused` (each
form: the bytes returned, their import refused on the chain, and imported after the step landed there);
`export_before_the_publish_step_watches_and_issues_nothing` (a shared and a full export made before version 1 was
published, imported after: version 1 shown unconfirmed, a delivery under it found, a request refused
`KemDedicationsUnconfirmed`; a new export made after the step, imported and its `check` confirmed, issues: the
control); `export_notice_makes_no_read` (the recorded reads of each form's export equal those of the same export with
a version known). Mutants: `export-notice-for-the-full-key-only`, killed by the shared and per-version cases of the
second; `export-notice-always-shown`, killed by its control; `export-refused-without-a-registered-version`, killed
by the third. This replaces Step 1's line on the full key alone.

- [ ] **Step 1: Write the failing tests:** start the tier table with the calls built through Task 15.
  For each restricted call test `view_handle_<call>_refused_zero_sends` on incoming and full handles with
  the same call on a spend handle as the positive control. Reset counters after setup. On `AnonTierRefused`
  assert zero RPC reads separately from zero sends on the gateway and RPC list, including the export refusals.
  For KEM publication require the spend control to make a registry read on the same fixture.
  Each later task adds its call's row and control red first, including Task 24 in the `OFFCHAIN` phase.
  Task 35 checks the complete table.
  Test `full_export_from_incoming_refused`, `shared_or_other_version_export_from_per_version_refused`,
  `per_version_export_from_shared_allowed`, `request_issued_on_each_view_handle` (the controls PQP-0118 names; the per-version handle's request is for a pool its bytes dedicate to it, owner 2026-12-14, Task 13);
  `import_naming_another_ua_refused` (every recorded read keyed by the named UA, the bytes' own UA
  named as control). Assert PQP-0126's notice precedes any read and covers later shared and full scans.
  For every form without a registered version of its scope check PQP-0114's export notice and the failed import
  (the tests of the restatement of 2026-12-22 above).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `gate-after-the-first-read` (KEM publication) killed by
  the zero-reads assertion even when the refusal and send counts are unchanged;
  `full-handle-may-publish-kem` and `incoming-handle-exports-full` killed by their tests.
  The import test kills `import-reads-under-the-bytes-ua` and delaying the notice until after lookup.
- [ ] **Step 6: Commit** `pqz-pool L4 T16: view keys and the tier gate (PQP-0116, PQP-0126)`.

### Task 17: Group custody (`pqz_anon_custody_attest`, `pqz_anon_custody_check`)

**Files:** Create `P/custody.rs`, `T/pqz_pool_custody.rs`.

**Interfaces:**
- For `msig` pass the named record for each role to L3 Task 9, which rebuilds the digest and attests
  only what its seed built. For each of the three roles, `pqz_anon_custody_attest` maps PQP-0112's
  `Argument` for a record built by another seed to `CustodyAttestationRefused` (PQP-0116).
  The cosigner's check shows the attesting member and who can spend, recover
  and ragequit. Keep an approved role-2 attestation in the sealed store. Apply `CustodyAttestationRefused`
  to PQP-0090's vectors. Without a kept role-2 attestation for the version show the member as unverified
  and approve nothing by default.

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, C-1; controller call 298).** PQP-0116's row: for role 1 `pqz_anon_custody_check` takes the payee the
cosigner is shown (the proposal's request, or self) with the record and the attestation; a request replaced in the
proposal alone is `CustodyAttestationRefused`, and the payee shown is the attested one (L3 Task 9). Test:
`role1_check_refuses_a_swapped_request` (another payee's valid request, then self; the builder's request approved and
its payee shown, the control). Mutant: `cust-role1-payee-unchecked`, killed by it.

- [ ] **Step 1: Write the failing tests:** PQP-0118's custody items, one each (another member; another digest;
  a role-3 attestation by a member other than the version's; one handed with that member's own role-2 attestation
  while the cosigner kept another's, no kept role-2 attestation). Use `attesting_member_shown` as control.
  In `attest_refuses_foreign_record`, run L3 Task 9's `attest_record_of_another_seed_refused` fixtures
  through the SDK. For each of roles 1, 2 and 3, attest the builder's own record, then substitute
  a record of that role built with another member's seed.
  Require `CustodyAttestationRefused` and zero signatures on each refusal.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`): `role3-checked-against-the-handed-attestation` and
  `no-kept-attestation-approves` each killed by its test. In `attest-leaks-argument` pass the L3 error
  through unchanged at the SDK boundary. Kill it with `attest_refuses_foreign_record`.
- [ ] **Step 6: Commit** `pqz-pool L4 T17: group custody calls (PQP-0116)`.

## Part E — pricing before sending

Waits for L0's `max-proof-len.json`, L2 Tasks 24, 26.

### Task 18: Quotes and the gas row's key (PQP-0118)

**Files:** Modify `src/op/{gas,quote}.rs`, `src/config.rs`; per controller call 4 `gas/generate.py`,
`gas/test_generate.py`, `gas/reference/`; Create `T/pqz_pool_quote.rs`.

**Interfaces:**
- Produces: a pool quote from the chain profile's rows for the entry and its `variant` (the string of PQP-0120's
  columns for that entry in that table's order, each named by its value), regular and state apart; the variant
  picked from `poolConfig()`, the verifier shape read and the operation's own fields; a column the SDK may not
  read without a read keyed by the destination takes the dearest row of the entry over that column; with no
  measured row, CLI-SDK-0009's estimate rule, the quote naming its source; a key outside the format
  `GasFieldUnknown`; no gas figure in SDK code.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0118, PQP-0120 (B-8): `hashMatrix` and, on a withdraw and a step A, the change's delivery (kept or passed) are columns of the row's key. Test: `withdraw_and_step_a_rows_by_delivery_and_matrix` (four keys each; a pass never quoted from the kept change's row).

- [ ] **Step 1: Write the failing tests:** `withdraw_row_picked_by_variant` (`A=1,C=0,L=1`),
  `unreadable_column_takes_the_dearest_row`, `no_row_uses_the_estimate_rule_and_names_it`,
  `unknown_key_field_refused`, `regular_and_state_apart_in_the_quote`, `no_figure_in_sdk_source` (the existing
  source scan extended to `P/`).
- [ ] **Steps 2–4:** red; implement; G-sdk. Run the gas generator tests here if changed.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `variant-ignored-first-row-wins` killed by
  `withdraw_row_picked_by_variant`; `unreadable-column-takes-cheapest` killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T18: pool quotes and gas row key (PQP-0118)`.

### Task 19: The proof budget, the admissible signing lists, both sides; availability (§10; `pqz_anon_availability`)

**Files:** Create `P/price.rs`, `T/pqz_pool_price.rs`; Modify `src/error.rs` (`AnonDepositUnavailable`,
`AnonContinuationUnfit`, `AnonPayeeDepositUnfit`, `AnonExitUnfit`, `AnonBlockTooSmall`).

**Interfaces:**
- Consumes: `max-proof-len.json` per `(relation, set, matrix)`; Task 18's rows; the reads of §10's "The reads".
- Price the actual assembled step 1 and each mandatory continuation before its first irreversible step.
  Apply §10's caps (ARCH-POS-0033). Regular gas must fit `tx_gas_cap` where present and any lower
  `Limits::max_regular_gas`. Regular plus state must fit the block and `Limits::max_gas`. In the pins below
  2^24 is the SCaaS testnet fixture. Use the verifier's maximum proof length for each continuation.
- Enumerate the admissible lists of the token's current verifier as `UARegistry._msig` accepts them (enabled and
  accepted slots, strictly increasing, the weight below the threshold before each member, no minimality; at most
  16 slots), each priced by its encoded `UASig`, never `_authBytes`; both sides (the calldata floor; the standard
  side with the signature verification at each kind's figure) additive in the members, the maximum of each side
  over the lists checked on its own; every fit read at one block under ARCH-POS-0015, a read that cannot be made
  refusing `AnonDepositUnavailable` with zero sends; the availability call answering available or not, the
  continuation that does not fit and the largest fitting quorum, equal to the decision the deposit call makes.
- For step 2, step B and the link apply the contract's [fresh slots](../specs/2026-11-30-pqz-anonymity-contract.md#fresh-slots)
  and [admission table](../specs/2026-11-30-pqz-anonymity-contract.md#admission) at that same block. Count
  distinct physical words that can go from zero to non-zero at a successful landing, allowing for
  reordering, rotation and redirection. Deduct writes ruled out by configuration, committed fees, mandatory predecessors and known
  state. Charge step B's auditor word if step A can record a non-zero epoch, or after landing by its actual
  epoch. Include the complete payout blob for step B and for a chosen hidden ragequit.

- [ ] **Step 1: Write the failing tests** (§10's pins, each figure asserted): the floor table per set and its
  attainable quorum; `n2560_seven_mldsa65_admitted_eight_refused_even_if_the_measured_proof_fits`;
  `fitting_step1_with_unfit_step2_refused_zero_sends`; the fixture (2,041 admissible lists; the worst seven EOAs
  then one `mldsa65`, 15,410,072); `slot_order_changes_the_worst_list` (15,281,048);
  `cap_crossing_verifier_refused` (16,858,008) beside `heavy_member_at_slot_0_admitted` (16,651,160);
  `signature_after_the_threshold_never_priced`; `threshold_3_two_members_weight_3_prices_one`;
  `flat_16_eoa_priced_by_its_abi` (15,123,352, not 16,073,624); the Q7 rows of step 1 (a populated delivery over
  2^24 refused `AnonPayeeDepositUnfit`, the self-deposit under it admitted); `availability_equals_the_deposit_decision`;
  `lying_node_under_majority_refused` with the three-agree control; `block_rule_refuses_AnonBlockTooSmall`.
  Add these §10 cases to the pricing tests. Repeat them through Tasks 27, 30 and 32 as each call lands.
  - `step_b_respects_profile_and_limits` uses §10's `n2560-kmax16384` step B with both openings and three
    `mldsa65` members (floor 16,862,104). Refuse under the testnet cap and a lower configured cap, then
    admit without a transaction cap on a fitting block. Lower each SDK limit separately across its total
    on the fitting profile and assert refusal with zero sends.
  - `continuation_prices_reachable_slots` checks step 2's maxima of 3 and 71 words (`poolAssocStep() = 2`
    for the latter), then each deduction in the admission table. Place the block limit between the totals
    without and with the fresh write for each case. Refuse at next index 62 (another insert can take it,
    leaving level 6's first use at 63), completion log 7 → 8, spend log 31 → 32 and auditor epoch 0 → 1
    (bit 32, replacement possible before step A). Assert `AnonDepositUnavailable` before step 1 or
    `AnonContinuationUnfit` before the first spend, zero sends, with a fitting block as each control.
  - At the same epoch boundary admit permanent disablement at epoch zero. At the frontier boundary admit
    the last reservation at `2^32 − 1` with none outstanding and a fitting step 1. On the design-set `ALL`
    rows assert the 195,840 deduction on step 2 directly because step 1 exceeds that block limit.
  - For step B and hidden ragequit put the block limit between the ciphertext-only and full-blob totals.
    Assert `AnonContinuationUnfit` and `AnonExitUnfit` respectively, zero sends. Admit both with room for
    the whole blob.
- [ ] **Steps 2–4:** red; implement; G-sdk. A figure that differs from §10's: stop (Global Constraints).
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `price-at-measured-proof`, `enumerate-minimal-lists-only`,
  `price-by-auth-bytes-budget`, `one-max-over-both-sides` (the two maxima taken from one list),
  `reads-at-two-blocks`, `cap-always-2-to-24`, `price-current-position-only`, `charge-terminal-frontier`,
  `use-preflight-epoch-only`, `price-ciphertext-only` each killed by its pin.
- [ ] **Step 6: Commit** `pqz-pool L4 T19: pricing before the first irreversible step, availability (§10)`.

### Task 20: Which signers count: a path, the result's size, the request's size (PQP-0098; §10 "Transport fit", "A `webauthn-p256` member")

**Files:** Modify `P/price.rs`, `src/config.rs` (per chain and verifier or member UA: endpoints, stores,
`sig_max`, the caps); Create `T/pqz_pool_countable.rs`.

**Interfaces:**
- Produces: a signer counted only with (a) a configured path, (b) its outcome (`verdict` with the full
  kind-specific `UASig`, or `part`) within 64 KiB in one encoding at the request's own field values and its
  longest signature, that encoding then being the one it is asked in, (c) every leaf signature of the request's
  authentication within that signer's `sig_max` (configured, else 7,856 B); a `webauthn-p256` member counted at
  64,512 B (`part`) or 64,416 B (`verdict`); a signer failing any of the three left out of every list; with no
  countable list a deposit refused `AnonDepositUnavailable` before step 1 and any later request `NO_FITTING_PATH`,
  SDK-local, zero requests.

**Restated from the spec (round 2):** PQP-0098 (round-2 review P-5): a signer that fails (a), (b), (c) or (d), and a variable-length member §10 leaves out, are outside every list, never asked, and their parts never assembled (Task 22's search runs over the rest).

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0098 (d) (B-6, C-5; the overview's controller call 295): a signer is counted only when its `valid_max_secs` is at least the verdict margin plus 120 s. Tests: `signer_capped_at_240_not_counted`, `signer_capped_at_300_asked_at_a_head_off_the_minute` (head 12:00:01, `verdictValidUntil` 12:05:00). The same count for the request cap (fix re-read P-3): `request_max_secs` at least 120 s. Tests: `signer_with_request_cap_30_or_60_not_counted`, `signer_with_request_cap_120_asked_at_a_head_off_the_minute` (head 12:00:01, `expiresAt` 12:02:00); mutant `admission-ignores-the-request-cap`.

- [ ] **Step 1: Write the failing tests:** the size table's boundary rows (a member part at 32,416 B counted in
  JSON and at 32,448 B only in ABI; a single-key verdict at 32,320 B in JSON and at 32,352 B only in ABI; 64,416 B
  and 64,448 B in ABI); `webauthn_member_alone_admitted_at_n2048` (16,581,528) beside
  `refused_at_n2304_and_admitted_with_a_quorum_without_it`; `signer_without_a_path_not_counted`;
  `depositor_assertion_1024_counted_8192_not_at_the_floor_counted_at_sig_max_8192`;
  `paths_below_threshold_no_fitting_path_zero_requests` beside its one-more-endpoint control;
  `unboundable_erc1271_member_only_list_zero_step1_sends`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `part-sized-for-a-single-key-verifier` killed by the 32,352 B row;
  `json-only-sizing` killed by the 32,448 B row; `signer-without-path-counted` killed by its test;
  `sig-max-not-applied` killed by the 8,192 B test.
- [ ] **Step 6: Commit** `pqz-pool L4 T20: countable signers and transport fit (PQP-0098, §10)`.

## Part F — the client of the verifier service (§20)

**Waits for the verifier-service round** (ruling 14): the lean service's rows in S5's file (VWF-0012) and a store
adapter to test against. No test double is written from the service's spec in its place (VWF-0008).
Also L3 Task 21 and L2 Task 24. Every test's verifier is Task 1's fake, answering rows.

### Task 21: The lean routes, stores and bounds in `scaas-rpc` (PQP-0097's paths, PQP-0101 "Reading a result", PQP-0102 (c))

**Files:** Modify `R/node.rs`, `R/http.rs`; Create `clients/scaas-rpc/tests/pqz_verify.rs`, `T/pqz_pool_paths.rs`.

**Interfaces:**
- Produces: the request posted to an endpoint (`POST /v1/pqz-verify`) and its result fetched by `requestId`, in
  JSON and in ABI, each body sent byte for byte as given; the store interface of VS-0036 as a client (put a
  request row, get the results for `(writer, requestId)`), one trait and no backend named in core code; a result
  body read within 64 KiB plus 1 KiB of framing before any parse, its JSON depth (at most 6) checked on the raw
  bytes, a collection reply read element by element within its bound, a longer or deeper body dropped unparsed as
  an answer that did not arrive; a non-HTTPS URL and a redirect refused; a disclosure's request never put on a
  store. The lean rows of S5's file read as VWF-0006 and VWF-0007 state.

- [ ] **Step 1: Write the failing tests:** `lean_request_equals_a_request_row` (both encodings),
  `lean_answer_rows_read_to_their_values`, `store_200mb_body_dropped_after_65kib`,
  `json_seven_deep_dropped_before_materialising` beside `result_of_64kib_accepted`,
  `collection_reply_read_element_by_element`, `http_url_refused`, `redirect_not_followed`,
  `disclosure_request_never_put_on_a_store`.
- [ ] **Steps 2–4:** red; implement; G-rpc, G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `bound-after-parse`, `depth-checked-after-materialising`,
  `redirect-followed`, `abi-request-reencoded` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T21: lean verifier routes, stores and bounds in scaas-rpc (PQP-0097, 0101)`.

### Task 22: Where a signer is found; the request; the expected verdict; the assembly's check (PQP-0097, PQP-0101, PQP-0099)

**Files:** Create `P/verifier.rs`, `T/pqz_pool_verifier.rs`.

**Interfaces:**
- Consumes: L3's assembly function and request signature; Task 20's configuration.
- Produces: the signers' keys from the chain (`pqzVerifyConfig().verifier`, `msigOf`, `memberAccepted`) at one
  block under ARCH-POS-0015, a read that cannot be made sending nothing (`RECIPIENT_UNVERIFIED`); the request built
  from the operation being prepared and sent to the signers before the operation is handed to anyone; a result
  accepted only if the `PqzVerdict` rebuilt from the client's own request equals it and the signature verifies by
  `eth_call` of `requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)`; the `proofSystemId` by entry (the
  token's `proofSystemId()` outside the pool, step 1 included; `poolPsid()` for ops 8 … 14); a result of another
  epoch or verifier never an answer; an assembled verdict checked by the same `eth_call` before use; no pool
  statement view ever called with the wallet's own note values.

**Restated from the spec (round 2):** PQP-0099 (round-2 review P-5): when the prefix does not fit, the SDK searches the lists the predicate admits over the verified parts (at most 16 members, so at most 2^16 lists) in a fixed order, by encoded length ascending, then by index list lexicographically, and takes the first whose final transaction fits; none fits: it holds the parts and waits (PQP-0100). Pins: PQP-0099's, including threshold 2 with slot 0 weight 1 and a short part and slot 1 weight 2 with a part long enough that `[0, 1]` is over: `[1]` used, never a refusal for the threshold.

- [ ] **Step 1: Write the failing tests** (§20's pins): `swapped_psid_pair_refused_by_the_expected_verdict`;
  the `msig` assembly row at version 0 and at version 1 used end to end; `part_after_the_threshold_dropped`,
  `part_at_an_unaccepted_slot_dropped`, `parts_of_two_valid_until_never_combine`;
  `assembled_verdict_checked_by_eth_call_before_use`; `unreadable_verifier_config_sends_nothing`;
  `result_of_another_epoch_never_an_answer`; `no_statement_view_called_with_own_values`;
  `request_sent_before_the_operation_is_handed_on`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `expected-verdict-skips-psid`, `result-trusted-from-a-store`
  (no `requireAuthorized` call), `pool-entry-uses-the-value-psid`, `assembled-verdict-used-unchecked` each killed
  by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T22: signers, the request, the expected verdict (PQP-0097, 0099, 0101)`.

### Task 23: The action per answer; a request's lifetime (PQP-0100, PQP-0105)

Changed by Task 7 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Modify `P/verifier.rs`, `P/records.rs`; Create `T/pqz_pool_request_life.rs`.

**Interfaces:**
- Produces: each row of PQP-0100's table as the client's action for that answer; a valid part always winning
  over a refusal, parts never mixed with one; a refusal never making the client re-prove or drop its proof; the
  times as multiples of 60 within every asked signer's caps, `verdictValidUntil` drawn at random in
  `[expiresAt + 60, expiresAt + 600]` where the caps allow; delivery until each signer took the request, then the
  fetch by id or from the stores; through a store, the same request to the signer's endpoint (else a new request)
  where no result row appeared within 60 s of the put; usable while the verifier and epoch are current and either
  `now < expiresAt` or a verdict over it is held; at `expiresAt` with none held, dispatch stopped, parts kept and
  delayed results still fetched for the same digest; on a change of verifier or epoch the old results discarded;
  the request and its verified parts kept across a restart while a verdict over it can still be used. "now" for
  every comparison of this task is the head's time of Task 3.

**Restated from the spec (round 2):** PQP-0105 (round-2 review P-6): every `verdictValidUntil` candidate, drawn or the fallback, is also at least the head time plus the verdict margin (OPL-0003) plus 60 s, at every request, retry and renewal; a signer whose caps leave no such candidate is not asked for that request. Pin: a signer whose `valid_max_secs` is 300 s with an `expiresAt` 60 s ahead: every drawn `verdictValidUntil` at least head time + 240 s, never 120 s; a cap that leaves no such candidate: that signer not asked.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0105 (B-7): the store's 60 s step is taken only while the request is unexpired; where `expiresAt` comes first, nothing is dispatched and the replacement follows the expiry rule. Test: `store_row_put_45s_before_expiry_no_dispatch_then_replacement` (with and without an endpoint; the old digest's late part used). PQP-0105's pin (B-10): a verdict with `validUntil` 12:10 is kept until 12:10 and used only while the head time is at most 12:07:00; test at 12:07:00 and 12:07:01.

- [ ] **Step 1: Write the failing tests:** one `answer_<code>_action` per row of PQP-0100's table; PQP-0105's
  pins by name (`no_dispatch_after_12_02_replacement_at_12_03`, `verdict_of_12_01_used_until_12_10`,
  `second_part_fetched_at_12_03_no_new_signature`, `the_same_through_a_store_across_a_restart`,
  `refused_verifier_fault_after_202_renewed_with_a_fresh_request_sig`, `final_rpc_unavailable_never_resent`,
  `verifier_switch_a7_to_b8_discards_the_late_result`, the two D-V11 pins); `valid_until_is_not_a_fixed_offset`
  (over many draws); `verdict_zero_never_reproves`; `valid_part_wins_over_a_refusal_whenever_received`;
  `store_silent_for_60s_asks_the_endpoint`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`): `refusal-drops-the-proof`, `final-refused-resent-unchanged`,
  `fixed-offset-valid-until`, `parts-dropped-at-expires-at`, `old-epoch-result-accepted` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T23: verifier answers and request lifetime (PQP-0100, PQP-0105)`.

### Task 24: Authorization by class, renewal, the handoff (PQP-0104; `pqz_anon_request_auth`)

**Files:** Modify `P/verifier.rs` and `src/error.rs` (`ProofNotValid`). Create `T/pqz_pool_request_auth.rs`.
Reuse the shared `HandoffMismatch` code from Task 32's `PRECOMPILE` phase.

**Interfaces:**
- Produces: a renewal authorized as PQP-0104's table states per class (a debit, step 1 and a ragequit by the
  operation's own unchanged `pqzAuth` / `poolAuth`; `poolNoteOut` by a fresh request of the struct's relayer or
  the recipient; `poolNoteIn` by a fresh request of the depositor's signer, on the wallet side only); before a
  `requestSig`, L3's check, with the SDK supplying its own reads of the verifier and epoch and the head's time;
  where the SDK holds the admission decision, the signing list one Task 20 counted; a handed-over proof bounded
  first (the statement's length for its op, `len(proof) ≤ max_proof_len`) before `pqz-offchain` runs, the outcome
  cached for success and failure alike by `(proofSystemId, op, statementHash, proofHash)` using the rebuilt
  statement (PQP-0104). `pqz_anon_request_auth` returns the five fields to attach, or
  `HandoffMismatch` / `ProofNotValid`; a carrier sending a request unchanged.

**Restated from the spec (round 2):** PQP-0101 (PQP-0170, controller call 2026-12-13): a relayer-bound withdraw, step A, step B or link is handed over without a verdict; the bound relayer checks the proof at intake and obtains the verdict after it, before its first simulation; a state refusal the simulation names is read as the job's `reason` (PQP-0131). While such a job waits at its relayer, the SDK builds the next attempt for another relayer (the node's admission rule is PQP-0170's and NODE-JOB-0030's, restated nowhere here; round-2 reread P2-2; fix re-reads 6 and 7, P-R38, P-R41), or builds nothing (nothing proved ahead and held, nothing built because a job read `dead`; fix re-read 3, P-R21; controller call 308).

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0104 (B-2, C-4): a handed proof is bounded by its own relation's `max_proof_len` at its flags, set and matrix; `R_NOTE_IN`'s bound is a step 2's only. Tests: `handed_step_a_and_merged_proofs_within_their_own_bounds` (the committed `WITHDRAW-COMMIT-A1C1L1U0-p2` and `WITHDRAW-HIDDEN-A0C0L0U0-mds` at `n2304-kmax4096`, within their bounds and verified; red under `R_NOTE_IN`'s bound; their contexts bind a relayer no test holds a key of, so the signing is tested on a step A bound to the test's relayer, fix re-read P-6), `own_bound_plus_one_refused_before_verification`.

- [ ] **Step 1: Write the failing tests:** `handoff_naming_another_<deposit|leaf|statement>_refused` beside the
  matching handoff; `proof_one_byte_over_max_proof_len_refused_before_verification`,
  `proof_changed_in_one_place_refused`, `same_junk_proof_handed_twice_verified_once`,
  `valid_handoff_after_altered_statement` (start with an empty cache. Change only `validUntilBlock` and
  supply the matching rebuilt statement so the proof reaches verification. Assert `ProofNotValid` and no
  signature. Restore the original statement for the same deposit and proof. Assert a second verification
  and a signature. Repeat each handoff without another verification).
  Include §20's R7-1 pin (only `[1]` counted, the request carries `[1]`, no second signing round) and
  R9-1 pin (a restored wallet reuses the handed `verdictValidUntil`, the replacement sent to B only and
  assembled with A's held part),
  `debit_renewal_needs_no_new_signature`; `step2_renewal_never_signed_by_a_relayer_key`;
  `carrier_sends_the_request_unchanged`.
- [ ] **Steps 2–4:** red; implement; G-sdk, G-bind for the changed exports.
- [ ] **Step 5: Mutants** (`POOL_TASK=24`): `handoff-proof-verified-before-the-bound`,
  `verification-outcome-not-remembered`, `cache-ignores-statement`, `uncounted-member-contribution-used`,
  `handed-valid-until-replaced` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T24: request authorization by class, the handoff (PQP-0104)`.

### Task 25: An operation on a store for carriers; the state Committed (PQP-0096's flow; OPL-0005 (b))

**Files:** Modify `P/verifier.rs`, `src/op/{state,submit}.rs`, `src/confidential/{mod,verdict}.rs`; Create
`T/pqz_pool_carrier.rs`; Modify `T/confidential_pqz.rs`.

**Interfaces:**
- Produces: the client's put (a direct-form request row; a signed-form row with `signedForm`, the envelope signed
  over the empty `accHint`); the carrier's four steps (the id recomputed; a result trusted only after its checks;
  a signed form built into a node job from named fields and posted through the ordinary job API, a `409
  DUPLICATE_DIGEST` followed by its `uid`; a direct form sent by the carrier itself). `commitment` decided in
  `prepare` from the configuration alone; an `at-request` row written at step 7 already Committed
  (`VerdictCommitted`, controller call 9), before the authenticated request leaves; every cell of Committed is
  Pending's except `drop_unsent`: `Argument`.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0096 (C-6): the carrier's job is built under the node's field names: for `mtxPoolDepositHidden` the request's `op.args.t` is the job's `args.args`. Test: `step1_request_in_json_and_abi_carried_as_the_named_job`.

- [ ] **Step 1: Write the failing tests:** `at_request_row_written_committed_before_the_request_leaves`,
  `drop_unsent_refuses_a_committed_row` (stopped after the write ahead, whether or not the request had left),
  `committed_resume_asks_the_same_request`, `signed_form_row_carries_signed_form_over_empty_acc_hint`,
  `carrier_recomputes_the_id`, `carrier_trusts_a_result_only_after_its_checks`,
  `carrier_follows_the_duplicate_digest_uid`, `at_send_row_still_pending_and_droppable` (the control).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=25`; S3's §7): `at-request-written-pending` killed by
  `drop_unsent_refuses_a_committed_row`; `carrier-takes-the-rows-id` killed by `carrier_recomputes_the_id`.
- [ ] **Step 6: Commit** `pqz-pool L4 T25: store carriers, the state Committed (PQP-0096, OPL-0005 (b))`.

## Part G — the operations

Waits for L2 Tasks 10 … 22, 24 and L3 Tasks 11 … 15, 20. Steps marked **(door)** wait for the node's round. Every
`OFFCHAIN` step of Tasks 27 … 33 and 36 waits for the verifier-service round and Part F (ruling 14); the
`PRECOMPILE` steps run first and do not wait.

### Task 26: The pool's classes in the one machine; when an operation ends (OPL-0001; PQP-0116 "When an operation ends")

Step 1 runs in Part A. Implement the reviewed rows here before Task 14.

**Files:** Create `P/ops.rs`,
`T/pqz_pool_ops.rs`; Modify `src/op/{state,follow}.rs`.

**Interfaces:**
- Produces: each transaction and each attempt (each signed build; each proved build of an unsigned entry) of a
  pool operation is one row, in a state of S3's §3 as it stands; the one to three transactions of an operation,
  and its attempts, share a group id, a public field; S3 gains that field and no state. An unsigned, lane-less
  entry is Ready once proved and written ahead; its lane, nonce, `drop_unsent` and cancel cells are "—". Every
  public call on a row is a cell of §5, with no private state beside the rows and no call that sends outside §5;
  a multi-transaction step is one operation, read over its group, that ends only on chain facts; the terminal facts read from the ordered pages the wallet already reads at a final block,
  never by a read keyed by the note: landed (the record the operation writes is there with its own values, per
  entry as PQP-0116 lists), consumed (that record written by another operation), expired (`validUntilBlock` below
  a final block's number with the record absent); no pool operation has a cancel: an unsigned entry handed to a
  relayer is shown live until it lands, is consumed or expires; step 1 keeps CLI-SDK-0018's facts.

**Restated from the spec (round 2):** PQP-0116 "When an operation ends" (round-2 review P-7, P-8): a withdraw's record `w` is read as the record holds it (the attempt's `w` for a public payout, 0 for a hidden one, step A included, PQP-0009), the record's `salt` equal to one of the operation's own attempts; an ASP root lands when `aspUA`'s UA nonce is used and its root sits in `poolAspRoots()` at a ring sequence above the `aspSeq` read when the post was built, else it ends consumed ("not in the current window", or "root in the window by an earlier post"), never landed. Pins: two attempts on one note, one hidden payout and one public, each landing in turn: the hidden one landed against a record `w` of 0, the public one against its own `w`, the other consumed; an ASP root posted again while the same root is in the ring, its nonce then used by another `aspUA` operation: consumed, "root in the window by an earlier post", never landed; the root posted at a new sequence: landed (the control).

- [ ] **Step 2: Write the failing tests:** exercise the machine with fixture rows and canonical pages before
  the public prepares exist. Use `pool_cell_<call>_<state>` per cell Step 1 wrote,
  `landed_only_with_the_records_own_values` per entry (a withdraw: its nullifier with event 1 and the change leaf
  it proved; step B and the link: events 5 and 4; step 2: the completion entry and its leaf; a ragequit: event 2);
  `creator_withdraw_consumed_by_the_depositors_ragequit_shown_revoked_never_landed`;
  `withdraw_past_its_block_bound_shown_expired_never_cancelled`; `terminal_fact_not_from_a_gateway_status`;
  `terminal_read_is_a_page_read`; `multi_transaction_step_is_one_operation`;
  `transactions_and_attempts_are_rows_of_one_group` (a two-step withdraw: one row per transaction, one group id;
  an unrelated operation in another group; the id holding nothing of the note);
  `unsigned_entry_is_ready_once_proved_and_written`; `drop_unsent_and_cancel_on_a_pool_row_answer_argument`;
  `restart_between_two_transactions_resumes_both_rows`.
- [ ] **Steps 3–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=26`): `landed-on-gateway-status`, `landed-on-nullifier-alone` (the change
  leaf not compared), `expired-shown-cancelled`, `terminal-read-by-nullifier-view`, `second-transaction-overwrites-the-row`,
  `continuation-in-another-group`, `drop-unsent-accepts-a-pool-row` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T26: pool operation classes and terminal facts (OPL-0001, PQP-0116)`.

### Task 27: The hidden deposit as one operation (PQP-0091; §10's Q7 rule; `pqz_anon_deposit_hidden`)

Changed by Task 7 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/deposit.rs`, `T/pqz_pool_deposit.rs`.

**Interfaces:**
- Price step 2 first (Tasks 19, 20) and show availability before funding. Require a step-2 path before step 1.
  A gateway qualifies only if `GET /v1/gateway` lists step 2 for this token. A job-API submitter qualifies.
  A native payer qualifies only if its CLI-SDK-0009 quote for the budgeted step 2 passes
  both caps, the regular figure without a margin (PQP-0091 as changed; Task 36a).
  With no path, refuse `SubmitPathNone` with zero sends. Check the payee's request
  (`AnonRequestForeign`, `KemHashMismatch`) or read it by UA (Task 14). Send step 1 and await its receipt. Take `depositNo`
  from the `poolDepositAt(ua, i)` whose record's commitment and salt equal the ones built. Prove step 2, record
  its `proofHash` with the statement and send it on the chosen path. Every admitted deposit for another owner
  carries its delivery, creator memo included, at step 1. For another owner set `β = 1` under `CREATOR`
  and show the warning before depositing under `NAMED_ASP` with `LINEAGE`.
- For each delivery the payer sends, persist `keccak256(kemCt ‖ sealedNote)` of the facade's output with the
  operation before sending. After landing compare the hash of the record's bytes with that retained hash,
  including after restart. The facade already checked the opening and erased the encapsulation secret.
  Show a recipient's report of an unopenable record (PQP-0092). Apply the same check to Tasks 29 and 30.

- [ ] **Step 1: Write the failing tests:** `step2_priced_before_step1_is_sent` (the request order);
  `no_step2_path_zero_step1_sends` beside `one_path_configured_sends`; `gateway_not_listing_step2_does_not_count`;
  `deposit_no_matched_by_commitment_and_salt_two_wallets_one_block`; `delivery_with_creator_memo_at_step1_never_after`;
  `delivery_hash_saved_before_send`, `landed_delivery_checked_after_restart` (restart between seal and
  landing, exact bytes match, then change one byte of each field separately and assert a mismatch, no reopen),
  `only_payer_over_cap_refuses_before_funding` (Task 36's fixture and a separate case exceeding only the
  total cap, then a fitting payer and a listed gateway separately as controls),
  `proof_hash_recorded_before_step2_is_sent`, `creator_deposit_for_another_owner_sets_beta_1`,
  `lineage_named_asp_deposit_warns_first`; `self_deposit_and_deposit_to_another_owner_land` (the controls);
  `request_for_another_token_or_chain_refused`. Run Task 14's pay-by-UA cases including no request,
  the older genuine request and the A/B key matrix. With node A alone pay the single-signature payee's
  signed address. With A, B and C require `AnonRequestNone`. Assert zero gateway posts and RPC writes
  on every refusal and payment to the signed address on success. **(door)** `step2_through_the_gateways_door_lands`.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=27`): `step1-before-the-step2-price`, `path-check-after-step1`,
  `deposit-no-taken-as-the-last-index`, `delivery-deferred-to-step2`, `skip-delivery-check-on-restart`,
  `count-payer-without-margin`, `payer-ignores-total-cap` and `skip-published-hash` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T27: hidden deposit as one operation (PQP-0091)`.

### Task 28: Step 2 alone: retries, both renewal paths, recovery from the seed (`pqz_anon_deposit_complete`; PQP-0091 with its Change of 2026-12-08)

**Files:** Modify `P/deposit.rs`; Create `T/pqz_pool_step2.rs`.

**Interfaces:**
- Produces: a failed step 2 retried with no deadline at the app's calls (controller call 3), never refused: the
  call waits; on `OFFCHAIN` a quorum raised over the cap waited out without broadcasts; an expired verdict renewed
  over the same proof, re-proved only when the step-2 struct expired or a proof-bound input changed. **Renewal at
  a job-API submitter:** the wallet takes the retained request inputs from the job's submitter, checks them (Task
  24), signs a fresh request over the same proof and returns it to that submitter. **Renewal at a gateway's door**
  (the Change): when the job's status shows `POOL_REQUEST_AUTH`, the wallet signs a fresh request over the same
  proof, obtains the verdict itself (Tasks 22, 23) and posts the same entry again with that verdict. **Recovery
  from the seed and state alone:** for each own deposit still `status = 1`, by Task 7's reads only, `poolRecover`
  (re-derive, recover the digits, re-encrypt and compare byte for byte, the commitment check), then step 2; a
  fresh install without a submitter holding the job proves step 2 afresh.

**Restated from the spec (round 2):** PQP-0091 (round-2 review P-2): on an `msig` a fresh install recovers the credit from the seed and state with the vault entry `(ua, keyVersion, pqzKeyHash)` of the key version it uses, not from the mnemonic alone (CLI-SGN-0049). PQP-0091's self-relay figure for step 2 is the computed one (round-2 review P-16: at `n2304-kmax4096` 206,248 B of proof, 13,199,872 gas at 64 a byte, 19,799,808 with the half margin, over 2^24: `GasAboveTxCap`).

- [ ] **Step 1: Write the failing tests:** `stopped_between_the_steps_completed_from_a_fresh_install` for a
  self-deposit and for a deposit to another owner. In `lying_node_cannot_feed_another_credit` first recover
  the genuine credit and observe step 2. Repeat from the same initial state with one byte of stored `u`
  changed as in L3 Task 17's `recover_rejects_altered_step1_credit`. Assert that `poolRecover` rejects the credit.
  At the SDK boundary count zero attempts to prepare step 2 for that credit and zero sends.
  Also test `expired_verdict_renewed_over_the_same_proof_no_reprove`, `expired_struct_reproves`;
  `raised_quorum_waited_out_zero_broadcasts`; `submitter_renewal_returns_the_fresh_request`;
  `door_renewal_obtains_the_verdict_and_posts_the_same_entry` with `door_job_in_another_state_posts_nothing` as its
  control; `the_reposted_entry_differs_only_in_its_verdict`; `step2_alone_never_refuses`. **(door)** the door
  renewal against the node (PQP-0130's pin: `200`, leased and sent).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=28`): `recover-continues-after-facade-refusal` (the SDK tries to
  prepare step 2 after `poolRecover` refuses) killed by the zero-attempt assertion in
  `lying_node_cannot_feed_another_credit`; `renewal-reproves-always`,
  `door-renewal-posts-a-request-not-a-verdict`, `door-renewal-on-any-reason` each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T28: step 2 alone, renewal at a submitter and at a door, recovery (PQP-0091)`.

### Task 29: The public deposit; the issuer's and the ASP's calls (`pqz_anon_deposit_public`, `admin::pqz_anon_exclude`, `admin::pqz_anon_post_asp_root`)

**Files:** Modify `P/deposit.rs`, `src/admin.rs`, `src/admin_tests.rs`, `src/surface.rs`; Create
`T/pqz_pool_public.rs`.

**Interfaces:**
- Produces: the public deposit for a request, a payee UA alone or self, with the same request refusals as the
  hidden deposit and none of its pricing; the exclusion direct or by the router's `mtxPqzPoolExclude` (the
  `PLANNED` rows L2's Part S left in `tests/completeness.rs` become entry points). The ASP call takes token
  and root. Use that token in PQP-0114's confirmation, the record signed by `aspUA` and the post.
  Repeat Task 27's delivery hash tests for a public deposit to another owner.
  The public deposit and ASP root use Task 26's terminal facts. The exclusion follows PQP-0116's native send
  or router operation, according to the path taken. Preserve the issuer's `ref` when deriving the path
  under [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md). Apply PQP-0090's member check to `msig`.
  For group keys show PQP-0114's custody terms before any participant signs.

**Restated from the spec (round 2):** PQP-0116 "The paths of the signed direct entries" (PQP-0124, PQP-0169): a public deposit, a ragequit and an ASP root go by self-relay from a native payer, through a job-API submitter, or at a gateway whose announce lists the entry in `fee0_entries`; with none of them `SubmitPathNone`, zero sends; a gateway that does not list it is no path for it. Test: with no listing gateway, no submitter and no native payer, `SubmitPathNone` with zero sends; a listing gateway taking it as control.

- [ ] **Step 1: Write the failing tests:** `public_deposit_lands_with_its_leaf_index`,
  `public_deposit_<AnonRequestForeign|KemHashMismatch|AnonRequestNone|AnonRequestUnverified>` each beside its
  control, `exclusion_direct_and_through_the_router`, `asp_root_posted`, `completeness_holds_the_router_pairs`.
  In `asp_root_posted` vary only the token on one chain with the same ASP and root from the same
  starting state. Check the displayed token, distinct signed digests and each `mtxPoolPostAspRoot`
  target. Only that token's ring advances. Check the displayed next sequence and the signed `batch`
  and `nonce` (PQP-0038). Repeat Task 27's pay-by-UA cases through public deposit. With A alone pay the
  signed address. With A, B and C require `AnonRequestNone`, zero gateway posts and zero RPC writes. Check FROST
  custody display before the first share without a member attestation. For fee mode `NONE` the router digest with nonzero unbound
  `relayer` and `feeRecipient` must equal the zeroed vector. Changing `ref` alone changes the digest.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=29`): `public-deposit-skips-the-request-check` killed by its negatives;
  `exclusion-router-pair-left-planned` killed by `completeness_holds_the_router_pairs`. Kill replacing
  `ref`, signing before custody display and skipping the published hash with the corresponding tests.
  The two-token test kills reuse of the first token for the second ASP confirmation or post, separately.
- [ ] **Step 6: Commit** `pqz-pool L4 T29: public deposit, exclusion, ASP root (PQP-0116)`.

### Task 30: The withdraw: forms, change, bundles, obligations (`pqz_anon_withdraw`; PQP-0092 "A destination", "A stale bundle")

Changed by Task 7 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/withdraw.rs`, `T/pqz_pool_withdraw.rs`.

**Interfaces:**
- Produces: one operation over its one to three transactions, the form from `poolWithdrawForm()` and the link;
  every mandatory continuation priced before the first spend (`AnonContinuationUnfit`, zero sends); the newest
  root and one fee schedule; a hidden payout only with the recipient's payout-key bundle (`PayoutBundleRequired`
  for a note-only request), the bundle checked by L3 and against a key already held from the pages
  (`PayoutBundleMismatch`); `change` kept, or under `CREATOR` passed with the payee's request (its
  `AnonRequestForeign`, `KemHashMismatch`); on an `OFFCHAIN` token a relayer bound in every withdraw; a step A
  whose step B has not landed and a withdraw or step A whose link has not landed kept as obligations and re-proved
  and re-sent by the spending wallet only, until they land; a stale bundle on the two-step form leaving a
  recoverable pending payout, step B re-proved at the recipient's current version from Task 9's reads.
  Repeat Task 27's delivery hash tests for a passed change using the hash of the attempt that landed.
  Apply Task 31's release margin to the first build as well as later attempts.

**Withdrawn (controller call 308, replacing call 307).** Call 307's refusal of a merged hidden withdraw from a
superseded bundle is not built: PQP-0092 "A stale bundle" reads as before it (the node's simulation refuses such a
withdraw; nothing is spent), and `PayoutBundleNotCurrent` stays the issuing call's refusal only (Task 13). Its test
`merged_withdraw_from_a_superseded_bundle_refused_before_any_proof` and its mutant
`superseded-bundle-proved-on-the-merged-form` go with it.

**Added (fix re-read 4 of 2026-12-14, P-R26).** The merged form has no association root (PQP-0003, PQP-0027), so
its build reads none: the merged hidden landing test below also asserts zero reads of an association window or
path (`poolAssocRoots()`, `poolAspRoots()`), with the two-step form on an association token as the control. Mutant
`merged-form-reads-an-association-path`, killed by it.

**Added (re-review 4, P4-24; PQP-0093's chosen change, QR §3 "Requested output").** A passed change under
`CREATOR` takes the optional chosen change `q`, kept with the operation apart from the request and the payout,
and handed to L3's proving call as the change value on every build (Task 31 for the retries). Test
`chosen_change_refused_when_a_deferred_fee_changes_it`: a linked two-step step A from a note of 100 with
`fee = 2`, `feeB = 1`, `feeL = 3`, `w = 87` and `q = 7` proves and is sent (the control). In separate runs raise
`feeB` alone, then `feeL` alone, by 1 before the first spend: `Argument`, zero proofs, zero sends, and L3 never
receives 6. Explicitly choosing `q = 6`, or revising `w` to 86 with `q = 7`, each quoted and confirmed again
showing both outputs and every fee, proves with the confirmed `q`; declining sends nothing. Mutant
`expected-change-recomputed-from-fees` (the residual handed in place of `q`), killed by it.

- [ ] **Step 1: Write the failing tests:** one landing test per form (public, merged hidden, two-step, each with
  and without the link); `unfit_step_b_refused_before_step_a_zero_sends`; `note_only_request_for_a_hidden_payout_refused`;
  `bundle_differs_from_a_held_key_refused`; `passed_change_under_creator_with_the_payees_request`;
  `offchain_withdraw_binds_a_relayer`; `pending_step_b_reproved_after_a_restore`; `pending_link_reproved`;
  `rotation_after_step_a_reproves_step_b_at_the_current_version`; `view_key_shows_but_never_reproves`;
  `no_read_keyed_by_the_destination_before_submission`.
  In `withdraw_uses_the_head_only_list`, repeat Task 10's 30-post scan under `NAMED_ASP` and call
  `pqz_anon_withdraw` with no list input. Assert that the proof uses the newest head root whose retained
  list includes the label, the withdrawal is admitted and the displayed state stays the final scan's.
  Repeat with Task 10's last-position list and check L3's sparse membership path within the same memory bound.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=30`): `first-spend-before-the-continuation-price`,
  `bundle-not-compared-with-held-key`, `obligation-dropped-at-zero-change`, `step-b-reproved-at-the-old-version`
  each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T30: withdraw forms and obligations (PQP-0116, PQP-0092)`.

### Task 31: Relayers (PQP-0093: the default, a self-relay, another relayer, a committed fee below every quote)

Changed by Task 7 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/relay.rs`, `T/pqz_pool_relay.rs`; Modify `R/node.rs`.

**Interfaces:**
- Produces: the relayer and the fee of a withdraw (ruling 15; PQP-0116's Change of 2026-12-09): the quote reads
  PQP-0128's announce of each gateway of the SDK's list (`relayers`, `fee_min`, the chain's `fee_recipient`,
  `release_margin_blocks`), shows them, and the caller confirms them or overrides them with its own inputs; an
  announce that lacks the pool token offers no relayer from that gateway; the read is a public read made before
  the facade is called. A withdraw sent through a relayer by default; a self-relay (a withdraw, a merged hidden withdraw, a
  step A, the generic `resend` included) only on the user's explicit choice after the display names what it
  links, its `relayer` the user's own address, fee 0; a relayer-bound entry sent to its relayer only, never the
  same bytes to another gateway; on a refusal or a timeout a new build for the next relayer of the list (a first
  spend: a fresh salt; a step B or a link: its record's salt, PQP-0064; `ctx` bound to it, a new proof), each new fee shown and confirmed again unless the first confirmation
  covered the whole list at one fee, each attempt a row of its own in the operation's group (Task 26) until one
  lands or each expires, the earlier shown still live; the state "committed fee below every quote" shown by name with the exits PQP-0093
  lists (`relayer = 0` and a send from the recipient's own account or an account the user names, after the
  display; on `OFFCHAIN` only the exits that state names), never sent unasked; a job's waiting reason shown from
  the gateway's status as a hint, never as an end.
- At Task 30's first build and on every relayer change, use the selected relayer's announce to require
  `child.validUntilBlock ≥ parent.validUntilBlock + release_margin_blocks` for each dependent link and step B
  before proving (PQP-0116, NODE-JOB-0032). Never build a pair with equal bounds. Recompute from the new
  parent's bound and the new margin.

**Restated from the spec (round 2):** PQP-0093 (round-2 reread P2-2): on an `OFFCHAIN` token an attempt waiting for its association root holds its nullifier's claim at its relayer until its bound (PQP-0170), so the next attempt is built for another relayer, or not built when there is none (nothing proved ahead and held; fix re-read 3, P-R21; nothing built because a job read `dead`, controller call 308, fix re-read 4, P-R27). Test `job_held_by_the_only_relayer_proves_nothing`: one relayer holding such a job: zero proofs and zero posts while it lives, with and without a restart and a `resume` between two polls, and none once it reads `dead` (`dead_job_builds_nothing` below); two relayers, one free: built for the free one and sent, the control. Mutant `reprove-while-a-relayer-holds-the-job`, killed by the proof count while the job lives.

**Restated from the spec (fix re-read of 2026-12-14; the Zether row Z-1, checked here):** PQP-0093: a build for the next relayer and a rebuild on a stale root hand the proving call the payee terms and the request the user confirmed, kept with the operation, never ones taken again from the caller; a request the caller replaces between two attempts is not read, and one that reaches the proving call other than the confirmed terms is `Argument` at PQP-0114's comparison, no proof, zero sends. Tests (re-read 3, P-9: two cases, each a `CREATOR` pass, with `kemPk` and its matching `kemPkHash` replaced, then `k` alone, after a relayer's refusal and after a stale root): `second_build_keeps_the_confirmed_request_when_the_callers_copy_changes` (the second build made from the kept request and sent), `second_build_refused_on_a_request_other_than_the_confirmed_terms` (the request replaced at the proving call's input, the confirmed terms unchanged: `Argument`, no proof, zero sends), `second_build_with_the_confirmed_request_sent` (the control); mutant `rebuild-takes-the-request-again`, killed by the first.

**Added (re-review 4, P4-24; PQP-0093's chosen change).** Test
`chosen_change_kept_when_the_next_relayers_fee_changes_it`: a `CREATOR` pass from a note of 100 with `w = 91`,
`fee = 2`, no deferred fee and `q = 7`; the first relayer refuses and the next quotes fee 5: `Argument`, no proof,
zero sends, and L3 never receives 4. As two separate cases the payer explicitly chooses `q = 4`, or revises `w`
to 88 and keeps `q = 7`: each is quoted and confirmed again showing both outputs and the fee, then built with the
confirmed `q` and sent; declining sends nothing. After each decline, a restart (a fresh `Sdk` over the same
store, then `resume`): the kept choice is still `w = 91`, `q = 7`; the next relayer at fee 5 gives `Argument` with
zero proofs and sends, and at fee 2 builds with 91 and 7 and sends, the control (re-review 7, the twin of Codex Z4-39). Mutant
`revision-kept-before-confirmation` (the declined `q = 4` or `w = 88` written to the operation before the
confirmation), killed by it. Control of the first case: the next relayer at fee 2 builds with 7 and sends.
Mutant `retry-hands-the-residual-for-a-chosen-change`, killed by the first (fee-5) case (re-review 8, Opus P4-35).
**Added (re-review 5, P4-27, Opus P4-27, Opus P4-28; the twins of Z-19, Z4-33 and Z-18 in the Zether plan's
Task 28).** In `chosen_change_kept_when_the_next_relayers_fee_changes_it`, restart between the refused attempt and
the next relayer (a fresh `Sdk` over the same store, then `resume`): the same `Argument`, zero proofs and zero sends.
Mutant `chosen-change-not-persisted` (`q` held in memory only), killed by it (Opus P4-27).
`chosen_change_kept_on_a_stale_root_rebuild` (P4-27; re-review 6, P4-30 and Opus P4-31): the fee-2 attempt's
admitted job held at its relayer on a stale root, a free next relayer quoting fee 5: the stale-root rebuild for it is
`Argument`, zero new proofs and zero sends, the earlier attempt still shown live; the free next relayer at fee 2
rebuilds with 7 and sends, the control. Mutants `stale-root-rebuild-drops-the-chosen-change` (`q` kept on ordinary
failover, dropped on the stale-root rebuild alone) and `stale-root-rebuild-hands-the-residual` (`q` kept in the
store, the residual handed to the proving call on the stale-root rebuild alone), each killed by it. Restored beside it
(re-review 7, Codex P4-27, reopened): after the fee-2 stale-root rebuild has built with 7 and been sent, that attempt
times out too and the next relayer quotes fee 5: `Argument`, zero new proofs and sends, and L3 never receives 4; the
next relayer at fee 2 builds with 7 and sends, the control. Mutant `stale-root-rebuild-clears-the-chosen-change`
(`q` dropped from the operation once the stale-root rebuild has been sent), killed by it.
`chosen_change_revised_after_a_timeout` (Opus P4-28): the first relayer times out, its attempt live, and the next
quotes fee 5: `Argument`. As two separate cases the payer revises to `q = 4`, or to `w = 88` keeping `q = 7`,
through the kept operation's re-confirmation, never a new withdraw call: one operation group holding both attempts,
the earlier shown live beside the revised one. Then, each in its own run, land the fee-2 attempt: the result reports
`w = 91`, fee 2, change 7; or land the revised attempt: `w = 91`, fee 5, change 4, or `w = 88`, fee 5, change 7.
Mutants `revision-starts-a-new-operation` (killed by the group count) and `landed-report-uses-the-latest-choice`
(killed by the `q = 4` case whose fee-2 attempt lands).
`chosen_change_kept_after_a_revision` (re-review 6, Z-21, the PQZ twin): after the revision to `q = 4` is confirmed
at fee 5 with `w = 91`, that attempt times out too, then a restart (a fresh `Sdk` over the same store, then `resume`);
a third relayer quoting fee 6: `Argument`, zero new proofs and zero sends; in a separate run a third relayer at fee 5 builds with 4 and sends,
the control. Mutant `revision-clears-the-chosen-change` (the revised `q` handed to its own build, then dropped from
the operation), killed by it. The same with the payout revised (re-review 7, Codex P4-33): after the revision to
`w = 88` with `q = 7` is confirmed at fee 5, that attempt times out, then a restart and `resume`; a third relayer at
fee 5 builds with 88 and 7 and sends; in a separate run a third relayer at fee 2 gives `Argument`, zero new proofs
and sends. Mutant `revision-restores-the-original-payout` (91 read back after the restart), killed by it.
`revision_after_a_dead_job_is_a_new_withdraw` (re-review 6, Opus P4-30): from the same pass, a job of the operation
reads `dead`; the kept operation builds nothing (zero proofs and zero sends); the caller's new withdraw call with
`w = 88` and `q = 7` at fee 5 is a new operation, quoted, confirmed, built with 7 and sent, the earlier attempt
still shown live; the two operations carry distinct group ids (re-review 7, Opus P4-30). Mutant
`new-withdraw-joins-the-dead-operation` (the new call's attempt given the earlier group id), killed by the group ids.
Mutant `new-withdraw-refused-after-a-dead-job` (a new withdraw call refused while the note's
earlier operation carries `q`), killed by it.
`chosen_change_sealed_not_in_state` (re-review 7, Codex P4-32 = Opus P4-32, the twin of the Zether plan's Task 28):
a `CREATOR` pass whose `v`, `w` and `q` are distinctive (each a random 8-byte pattern in the pool's amount range,
`v = w + fee + feeB + feeL + q`), after the first submission and after a revision of `q`, then of `w` on a hidden
payout. The decoded public operation rows of `sdk.state` hold only their allowed public fields, and no field holds
`q` or the hidden `w`. A byte search finds neither value in its binary or its decimal-text encoding, with Task 6's
clear-store positive control on the same values. After a restart both are read back from the sealed store. Mutants
`chosen-change-in-public-row` (`q` copied into the operation's public row) and `hidden-payout-in-public-row` (the
hidden `w` copied there), each killed by it in its own run.

**Added (re-review 7, Codex L6-15 = Opus L6-17; the twin of the Zether plan's Task 28).** The revision is the shared public call
`Op::revise` on `Op`, one call for both pools, built once by whichever pool's round comes first (the
other adds its own cases). It is recorded in the coverage inventories (Coverage until L6) and in OPL §5's row.
Required properties: it takes the operation id and the caller's revised `change`, revised `payout` or both. It
acts only on a pool withdraw operation that carries a chosen change, none of whose jobs has read `dead` (PQP-0092)
and none of whose attempts has landed. There it returns the next attempt with the revised values as an operation
object: quoted, its review showing both outputs, every fee (`fee`, `feeB`, `feeL`) and every live earlier attempt with its outputs and fees, and confirmed
and submitted as CLI-SDK-0009's re-confirmation of a new fee. Only that submit replaces the kept `q` or `w`
(sealed, as the chosen change is kept) and adds the attempt to the same operation group. Declined, nothing is kept
or sent. Anywhere else (a job read `dead`, a landed or ended operation, another class, a revision whose
`v − w − fee − feeB − feeL` at the quoted fee differs from the revised `q`) it is `Argument` with zero proofs and sends. It
never calls the withdraw. Red first: the binding check and `one_command_per_sdk_call_both_ways` fail by name until
the shared exception is recorded. The revisions of `chosen_change_revised_after_a_timeout` and
`chosen_change_kept_after_a_revision` go through this call. Test `revise_refused_outside_a_live_withdraw`
(`Argument`, zero proofs and sends, on an operation with a job read `dead`, on a landed one and on a deposit), beside the live
revision as the control. Mutant `revise-builds-after-dead`, killed by it.

**Added (re-review 8; Codex Z-25, Z-27, P4-34, P4-35, P4-36, P4-37, Opus P4-34).** Further properties of
`Op::revise` (OPL §5's row). With every relayer of the list holding a live job of the operation it answers
`NoFreeRelayer`, zero proofs and posts, the kept choice unchanged.
`NoFreeRelayer` is a new `SdkError` variant; its stable `code()` and its appended row in the SDK's error table
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) come with `Op::revise`, in whichever pool's round builds it
first (re-review 9, RR9-6).
Its `submit` checks eligibility again (the
Zether plan's `revise_submit_after_dead_adds_nothing`, built with the call). On an Imported row before
`follow_imported` it is `Argument` with zero reads, proofs and sends, and after it without the sealed chosen change
`Argument` too. Its quote is fetched before the arithmetic check, its request trace is equal for a success and each
refusal, and if it proves before the confirmation it is a preview under BCF-0006, on wasm32 paused until `submit` or
`Op::end_preview`. The sealed choice and the attempt's public row commit together: a crash between their writes
recovers one consistent pair. Tests, each beside its control:
`revise_with_every_relayer_busy_builds_nothing` (Z-25): one relayer holding the live job, then two each holding one:
`NoFreeRelayer`, zero proofs and posts; a free next relayer the control; mutant `revise-builds-for-a-busy-relayer`.
`revise_refused_on_an_imported_withdraw` (P4-34): before `follow_imported`, `Argument` with zero reads, proofs and
sends; after it with the sealed record absent, `Argument`; the followed row with its record the control; mutant
`revise-reads-before-follow`. `revise_crash_between_writes_recovers_a_pair` (P4-35): a failure injected after the
sealed choice's write and, in its own run, after the row's write; the restart recovers the old or the new pair
whole and sends no orphan attempt; an uninterrupted submit the control; mutant `revise-writes-choice-and-row-apart`.
`landed_attempt_matched_beyond_its_fee` (P4-36): attempts `(w, fee, q)` = `(91, 2, 7)`, `(91, 5, 4)` and `(94, 2, 4)`
in one operation, also on a hidden payout; land the first, then the third, each in its own run: each reports its
own amounts, matched by its record `salt` and change leaf; mutant `landed-amount-by-fee-alone`, killed by the third
run. `revise_combined_fields` (P4-37): `v = 100`, fee 5, `w = 90` and `q = 5` revised together, quoted, confirmed and
sent; then only `q` changed to 6: `Argument`, zero proofs and sends, the original choice kept; a live withdraw
without a chosen change: `Argument`; mutants `revise-drops-one-field` and `revise-accepted-without-chosen-change`.
In Task 34 `Op::revise` on each withdraw form is a class row (Opus P4-34): its requests equal for a success and each
refusal, at prepare and at the quote; mutant `revise-requotes-on-success-only`, killed by it.

**Added (spec fix of 2026-12-14; controller call 308, replacing call 307, call 306's dispatch and the twin of the
Zether design's B-23 rule; fix re-reads P-R8, P-R13, P-R14, P-R18, P-R19, P-R22, P-R23 to P-R27).** PQP-0092 "A job
read `dead` ends the SDK's work on that attempt", the rule stated there once, for the job of an unsigned pool entry
(step 1 keeps CLI-SDK-0018's rules). Whatever the job's error and whether or not a waiting reason was read before:
nothing is proved or posted because of it, no cause is read from it, no relayer or submitter is taken as free by
it, and no further attempt of that operation's first spend is built by the SDK. The status ends no row (a row ends
by PQP-0116's facts), no operation and no obligation; the result carries the operation's state and the job's
status and error. An obligation in contract state (an unconsumed credit, a pending step B, a pending link) is never
ended by an attempt and never driven by a `dead` reading: it proceeds by its own rule (Task 28's step 2; Task 30's
step B and link), from the pending record read in state. A new first spend starts only with the caller's new
withdraw call: a new operation and a first submission from state read then. The SDK passes on the node's answer to a post,
which is the node's rule alone (PQP-0129, PQP-0130; controller call 309). A re-proved step B or link is no
first spend: on its relayer's refusal or timeout it goes to the next relayer of the list (PQP-0093, PQP-0101),
whether or not a job of the obligation read `dead` (fix re-read 5, P-R30); PQP-0093's exits for a committed fee
below every quote still hold, after a `dead` job too: a step B or a link sent with `relayer = 0` on the user's
choice is bound to no relayer (fix re-read 6, P-R36).
Test `dead_job_builds_nothing`: the job of a first spend (a public withdraw, a merged hidden withdraw, a step A)
read `dead`: zero proofs and zero posts, the counts unchanged after the same terminal job is polled again,
after a restart and a `resume`, and after another job of the operation then answers a stale root or times out with a
third relayer free (fix re-read 5, P-R32); parametrized over the error (`POOL_REPROVE`, "expired before submit"), over the job
read `queued` before or never, and over the list (one relayer; a second one free; a second one holding a live
job); a group whose step B's job reads `dead` while its step A is still queued, and one whose step A's job reads
`dead` while its step B is `broadcast` (NODE-JOB-0032's pin): the same, nothing posted to the relayer that holds
the other job; the result names the operation's state and the job's error; with no first spend of the
operation in state, the dead attempt's row live until its bound and expired after it, then the caller's second
call: a first submission, proved and sent, the control; with one in state (the group whose step B is `broadcast`:
a compatible step A landed through another sender), the row landed or consumed by PQP-0116's facts, the caller's
second call refused for the spent note with zero proofs, and the journaled step B settled (fix re-read 5, P-R31).
Test `pending_obligation_proceeds_by_its_own_rule_after_a_dead_job`: a pending step 2 (the credit unconsumed), a
pending step B and a pending link, a job of each read `dead`: still pending and shown so, then completed by its own
rule: a step 2 whose job ended by the job's time bound, its struct live and its proof-bound inputs unchanged: zero
new proofs, the kept proof posted again and landed (PQP-0091; fix re-read 4, P-R24); its struct expired: one new
proof (beside Task 28's `expired_struct_reproves`), the control; a step B after a final rotation of the recipient's
key: two step-B proofs at the current version, one bound to each relayer (the first refused or timed out, the
second landed), both with the salt step A fixed (PQP-0064: no fresh salt, unlike a first spend's next build), the
stale-version proof sent to no relayer, zero first-spend proofs (P-R30; fix re-read 6, P-R39); the link the same,
its relayer refusing or timing out and the next one landing it; a step B whose job read `dead` and whose `feeB` is
below every quote: the state shown by name with PQP-0093's exits, `relayer = 0` among them, nothing sent unasked
(P-R36).
Mutants: `build-after-dead`, killed by the first test's zero counts; `dead-ends-the-obligation`, killed by each of
the second test's three obligations; `reprove-while-a-relayer-holds-the-job` (the round-2 paragraph above).
Removed with call 307's build after `dead` (call 308): the test `after_dead_the_next_build_is_a_first_build` and
the mutants `dead-expired-attempt-ends-the-obligation` and `dead-read-by-its-error`.
Removed earlier, with the dispatch (call 307): the tests `dead_reprove_seen_first_reproves`, `dead_reprove_past_the_bound_expires`,
`dead_reprove_with_the_note_spent_proves_nothing`,
`dead_reprove_after_a_final_recipient_rotation_reproves_step_b`, `dead_reprove_of_an_expired_step2_proves_again`,
`dead_reprove_of_a_merged_withdraw_rebuilds_the_note_path_alone` and
`dead_reprove_of_a_rotated_merged_withdraw_ends_the_attempt` (the merged form's note-only path is Task 30's
landing test and its assertion of fix re-read 4, P-R26) and the mutants `reprove-only-after-queued-stale`,
`dead-reprove-reads-roots-alone`, `dead-expired-step2-ends` and `dead-rotated-merged-withdraw-to-step-b`.

**Added (spec fix of 2026-12-14, controller calls 302, 304, the second replacing 303).** The announce's `fee_min` is read by entry (`fee`,
`feeHidden`, `feeA`, `feeB`, `feeL`; PQP-0128); test: `fee_minimum_selected_by_entry`; mutant:
`fee-min-fee-for-every-entry`. The SDK's two standalone registry writes (`setPaymentKemKey`, `setPaymentRequest`; Task 14) take no gateway route: a native payer self-relays them to `holderOf(ua)` (NODE-GW-0003
"A registered UA's standalone write"); test: `standalone_registry_write_has_no_gateway_route` (no native payer beside a
gateway announcing every route: `SubmitPathNone`, zero sends, zero posts; with a payer, self-relayed, the control).
Mutant: `standalone-write-posted-to-ua-register`, killed by it.

- [ ] **Step 1: Write the failing tests:** `withdraw_goes_through_a_relayer_by_default`;
  `self_relay_without_the_named_confirmation_zero_sends` beside `…_with_it_sent`. Repeat on eligible
  generic `resend` rows, including imports after `follow_imported` with OPL-0002's separate contract
  confirmation. Keep PQP-0093's sender and fee requirements. A retry cannot change the proof's bound
  relayer. Check `through_a_gateway_no_such_row`,
  `child_bound_includes_release_margin` (test the link and step B with a margin of several blocks.
  Never build or send a pair with equal bounds or a gap one block short. Build at the exact minimum). In
  `first_relayer_refuses_second_build_bound_to_the_second_both_live`, increase the second relayer's margin
  and assert the new minimum against that attempt's parent. Keep `relayer_bound_bytes_never_sent_to_another_gateway`;
  `new_fee_confirmed_again_unless_the_list_was_confirmed`; `every_quote_above_feeb_names_the_state_and_offers_the_exits`;
  `recipients_own_send_of_step_b_never_unasked`; `offchain_payout_to_another_ua_offers_only_those_exits`;
  `waiting_reason_shown_never_terminal`. In `asp_reposts_root_and_original_attempt_lands` (PQP-0092),
  a `NAMED_ASP` withdraw's association root leaves the window, the note root stays valid and no verified list
  at the head includes the label. Even with another relayer free, assert zero new proofs and posts and a live
  attempt across restart and `resume`. The ASP posts the root again before expiry and the original attempt
  lands by PQP-0116's final record. Against the fake gateway: `relayer_and_fee_come_from_the_announce`,
  `announced_terms_shown_before_the_confirmation`, `caller_override_replaces_the_announced_terms` (the proof binds
  the caller's), `gateway_without_the_pool_token_offers_no_relayer`, `announce_read_before_the_facade_call` (the
  trace). **(door)** the same read and `POOL_FEE_BELOW_QUOTE` against the node.
- [ ] **Steps 2–4:** red; implement; G-sdk, G-rpc.
- [ ] **Step 5: Mutants** (`POOL_TASK=31`): `self-relay-without-confirmation`, `same-bytes-to-the-next-gateway`,
  `earlier-attempt-shown-dead`, `committed-fee-exit-sent-unasked`, `announced-fee-not-shown`,
  `override-ignored`, `announce-read-after-the-proof`, `equal-child-bound`, `reuse-first-margin` each killed by its test.
  `missing-witness-ends-attempt` is killed by `asp_reposts_root_and_original_attempt_lands`.
- [ ] **Step 6: Commit** `pqz-pool L4 T31: relayers (PQP-0093)`.

### Task 32: The ragequit and the cooperative exit (`pqz_anon_ragequit`, `…_prove`, `…_sign`)

Changed by Task 7 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `P/ragequit.rs`, `T/pqz_pool_ragequit.rs`. In the `PRECOMPILE` phase append
`HandoffMismatch` to `src/error.rs` or reuse the existing code if Zether L4 Task 1 already added it.

**Interfaces:**
- Produces: the ragequit priced with the depositor's key class and the quorum (`AnonExitUnfit`); the cooperative
  exit (public payout only): `…_prove` returning the handoff (the complete typed `PqzPoolRagequit` with every
  field, and the proof within the set's bound); `…_sign` refusing `HandoffMismatch` before it signs for each case
  PQP-0116 lists, the proof verified locally by the call PQP-0104 uses after the length bound; the two shown terms
  (the deposit's depositor and the note's value) confirmed first.

**Restated from the spec (round 2):** The ragequit's path is PQP-0116's signed direct entry path (Task 29): `fee0_entries`, a submitter or a native payer, else `SubmitPathNone`, zero sends.

**The exit fit per depositor kind (owner 2026-12-13).** L1's exit check resolves the ragequit per depositor kind
([PQP-0053](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053), "After the owner's run"), and the L2 plan's
[Task 30](2026-12-05-pqz-anonymity-l2.md#task-30-the-ragequits-fit-on-a-real-chain-per-depositor-kind-owner-2026-12-13)
checks it on a local Nethermind chain; its run record (`smartcontracts/evm/runs/2026-12-13-pqz-pool-l2-ragequit-fit.txt`)
lists every unfit (kind, shape). Required of this task:
- for each unfit (kind, shape) of that record the hidden ragequit returns `AnonExitUnfit` with zero sends; the rows are read from the record's data, never kept by hand,
  and the fit is priced from the gas row of the chain (Task 18), so a measured figure that replaced a bound moves
  the decision with it;
- the public ragequit is offered as the separate choice the spec requires (contract spec §10): its own call, its
  own fit check, proof and depositor authorization; `AnonExitUnfit` names it as available and never starts it;
- Task 36 Step 4b checks the same rows on the local chain after the group closes.

- [ ] **Step 1: Write the failing tests:** `ragequit_public_and_hidden_land`; `unfit_exit_refused`;
  `unfit_exit_refused_for_every_row_of_the_record` (one case per unfit (kind, shape), zero sends, a fitting kind on the same shape as the control); `unfit_exit_names_the_public_ragequit_and_does_not_start_it`;
  `public_ragequit_after_an_unfit_exit_is_its_own_call`. In `unfit_exit_refused_before_any_send`, use the
  counting SDK fixture for each send path. First observe a fitting hidden exit sent through that path.
  Replay from the same state with fresh counters and lower only the block limit as in Task 19's full-blob
  case. Require `AnonExitUnfit` and zero send attempts at the gateway, submitter and RPC list. Also test
  `cooperative_exit_between_two_wallets_sharing_no_state_lands`; one `sign_refuses_<case>` per case of the list
  (another `chainUid`, token or depositor; a record whose depositor is not the signing UA or whose `status ≠ 2`;
  `leafIndex ≥ nextIndex`; a spent nullifier; a payout other than 1; another `amount`; a passed
  `validUntilBlock`; a proof over the bound; a proof failing locally), the matching handoff as the control;
  `sign_checks_before_any_signature` (the key-use counter at 0 on every refusal). Assert the exact
  `HandoffMismatch` code on each mismatch and a single entry for it in the SDK code table before Part F.
- [ ] **Steps 2–4:** red; implement; G-sdk, G-bind for the changed exports.
- [ ] **Step 5: Mutants** (`POOL_TASK=32`): one guard removed per case, each killed by its `sign_refuses_<case>`;
  `sign-before-the-proof-check` killed by the counter; `exit-fit-ignores-the-kind` (every depositor priced as the
  cheapest kind) killed by `unfit_exit_refused_for_every_row_of_the_record`; `exit-unfit-falls-back-to-public` (the
  public ragequit sent without its own choice) killed by `unfit_exit_names_the_public_ragequit_and_does_not_start_it`;
  `exit-fit-after-send` killed by the send counters in `unfit_exit_refused_before_any_send`.
- [ ] **Step 6: Commit** `pqz-pool L4 T32: ragequit and the cooperative exit (PQP-0116, PQP-0030)`.

### Task 33: The auditor's calls (`pqz_anon_audit_scan`, `pqz_anon_audit_export`, `pqz_anon_audit_import`)

**Files:** Create `P/audit.rs`, `T/pqz_pool_audit.rs`.

**Interfaces:**
- Consumes: `poolLinkRead`; Task 7's pages (the auditor's reads are the same whole ordered pages).
- Produces: amounts, endpoints and links read; the three unread cases of PQP-0036 shown as such; the verified
  link evidence kept in the sealed store; an export and its import. The auditor's calls take the auditor's own
  key, never a pool handle.
- Refuses and leaves unread, by name (added 2026-12-26, controller calls; PQP-0116 "The auditor's scan"): an
  own-key `OFFCHAIN` token without the opening is `PqzOpeningUnsupported`, decided from the token's creation
  words before any key is derived, since the SDK never makes the acceptance of that key's exposure
  (CTR-PQZ-0037); an `msig` auditor of a scoped token is `Argument`; in both the scan returns no row. The
  amount of a taxed spend (event 6) is `NoRead`, decided from the event before any key is used.

- [ ] **Step 1: Write the failing tests:** `auditor_reads_a_linked_withdraw`, `each_unread_case_shown_as_unread`
  (three), `export_import_round_trip`, `auditor_reads_equal_a_wallets_page_reads`,
  `pool_handle_refused_for_an_audit_call`,
  `audit_scan_own_key_token_refused` (no row, the key's derivation counter at 0; the control scans an opening
  token), `audit_scan_taxed_spend_is_no_read` (the key's use counter unchanged by that spend).
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=33`): `unread-case-shown-as-zero`, `audit-reads-keyed-by-link`,
  `audit-scan-own-key-derived` (the key of an own-key token without the opening derived for the scan),
  `audit-scan-taxed-blob-to-the-untaxed-reader`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L4 T33: auditor calls (PQP-0116, PQP-0036)`.

### Task 34: Events; the request trace of the pool's operations (PQP-0117 "Events"; CLI-SDK-0010; OPL-0007)

Changed by Task 6 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**The classes compared** are ruling 7's (OPL-0007's Change of 2026-12-09): every pool `prepare` that proves over a
note the wallet received (a withdraw of each form, `Op::revise` on each (Task 31; re-review 8, Opus P4-34), step A,
step B, the link, a ragequit, the cooperative exit's proof) and the hidden deposit's step 1; also its step 2 and
the build of a next attempt (S3's revision 9, §9 point P, answers 1 and 5; review F6). **The outcomes compared** are what binds today (ruling 13): a covered and
an uncovered debit for step 1, a note that proves and one the facade refuses for the others; BCF-0005's SDK test
is built as a test of today's behaviour; BCF-0003's wider outcome set waits for CLI-SDK-0038.

**Files:** Modify `src/events.rs`, `P/mod.rs`; Create `T/pqz_pool_events.rs`, `T/pqz_pool_trace.rs`.

**Interfaces:**
- Produces: events by subscription (a deposit landed or completed, a continuation pending or landed, a note
  received, revoked or excluded, a job waiting with its reason), each from the SDK's state, none for a record
  that did not open; for each class above, `prepare` and the review quote make the same requests for both
  outcomes, and nothing after the facade's prove call; a prepared pool value never submitted leaves no row, no
  sealed record and nothing in an export (BCF-0005's SDK row); the source scan of `confidential/mod.rs` (`order`)
  extended to `P/`.

- [ ] **Step 1: Write the failing tests:** one `event_<name>` per event; `no_event_for_an_unopenable_record`;
  `pool_<class>_prepare_requests_equal_for_every_outcome` and
  `pool_<class>_review_quote_requests_equal_for_every_outcome` per class; `cancelled_pool_preview_leaves_nothing`
  (stores and an export searched after a cancelled preview, beside a submitted one as control);
  `no_request_after_a_decrypting_facade_call_in_p` (the scan). Repeat Task 6's hidden-set test through
  receive, spend and lock. Check zero events or cursors, then require fresh dedication confirmation
  after recovery. The ordinary account emits events as control.
- [ ] **Steps 2–4:** red; implement; G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=34`): `one-request-after-a-successful-proof`, once per class, killed by
  that class's trace tests. Kill `draft-written-at-prepare` with `cancelled_pool_preview_leaves_nothing`
  and events on dropped or hidden records with the corresponding event counts.
- [ ] **Step 6: Commit** `pqz-pool L4 T34: pool events and request traces`.

## Part H — the surface, the landing, the round end

### Task 35: The surface is PQP-0116's; the row readers; CI (PQP-0116, PQP-0119)

**Files:** Modify `src/surface.rs`, `T/completeness.rs`, `T/feature_tree.rs`, `.github/workflows/ci.yml`; Create
`T/pqz_pool_surface.rs`, `T/pqz_pool_rows.rs`. Extend `T/pqz_pool_tiers.rs` after the calls of Tasks 17–33
for the current phase exist.

**Interfaces:**
- Produces: the public pool calls exactly PQP-0116's list (both ways); every typed pair the pool adds to
  `typed_ops.json` with one entry point; without `pqz` no pool symbol in the build; the SDK's readers of
  PQP-0119's rows it is named a reader of (the hash rows through `ua-rs`'s tree calls; the derivation, typed,
  delivery and request rows through the facade; statements, proofs and `max_proof_len` through the pricing and the
  handoff check; the registration calldata rows), each refusal list read as RFP-0004 states; each refusal of
  PQP-0116's last column and of §20 with one stable code in `src/error.rs`, appended.

- [ ] **Step 1: Write the failing tests:** `surface_is_exactly_pqp_0116`, `every_pool_pair_has_one_entry_point`,
  `view_handle_keeps_exactly_the_listed_calls` (Task 16's table against PQP-0116's last row and the built
  module both ways, running every refusal and positive control. In the first phase omit only the unbuilt
  `pqz_anon_request_auth` call, then require it and rerun the full table after Part F and the `OFFCHAIN` steps),
  `deferred_calls_match_the_unbound_inventory` (include Task 5's `Op::end_preview` and Task 31's `Op::revise` until covered, remove each
  deferred entry separately and require failure by name (re-review 8, Codex P4-38), then add an unrelated method and require failure for that method),
  `pool_absent_without_pqz`, `error_codes_append_only`, one `rows_<file>` reader per file with its count,
  `every_refusal_of_pqp_0116_has_a_negative_and_a_control` (a table in the test: refusal → the two test names,
  each resolved in the test binary). In the first phase cover `HandoffMismatch` with Task 32's cooperative
  exit. Add Task 24's handoff cases and `ProofNotValid` when `pqz_anon_request_auth` lands.
- [ ] **Step 2:** record the failing surface test before making changes. In `ci.yml` run the pool tests in the
  `scaas-sdk` job's default cell and one cell per other pool set with `pqz,pqz-set-<set>,admin`. Include G-sdk's
  profile cell for the profile suites. List each in the header.
- [ ] **Steps 3–4:** complete the inventory and readers, then run G-sdk.
- [ ] **Step 5: Mutants** (`POOL_TASK=35`): remove one required call from the surface inventory.
  `surface_is_exactly_pqp_0116` must fail by name.
- [ ] **Step 6: Commit** `pqz-pool L4 T35: surface, row readers, CI cells`. Close this phase's group before Task 36.

### Task 36: The landing tests (§10's pins on a local chain)

Changed by Task 8 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Waits for** L1's precompile on a local Nethermind copy and L2's deploy scripts. Forge and anvil skip EIP-7825's
2^24 cap by default. Use a node enforcing it for the capped cases and a separate fitting local profile for
the positive self-relays.

**Files:** Create `clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.sh`, `T/pqz_pool_landing.rs` (ignored by
default), `runs/2026-12-09-pqz-pool-l4-landing.txt`.

Run only the landing cases for the phase that just closed. At round end run both phases on the final tree.

- [ ] **Step 1:** the runner starts the local chain (Docker with `--memory`, the SCaaS testnet's profile: the cap,
  its block gas limit), deploys by L2's scripts, prints a short progress line per step and keeps full output in a
  git-ignored log.
- [ ] **Step 2: The precompile profile:** the 16-slot fixture verifier registers; the worst list (seven EOAs then
  one `mldsa65`) assembled over a **valid** step-2 proof; the floor asserted from that transaction's encoded
  length; `requireAuthorized` accepts it; it lands with `max(floor, standard) ≤ 2^24` and `regular + state ≤` the
  block gas limit; the standard side measured from the landed transaction and recorded with which side binds; a
  flat 16-of-16 EOA verdict landing with its floor asserted; an additional signature after the threshold refused.
- [ ] **Step 3: The software profile:** that verifier refused at registration (47,963,500 against 12,000,000);
  the registrable verifier of seven EOAs and one cached `mldsa65`, all required, landing the same signing list.
- [ ] **Step 4:** on the capped profile at `n2304-kmax4096`, with the native payer as the sole step-2 path,
  PQP-0091's `NOTE-IN` case (matrix `mds`): at 2^24 step 2 lands, self-relayed (the maximum proof alone costs
  `206,248 × 64 = 13,199,872` gas); with the cap one gas under step 2's regular figure, `SubmitPathNone` before
  funding and zero step-1 sends (Task 36a Step 3). **(door)** Keep the capped landing through a local
  gateway listing step 2. For self-relay use a local profile without a transaction cap and with block and SDK
  limits that take the whole figures. Land a hidden deposit with its step 2, a public withdraw,
  a two-step withdraw with its link and a ragequit on `PRECOMPILE` and `OFFCHAIN` tokens. **(door)** Run the
  same operations through the gateway on a fitting profile.
- [ ] **Step 4b: The unfit exits** (owner 2026-12-13). Add `unfit_exit_refused_before_any_send_then_public_lands`
  to `T/pqz_pool_landing.rs` (ignored by default). Run it in both configurations of L2 Task 30 (`soft` with
  ML-DSA on the cache and Falcon in Solidity, and `precompile` on the local `scaas/nethermind-pqz` copy).
  Land a fitting hidden ragequit first. For every unfit (kind, shape) in that configuration's record, require
  `AnonExitUnfit`, unchanged transaction counts for both payer and submitter and an unspent nullifier.
  Then explicitly choose the public ragequit for the same note and check that it lands.
- [ ] **Step 5:** the record: `step | commit | rc | counts`, each asserted figure beside the spec's, no durations.
  A figure that differs: stop and report.
- [ ] **Step 6: Commit** `pqz-pool L4 T36: landing tests on a local chain`.

### Task 36a: What the landing found: the regular figure, each signature's check, a public destination, one PQZ key

**Waits for** Task 36's record (`runs/2026-12-09-pqz-pool-l4-landing.txt`). It edits `src/op/`, which both pools and
every debit outside the pool quote through: no other edit of `src/op/{gas,quote,submit}.rs` beside it, and G-op at
its end.

**The rules** (all SPECIFIED, controller calls 2026-12-27): the two Changes of that date in
[CLI-SDK-0009](../../decisions/CLI-SDK-0009.md)'s entry, with their tests and mutants; PQP-0116 "A public destination
is checked before the proof"; the SDK spec's §7 "One PQZ key, one UA"; PQP-0091's step-2 path as changed.

**Files:** Modify `src/op/{gas,quote}.rs`, `P/{hidden,withdraw}.rs`, `src/account/register.rs`, `src/error.rs`,
`gas/generate.py`, `gas/test_generate.py`, `gas/reference/`, the forge gas suite that measures the entries of Step 2
with its generated pins, `T/pqz_pool_landing.rs`, the runner of Task 36 and its record.

**Required properties:**
- One figure is held to the regular cap wherever the SDK holds one: for one transaction the operation's quote, its
  signed re-quote, a `resend`, the fit decision before a proof (PTX-0041) and the continuation's fit (PQP-0098) give
  the same `max(floor, standard)`, with no half margin; the whole figure, that plus the state gas, is held to the
  total cap the same way. The gas limit is the whole figure plus half of it, cut to the total cap where it is over
  and never below the whole figure: every gas limit an existing test pins moves, old → new in the commit.
- Every signature an entry has checked is a verify part by the kind of its key on the chain's verify path; the base
  rows of the second Change's entries that have a row are the pinned measurement less the pinned verify delta of the
  kind they were measured with (a PQZ holder is a derived UA: no native reference signs its statement), each row old →
  new in the commit. The three entries without a row are Task 36b's.
- A public destination without a record, a receiver whose kind the entry does not accept (every payment prepare and
  the pool's public payout; the SDK spec's §7.1) and a PQZ key held by another UA are refused by their names before
  any proof and any send.

- [ ] **Step 1: The two figures and the limit.** Write tests (1) and (3) to (8) of the first Change, red; implement; the
  agreement of the sites as one test over a pool withdraw, a taxed payment and a hidden deposit's step 2.
- [ ] **Step 2: Each signature's check.** Measure the eight base rows again and regenerate (G-gas); tests (1) and
  (3) of the second Change, red, then green.
- [ ] **Step 3: The pins that move.** `capped_step_two_has_no_path` pinned the built figure: on the SCaaS testnet's
  profile the native payer is now a path. It becomes two cases: a cap one gas under step 2's regular figure refuses
  `SubmitPathNone` before step 1 with nothing sent and the payer's nonce unchanged; at 2^24 the hidden deposit runs
  and its step 2 lands, self-relayed. Task 36 Step 4's `19,799,808` and Task 27's "including the margin" describe
  the built figure and go with it.
- [ ] **Step 4: A public destination; the receiver's kind.** PQP-0116's test and §7.1's
  (`ReceiverKindNotAccepted`, over every payment prepare and the pool's public payout), red; the check in each
  `prepare`, in the withdraw's before the proof; the new name in the error list and the refusal tables (G-bind);
  green.
- [ ] **Step 5: One PQZ key, one UA.** §7's test, red; the read before the proof and the first write; the new name
  in the error list and in the refusal tables the readers check (CLI-SDK-0013; G-bind); green.
- [ ] **Step 6: The landing again,** both configurations, on the profile that names the cap: test (2) of both
  Changes over every landed transaction (the figure at or above the receipt's `max(floor, standard)`, the gas used
  within the gas limit); the `mldsa65` holder's hidden deposit in the software configuration, refused on the capped
  profile and landed on the one without a cap, its figures replacing the estimate; one debit outside the pool with
  `pqzAuth` in the software configuration, which nothing has measured. The two negatives of Steps 4 and 5 stand beside
  the record's workarounds (a native recipient, two accounts), which stay as positives. The record states each
  asserted figure beside the old one; a figure under the chain's count: stop and report, no margin added.
- [ ] **Step 7: Mutants** (`POOL_TASK=36a`, through `scripts/mutant_guard.py`): the lists of the two Changes, of
  PQP-0116's paragraph, of §7.1's bullet and of §7's; no survivor.
- [ ] **Step 8:** G-sdk, G-op, G-gas, G-bind, G-fmt, G-docs. The spec's "as built" sentences on the old figure and
  the status of the five texts move with the code (Task 37). **Commit** `pqz-pool L4 T36a: the landing's findings`.

### Task 36b: The three PQZ entries without a row (CLI-SDK-0009's second Change, "Rows")

**Waits for** the payment-from-state round in `dev`: it moves the PQZ op blob, and these figures with it. A row
measured before it would be pinned twice.

**The entries:** `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact`, `mtxConfidentialPayWithTax` on a PQZ
token. Until this task a self-relay of each is `GasUnquoted`; nothing else of them is missing.

**Files:** Modify `smartcontracts/evm/test/gas/SdkGasConfPqz.t.sol` and its generated pins, `gas/inputs.json`,
`gas/generate.py`, `gas/test_generate.py`, `gas/reference/`, `src/op/prepared.rs` (the coverage lists), the SDK's
quote tests.

**Required properties:**
- Each entry has a forge fixture with an `mldsa65` holder, the kind the built rows were measured with, at every
  variant the SDK quotes: the multi transfers as a counted row over their legs, at or above every measured point; the
  taxed payment one row a form.
- Each row is the pinned measurement less the pinned verify delta (`verify_0x0131_delta`), both named in its
  source, the figure and the delta rounded up apart: the row with a kind's verify row added back is never under the
  measurement.
- A self-relay of each entry is quoted: both checks of the holder's key priced on the chain's path, the statement's
  bytes counted, the figures held to the two caps as every quote. The coverage test's list of unmeasured entries
  loses the three, and no entry is in both lists.

- [ ] **Step 0: The source note of a row that keeps its check** (CLI-SDK-0009's second Change, "A base row whose
  measured check has no pinned delta keeps its figure"). The generator writes into such a row's source that its
  figure holds a check the quote counts again. Test: a row measured with a check whose kind has no pinned delta
  keeps its figure and carries the note; a row of the holder-check list never carries it. Mutants: the note left
  out; the delta of another kind taken off.
- [ ] **Step 1: The fixtures and the pins.** The three fixtures, isolated, at the repository's gas limit; each pin
  new in the commit, none of a built row moving.
- [ ] **Step 2: The rows.** The three entries join the generator's holder-check list; G-gas. Test: the generator
  refuses a listed entry with no row, and a measurement that holds no check of the delta's size.
- [ ] **Step 3: The quote.** Tests, red first: a self-relay of each entry is quoted and is no longer `GasUnquoted`;
  on two chain profiles that differ only in the kind's verify path the two figures differ by twice the two verify
  rows' difference; a holder kind with no verify row on the chain's path stays `GasUnquoted`. Mutants: one check
  counted; the statement's bytes left out; the entry left on the unmeasured list.
- [ ] **Step 4:** G-sdk, G-op, G-gas, G-fmt, G-docs. CLI-SDK-0009's "Rows" and the SDK spec's §13.3 lose their
  sentence on the three entries. **Commit** `pqz-pool L4 T36b: rows of the three PQZ entries`.

### Task 36c: The receiver check asks the target's registry (CLI-SDK-0034, CTR-UA-0073)

**The gap.** The built receiver check asks the chain profile's bound registry over its whole line. A contract
serves its env's registry generation and the ones before it, never a later one: a UA held only in a later
generation passes the SDK and is refused by the contract. No value is at risk; the signature and the gas are.

**Files:** Modify `src/line.rs`, the callers of the receiver check, `src/op/receiver_tests.rs`.

**Required properties:**
- The check asks the registry the target contract's env names: that generation and those before it. Every caller
  of the built check does so, the proof-carrying ones before the proof.
- What is asked of a receiver, entry by entry, does not change.

- [ ] **Step 1:** Tests, red first: a UA held only in a generation later than the target's is refused before the
  signature, with nothing proved, signed or sent; the same UA held in the target's generation, and in an earlier
  one, passes; a target on the newest generation answers as today. Mutants: the bound registry asked; the walk
  taken forward.
- [ ] **Step 2:** Implement; G-sdk, G-op, G-fmt, G-docs. CLI-SDK-0034's status loses "the registry asked". The
  refusal's naming of the UA, the generation and the way out, and the check of the signer and the role holders, stay
  that rule's open part. **Commit** `pqz-pool L4 T36c: the receiver check on the target's registry`.

### Task 37: Docs


Changed by Task 8 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Modify `docs/clients/scaas-sdk.md`, `docs/clients/scaas-rpc.md`, the status lines of the L4 spec and of
S3, S4, S5; Create the `docs/decisions/<ID>.md` entries; Modify `scripts/vector_refusals.py` or the round's record
(controller call 5).

- [ ] **Step 1:** each built rule gets its text in its component doc under a `CLI-SDK` (or `CLI-RPC`) id with its
  decision entry, tagged BUILT, **UNAUDITED** (`scripts/decisions_split.py` keeps the index): the `OPL-n` rules as
  S3's header says; VWF-0006 … VWF-0008 as S5's; the pool's calls. The two sentences S3 names as behind the code
  (CLI-SDK-0010's "next `submit`", the multi-recipient trace) are corrected.
- [ ] **Step 2:** the note for operators and app authors: `Op::end_preview` on wasm32 after every `prepare`
  error and when the holder cancels a preview, never at `prepare`'s return (BCF-0006; L5-L7 review P-4); the
  signers' configuration (endpoints, stores, `sig_max`, caps); the verdict margin.
- [ ] **Step 3:** G-docs, `python3 scripts/test_docs_check.py`, G-fmt.
- [ ] **Step 4: Commit** `pqz-pool L4 T37: docs`.

### Task 38: The round end: the review, then the matrix on CI

- [ ] **Step 1: The mutant ledger:** every task's record present, no survivor, no "killed elsewhere"; one summary
  `runs/2026-12-09-pqz-pool-l4-mutants-summary.txt` (`task | commit | mutants | killed`).
- [ ] **Step 2: The review** (the skill `scaas-review`; [ARCH-POS-0022](../../review.md#ARCH-POS-0022)): a fresh
  Fable agent, then Codex for cryptography; one area per layer touched (`scaas-sdk`, `scaas-rpc`), a cross-layer
  area (the calls against L2's entries and L3's commands; the fixture readers against the service's file; the door
  steps against the node spec), a cryptography area (the reads that feed a decapsulation, the expected verdict,
  the handoff check) and an adversarial area (Review Focus 1 … 7). Each P0 – P2 is verified by a fresh Fable agent
  before it is fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); the loop runs until no P0 – P2 is open.
- [ ] **Step 3: Local, what CI does not run:** Task 36's runner on the final tree; the SDK's anvil e2e
  (`sdk-e2e`, 6 GB, alone: no other capped job beside it).
- [ ] **Step 4:** on the owner's word, scan the outgoing diff for secrets (including `runs/` and JSON), read
  the hits and push the final SHA explicitly in a separate step.
- [ ] **Step 5:** dispatch both workflows on that SHA's branch ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)).
  - `gh workflow run ci.yml --ref pqz-pool-l4 -f full=ci-full`
  - `gh workflow run mutants.yml --ref pqz-pool-l4 -f runner=runs/2026-12-09-pqz-pool-l4-mutants.py -f selector=POOL_TASK -f tasks=all`

  Check both runs' `headSha` against the final SHA and require success with no missing task or survivor in the
  sharded sweep. Record both URLs and tables in `runs/2026-12-09-pqz-pool-l4-round.txt`. Rerun infrastructure
  failures. After any fix repeat both dispatches on the new final SHA.
- [ ] **Step 6:** report to the owner: the SHAs, the matrix, the open points still open. No merge.

## Execution notes

- **Order.** After L3 is merged and reviewed clean (ruling 1), run Task 0 and Task 26 Step 1 in Part A.
  After review, run 2 → 3 → 4 → 5 alongside 6 → 7 → 8 → 9 → 10 → 11 → 12. Task 1 waits for S5's file.
  Task 13 follows 12. Task 26 Steps 2–6 need 5 and 8. After both 13 and 26, run 14 → 15 → 16 → 17.
  Task 18 can run after 6. After 16 and 18, run 19 → 20. Part F runs 21 → 22 → 23 → 24 → 25
  after Task 1 and the service round. Task 22 needs 20. Task 24 reuses Task 16's tier gate and the
  `HandoffMismatch` code available by Task 32's `PRECOMPILE` step.
- **Operations.** After the [first group closes](#gate-recipes), run 27 → 28 → 29, 30 → 31, 32 and 33. Task 34 follows all those calls.
  Part H closes each phase with Task 35's tier and surface checks before landing tests. Keep parallel edits
  in separate worktrees or commit by explicit path. Rebase additions to `src/error.rs` and `src/config.rs`
  on each other and serialize edits to `src/op/submit.rs` and the tier table.
- **On a PRECOMPILE token nothing of Part F is needed:** Tasks 27 … 32 run their `PRECOMPILE` steps first, so the
  operations do not wait for the verifier-service round; their `OFFCHAIN` steps wait for Part F, which waits
  for that round (ruling 14).
- **One capped slot per work tree**; the set cells of G-sets run one after another in a work tree.
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open points; it does not
  choose. A task that needs a change in `ua-rs`, a contract, the node or the service stops likewise.
- **The pqz gate is not run by this plan** (no file of its paths is edited).

## Out of scope, with the reason

| Item | Why |
|---|---|
| the service's side of S5 (the file, its generator, the service's tests), the lean service itself | the verifier-service round; this plan reads the file |
| the node's rows, door, jobs, waiting reasons, the announce (PQP-0094, PQP-0127 … PQP-0137; VWF-0009, VWF-0010) | the node's round |
| `scripts/vector_refusals.py`, the outcome fields of today's lists | S6's round |
| BCF-0001 … BCF-0005 beyond what CLI-SDK-0010 already rules, but BCF-0005's SDK test (Task 34, ruling 13); the CLI's and the upper layers' trace tests | PROPOSED until CLI-SDK-0038 is ruled; L5 … L7 |
| OPL's open points (a limit of the SDK's own on a Pending row's age; a same-nonce replacement) | S3's §9: not proposed there |
| the CLI's pool commands, the pool's generated bindings (the account module's registration is Task 15's) | L6 (PQP-0122, PQP-0125) |
| app cores, clients, the signing screens | L5, L7 (PQP-0121, PQP-0123) |
| the Zether pool's SDK layer | its own plan; PQZ ≠ Zether |
| other chain families | PLANNED (PQP-0108) |
| the withheld exclusion (a submit option that keeps an exclusion from gossip) | PLANNED (PQP-0094; the node spec's §8 item 5) |
| a disclosure call | the SDK has none (CLI-SDK-0010); PQP-0096 states only that its request never goes to a store |
| a `bls12381-multi` group or an `msig` as the holder of a confidential debit | PLANNED in CLI-SDK-0009, CLI-SDK-0010; step 1's depositor follows what those rules allow when built |

## Rulings applied (owner 2026-12-09)

The open points this plan listed, as ruled; each is applied in the tasks named. The numbers are the rulings'.

- **Ruling 1, build order (was open point 1).** No early start: no task starts before L3 is merged and reviewed
  clean, Part B included (PQP-0107 as written). Applied: § Prerequisites, Execution notes.
- **Ruling 2, a received note's secrets (was open point 7).** Any `SecureStore` suffices without a user profile.
  Task 6 applies PQP-0117's Change of 2026-12-14 to each sealed entry. See also Tasks 8 and 12.
- **Ruling 5, the pool's operations in S3's machine (was open point 3).** One S3 row per attempt (each signed
  build); the rows of one operation share a group id; S3 gains only that field. With the controller's reading of
  it: each pool transaction or attempt is one row in §3's existing states; an unsigned, lane-less entry is Ready
  once proved and written ahead; its lane, nonce, `drop_unsent` and cancel cells are "—"; the one to three
  transactions of an operation share the group id; no new state. Applied: Tasks 26, 31.
- **Ruling 6, a second step that waits for a chain fact.** Signed only after the record has landed; no signed
  transaction is held; no new S3 state. Applied: Tasks 14, 15.
- **Ruling 7, which pool operations decrypt in `prepare` (was open point 4).** Every `prepare` that proves over a
  received note, and the hidden deposit. Applied: Tasks 26, 34.
- **Ruling 8, registration without the other pool's signer.** Refused `FeatureMissing`; the shared row is built
  once, by whichever L4 round comes first. Applied: Task 15.
- **Ruling 13, CLI-SDK-0038 (the second half of open point 4).** Build only what binds today plus BCF-0005's SDK
  test; the rest waits for the owner's ruling of that entry. Applied: Task 34.
- **Ruling 14, the verifier service (was open point 2).** Part F and the `OFFCHAIN` steps wait for the
  verifier-service round; the `PRECOMPILE` steps do not. Applied: § Prerequisites, Parts F and G, Execution notes.
- **Ruling 15, a withdraw's relayer and fee (was open point 5).** The SDK's quote reads them from the gateway's
  announce (PQP-0128), shows them; the caller confirms and may override. Applied: Task 31.
- **Ruling 16, the dedication point's read (was open point 6).** The wallet may read its own UA's
  `UAPaymentKemSet` log after a restore. Applied: Task 13.
- **Ruling 17, the verdict margin.** Its default is 180 s; `Op::end_preview` and `VerdictCommitted` stay as named.
  Applied: controller calls 7 … 9, Task 3.

**Owner 2026-12-13, the exit fit per depositor kind.** For each (kind, shape) the L2 plan's Task 30 records as unfit
the hidden ragequit returns `AnonExitUnfit` with zero sends; the public ragequit is the separate choice; the refusal
before any send and the public ragequit's landing are tested on the local chain of that task, in both
configurations. Applied: Tasks 32, 36.

Controller calls added with them (grounded in existing rules; the owner may override each): 10 (the node's door),
11 (the verdict-only rules of S3 are this plan's), 12 (the named call is the prepare), 13 (both KEM families at
registration), 14 (the group id's name).

## Open points for the owner

None is left from this plan's list. A task that finds a spec rule it cannot follow as stated adds it here and
stops.

- **The keys of the pending obligations, at each incremental read** (controller 2026-12-23): **closed** by the
  [key-refresh note](../specs/2026-12-23-pqz-pool-key-refresh.md), PKR-0001 to PKR-0007, built by the tasks its
  [plan](2026-12-23-pqz-pool-key-refresh.md) changes here.

## Appendix: every rule of the L4 spec, and its task

| Rule | Subject | Task |
|---|---|---|
| §10 | the PQZH value token's step-1 fit; Q7's restriction | 19, 27 |
| §10 | continuations priced before the first spend; the proof budget; deposit availability | 19 |
| §10 | the authorization shape; the admissible lists; both sides; the fixtures | 19 |
| §10 | a `webauthn-p256` member; transport fit; the result-size table | 20 |
| §10 | the reads at one block; the lying-node pin | 19 |
| §10 | the budget tests' figures; the landing tests | 19; 36 |
| PQP-0091 | the hidden deposit's order; the step-2 path; `depositNo` | 27 |
| PQP-0091 | step 2's retries; renewal at a submitter; the Change of 2026-12-08 (renewal at a door) | 28 |
| PQP-0091 | recovery from the seed and state alone | 28 |
| PQP-0091 | note recovery; the two traversals; obligations | 11; re-proving 30 |
| PQP-0092 | the payment request; paying by UA | 13, 14 |
| PQP-0092 | reads, which block, bounds, privacy, the bytes behind the pages | 7 |
| PQP-0092 | `NAMED_ASP` lists; per record; the record of a deposit still `status = 1` | 10 |
| PQP-0092 | which keys; a destination; a stale bundle | 9; 30 |
| PQP-0092 | the cache; checkpoints | 8 |
| PQP-0092 | the payer's check after landing; importing a replacement opening | 27; 12 |
| PQP-0093 | what each step reveals; relayers; a self-relay; another relayer; a committed fee | 31 |
| PQP-0093 | `β = 1`, the creator memo, the `NAMED_ASP` warning | 27 |
| PQP-0093 | revocable, unrequested, a duplicate nullifier | 12 |
| PQP-0096 | the client toward the service; a store for carriers | 25 |
| PQP-0097 | where a signer is found | 20 (configuration), 21 (paths), 22 (reads) |
| PQP-0098 | what is checked before a signer counts | 20 |
| PQP-0099 | assembly by anyone (the function is L3's) | 22 |
| PQP-0100 | fewer than k; refusals; the action per answer | 23 |
| PQP-0101 | clients: the request, reading a result, the expected verdict | 21, 22 |
| PQP-0102 | the client-side view of a relayer: HTTPS, no redirect | 21; the node's part is the node's |
| PQP-0103 | the pool's relations by class | 22, 24 (the classes' map; the service's part is the service's) |
| PQP-0104 | authorization by class; renewal; a handed-over proof | 24 |
| PQP-0105 | a request's lifetime and its pins | 23 |
| §20 | the pins of the section | 22, 23, 24; the budget pins 19 |
| PQP-0116 | one call per step | 10, 12 … 17, 27 … 33; the surface 35 |
| PQP-0116 | when an operation ends | 26 |
| PQP-0117 | kept records | 6 |
| PQP-0117 | note states; scans by tier; display states | 10, 11 |
| PQP-0117 | reads and writes; events | 7, 31; 34 |
| PQP-0118 | quotes and gas rows | 18 |
| PQP-0118 | the tests of review P-9 | each refusal's task; the table of Task 35 |
| OPL-0001 … OPL-0009 | the operation lifecycle | 26; 2, 3, 4, 5, 25 |
| BCF-0006 (S4 §9) | the wasm32 pause | 5 |
| VWF-0006 … VWF-0008, VWF-0012 | the fixture's SDK readers | 1, 21 |
| RFP-0004, RFP-0005 | the reader's side | 1, 35 |
| CLI-SDK-0009, Changes of 2026-12-27 | the regular figure; each signature at its own check | 36a |
| PQP-0091 | the step-2 path at the regular figure | 36a |
| PQP-0116 | a public destination checked before the proof | 36a |
| SDK spec §7.1 | a receiver whose kind the entry does not accept: `ReceiverKindNotAccepted` | 36a; the Zether pool's legs: the Zether L4 plan's 34a |
| SDK spec §7 | one PQZ key, one UA: `RegistrationPqzKeyInUse` | 36a |
| CLI-SDK-0009, second Change, "Rows" | rows of the three PQZ entries without one; the source note of a row that keeps its check | 36b |
| CLI-SDK-0034 | the receiver check on the registry of the target's env | 36c |
