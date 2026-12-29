# Zether anonymity, L4 (`scaas-sdk`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** partly BUILT on branch `zether-pool-l4-build` (2026-12-24): Tasks 1 to 34 but for what waits.
Waiting: Task 34's run (its two cases compile, not run yet) on a machine with no other heavy work; Task 35 for CI and the
owner.
Reviewed: the Codex rounds of 2026-12-12 to 2026-12-16 with their re-reviews ended with no P0–P2; the fixes
reached `dev` in PR #108. Every call, read, record
and check this plan builds is **UNAUDITED** until an AI audit round covers it at its commit
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool on BLS12-381; no
PQZ rule, set, verdict or gate applies, and the PQZ pool's SDK layer has its own plan.

**Goal:** build layer L4 of the Zether anonymity design: in `clients/scaas-sdk`, under a new feature `zether-anon`,
the calls of ZAP-0077 with their named refusals, the reads of ZAP-0056 through `clients/scaas-rpc`, the sealed
records and note states of ZAP-0078, the quotes over the pool's gas rows, the wallet rules of ZAP-0052, ZAP-0059 and
ZAP-0060, the payment KEM entries at UA registration, and the events; with them, for the pool's operation classes,
what the three cross-layer specs ask of the SDK: the operation machine (S3), what may leave before the confirmation
(S4) and the SDK's readers of refusal rows (S6).

**What it does not build:** no derivation, sealing, proof, signature, digest, root or path (L3: the SDK calls `ua-rs`
and computes none of these); no contract file (L2); no node file (the node's own plan, from
[its spec](../specs/2026-12-08-zether-anonymity-node.md)); no app core, CLI command, binding row or client screen, but Task 10's for the account module's registration
(L5–L7, [§ What belongs to L5–L7](#what-belongs-to-l5l7)); nothing of the PQZ pool; nothing of a verdict
(controller call 6); LegoGroth16 (PLANNED).

**Architecture:** the pool calls live in the SDK's `confidential` module
([CLI-SDK-0001](../../clients/scaas-sdk.md#CLI-SDK-0001)), beside `src/confidential/zether.rs`, and use what is there:
the reading layer (`src/confidential/read.rs`, `words.rs`: storage words at one final block,
`Purpose::FeedsDecryption`), the operation pipeline (`src/op/`: `prepared.rs`, `quote.rs`, `gas.rs`, `submit.rs`,
`follow.rs`, `state.rs`), `Sdk::heavy` for a prove call, the gateway client of `clients/scaas-rpc` (`src/node.rs`),
the registration of `src/account/register.rs`, the admin table of `src/admin.rs`, the events of `src/events.rs`. A
pool operation follows S3's machine. Ordinary accounts keep its public row in `sdk.state` and private records
sealed. Hidden sets use Task 5's session storage throughout. Secrets stay in `ua-rs` behind handles. A refusal
based on the handle's tier follows from its type (L3) and reaches the caller as `AnonTierRefused`.

**Tech stack:** Rust 1.100.1 (`scaas-sdk`, `scaas-rpc`), alloy 2.6; Python 3 stdlib (the gas generator, the mutant
runner); Foundry 1.9.0 and anvil only for the round end's local e2e.

**Spec (the authority):** [L4 SDK](../specs/2026-11-30-zether-anonymity-sdk.md) (ZAP-0052, ZAP-0056, ZAP-0059,
ZAP-0060, ZAP-0077, ZAP-0078). Read with it: the [overview](../specs/2026-11-30-zether-anonymity.md) (ZAP-0071 build
order (b), ZAP-0079, ZAP-0080), the [`ua-rs` layer](../specs/2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0053,
ZAP-0074 … ZAP-0076, ZAP-0087) and the [contract](../specs/2026-11-30-zether-anonymity-contract.md) (§5, ZAP-0054,
ZAP-0066, ZAP-0084, ZAP-0048) for what this layer consumes, the
[node spec](../specs/2026-12-08-zether-anonymity-node.md) only for the door a wallet uses (ZAP-0089 … ZAP-0091), the
component doc [scaas-sdk.md](../../clients/scaas-sdk.md) (CLI-SDK-0008, -0009, -0010, -0011, -0013, -0018, -0019),
the [L3 plan](2026-12-09-zether-anonymity-l3.md), the L2 plan `2026-12-05-zether-anonymity-l2.md` (on branch
`zether-pool-l2` until it merges), and three cross-layer specs, final and not reviewed again:
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3, OPL-0001 … OPL-0009),
[before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4, BCF-0001 … BCF-0007, with the draft
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)) and [refusal parity](../specs/2026-12-08-refusal-parity.md) (S6).
The verdict wire fixture (S5) is PQZ's and is not read: the Zether spec points to it nowhere. The specs are not
reopened here: a task cites a rule by id and does not restate it. Where a spec is silent or contradicts code the
plan lists the point ([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing. The owner's
rulings of 2026-12-09 on the first list are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)).

**Spec revisions it follows:** the L4 spec and the overview as on branch `specs-l2-l7` at `11fbe1b27` (with the
Changes of 2026-12-09 to ZAP-0052, ZAP-0077 and ZAP-0078); S3 revision 5 with its Changes of 2026-12-09 (OPL-0001,
OPL-0007), S4 revision 5 with the owner rulings of 2026-12-08 and BCF-0001's Change of 2026-12-09, S6 revision 4; `docs/contracts/zether.md` CTR-ZTH-0005's Change
of 2026-12-08 as on `zether-pool-l2` at `e5723d018`.

**Branch:** `zether-pool-l4`, its own worktree from `dev` once L3 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what L4 waits for

ZAP-0071's build order (b) and the spec's "Build when": this layer is built once the `ua-rs` layer is merged and
reviewed clean. State on 2026-12-09: the L3 plan is written (29 tasks, none started); L2 Tasks 1–11 and 13–17 are done
on `zether-pool-l2`, Tasks 18–35 pending; the node's round has not started. **No task starts before L3 is
merged into `dev` and reviewed clean** (owner 2026-12-09, ruling 1); the last column says what each task reads, for
the entry check.

### From L3 (the [L3 plan](2026-12-09-zether-anonymity-l3.md), by its task numbers)

| L3 output | L3 task | Read here by |
|---|---|---|
| feature `zether` of `ua-rs` linking the pool crate, the measured cost | 1 | 1 |
| the public tree calls (note tree, association tree, an exclusion's `siblings`, an ASP list's root) | 2 | 4, 6, 7, 8, 22, 23, 26 |
| `poolVerifyRagequit` | 3 | 24 |
| the builders and both digests of every pool struct (a withdraw's context digest among them) | 4 | 18, 20–24, 26 |
| `smartcontracts/vectors/zether-pool/derivations.json`, the delivery, request and resend rows of `delivery.json`, the custody, payment-request and payer's-check rows | 5, 6, 7 | 3, 11–16 |
| the seed derivations and the spend handle | 8 | every call that takes a handle |
| the family-1 payment KEM key, its record's signature, `registration_args` building `attrs.paymentKems` | 9 | 10, 11 |
| the delivery's seal and open, the creator memo, the kept `ρ`; the sealed openings keyed `(pool, leafIndex)` | 10 | 5, 7, 9, 20, 21 |
| the wire forms, the payer's request checks, the published-request check | 11 | 14, 20, 21 |
| the issuance check, a payment request, a published request's signature | 12 | 13, 14 |
| the custody attestation | 13 | 15 |
| the view keys: tiers, export, import, handles | 14 | 16 |
| the proving keys from the release's transcript, checked against `POOL_TRANSCRIPT_SHA256` | 15 | 19 |
| the deposits (both), the withdraws (both), the ragequit and the cooperative exit's owner proof | 16, 17, 18 | 20–24 |
| the remaining signatures and the display check (ZAP-0075's terms refused when a shown term differs) | 19 | 11, 14, 20–24, 26 |
| `smartcontracts/vectors/zether-pool/state.json` (the pool's storage-word rows; L3's controller call 6) | 20 | 4, 6, 7, 9, 25, 27 |
| `poolScan`, `poolImport`, `poolRecover`, `zetherPoolDepositRead`, `zetherPoolLinkRead` | 21, 22, 23 | 7, 9, 27 |
| the commands and the closed surface; the facade makes no request | 24 | every task; 30 |
| L3's lines of the refusal table | 26 | 32 |
| L3 merged into `dev` and reviewed clean | 28 | every task (build order (b)) |

### From L2 (the L2 plan's task numbers) and from `dev`

| Output | L2 task | State | Read here by |
|---|---|---|---|
| the layout pin of `scaas.zether.pool` (`test/v2/layout/namespaces.json`) | 4 | done | 4 |
| ZAP-0010's counter in the pinned layout and the deposit records | 18 follow-up | done (UNAUDITED); its auditor's reader is L3 Task 23's | 4, 27 |
| the delivery record's form; the typed structs and their pins | 15, 16 | done | through L3 |
| the entries `mtxPoolDepositPublic`, `mtxPoolDepositHidden`, `mtxPoolWithdraw`, `mtxPoolRagequit`, the auditor link, `mtxPoolWithdrawHidden`, `mtxPoolSetAspRoot`, `poolExclude`, each with its errors by name | 17–24 | 17 done, the rest pending | 20–26 |
| the ordered pages (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings), `poolConfig()`, the relay table and the ABI | 26 | pending | 4, 6, 7, 17, 25 |
| the token against the merged router (`mtxZetherPoolExclude`) | 25 | pending | 26 |
| the deploy and link scripts (the local e2e's token) | 31 | pending | 34 |
| the measured gas rows in `clients/scaas-sdk/gas/reference/` and `smartcontracts/evm/test/vectors/sdk_gas/` | 32 | pending | 17 |
| the inner fee's beneficiary under CTR-ZTH-0005 and the gateway's native id under ZAP-0089 | 35 | in progress | 18, 21 |
| component docs with BUILT tags; L2 merged into `dev` | 33, 34 | pending | 33; every task |

Already in `dev`, read and not rebuilt: the registry's payment KEM record and published request (`setPaymentKemKey`,
`setPaymentRequest`, `paymentKemAt`, `paymentKemCount`, `paymentRequestLatest`, `paymentKemFamilies()`,
`UAPaymentKemSet`; Part S of the PQZ pool's L2 plan) with their gas rows (`src/op/gas.rs`,
`reference_has_the_payment_kem_rows`); the router's `UAZetherPoolExclude` op, which `src/surface.rs` lists under
`PLANNED` for this layer; the SDK's Zether calls (`src/confidential/zether.rs`), the paired request-trace tests
(`tests/confidential.rs`) and the fake chain (`tests/common/fake_chain.rs`).

### From the node

The door a wallet uses (ZAP-0089 the announce's `pool_tokens`, ZAP-0090 the `intent_id`, ZAP-0091 the status's
`reason`) is SPECIFIED and built in the node's own round. This plan builds its client side against the fake gateway,
serving the spec's fields; a run against a built node belongs to the round that lands second (controller call 7).

**Entry.** Task 1's first step records the merge SHAs of L2 and L3 in `dev` and their clean reviews; without them
the plan does not start.

## Global Constraints

- AGENTS.md in full; "Security", "Cryptography", "Node", "Clients and vectors", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `forge`, `anvil`, `npm`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop, no `anvil` left running. `cargo tree`, `deny`, `audit`, `metadata` may run in
  `systemd-run --user --scope -p MemoryMax=1G`.
- **No timing by an agent.** Prover time, the window's ceiling per prover target (ZAP-0060) and scan throughput are
  the owner's runs. A test that proves runs under the cap as it is; one that does not fit goes to the owner with the
  numbers.
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): every read that feeds a decryption, an acceptance, a
  recovery or a shown balance is storage words at one final block under the decryption-read rule
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); a failure of a scan, an open or an import is dropped on the
  device and causes no request, no log line off the device and no event that differs in time or count from the
  silent case.
- **No read keyed by a value of the wallet's notes** (ZAP-0056): pool reads are whole ordered pages from position 0
  or the reader's last position, the root rings, reads keyed by the reader's own UA and, for an auditor,
  the records of every hidden deposit on those pages (Task 27). Task 16 covers the watched UA and Task 14
  the public payee lookup. Each task that adds a read
  adds it to the request-trace test of Task 4 in the same commit.
- **The SDK pre-checks nothing the contract enforces** (ZAP-0077; owner 2026-12-01): a contract error reaches the
  caller under its own name (CLI-SDK-0013). The SDK refuses on its own, with zero sends, only what ZAP-0077's last
  column names. **The beneficiary of a confidential fee takes any UA** (CTR-ZTH-0005's Change of 2026-12-08): no code
  of this layer checks its kind; CTR-ZTH-0051's unshield recipient rule is the contract's to enforce.
- **Zero sends is counted:** every "zero sends" of a task is asserted on the fake chain's gateway counters and its
  RPC list's write counters, beside a positive control that sends.
- **Explicit parameters:** named, typed fields in every call, record and gateway body; the only `bytes` are a proof,
  a ciphertext, a key, a signature. Every untrusted decode (an ASP list, a handoff, a request, a gateway answer, a
  pointer list's length word) is bounded by length **and depth**, the length checked before any parse.
- **Every RPC consumer takes a list of nodes** (ARCH-POS-0015): reads fail over and never mix nodes; the majority
  option where the spec asks for it; a write sends the same signed bytes to every gateway chosen, **except** a
  relayer-bound entry, which goes to its relayer only (ZAP-0059, ZAP-0078).
- **Nothing private in clear:** `sdk.state` holds public data only; notes, lines, requests, dedications, kept
  attestations and checkpoints rest sealed (ZAP-0078). Task 5's hidden-set exception applies to every
  store, restart and export step in this plan. No secret crosses from `ua-rs`.
- **No gas figure in SDK code** (CLI-SDK-0009). A pool quote names its source and follows Task 17 when a row
  is missing. It makes no estimate request.
- **Byte formats move everywhere at once:** the SDK generates no pool vector file. If a task finds it needs a row no
  list holds, the row is added by that list's generator (`clientkeys`, `zether-pool-vectors`, L3's forge state
  writer) with every reader of ZAP-0079's table in one commit; no vector file is edited by hand.
- **Refusal rows** (S6): where the SDK reads a refusal list it runs every row, asserts the count and the exact code
  through its one code table (`src/error.rs`) and that nothing was produced (RFP-0004), and infers nothing (RFP-0005).
- **No test feature in a product build:** fixed randomness and raw forms only under `vectors` / `test-hooks` /
  `test-fixtures`; `python3 scripts/check_test_features.py` stays green.
- Zether ≠ PQZ in code, tests and prose. No consumer or client-specific name in the SDK or in `scaas-rpc`.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-zether-pool-l4-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task chosen by
  `ZPL4_TASK=<n>`, record `runs/2026-12-09-zether-pool-l4-<n>-mutants.txt`. Each mutant names its killing test and
  that test's failure text; "killed elsewhere" is a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit
  (the code, its passing tests, the task's mutant list) is made first; Step 5's mutants run against that SHA; a
  survivor's fix is committed, then the mutants run again; the last commit, `<title>: mutants`, holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): a task gives what a
  call must do and the tests that show it; names of types, fields, files and tests are the build's unless a spec
  fixes them (the call names of ZAP-0077's table, the refusal codes, the `ua-rs` calls).
- Every report on this code says **UNAUDITED**.

### Coverage until L6

Use the SDK's [interim coverage procedure](2026-12-09-pqz-anonymity-l4.md#coverage-until-l6) for the
ZAP-0077 calls. Check the two source inventories against the Zether calls as each lands, including Task 26's
typed router entry even with `zether-anon` off in the source scans. Use only Zether's own named exceptions
and the shared `Op::end_preview` and `Op::revise` entries (the latter Task 28's; re-review 7, Codex L6-15). Task 10's registration has no exception. In Task 32 verify
that removing a deferred method from either inventory fails by name and an unrelated method stays covered.
[L6 Tasks 2 and 13](2026-12-09-zether-anonymity-l6.md) replace these exceptions.

### Gate recipes

Follow [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md). For each implementation task record the red line
in its commit, run its own tests green, build the affected crates and run the applicable size gate. Stop at a
crossed size limit. Kill every task mutant locally as above. Expose the runner's lists in its module-level
`TASKS` for CI.

- **Tasks 1–19** close when all parallel work on reads, requests, custody, quotes and submission is committed,
  before Tasks 20–27 start.
- **Tasks 20–31** close after the last source change, including all of Tasks 29–31, before Task 32 checks
  the completed refusal table.

At each group end run every affected suite once at the default set. Include the applicable recipes below,
broad Clippy, G-deps and G-fmt. Commit the group's moved pins (including gas and test counts) separately with
old → new figures. Fix each failure in its own commit citing the responsible task's SHA. No PQZ set or gate
applies. Task 35 runs the full matrix and the whole-list mutant sweep on CI.

- If Task 5 builds the shared profile backend, run the full checks in
  [profile storage tests](2026-12-09-pqz-anonymity-l4.md#profile-pool-tests) once at the close of
  Tasks 1–19, before Task 20 starts.
- **G-sdk** runs in `clients/scaas-sdk`. Per task use CI's `scaas-sdk` features with `zether-anon` added
  (the pool cell). Run `../../scripts/capped cargo test --locked --features <cell>` with the task's test
  files or filtered library tests and build with those features. Keep the pool cell without `user-profile`
  for Task 5's plain-store test and its mutant. For profile-backed tests and their mutants use the pool
  cell plus `user-profile,test-hooks` (debug only), including Task 5's reopen tests, Task 6's
  checkpoint failures and Task 29's export check. Gate only the profile cases on these features in mixed test files. Keep `test-hooks` out of
  release and binding builds.
  At group end run the affected suites and `../../scripts/capped cargo clippy --locked
  --all-targets --features <cell> -- -D warnings` in both pool cells and CI's original cell. For changes
  outside the feature include CI's cell without `evm` and the affected library, `account_ops`,
  `confidential`, `confidential_pqz`, `history`, `completeness` and `feature_tree` suites where they apply.
  For Task 10 also test and build with `--features vault,account,wallet,zether,zether-anon,admin`.
  In this build without `pqz`, run `registration_without_pqz_signer_refused` red then green and use
  the same features and filter for `reg-missing-signer-family-dropped`. Assert the test ran.
  Keep the default registration with both signers in the pool cell.
- **G-rpc** runs the task's own tests and build in `clients/scaas-rpc` with all features. At group end
  run its full `cargo test --locked --all-features` and Clippy through `scripts/capped`.
- **G-trace** runs the task's own request traces as each read or class lands. At group end run Task 4's
  full trace suite and, once built, Task 29's paired traces.
- **G-gas** (Task 17): `python3 gas/generate.py --check`, `python3 gas/test_generate.py`, and the forge reader of
  `sdk_gas/` if a row moved.
- **G-wasm** retains CI's `scaas-sdk-wasm` check and JS binding Clippy at both group ends. Also check
  `wasm32-unknown-unknown` with `zether-anon` added to CI's SDK features. In Task 30 and at the second group
  end run the three fake-clock tests with `../../scripts/capped cargo test --locked --features <pool cell>
  --lib wasm_preview`. Use that filter for the three cases in the shared BCF-0006 harness, selecting the
  production wasm32 scheduling path. Assert all three ran. Task 30 runs its mutants through the same path.
- **G-bind** uses the [shared SDK gate recipe](2026-12-09-pqz-anonymity-l4.md#gate-recipes) for every new
  call and every change to an exported type, including `SdkError`, `RegisterAttrs` and events.
- **G-deps** (group ends): `cargo deny --locked check` and `cargo audit` for
  `scaas-sdk` and `scaas-rpc`; `python3 scripts/deps_current.py`; `python3 scripts/check_test_features.py`.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language. **G-refusals:** `python3 scripts/vector_refusals.py --check` once
  that script exists (the L3 plan's controller call 8).
- **G-round:** Task 35.

## Review Focus

1. **A read that names a note.** One `poolNullifier`, `poolDeposit`, `poolCredit` or `poolAuditorLink` call with a
   value of the wallet's own, or a page chosen around its own position, tells the node which note is whose (ZAP-0056).
   The review reads every request the layer can make, building an entry and following it included (Tasks 4, 25).
2. **A decryption result that leaves.** A scan's drop, an import's refusal, a hidden deposit's refused preview: no
   request, event or stored record may differ by it before the holder confirms (Tasks 7, 9, 21, 29).
3. **A payment made to a key the payee does not hold.** By UA alone the payer trusts what it verified itself: both
   records' signatures under key data hashed to the UA, the chain word and the token, the stored `kemPk` against its
   hash, the `msig` rule's node count (Task 14).
4. **Shown, then changed.** A rebuilt entry for another relayer, refreshed exclusion siblings, a re-proved withdraw: each new fee
   or term is shown and confirmed again unless the first confirmation covered it (Tasks 22, 26, 28).
5. **An operation shown as failed or cancelled while it may land** (ZAP-0077 "No pool operation has a cancel";
   OPL-0008): two attempts of one nullifier, one lands (Tasks 25, 28).
6. **A refusal that is only a runtime flag.** `AnonTierRefused` must follow from the handle's type in `ua-rs`; the
   SDK adds no flag a caller could set (Task 16).

## File Structure

Roles are the spec's; names and homes are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `.github/workflows/ci.yml` | both SDK pool cells and their header lines | 1 |
| `clients/scaas-sdk/Cargo.toml`, `Cargo.lock`, `src/lib.rs` (the feature bit), `src/error.rs`, `tests/feature_tree.rs` | feature `zether-anon` (it takes `zether`), its bit in `Sdk::features`, the refusal codes, the `[[test]]` rows | 1 |
| `clients/scaas-sdk/src/confidential/` (new files beside `zether.rs`, under the feature) | the pool's reads, checkpoints, scan, notes, requests, dedications, custody, view keys, the entries' prepares | 4–16, 19–24, 27 |
| `clients/scaas-sdk/src/confidential/read.rs`, `words.rs` | the reading layer reused; the pool's word sets | 4 |
| `clients/scaas-sdk/src/op/{prepared.rs,quote.rs,gas.rs,submit.rs,follow.rs,state.rs,handoff.rs}` | the pool classes in the pipeline: their prepared values, quotes, rows, terminal facts, attempts | 17, 18, 25, 28, 29 |
| `clients/scaas-sdk/src/account/{register.rs,sponsor.rs}`, `src/account/register_tests.rs` | `RegisterAttrs`' payment KEM field, the auto-split's entry steps, the repair | 10 |
| `clients/scaas-sdk/src/admin.rs`, `src/surface.rs`, `tests/completeness.rs` | the issuer's and the ASP's calls; `UAZetherPoolExclude` out of `PLANNED` | 26 |
| `clients/scaas-sdk/src/events.rs`, `src/watch.rs`, `src/lib.rs` (`heavy`) | the pool's events; the watch pause on wasm32 | 30, 31 |
| `clients/scaas-sdk/gas/{inputs.json,generate.py,test_generate.py,reference/}` | the row key's `variant` field, only where L2 Task 32 left it out | 17 |
| `clients/scaas-rpc/src/node.rs` (and `src/http.rs`, the transcript's fetch) | the announce's `pool_tokens`, the status's `reason`, a post to one named gateway; the transcript's fetch through the node list | 18, 19 |
| `clients/scaas-sdk/tests/` (new files), `tests/common/fake_chain.rs`, `tests/confidential.rs`, `tests/e2e.rs` | the tests; the fake chain's pool token built from `state.json`, its request record, its lying modes | every task |
| `docs/superpowers/specs/2026-12-08-confidential-op-lifecycle.md` | the pool's rows in the machine (OPL-0001) | 2 |
| `docs/clients/scaas-sdk.md`, `docs/decisions/`, `docs/superpowers/specs/README.md` | the rules written in, status tags | 33 |
| `scripts/vector_refusals.py` (its table lines, when it exists) | RFP-0008's lines for the SDK's readers | 32 |
| `runs/2026-12-09-zether-pool-l4-*` | the mutant runner, its records, the baseline, the summary | every task |

## Controller calls (the owner may override each)

1. **Names and homes.** The files under `src/confidential/`, the record and field names, the test file names, the
   branch `zether-pool-l4`. The spec names the calls, the refusals and the roles.
2. **Rules of the SDK that are not the pool's are built once.** Some rules this plan reaches bind every confidential
   class or both pools: the payment KEM entries at registration (ZAP-0054: one row for both families), the cells and
   interruption tests of S3 for classes without a verdict, the paired traces and the wasm32 pause of S4. The first L4
   round that reaches one builds it; a task here starts by reading the tree and, where the rule is there, adds only
   the Zether pool's rows and tests. Nothing of the PQZ pool is built or tested here.
3. **The pool's slot constants come from where `scaas.zether`'s come from.** The SDK takes the layout of
   `scaas.zether` from `zether-prover` (`state::ROOT`, `state::LAYOUT`, no cryptography called). The pool's namespace
   constants are taken the same way from the crate that holds them after L3 (the pool crate or the facade), and Task
   4 pins them against `test/v2/layout/namespaces.json` and `state.json`. The SDK writes no slot arithmetic of its
   own beside that table.
4. **The fake chain is extended, not replaced.** The pool token of the tests is `tests/common/fake_chain.rs` loaded
   with the words of L3's `state.json`, with a record of every request (method, parameters, endpoint) and the lying
   modes of ZAP-0077's tests. A real token runs only in the local e2e (Task 34).
5. **The SDK generates no pool vector row.** The SDK is a reader in ZAP-0079's table. Its own refusals (ZAP-0077's last
   column) are pinned by its tests and mutants, as ZAP-0077's "Tests" paragraph asks, not by a new list.
6. **The rules of S3 that exist only for a verdict are not built here** (OPL-0003's verdict clock, OPL-0004's and
   OPL-0006's attach rows, OPL-0005, OPL-0008's Pending and expired-verdict sentences, OPL-0009): no Zether class
   has a verdict. They belong to the PQZ pool's L4 plan. This plan only pins that a pool row answers `Argument` to
   `drop_unsent` (Task 28) (2026-12-09).
7. **The node's door: L4 builds against the fake gateway** serving ZAP-0089 … ZAP-0091's fields (Tasks 18, 34);
   the run against a built node is done by the round that lands second (2026-12-09).
8. **The named call is the prepare.** `zether_anon_withdraw` and its siblings are the prepare of their class and
   answer the prepared value, which is reviewed, quoted and submitted as every operation (2026-12-09).
9. **The fee's beneficiary gets no display line of its own** (the L3 plan's controller call 9): the SDK shows what
   `ua-rs` checks, every decoded named field (CLI-TUI-0002); Task 21 adds no check (2026-12-09).
10. **The registration carries both KEM families by default** (ZAP-0076's and PQP-0115's "both by default"), the
    row built once (controller call 2) (2026-12-09).
11. **The dummy record's input on a deposit with a payee** is refused `Argument`, zero sends: ZAP-0052's Change
    gives the input to a self-deposit, and a deposit with a payee writes its real record (fail closed).
12. **The group id's name** (OPL-0001's Change of 2026-12-09) is this plan's, with the other names of call 1.

---

## Part A — the frame

### Task 1: Baseline: feature `zether-anon`, the refusal codes (ZAP-0077 first paragraph)

**Files:** Modify `clients/scaas-sdk/Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/error.rs`,
`tests/feature_tree.rs`; Create `runs/2026-12-09-zether-pool-l4-baseline.txt`

**Waits for:** L3 and L2 merged into `dev` and reviewed clean, their merge SHAs recorded in this task's record
(ruling 1); L3 Task 1.

**Required properties:** feature `zether-anon` takes the SDK's `zether` and adds no dependency of its own; a build
without it has none of ZAP-0077's calls (review Z-11) and one with it has its bit in `Sdk::features`, the next free
one; every refusal of ZAP-0077's last column that the SDK owns has one stable code in the SDK's one code table,
spelled as the spec spells it (`KemKeyNotOwn`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`,
`AnonRequestForeign`, `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`, `HandoffMismatch`,
`AspListRefused`, `OpeningRefused`, `CustodyAttestationRefused`, `AnonTierRefused`, `RegistryReleaseUnsupported`);
`GasAboveTxCap`, `GasAboveBlockShare`, `GasFieldUnknown` and `Argument` are the existing codes, reused; a code of
`ua-rs` or of the contract keeps its own name (CLI-SDK-0013). Reuse any shared codes already present,
including `HandoffMismatch` if PQZ L4 Task 32 ran first.

**Restated from the spec (round 2):** ZAP-0077's refusal list gains `ViewKeyCheckUnconfirmed` (an imported view handle whose `check` is not yet confirmed; verdict Z-1) and `AnonRecipientKeyMismatch` (`Y_rcpt` not the recipient UA's key, the prover's refusal, ZAP-0065; round-2 review Z-13); both join the refusal codes and Task 32's table.

- [ ] **Step 1:** record, before the change, for the pool cell's base (CI's list): the release size of the SDK's
  size probe (the method of `clients/scaas-sdk/runs/2026-11-17-scaas-sdk-t42-evm-size.sh`) with and without `zether`, so ZAP-0077's stated
  cost (the pool crate and its second arkworks major reach every build with plain Zether) is a number.
- [ ] **Step 2: tests:** `feature_tree.rs` gains the feature (its bit, what it takes, no call of the pool's without
  it); `every_pool_refusal_has_one_code` (each name above answers from the code table, once). Red: the feature and
  the codes do not exist.
- [ ] **Steps 3–4:** add them; G-sdk for the new feature and code tests with and without the feature.
  Regenerate changed exports under G-bind. Add both G-sdk pool cells to `ci.yml`'s `scaas-sdk` job and header.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=1`): `feat-anon-without-zether` (the feature no longer takes `zether`) and
  `code-two-spellings` (one code answered under a second spelling), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L4 T1: feature zether-anon, refusal codes, baseline`.

**Closes:** ZAP-0077's feature sentence and its stated cost, measured.

### Task 2: The pool's operation classes in the machine (S3, OPL-0001)

**Files:** Modify `docs/superpowers/specs/2026-12-08-confidential-op-lifecycle.md` (§2's table, §4's columns, §5's
cells). A spec edit: written by a fresh Fable agent ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)), not by the
agent that builds Tasks 18–28. No code.

**Rulings it writes in** (5, 6, 7; OPL-0001's and OPL-0007's Changes of 2026-12-09 state them, this task writes
the rows). OPL-0001: a class "names its states from §3 and adds its columns to §4 and its row to §2 before it is
built", so Tasks 10, 11, 14, 18 and 20–28 wait for the reviewed page.

**Required properties of the page after the edit:** one row of §2 per Zether pool class (the signed entries: both
deposits, the ragequit and its cooperative form, the ASP root, the exclusion direct and relayed; the proved entries
without a holder signature: both withdraws; the registry writes of ZAP-0077: a KEM version, a published request),
each saying whether its `prepare` decrypts (ruling 7: both withdraws, the ragequit, the cooperative exit's proof
and the hidden deposit do; the public deposit, the ASP root, the exclusion and the registry writes do not) and that
it has no verdict; for each class the states of
§3 it can be in (no class has Pending or Committed: no verdict exists) and which §4 steps it has; in §5, each call's
cell for those classes, with ZAP-0077's facts: no pool operation has a cancel (the row "cancel of the lane's nonce"
is "—" for an entry with no lane nonce of the user's), `hand_off` and `drop_unsent` answer `Argument`, an operation
ends on ZAP-0077's terminal facts; what a lane is for each class (OPL-0005: "what the nonce view is read with"; a
withdraw has none). ZAP-0059's attempts are one row each, sharing the group id (ruling 5): the page gains that
field and no state. No row is signed and held for a chain fact (ruling 6): a second step is its own row, created
when it is signed.

- [ ] **Step 1:** write the rows from ZAP-0077, ZAP-0059, ZAP-0060 and ZAP-0084, each cell pointing at its rule.
- [ ] **Step 2:** G-docs; commit `specs S3: the Zether pool's operation classes (OPL-0001)`. A review of the edit
  follows the skill `scaas-review` before any of those tasks starts. The reviewer is a different agent.

**Closes:** OPL-0001 for the Zether pool's classes (the page; the cells' tests are Task 28's).

### Task 3: The SDK as a reader of L3's rows (ZAP-0079's "the SDK" column; S6)

**Files:** Test new files under `clients/scaas-sdk/tests/` reading `smartcontracts/vectors/zether-pool/`
(`derivations.json`, `delivery.json`, `typed.json`, `keys-release.json`, `proofs-release.json`,
`srs/eip4844-2p15.json`) and `smartcontracts/vectors/ua/` (`portable.json`, `nested.json`, `payment_request.json`)

**Waits for:** L3 Tasks 4–7, 9, 11, 15, 24.

**Required properties:** each list ZAP-0079 gives "the SDK" as a reader is read by an SDK test through the same
`ua-rs` call the SDK's product path uses, never through a second implementation in the SDK: the derivation rows (the
view-key wire form by tier and scope with its malformed forms), the typed rows (both digests), the delivery, request
and resend rows with their malformed forms, the registration calldata rows with zero, one and two
`UAPaymentKemAttr` entries, the release rows (the transcript's sha256, one proof per circuit verified under the
release keys). A refusal list is read by RFP-0004 and RFP-0005: every row, the count asserted, the exact code,
nothing produced, no outcome inferred.

- [ ] **Step 1: tests,** one per list; the count of each list asserted. Red: the reader finds no call path (compile
  error) or, for a list L3 has not written, no file.
- [ ] **Steps 2–4:** the thin call paths the readers need and nothing more; green; G-sdk (the pool cell, with
  `vectors` where a row needs fixed randomness, as CI's `vectors` line).
- [ ] **Step 5: Mutants** (`ZPL4_TASK=3`), S6 §6's rows on a scratch copy of one list per file: one outcome
  replaced by another valid code, one row of an unknown shape appended; the SDK's reader goes red on each (the code,
  the count).
- [ ] **Step 6: Commit** `zether-pool L4 T3: the SDK reads the pool's rows`.

**Closes:** ZAP-0079's SDK column; RFP-0004 and RFP-0005 for the SDK's readers.

## Part B — reads, records, scanning

### Task 4: The pool's reads and their request trace (ZAP-0056 "Integrity", "Which block", "Privacy"; ZAP-0078 "Reads")

**Files:** Modify `src/confidential/read.rs`, `words.rs`, new pool read code; `tests/common/fake_chain.rs`; Test a
new `tests/` file

**Waits for:** L3 Tasks 2, 20 and L2 Tasks 4, 26 and the Task 18 follow-up.

**Required properties:** every pool read that feeds a scan, an acceptance, a recovery or a shown value is storage
words (and SSTORE2 code) at the pinned layout, at one **final** block, under the decryption-read rule (named or
default nodes; discovered nodes only under the majority option with at least three). Reads are whole ordered pages
from position 0 or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the
root rings) and reads keyed by the reader's own UA (its Zether account and its transfer records, `poolNonce(ua)`,
its payment KEM versions). For Task 27, include every hidden deposit's transfer and auditor words under
ZAP-0056, using the ordered record in the layout with ZAP-0010's counter. The root of a page run is rebuilt by `ua-rs`'s tree call and accepted only against a
root of the ring read the same way. For the initial proof and each rebuild, pin both windows at one **head**
(ZAP-0056). Have L3 check the leaf pages since the last final checkpoint against the newest `poolRoots()`
root and supply the note path. Under `CHAIN_DERIVED` read `poolDeposits` from that checkpoint, restarting at
position 0 if the head's `assocEpoch` differs. Rebuild the association tree through L3, check its root
against the newest `poolAssocRoots()` root and take the label's path there. Under `NAMED_ASP` use Task 8's
verified lists against `poolAspRoots()` at that head. Never decapsulate or update displayed state from head
reads. The fake chain records every request.

- [ ] **Step 1: tests:** `pool_reads_are_whole_pages` (over a scripted wallet history, no recorded request carries a
  nullifier, label, leaf index or change index of the wallet's notes outside a whole page; a keyed view call in the
  trace fails it; the trace grows with each later task); `pool_reads_at_one_final_block` (a page run spans one
  block hash); `head_root_is_not_shown` (a note in a non-final block is in no shown state); the lying-node fixture:
  a leaf page altered (refused: it rebuilds no ring root), a root withheld, two nodes that disagree under the
  majority option, the honest node as positive control. Check `slots_equal_the_layout_pin` (controller call 3).
  With the note window valid, alter only the association pages and reject the mismatch. Advance the epoch
  with an exclusion behind the cursor and assert a reread from zero, incremental reads at unchanged epoch.
- [ ] **Steps 2–4:** red, implement over the reading layer, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=4`): `read-views-not-words`; `read-latest-not-final`;
  `read-root-unchecked` (a page run accepted without the ring check); `read-keyed-nullifier` (one `poolNullifier`
  call added), `read-plain-purpose`, `head-association-unchecked` and `head-epoch-ignored`. Kill each with
  the corresponding trace or root assertion.
- [ ] **Step 6: Commit** `zether-pool L4 T4: pool reads and the request trace`.

**Closes:** ZAP-0056's integrity, block and privacy paragraphs (the reads); ZAP-0078's reads sentence.

### Task 5: The sealed records (ZAP-0078 "Kept"; ZAP-0059's cache rule)

**Files:** new pool store code under `src/confidential/`, operation storage and session lock handling. Test a new `tests/` file

**Waits for:** L3 Task 10 (individually sealed entries).

**Required properties:** the records ZAP-0078 lists (each note with its line; each outgoing deposit for another
owner; the wallet's labels, deposit records and checkpoints; each paid payment request with the payee's `kemPk`;
unrequested notes, apart; each signed `setPaymentRequest` until it lands or is dead; a cosigner's approved role-2
attestations; the dedications with their display data) rest sealed, never in clear and never in `sdk.state`.
**Storage** (ruling 2, ZAP-0078's Change of 2026-12-14, [L3 controller call 12](2026-12-09-zether-anonymity-l3.md#controller-calls-the-owner-may-override-each)).
`ua-rs` seals each entry separately. For ordinary accounts store each returned entry in the SDK's `SecureStore`
under its scope and public name, including both label and built leaf for an outgoing deposit. Keep pool items separate by
`chainUid:ua:token` and pool. The SDK passes openings back to the facade sealed and holds no sealing key. No pool call
needs `user-profile`. In a profile use [CLI-UPR-0019's Zether tree](../../clients/scaas-sdk.md#pool-manifests).
Follow the [checkpoint commit rule](../../decisions/ARCH-POS-0031.md#delivery-coverage).
Select only the entries for the requested line or positions and the heads to follow, within L3's length and
count bounds per command. Follow additional lines in further calls over the same pages. Keep a sealed head
without a value for an unknown or above-bound line and exclude it from proving.

**Hidden sets** follow [CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004) and ZAP-0078.
Keep every record above, the box, public names, caches, issued indices, confirmations, dedications and all
operation rows (including pending writes) in the session only. No disk write, profile export, log, event or
watch cursor may reveal activity. At lock list the operations still in flight to the holder, then discard
the entire session. On reopening recover from the seed and require dedication confirmation again.

The balance cache follows CTR-ZTH-0019 and CTR-ZTH-0024. A write uses compare-and-swap on the item's revision. A
profile export carries what [CLI-UPR-0018](../../clients/scaas-sdk.md#CLI-UPR-0018) rules and nothing of a preview
never confirmed.

**Restated from the spec (round 2):** ZAP-0078 keeps an imported view handle's `check` confirmation with the handle in the sealed store, absent until `zether_anon_view_key_check_confirm` (verdict Z-1); test: the confirmation still there after the profile is closed and reopened, dropped at lock in a hidden set.

**Restated from the spec (2026-12-14; the PQZ re-read's class A-4):** the records of this task are sealed and opened through `ua-rs`'s record form (ZAP-0074 "The SDK's own records"; L3
Task 10), under a pool's scope or, for the dedication list and a cosigner's role-2 attestations, the UA's; the
openings stay kept entries the SDK never opens. Tests: `ua_scope_records_survive_reopen_without_a_token` (a role-2
attestation and a two-chain dedication list, over a plain `SecureStore`); mutant `store-ua-record-under-a-pool-scope`
killed by it. The UA's scope is the spend handle's alone (ZAP-0074; fix re-read Z-3): a view handle is per pool and keeps its
dedication list under its pool's scope; test `imported_view_handle_dedication_list_reopens_under_its_pool_scope`.

- [ ] **Step 1: tests:** each record kind written, the SDK reopened over the same store, read back equal; the raw
  stored bytes hold no label, value, UA of a payee or `kemPk` in clear (a byte search, with a clear-store positive
  control); two tokens of one chain and two chains of one chain id kept apart; a conflicting write refused and
  retried; `pool_records_without_user_profile` (an `Sdk` over a plain `SecureStore`, built without `user-profile`:
  every record kind and individual entry written, reopened and read back), `pool_records_with_user_profile`
  (repeat the same cases over a profile's store in G-sdk's profile cell),
  `sealed_entries_survive_reopen` (store more lines than one command takes, reopen and retrieve the first and
  last entries separately), `only_requested_entries_per_call` (check each selection against the positions
  requested and the command bound, including the second batch over the same pages). With the original
  delivery withheld after reopen, the facade still finds the entry for proving against the canonical words.
  In `hidden_pool_session` write the same records and a pending row, count persistent writes including
  keys and `sdk.state`, and assert zero throughout, including lock. Check the in-flight list and empty
  reopened session. An ordinary account writes and reopens its records. Task 31 repeats with live calls.
  Include the [profile storage tests](2026-12-09-pqz-anonymity-l4.md#profile-pool-tests) with
  Zether entries. If building the backend first, include its two-root split and re-seal test and mutants.
  Task 6 tests checkpoint publication.
- [ ] **Steps 2–4:** red first, implement the shared `clients/scaas-profile` changes if first (controller
  call 2), then the SDK records over the existing store interfaces. Run G-sdk's task checks and the
  linked focused profile checks. Leave the full sweeps to group close.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=5`): the linked profile storage mutants, `store-key-without-chain-uid`,
  `store-record-in-sdk-state`;
  `evict-oldest-entry` killed by `sealed_entries_survive_reopen`, `pass-whole-store` by `only_requested_entries_per_call`,
  `store-needs-profile` (`pool_records_without_user_profile` red). Kill persistence of a hidden entry name
  or operation row and omission of the lock listing with `hidden_pool_session`.
- [ ] **Step 6: Commit** `zether-pool L4 T5: sealed pool records`.

**Closes:** ZAP-0078's "Kept" (the container); ZAP-0059's store sentence.

### Task 6: Checkpoints (ZAP-0056 "Checkpoints")

**Files:** the pool read and store code; Test a new `tests/` file

**Waits for:** Tasks 4, 5.

**Required properties:** a wallet checkpoint (the last position per list) is bound to the final block it was read at
(number and hash) and to `assocEpoch`; every incremental read runs at one final block, a long one in runs of one fixed size and, when the node no
longer serves that block, on under a newer pin with the whole checked at the last one (ZAP-0056's Change of
2026-12-23: no history is refused for its length); when `assocEpoch` moved the
`poolDeposits` pages are reread from position 0 at one block and accepted only when the association tree they give
(the facade's tree call) equals that block's association root; a checkpoint whose block is no longer canonical is
discarded with the notes, lines and spend states read under it, and every list is reread from position 0 (owner
2026-12-22; no earlier checkpoint is resumed from). Before
display, counting or use, give `ua-rs` the canonical leaf words and count for kept entries, including replacement
openings. Treat an entry the facade marks stale as ZAP-0078's "not yet visible is not stale" says (Task 7's
addition of 2026-12-22): a reopenable entry deleted, an imported or outgoing one kept and marked unused. Seal ZAP-0056's delivery coverage and its
content evidence with the checkpoint and restore them with the matching local state. Apply the
[replay read policy](../../decisions/ARCH-POS-0031.md#delivery-replay-policy) before reusing any cached input.

- [ ] **Step 1: tests** (ZAP-0056's checkpoint vectors): an exclusion behind the cursor with no deposit after it,
  the note shown excluded on the next scan; a checkpoint on a block reorganised away discarded; a rereading whose
  pages do not give the block's association root refused. In `replay_rechecks_kept_openings`, reuse a position
  for another leaf. Assert no stale note, balance or proving input and removal of the stale reopenable entry. Replay with
  the same leaf as the control. Task 9 repeats the test with a replacement opening, which is kept and marked unused, never removed. Roll back a covered
  delivery position, reuse it on the new branch and assert that the replacement is uncovered.
  In `checkpoint_survives_store_failure` reuse Task 5's boundary fixture on a plain store and a profile.
  Fail entry 65,537 and, separately, the checkpoint write just before publication. Reopen on the prior
  revision. Then inject a directory sync error after the plain store's checkpoint rename and an anchor
  write error after the profile manifest is published. Leave the published files in place and verify
  the new revision on reopen, including anchor recovery under [CLI-UPR-0028](../../decisions/CLI-UPR-0028.md).
  Each failure must return the injected error, no partial results and zero sends. Compare entries, line
  heads, cursor and key coverage including content evidence against the same complete revision. Test
  each retry twice from separate fixtures, once after reopen and once in the same SDK session.
  Count checkpoint publications across failure and retry. Require exactly one for the range, before
  the error if the new revision survived and on retry otherwise. Match the successful scan's results
  with no duplicates and zero sends. After the same-session retry of the anchor write failure, before
  any reopen or other write, assert that the file anchor and the configured keychain anchor match the
  surviving manifest (CLI-UPR-0028; re-review 4, Z-17, Z4-31).
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=6`): `ckpt-epoch-ignored`; `ckpt-hash-unchecked`;
  `ckpt-assoc-root-unchecked`, `reuse-opening-before-replay` each killed by its test.
  The failed-write cases kill early checkpoint publication, exposing an uncommitted head and retrying
  from the old cursor after the new checkpoint survives. The same-session anchor assertion kills
  `retry-skips-anchor-reconcile` (the checkpoint reloaded without applying the anchor rule).
- [ ] **Step 6: Commit** `zether-pool L4 T6: checkpoints`.

**Closes:** ZAP-0056's checkpoint paragraph.

### Task 7: `zether_anon_scan`, `zether_anon_notes`, recovery, the note states (ZAP-0056, ZAP-0077, ZAP-0078)

**Files:** new scan code under `src/confidential/`; Test new `tests/` files

**Waits for:** Tasks 4–6; L3 Tasks 14, 21, 22.

**Required properties:** after validating each family-1 key's coverage against the read under ZAP-0056,
hand every record beyond the retained prefix to `poolScan` with the words read, including older pages
for each usable key. Keep each accepted note.
A failed open adds no request, event or note. A completed nonmatch counts toward ZAP-0056's coverage.
On a handle that returns the nullifier a note found spent is followed to its change leaf (ZAP-0053 (2))
and dropped only when no leaf matches; on an incoming handle it stays receipt-only. A fresh install recovers with
`poolRecover` from whole pages alone, against a node that serves no logs. Before a received note is shown its label
is checked in the pages held (`CHAIN_DERIVED`: not `excluded`; `NAMED_ASP`: ZAP-0026's spendability against the ASP
window; `CREATOR`: revocable by the named depositor until withdrawn, and while the token is paused the two
sentences ZAP-0059 asks). `zether_anon_notes` answers the states of ZAP-0078 and nothing else: spendable;
spendable using an older root, at risk; excluded, or no verified witness, with its exit; revocable; locked for
another owner under an exclusion, with the cooperative exit; outgoing; unpassed. By tier: the full tier's notes are
"watched", never spendable, with ZAP-0078's `unknown` and `unverified` values; the incoming tier's are "received;
this handle does not report spend status", never a balance. A note is shown as received only from final blocks. A
scan and an import of one note merge to one by `(pool, leafIndex)`.

For each `poolRecover` continuation give L3 the previous run's requested leaf words and the tree's leaf
count from one canonical final read. Under `CREATOR` include each change's leaf word, the ordered delivery
pages, their first record's ordinal and the total delivery count from that read (L3 Task 22). On `waiting`
preserve the sealed head unchanged. Retry it with the missing evidence from the same read before advancing.
Never infer own change from a partial page or treat `waiting` as `not followed` or a fault. Replace a
superseded head only once L3 resolves the change.

**Added (spec fix 2026-12-22; ZAP-0078's and ZAP-0056's Changes of that day).** "The previous run's requested leaf
words" above reads as the words named by index of ZAP-0074's Change. Required properties: a line is kept as a line
record (the record form's own kind, not a deposit's) with its live nullifier and its spends' ordinals; a scan from
a checkpoint matches the kept nullifiers against the new spend records locally and hands `poolRecover` only the
matched lines' entries, records and named words, again until nothing matches; no root input is handed for a kept
line; the named words come from whole pages (the final read, or pages kept under a canonical checkpoint); a discarded checkpoint rereads every list from position 0; the scan
tries every family-1 version of the UA's registry list at the final block, the list's length bounded first (the
`namespaces.json` rows for `UAStore` are L2's to add; until then the constants are `ua-rs`'s). Tests:
`scan_follows_lines_across_scans` no longer ignored; a line spent twice between two scans; the reorganised
checkpoint with a line advanced past it; versions 1 and 2 with a delivery under 2 found; no read keyed by a
position in the recorded trace of each. Mutants: only the first match followed; the first
listed version alone tried.

**Added (fix of 2026-12-22 after the review of that Change; ZAP-0078, ZAP-0056).** Required properties: the live
nullifier rests sealed in the line record and appears in no log, event, trace or request; an incoming handle keeps
no line record; **the loop ends**: a line is matched again only when the run returned a nullifier other than the
one handed, a line returned waiting or as it was is handed once more with the named evidence from the same read
(this bounds "retry it with the missing evidence" above), then committed as waiting with its record's ordinal,
shown waiting, and matched from that ordinal by the next scan: at most two continuations per spend record of the
ranges matched; **a record behind its checkpoint**: the checkpoint (Task 6's record) carries ZAP-0078's
`linesDigest` over the live and waiting line records and their entries, written in their commit and taken again
before any match, and a difference drops the pool scope's line records, head entries and checkpoint and rereads
from position 0; the version
list is read under ARCH-POS-0015's decryption-read rule and a list above the bound refuses the scan. Tests:
`scan_rereads_when_a_line_record_is_behind_its_checkpoint` (an entry and line record of one spend earlier put back
under the newer checkpoint, over a plain `SecureStore`: a reread from 0, the note shown spent; the untouched store
scanning from its checkpoint with no reread, the control; red before the digest: the note shown live);
`scan_rereads_when_a_line_record_is_missing`; `whole_store_put_back_scans_on_from_its_checkpoint` (the same notes
as a fresh wallet's, no reread from 0); `scan_ends_on_a_line_returned_waiting` (the delivery evidence under
`CREATOR` neither kept nor read, an opening imported there whose note was spent below the checkpoint: the
continuations counted, at most the bound, the note shown waiting, never live; the next reread from position 0
follows it; the same import under `LINEAGE` followed at once, the control);
`incoming_handle_keeps_no_line_record`;
`live_nullifier_in_no_log_or_request` (a byte search of the trace, the events and the logs, a planted value as the
positive control); `version_list_above_the_bound_refused_before_any_element` (the element reads counted at zero; a
list at the bound scanned, the control); `version_of_another_seed_skipped` (a group UA: the member's own versions
tried, the other member's skipped with no fault); `version_list_read_under_the_decryption_read_rule` (one node
leaving version 2 out: under the majority option the delivery found; that node alone under the default mode, the
control: not found, no fault shown). Mutants: `scan-skips-the-lines-digest`,
killed by the first; `scan-rematches-an-unchanged-nullifier`, killed by the waiting test's count;
`version-list-elements-before-length`, killed by the bound test.

**Added (fix of 2026-12-22 after the re-review, R1–R5; ZAP-0078's "what a match covers", "the spend records below
the checkpoint" and "a mismatch and a discarded checkpoint delete only what a reread writes again").** Required properties: **a
note is shown live only after its nullifier was compared with every spend record from its floor to the read's
spend count**, whichever call gave the line that nullifier (a continuation: one above the record that made the
change; a root at or above the starting checkpoint's leaf count: that checkpoint's spend count; any other root,
0), and is shown waiting until then; a waiting line is matched from its kept ordinal, so its record matches again
with no step of its own; an opening imported outside a scan (Task 9) is committed waiting from ordinal 0; the
spend records below the checkpoint come from the kept spend pages, never from a read; the line record gains no
field; **a digest mismatch and a discarded checkpoint delete
only line records, the checkpoint with its kept pages and head entries**, never an imported, outgoing or reopenable entry nor another
record of the scope, and the reread is handed the kept root entries; every commit that writes or deletes a line
record or its entry (Tasks 7, 9, a landed spend) writes `linesDigest` with it; the digest's bytes are
ZAP-0078's. Tests, each compared with a fresh wallet's scan of the same read, and each with the unspent case as
its control (the note shown live, so the test can fail both ways):
`waiting_line_resolved_is_matched_through_the_passed_pages` (the waiting line of the test above, its change spent
in a page that scan passed: shown spent after the reread from position 0);
`imported_opening_spent_below_the_checkpoint_never_shown_live` (shown waiting after the
import, spent after the scan); `later_version_delivery_spent_below_the_checkpoint_shown_spent`;
`gains_below_the_checkpoint_matched_from_kept_pages` (below); `digest_mismatch_keeps_imported_and_outgoing_entries` (a line rooted at
an imported opening and, under `LINEAGE`, an outgoing deposit's opening: after the reread the imported note shown
and spendable, the outgoing opening held, the head entries equal to a fresh wallet's; the same store with no
mismatch scanning from its checkpoint, the control); `import_between_scans_needs_no_reread` (the second scan reads
no leaf page below its checkpoint); `lines_digest_known_answer` (two fixed line records and entries; a third
record changing it). Mutants: `scan-matches-a-gained-nullifier-from-the-checkpoint`, killed by the first three;
`scan-reads-spends-from-a-kept-ordinal`, killed by the request-sequence test below; `mismatch-drops-every-entry`, killed by the
digest test; `import-commits-without-the-digest`, killed by the import test's page count.

**Added (fix of 2026-12-22 after re-review 2, S1–S4, and the owner's three rulings of that day; ZAP-0078's "what
a scan may read", "a read's own pages are whole", "a discarded checkpoint always rereads from position 0" and
"not yet visible is not stale").** **Removed, here and in the additions above** (owner 2026-12-22; owner: yes: a
discarded checkpoint always rereads from position 0; an imported or outgoing entry is never deleted): the cut of
a line to a surviving checkpoint and the restart of a line at its root, with
`reorganised_line_with_its_root_past_the_checkpoint_dropped_whole`,
`line_restarted_at_its_root_is_matched_from_zero` and the mutants `scan-keeps-a-line-rooted-past-the-cut` and "a
stale entry kept"; Task 6's "resume from the last canonical checkpoint" and "drop entries the facade marks stale";
the read of `poolSpends` from position 0 for a line, with
`spend_pages_below_the_checkpoint_read_from_zero_or_not_at_all`; the "evidence withheld, then served" setups.
Required properties: **the requests a scan, an import or a recovery sends, and their order, are a function of
the call, the checkpoint, the public state the read returns and the UA with its public registry records**, never
of the store's lines; the leaf pages and the spend pages below the checkpoint are always kept (owner 2026-12-22:
96 B a spend record, 32 B a leaf, accepted; Task 6's commit writes them with the checkpoint) and used only when
their counts equal the checkpoint's, a differing count taken as a digest mismatch; every match and every named
leaf word below the checkpoint comes from them; a read whose pages stop short of its own counts commits nothing,
whatever the wallet holds; **a discarded checkpoint drops the line records, the head entries, the checkpoint with
its coverage and the kept pages and rereads every list from position 0**, in both delivery modes, for every
reader; a head entry returned stale in a scan from a canonical checkpoint is a digest mismatch; no delivery
record below the checkpoint is read for a line (the `CREATOR` import spent below the checkpoint waits for the
next reread from 0, a stated limit the owner kept); the change of a landed own spend is waiting until matched
from one above its record. **A read behind the
checkpoint** (its final block number below the checkpoint's) changes nothing and discards nothing; **an entry at
or above the read's leaf count** is handed to no call and neither it nor its line record is deleted, whatever its
mark, the note shown waiting until a later read passes its position; **only an entry below the leaf count that
`ua-rs` returns stale is proven stale**: a reopenable entry is then deleted and found again by the scan; **an
imported or outgoing entry is never deleted**: it keeps its stored bytes and is marked unused (a record of the
pool scope beside it), its line record dropped, its note not shown, handed to no run; **only a reread from
position 0 clears the mark**: that reread has the facade recheck every imported and outgoing entry, marked or
not, against its own pages before any run takes one, and a matched entry loses its mark and is a root of floor
0; a scan from a checkpoint leaves the mark. Tests, the fake chain
recording every request: `scan_requests_are_a_function_of_public_inputs` (the stores of ZAP-0078's list, each
holding lines; the recorded sequence equal, in order, to the one the test computes from the call, the checkpoint,
the read's counts and the version list with no access to the store; a planted `poolSpends` read from position 0
for a waiting line failing it, the positive control); `gains_below_the_checkpoint_matched_from_kept_pages` (the
three gain tests above run with zero `poolSpends` and `poolLeaves` requests below the checkpoint, counted; the same
cases with the kept pages removed reread from 0, the control that the count can be non-zero);
`kept_pages_short_of_the_checkpoint_reread_from_zero` (one spend record short; the whole set, the control);
`short_delivery_pages_commit_nothing_for_every_reader` (`CREATOR`: a wallet with the spent line and one with no
line, both with the checkpoint unchanged; the complete read followed, the control);
`discarded_checkpoint_rereads_from_zero_with_or_without_lines` (each delivery mode; the notes equal to a fresh
wallet's on the canonical branch, the trace holding no read that starts at an earlier checkpoint's position, a
planted one failing it; a canonical checkpoint scanned from its own position, the control);
`landed_spend_change_waits_until_matched`;
`entry_above_a_lagging_reads_leaf_count_is_kept` (Task 9: an opening imported just after its deposit landed, then
a scan through a node whose final block is older: the entry's stored bytes and the line record unchanged, the
note waiting, no call handed the entry; a later read past its position shows it live; the same for an outgoing
deposit's opening under `LINEAGE`; red before this fix: the entry gone and the later read showing nothing);
`read_behind_the_checkpoint_changes_nothing` (the store's bytes equal before and after, nothing dropped; a final
block of the checkpoint's number with another hash discarding it, the control);
`imported_entry_proven_stale_is_kept_and_marked_unused` (the default mode and the majority option alike: the
stored bytes unchanged, the mark written, the note not shown, nothing proved from it, no run handed it; a
reopenable entry proven stale by the same read deleted and found again, the control that a deletion can happen);
`unused_mark_cleared_only_by_a_reread_from_zero` (a later scan from the checkpoint leaves it; a discarded
checkpoint and a reread whose pages hold the leaf again: the mark gone, the note shown and spendable; a reread
whose pages still hold another leaf: still marked, the control). Mutants
(`ZPL4_TASK=6`, `7`, `9`): `scan-keeps-no-spend-pages` and `scan-rereads-spends-for-a-waiting-line`, killed by the
request-sequence test; `scan-uses-kept-pages-past-a-differing-count`; `short-read-commits-a-waiting-line`;
`scan-drops-an-entry-above-the-leaf-count`, killed by the lagging-read test;
`behind-read-discards-the-checkpoint`; `discarded-checkpoint-resumes-from-an-earlier-one`, killed by the trace of
the discarded-checkpoint test; `stale-deletes-an-imported-entry`; `marked-entry-handed-to-a-run`;
`unused-mark-never-cleared`, killed by the reread case.

**Added (L3 plan review U-10, 2026-12-14; ZAP-0053's recovery on `dev`):** `poolRecover` (L3 Task 22) also returns a deposit as `unattributed`, as `own or outgoing, undetermined`, and a line's successor as `not followed`; the scan keeps each as returned, shows an `unattributed` deposit as such and outside the history and the balance, and turns it into an outgoing or an own one only from a record of the sealed store (Task 5), never by inference.

**Restated from the spec (round 2):** ZAP-0077's round-2 control (review Z-14): a received `LINEAGE` note from a public deposit at a full tree shown with the cooperative exit (ZAP-0069), the same note below a full tree shown spendable as control.

**Added (spec fix of 2026-12-14, the Codex full read, B-26; controller call 299).** The scan keeps, per accepted note, the `kemVersion` `poolScan` returns
(L3 Task 21); a scanned note's `k` counts as used for that version alone (Task 13's default). No read is added.

- [ ] **Step 1: tests:** ZAP-0053's recovery list over `state.json` on a fresh spend wallet and a fresh auditor
  (Task 27) against the log-less recording node, the trace held to Task 4's rule; each note state reached by one
  fixture and shown under its name; the tier rows (a full handle: an own hidden deposit's value `unknown`, a `wMemo`
  amount on that line `unverified`, a public withdraw's amount as recorded; an incoming handle: no balance, no spend
  status); an unpassed delivery shown "unpassed" on every tier; a note in a non-final block not shown.
  From the same checkpoint scan equal-sized pages with the same pointer and SSTORE2 read schedule.
  Use a matching delivery in the last position, then repeat with a delivery of the same length for another UA.
  Require identical request traces. Only the control yields a note. The foreign delivery emits no event or
  log entry. In both runs separately check that the sealed coverage for the tested key advances through
  the last position after the scan succeeds. Reopen and follow Task 5's
  unknown and above-bound heads across calls, checking each against canonical pages. Neither enters a proving
  call. A known-value head on a spend handle is the control. Run ZAP-0056's omitted-version test through
  restart and failover, including interruption before the checkpoint commits. Assert the replay trace,
  one result per leaf and no repeat decapsulation on a subsequent unchanged scan. Repeat on a spend handle.
  Run ZAP-0056's restart with strict majority. Record the pages, SSTORE2 bytes and registry reads per
  node and require the same two of three to agree throughout. With A and B agreeing on the registry
  but only B and C agreeing on the delivery, assert zero replay decapsulations, no new notes and an
  unchanged checkpoint. Retry with B and C agreeing throughout and compare with a fresh scan.
  Run ZAP-0056's substituted SSTORE2 case. Observe version 1's completed nonmatch before restart
  and a new trial at that position after correction. Vary one condition at a time. Leave both versions
  listed throughout, omit the old evidence of the delivery bytes, or omit version 1 during correction
  and restore it on the next scan. Check one result per leaf and the same note states as a fresh scan.
  With the entire prefix verified unchanged, skip repeat trials for version 1.
  In `creator_change_across_pages` split just before the transfer's delivery and across a gap with no
  delivery for an unknown-value head. Assert `waiting`, unchanged head and no new entry until settled.
  Reopen, validate the checkpoint and retry with the closing pages. Compare owners, heads and entries
  with a single complete run. Include a known-value transfer and a zero delivery count as controls.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=7`): the foreign delivery kills `scan-drop-emits-event` and
  `scan-coverage-skips-nonmatch`. Also test `scan-label-unchecked-before-show`;
  `notes-incoming-as-balance`; `notes-full-tier-spendable`; `scan-shows-head-note`; `scan-change-index-from-deposit`;
  each killed by its test. The omitted-version test also kills a scan that starts a new version at the list
  cursor and one that persists coverage before the recovered notes. The majority restart kills reuse
  based on the block hash alone and agreement counted separately per page. The correction cases kill
  retaining nonmatch coverage on changed or unverifiable bytes. The split run kills a scan that advances
  on `waiting` or substitutes a page length for the delivery count.
- [ ] **Step 6: Commit** `zether-pool L4 T7: scan, notes, recovery`.

**Closes:** ZAP-0056's per-delivery and before-showing paragraphs and its recovery test; ZAP-0077's scanning row;
ZAP-0078's note states, scans by tier and display states; ZAP-0053's recovery as a wallet's.

### Task 8: `NAMED_ASP` lists (ZAP-0056 last paragraph; `AspListRefused`)

**Files:** the scan code; Test a new `tests/` file

**Waits for:** Task 7; L3 Task 2; L2 Task 23.

**Required properties:** the SDK fetches no list; the caller hands each posted root's leaf list as bytes with its
size limit; the SDK reads within the limit before parsing, parses by ZAP-0026's bounds, rebuilds the root through
the facade's tree call and uses the verified lists in the final block's `poolAspRoots()` for the note's
state. Under ZAP-0056 keep up to 30 lists whose roots are in the head ring alone for proving, each within
the caller's limit. Drop each malformed, mismatched or out-of-window list locally with `AspListRefused`
and zero sends. Treat its evidence as unavailable. Classify over all remaining verified final-window
lists under ZAP-0026. For proving use the newest verified head-window list containing the label.

**Added (spec fix of 2026-12-14, the Codex full read, C-5).** The facade's ASP root call is sparse (L3 Task 2). Test: `asp_list_at_the_last_position`
(a 36-byte list naming position `0xffffffff`: used when its root is in the ring, `AspListRefused` when it is not,
each within the memory bound of L3's row).

- [ ] **Step 1: tests:** a list that rebuilds no posted root, one a byte over the caller's limit (and one at the
  limit, used: the accept twin), one with a duplicate position: each `AspListRefused` with zero requests after the
  refusal. Reject a length one byte off a multiple of 36 and a label equal to or above `r` before the
  root check. Use a valid matching list as control. With a malformed newest list and a verified older one
  including the label, show spendable using an older root, at risk. If the older one omits it, show
  `no verified witness`. Only complete verified exclusion across the window gives `excluded`. With more
  than 30 ASP posts between the final block and the head, scan a
  list whose root is in the head ring alone and which alone contains the label. Check the retained list, the unchanged
  final-block note state and removal when the root leaves the head ring. Task 22 tests the proof.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=8`): `asp-limit-after-parse`; `asp-root-not-in-window-accepted`;
  `asp-duplicate-accepted`, `asp-length-unchecked`, `asp-reduces-label` and `asp-newest-only`. Check
  parser outcomes separately from root mismatches and kill the last mutant with the mixed window.
- [ ] **Step 6: Commit** `zether-pool L4 T8: NAMED_ASP lists`.

**Closes:** ZAP-0056's `NAMED_ASP` paragraph; ZAP-0077's `AspListRefused`.

### Task 9: `zether_anon_import_opening`, `zether_anon_resend_opening` (ZAP-0077; ZAP-0054; `OpeningRefused`)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 5, 7; L3 Tasks 10, 11, 21.

**Required properties:** the import hands a resend in ZAP-0076's wire form to `poolImport` with the leaf words read
by Task 4's rule; a failure is `OpeningRefused`, local only: no request follows it, nothing that depends on the
opening is returned or stored. Pass only the existing entry at the resend's position, if any. Store the
accepted entry before display, merge with the scan by `(pool, leafIndex)` and apply Task 6 on replay. The
resend is built for a deposit this wallet made for another owner, sealed under the payee's `kemPk` taken from the
paid request kept with the deposit's record, never read again (controller call 64 of the spec); its output is bytes
for any channel, and the SDK sends them nowhere. A view handle keeps the import and is refused the resend.

**Restated from the spec (2026-12-14; the PQZ re-read's class A-3):** the import takes the label, `passed`, `k` and, on a handle that returns it, the nullifier from `poolImport` (L3 Task
21), and treats the merged note as a scanned one: the label checked before it is shown, an unpassed delivery
marked, a spent one followed (ZAP-0056). Tests: `imported_note_with_excluded_label_shown_excluded`,
`imported_unpassed_delivery_shown_unpassed`, `imported_spent_note_followed_on_the_spend_handle`; mutant
`imp-skips-the-label-check` killed by the first.

**Added (spec fix of 2026-12-14, the Codex full read, A-1 / B-25 / C-3).** ZAP-0077's row, ZAP-0078 "Kept": the resend is built for a deposit this
wallet made for another owner and, under `CREATOR`, for a withdraw of either form with an in-pool transfer: the
delivery is its change's, at the landed spend record's `changeIndex`, sealed under the `kemPk` of the request kept
with that operation (Task 5), the opening rebuilt and matched to the canonical leaf by L3 Task 21. Tests:
`in_pool_change_resent_and_imported` (both withdraws, after a restart, the payee's import merging the note);
`no_resend_from_an_attempt_that_did_not_land` (fees 2 and 5). Mutant: `resend-opening-of-another-attempt` (the
resend built with the change amount of the attempt that did not land, 65 for 68; every attempt keeps the one
confirmed request, ZAP-0059, so a mutant on the request survives: fix re-read Z-R8), killed by the second.

- [ ] **Step 1: tests:** ZAP-0054's import tests (a valid, a wrong-amount, a wrong-position, a spent and a
  duplicate opening); the request trace of a refused import equal to that of an accepted one; a resend made with
  the kept key and no read keyed by the payee in its trace; a resend on a view handle `AnonTierRefused`.
  Repeat `replay_rechecks_kept_openings` after a successful import and restart.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=9`): `imp-refusal-triggers-rescan`; `resend-rereads-payee-key`; each killed
  by its test.
- [ ] **Step 6: Commit** `zether-pool L4 T9: replacement openings`.

**Closes:** ZAP-0077's replacement-opening row.

## Part C — receiving: the KEM record, requests, dedications, custody, view keys

### Task 10: The payment KEM entries at UA registration (ZAP-0077's registration row; ZAP-0054)

**Files:** Modify `src/account/register.rs`, `sponsor.rs`, `register_tests.rs`, `src/op/quote.rs`, `src/op/follow.rs`, `src/op/state.rs` (what a split keeps, by chain uid and UA); Test `tests/account_ops.rs` or a
new file

**Waits for:** the reviewed rows from Task 2 and L3 Task 9. Controller calls 2 and 10: one row for both families, built by whichever L4 round comes
first (ruling 8); if the PQZ pool's round built it, this task adds only the family-1 tests.

**Required properties:** the registration's attributes gain the payment KEM switches of ZAP-0077, both on by
default; the registration carries one `UAPaymentKemAttr` per family left on that `paymentKemFamilies()` lists
(version 1, the shared version, signed by `ua-rs`), a family the registry does not list left out; a family left on
whose pool signer the build lacks is refused `FeatureMissing`, zero sends, never left out silently (ruling 8); a
registry without
the view is `RegistryReleaseUnsupported`, zero sends; a `PaymentKemFamily` refusal at simulation registers without
the entries; an `msig` and the group-key kinds carry none by default; the quote is ZAP-0054's auto-split, each step
held to both caps (`GasAboveTxCap`, `GasAboveBlockShare`, nothing sent); the entries kept in `sdk.state` until their write lands and resumed after a restart, the hedged `pqzPop` kept with them (ZAP-0054 as ruled), by chain uid and UA (CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (5); round-12 reread P12-3): after a stop or a restart the registration resumes from what is kept, never from a second proof, each write quoted and confirmed again and none sent on its own (round-10 reread P10-5; round-11 rereads P11-1, P11-2, Z11-1); after `register`, or on `UAAlreadyRegistered`, a carried entry
missing from `paymentKemAt` is sent as `setPaymentKemKey` with its signature; a registration from a blob carries
none (`v: 1` omits `paymentKems`).


**Added (owner 2026-12-13; round-3 rereads P3-1, Z3-1; round-5 rereads P5-1, P5-2, P5-3, P5-5, Z5-1, Z5-2, Z5-6):** the
registration built unsigned, reviewed, then signed (ZAP-0077's row after the registration's; built once, by
whichever L4 round comes first). `review_register` takes the registration's inputs and returns the unsigned
registration: an opaque value, in memory only, holding the exact payload of every write in order (each missing
`cacheExpandedKey` part, `register`, `storePqzPop`, the `setKemKey` fill, each `setPaymentKemKey`; for a registered
UA what it misses), its fields from `ua-rs`'s `registration_build` (L3 Task 9), the hedged proof made once, here,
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
signature, L3 Task 9's, with no `registration_sign` call and no PoP), none for `cacheExpandedKey`, `storePqzPop` and the version-0 `setKemKey`. After a restart the payment KEM entries kept signed in `sdk.state` and the kept hedged `pqzPop` are the value's, taken by `review_register` as they are: `prepare_register` places a kept entry's signature unchanged and signs only what is missing and was never signed (round-12 rereads Z12-2, P12-2). The stop detail lists the signatures made, "nothing was signed" when there were none. (3)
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
of this value, but the ruling covers the `msig` writes (ZAP-0077's Change of 2026-12-23): the PoP slots of a
PQ-eligible `msig` are signed, so `registerMsig`, `acceptMembership` and `updateMsig` get the unsigned form with a
placeholder per signed slot, and their placeholder reverts are pinned in this test, each beside its signed
control (`UAUnauthorized(ua)` for a failed membership or update signature, the membership case on an unaccepted
slot; an accepted slot's return without a change pinned apart). Only a classical-dominant `registerMsig` carries
no signature and is quoted from its real call. (6) **The callers that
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

- [ ] **Step 1: tests** (ZAP-0077's registration vectors, each on the fake chain): the default registration
  carrying both families' version 1, in one transaction where it fits and as `register`, `storePqzPop`, then the
  `setPaymentKemKey` steps where it does not, both forms leaving the same state; a restart between the steps
  resumed; on the cached path an `mldsa65` registration with both families splitting by the regular cap on a 200 M
  block; `RegistryReleaseUnsupported` with zero sends; a `PaymentKemFamily` simulation refusal registered with zero
  entries sent; a FROST registration carrying none; one family switched off; a blob registration read back with no
  entry; a front-run registration repaired by `setPaymentKemKey`. In `registration_without_pqz_signer_refused`
  (G-sdk's Task 10 build without `pqz`), list both families. Switch `pqz_pool` off and send family 1 alone.
  From the same initial state with the default switches require `FeatureMissing` with zero sends on a
  counting gateway and RPC list.
  Gate the signer cases individually so the test file runs in both builds.
- [ ] **Steps 2–4:** red, implement in the existing split (`registration_gas` and its steps), green; G-sdk and the focused G-bind tests.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=10`): `reg-unlisted-family-sent`; `reg-release-check-dropped`;
  `reg-entry-step-uncapped`; `reg-repair-skipped-on-already-registered`; `reg-msig-carries-entry`;
  `reg-missing-signer-family-dropped` (the family silently left out instead of refused); each killed by
  its test.
- [ ] **Step 6: Commit** `zether-pool L4 T10: payment KEM entries at registration`.

**Closes:** ZAP-0077's registration row for family 1; ZAP-0054's wallet rule at registration.

### Task 11: `zether_anon_publish_kem` and the first receive (ZAP-0077; ZAP-0054; ZAP-0087)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 10, 12, 15, 17 and 18. L3 Tasks 9 and 19.

**Required properties:** build the registry writes and first-receive sequence for family 1. Use Task 12's
dedication checks before any send, including a conflict with shared version 1 and reuse of a held version.
Use Task 18's standalone route for `setPaymentKemKey` (fee 0 allowed), with ZAP-0075 confirmation and
CLI-SDK-0018 finality. Require the group's explicit choice and custody terms before any participant signs
for an `msig` or group-key UA. Apply Task 15 to `msig` approvals.

Follow ZAP-0077's first-receive row. Check `paymentKemAt(ua, 1, 1)` even if another version exists.
Publish missing version 1 first, then the requested dedicated version only if absent. Each later step
waits for the preceding record to be final. Prepare and sign it then as its own row in the same group
(ruling 6). Until then show it pending, with no later signature or row held. A locked key waits for unlock.
Task 13 adds issuance, Task 14 adds publication and republication, and Task 16 exercises view handles.

**Added (2026-12-22; ZAP-0078's Change of that day).** What is owed is kept as the owed-step record (spec fix): no
signature, no built transaction, written with the first step's row, a step leaving it with its own row, deleted
when a waited step ended with its record absent. **After a restart the owed step is confirmed again before it is
signed** (owner 2026-12-22; owner: yes). So "one new row after unlock" below holds for an unlock within the
session; after a restart the step is shown pending, prepared and quoted, and signed only on a new confirmation.
Tests: `owed_step_not_signed_after_restart_without_confirmation` (restart with the waited record final: no
signature produced, zero sends, the step pending; then the confirmation: one new row);
`owed_step_record_holds_no_signature`; the waited record landed by another device; the first step expired with no
record: the record deleted, nothing signed. Mutant: the owed step signed at restart, killed by the first.
**What a restart is** (spec fix 2026-12-22; owner: no): a new process; the first confirmation is held in the
memory of the process that took it and never written. **An unlock within the session** signing with no new
confirmation, as said above, is the writer's reading, not the owner's ruling (owner: no, the owner may override).
Tests added: `owed_step_signed_after_unlock_in_session` (the key locked and unlocked in one process, the waited
record final: one new row with no new confirmation; the control of the restart test);
`owed_step_record_holds_no_signature_and_no_confirmation` (the stored bytes after the review's confirmation);
`owed_step_record_changed_in_one_byte_refused` (nothing signed, zero sends; the unchanged record proceeding, the
control); `owed_step_failing_a_check_at_prepare_refused_and_deleted` (a ZAP-0077 check made to fail after the
record was written: refused by name, zero sends, the record gone; the passing step, the control). Mutants:
`owed-step-confirmation-persisted`, killed by the restart test; `owed-step-record-kept-after-a-failed-check`.

- [ ] **Step 1: tests:** publish and land a version. Exercise the KEM writes on empty, version-1-only
  and version-7-only registries. With 7 dedicated and no published or pending request, only version 1 is
  sent and no request is made. In `first_receive_holds_nothing_signed` inspect both stores between the
  writes. With the key locked at finality, check the pending display and one new row after unlock.
  Test FROST consent before signing and ZAP-0077's cross-chain conflicts on new and held versions, including
  shared first receive. Assert zero sends, with both displayed chain and token pairs explicitly chosen
  for the same version as the common dedication control. Exercise both
  outcomes of Task 18's payer fixture with the real KEM call.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk and G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=11`) cover signing the second step early, resending the held version,
  skipping a cross-registry check and signing without group terms. Kill each with the corresponding test.
- [ ] **Step 6: Commit** `zether-pool L4 T11: KEM versions and the first receive`.

**Closes:** ZAP-0077's KEM writes. Tasks 13, 14 and 16 complete the first-receive row.

### Task 12: Dedications (ZAP-0087; ZAP-0077's dedication row; ZAP-0078)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 4 and 5, plus L3 Task 14. Build this task before Task 11.

**Required properties:** the sealed list of dedications (chain, token, version; as display data the dedication
point and the earlier versions that still cover the token's history) is the SDK's, outside seed-only recovery;
`zether_anon_dedications_confirm` takes at most 1,024 entries, an empty list a valid answer, shows them, then, on the spend handle, adds those for versions not yet confirmed, the listed versions no entry names being shared, and on a view handle keeps nothing (ZAP-0087's definition; fix re-read 4, Z-10; its view-handle test is Task 16's); its `Argument` cases are
ZAP-0077's (an unlisted version; on a per-version handle another version; a contradiction with a held entry; two
versions for one `(chainUid, token)`; one version for two tokens of one chain; 1,025 entries);
`KemDedicationsUnconfirmed` holds for a wallet restored from the seed before the confirmation and for any handle
under a version first seen outside the versions its store knows (on a shared or a full view handle the refusal
covers every request and stands until a new export, the confirm call keeping nothing there and so not lifting it: Task 16's restatement of
ZAP-0087's second Change of 2026-12-14); `KemVersionDedicated` holds in both directions.
Build the local eligibility checks and the display from supplied registry facts. Read the dedication
point from `UAPaymentKemSet` as display data only. Apply the
[payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice) to the published count and pending
signatures. Task 14 drives this display through republication.

- [ ] **Step 1: tests** exercise the spend handle's confirmation and eligibility directly with two versions.
  Test each `Argument` beside an accepted list, including the empty list. Refuse before confirmation after
  restore and on a newly seen version. Check both dedication conflicts and the permitted pair. With no logs
  the dedication point is absent and eligibility unchanged. Distinguish a pending signature at count zero
  from a published request.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=12`) accept a contradiction or 1,025 entries, ignore a held
  dedication or show a pending signature as published. Kill each with the local tests.
- [ ] **Step 6: Commit** `zether-pool L4 T12: dedications`.

**Closes:** dedication records and confirmation on a spend handle. Tasks 11, 13, 14 and 16 test the
refusals through their calls. Tasks 20 and 21 exercise payment by UA.

### Task 13: `zether_anon_request` (ZAP-0077; ZAP-0053's issuance; `KemKeyNotOwn`)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 5, 7, 11 and 12, plus L3 Task 12.

**Required properties:** the request's named fields (ZAP-0055), `kemPk` among them, issued on the spend handle or
either view handle through `ua-rs`'s issuance call; `KemKeyNotOwn` when the registry's record for the version is
not the same seed's (ZAP-0053's same-seed check, read under Task 4's rule). The SDK enforces the `k` limit
for issuance here and publication in Task 14. Seal issued indices separately per token and KEM version.
For the gap use only the highest scanned `k` for that pair (zero if none). Reject zero and anything more
than 20 above that maximum with `Argument`, nothing issued, signed or sent. Apply this to the default too.
Issued history advances the default only. Never apply the gap to opening deliveries. Use the registry's
chain word and the requested token.

**Restated from the spec (round 2):** ZAP-0077 (round-2 review Z-3): the default `k` is one above every `k` of that version issued and every `k` of that version a scanned note used, so a restore never issues a paid `k` again; an explicit `k` is the caller's, used as given. Tests: a restore after a paid request: the default `k` above the paid one; after an unpaid request only: that `k` may be issued again (the stated limit). A request on a UA without version 1 takes version 1 first (Task 11). The request record's `kemPkHash` (ZAP-0054, owner 2026-12-13) is L2 Task 25d's prerequisite, restated before this task starts.

**Restated from the spec (2026-12-14; owner: yes; the PQZ re-read's C-1):** ZAP-0077's request row, ZAP-0087's Change of 2026-12-14: on a per-version view handle `zether_anon_request` issues
only when one of the handle's carried entries dedicates its token to its version; otherwise `KemVersionDedicated`,
decided from the carried entries before any read, with no request and no `k` taken. The shared incoming, the full
and the spend handle are unchanged. Task 16 runs the following tests and mutant once it imports handles.
Tests include `per_version_handle_issues_for_its_carried_token` (the positive
control), `per_version_handle_refuses_a_token_it_does_not_carry` (zero requests, the `k` history and the recorded
reads unchanged), `per_version_handle_of_a_shared_version_watches_and_issues_none` (its scan still returns the
version's deliveries), `shared_and_full_handles_issue_for_a_shared_version_token` (the control); mutant
`request-skips-the-carried-entry-check`, killed by the second and third.

**Added (spec fix of 2026-12-14, the Codex full read, B-26).** Test: `default_k_per_version_after_a_restore` (two shared versions 1 and 7, one paid
`k` = 20 under 7: the default `k` is 21 under 7 and 1 under 1, in both orders of the version list, no read beyond the
scan's). Mutant: `k-used-counted-for-first-version`, killed by the reversed order.

**Added (coordinator 2026-12-23, from the PQZ L3 round, for both pools).** The terms of a payment request gain one entry:
the address is not derived from this wallet's own seed. It is shown at issuance and confirmed before the request is given out. Test: a request whose address is another seed's
(shown, refused without the confirmation) and an own one (no such entry, the control). Mutant: the entry left out of the
terms shown, killed by it.

- [ ] **Step 1: tests:** refuse another seed's `kemPkHash` and issue for the own one. Test zero,
  highest used +20 and +21, accepting only +20. Reopen with an unpaid issued index and check the next
  default. At the limit refuse the default until a scanned payment moves the bound for that version.
  Check two successive defaults and an explicit in-range choice. Repeat the boundary and restart cases
  through Task 14's publication when built.
  Run ZAP-0077's first-receive cases for `zether_anon_request` after opt-out and blob registration and
  with neither, only 1 or only 7 registered. Assert Task 11's KEM send order and only the requested
  version issued after finality, including a request under 7 after Task 11's sparse case. Test both
  dedication conflicts, the dedicated pair, restore before and after confirmation, and a version another
  device published since confirmation.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=13`) drop the seed check, reuse a default, count issued indices as
  scanned, allow +21, lose issued history, issue before finality or bypass either dedication gate. Kill
  each through issuance.
- [ ] **Step 6: Commit** `zether-pool L4 T13: payment requests`.

**Closes:** ZAP-0077's payment-request row on the spend handle. Task 16 covers imported handles.

### Task 14: The published request: publish, read, verify (ZAP-0077; ZAP-0054's payer rule; ZAP-0056 "Paying by UA alone")

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 4, 5, 11–13, 15 and 18, plus L3 Tasks 11 and 12.

**Required properties:** `zether_anon_publish_request` (the spend handle) signs and sends the registry's
`setPaymentRequest` through Task 18, `seq` from the token's current count, fee 0 allowed. Apply Task 13's
index and dedication checks. Sign the issuing wallet's `kemPkHash` by default and zero only by explicit
option. Keep the signed record pending in the sealed store until it lands or is dead (the token's count
passed its `seq`), its display saying anyone may land a
pending one; a token's dedication covers its published request. `zether_anon_published_request` (anyone) reads
what `paymentRequestLatest(payee, 1, token)` and `paymentKemAt(payee, 1, kemVersion)` return as storage words and
SSTORE2 code at the pinned layout, under the decryption-read rule, the pointer list's length word bounded before
any piece is read; `AnonRequestNone` with none published; both records verified by `ua-rs`'s check (both digests
rebuilt from the words read, both signatures under the registration's whole key data whose hash is the payee's UA,
a quorum needing an ERC-1271 member refused; an `msig` payee, and a payee whose quorum uses an `msig` member, only
under the majority option with at least three nodes). Under [ZAP-0056](../specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0056)
every payment by UA with three or more nodes requires a strict majority on the whole read at the same
block hash, including for a single-signature payee. A verification failure is `AnonRequestUnverified`.
Then apply the off-chain request's checks
(`KemHashMismatch`, `AnonRequestForeign`). Require the key to match its own stored hash in every case and
also the signed request hash when nonzero (ZAP-0054). Zero sends on every refusal. No read of a secret of
the destination.

For late dedication of a token with a published or pending request, integrate Task 11's `zether_anon_publish_kem`
with one user-confirmed republication under the dedicated version. Apply ruling 6 and Task 12's notice
through finality, refusal or failure. Keep the new publication pending until it lands.

**Added (coordinator 2026-12-23, from the PQZ L3 round, for both pools).** The terms of a payment request gain one entry:
the address is not derived from this wallet's own seed. It is shown and confirmed before the record is signed. Test: a request whose address is another seed's
(shown, refused without the confirmation) and an own one (no such entry, the control). Mutant: the entry left out of the
terms shown, killed by it.

- [ ] **Step 1: tests** (ZAP-0077's `AnonRequestUnverified` vectors, each on the fake chain's lying modes): a
  substituted `aK`; a substituted `kemPk` with its matching hash; a record signed by a key not hashing to the UA; a
  version-0-tagged record of an `msig` whose current version is 1 served by one node; an `msig` never updated read
  from fewer than three nodes, and verified with three that agree. Test a MuSig2 payee read with only `Q`, a quorum needing
  an ERC-1271 member; a pointer-list length word above the kind's bound, refused with no piece read (the request
  count pins it); a genuine version-0 record that landed before an `updateMsig`, read with three agreeing nodes,
  verified. Check retired slots outvoted and an older genuine request returned with its signed address.
  For a single-signature payee, have named node A serve the genuine unlanded request as latest with
  matching count and registered key. A alone returns the verified request. Change only its signature
  and require `AnonRequestUnverified` with zero sends. Restore A's answer and add named nodes B and C
  after A. Both report count zero at the same block hash as A. Leave the client's read settings at their defaults
  and require `AnonRequestNone`.
  Refuse token A's request for B and a stored key one byte off its hash. Check the
  matching record and both ends of a pending signature's life.
  Inspect the default and explicit-zero signed fields. With genuine family-1 records A and B for one
  version of a two-seed group, verify A with A, refuse A with B (`KemHashMismatch`) and accept zero
  with either, showing ZAP-0054's delivery limit. Tasks 20 and 21 run these cases through each deposit.
  Repeat Task 13's boundary, restart, first-receive and dedication cases through publication, and
  Task 18's payer cases. Assert no request signature before KEM finality. With versions 1 and 7 held
  and a request published under 1, dedication to 7 sends no KEM write and one republication under 7.
  Run ZAP-0077's late dedication from 1 to 2 with version 1 published or only signed. Check the notice,
  warning, signatures, actual sends and verified read through decline, failure and both landing orders.
  Task 20 adds the payment and recovery assertions.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=14`): `pub-signature-unchecked`; `pub-msig-single-node-accepted`;
  `pub-pointer-length-unbounded`; `pub-token-word-unchecked`; `pub-read-plain-purpose`;
  `pub-pending-never-dead`. The single-signature disagreement kills `pub-first-node`, which takes A's
  request without waiting for agreement. Also kill signing zero by default, ignoring the option or the signed hash,
  bypassing the gap or dedication checks, signing or sending before KEM finality, repeating version 7
  and omitting the pending warning with the corresponding tests.
- [ ] **Step 6: Commit** `zether-pool L4 T14: published requests`.

**Closes:** ZAP-0077's published-request row; ZAP-0056's "Paying by UA alone" and "Nothing secret of the
destination"; `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`, `AnonRequestForeign` (the read's).

### Task 15: Group custody (ZAP-0077; ZAP-0053; `CustodyAttestationRefused`)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 4 and 5, plus L3 Task 13.

**Required properties:** for an `msig`, `zether_anon_custody_attest` gives L3 the prepared deposit
(role 1 below), named `UAPaymentKemRecord` (role 2) or named `UAPaymentRequestRecord` (role 3).
L3 rebuilds the digest, returns the decoded terms for display and signs only a record this seed built.
Before approval `zether_anon_custody_check` verifies the attestation's membership, key and record digest.
Keep approved role-2 attestations sealed. For role 3 pass L3 the locally kept attestation and the
version's registered `kemPkHash` from a final decryption-rule read. A kept digest that differs from the
registered record's counts as no attestation. Show the version's member as unverified and approve nothing.
Otherwise require the verified member to match. Apply ZAP-0077's `CustodyAttestationRefused` cases and
display who can spend, recover and ragequit. Group-key participants use Task 20's disclosure.

**Restated from the spec (round 2):** ZAP-0053 (round-2 review Z-5): role 1 attests the prepared deposit: its signed struct, the payee's request or none, and its delivery; `ua-rs` rebuilds `rightPair` and `deliveryHash` from them and attests only a record this seed built (L3 Task 13). The call's inputs for role 1 are those three.

**Added (spec fix of 2026-12-14, the Codex full read, C-1, A-4; controller call 298).** ZAP-0077's row: for role 1 the attestation binds the payee
(L3 Task 13), and `zether_anon_custody_check` takes the payee the cosigner is shown (the proposal's request, or self)
with the deposit and the attestation; a request replaced in the proposal alone is `CustodyAttestationRefused`, and
the payee shown is the attested one. Verify a native member by address and a UA member by registered key
as in L3 Task 13. Test `role1_check_refuses_a_swapped_request` (another payee's valid request, then self; the builder's
request approved and its payee shown, the control). Mutant: `cust-role1-payee-unchecked`, killed by it.

**Closed (2026-12-24).** The custody attestation's API changed in the PQZ L3 round, for both pools: the decoded record is
confirmed before it is signed. This task, built (`d4c453382`) on the attestation before that change, took the new one with
its tests and mutants (`0ec773231`, list F).

- [ ] **Step 1: tests** (ZAP-0053's vectors through the SDK): an attestation naming another member; one bound to
  another digest; a role-3 attestation by a member other than the version's; one handed with that member's own
  role-2 attestation while the cosigner kept another's; no kept role-2 attestation; the honest attestation shown
  and kept. Use L3 fixtures for all three roles. Hand each attesting call another seed's record
  (`Argument`, nothing signed) beside its own. Have two members propose one version and let each win
  separately. A cosigner keeping the loser's role-2 approval verifies no member and approves no request,
  even with that member's matching role-3 attestation. The winner's kept approval and request succeed.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk and G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=15`): `cust-digest-unbound`; `cust-role3-member-unchecked`;
  `cust-unverified-approves`, `cust-attests-foreign-record` and `cust-ignores-registered-hash`.
  Kill the last with the losing proposal in both landing orders.
- [ ] **Step 6: Commit** `zether-pool L4 T15: group custody`.

**Closes:** ZAP-0077's group-custody row; ZAP-0078's kept attestations.

### Task 16: View keys and the tier refusals (ZAP-0077's last two rows; ZAP-0087; `AnonTierRefused`)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 7, 9, 12–15 and L3 Task 14. Tasks 20–24 add their tier rows as each call lands.

**Required properties:** `zether_anon_view_key_export` (the spend handle; a full handle for either incoming key; a
shared incoming handle for a per-version one) returns the bytes only after ZAP-0075's row is confirmed, with the
dedication entries of the export's scope from the sealed store; `zether_anon_view_key_import` gives a view handle of
that tier, its display by scope as ZAP-0077's view-key row states (the three-status list for a shared or a full key, a per-version key's own display; below; fix re-read 5, Z-14); `AnonTierRefused` for a tier or scope
above the handle's; `Argument` from `ua-rs` keeps its name. A view handle keeps the calls ZAP-0077 lists and is
refused, with zero sends, every call that proves, signs or seals for another party. The refusal follows from the
handle's type. The SDK holds no flag that grants a right.

Apply ZAP-0087's same-seed check before export. With no matching registered family-1 version
(the named version for a per-version export), return `KemKeyNotOwn` and no bytes. Use the already
verified record for that scope without a new version-list read. Before any import read show that the
nodes learn which UA this device watches, including subsequent shared or full scans. At one final block
under Task 4's decryption-read rule fetch the named UA's registered `(version, kemPkHash)` pairs for L3.

**Restated from the spec (round 2):** ZAP-0077 and ZAP-0087 (verdict Z-1): `zether_anon_view_key_import` shows the `check` `ua-rs` recomputed (all 32 bytes, 64 hex digits) and returns it; the export's ZAP-0075 row shows the export's `check`; `zether_anon_view_key_check_confirm` (the imported handle, once, after the user compared; its inputs the handle and the `check` its display showed; another value refused `Argument`, nothing kept); without the confirmation the handle scans and reads but issues no request and makes no export (`ViewKeyCheckUnconfirmed`). Tests: ZAP-0077's `ViewKeyCheckUnconfirmed` row (the substituted `seed`/`key` export and the other-token branch, each with `check` recomputed: the display's value differs, zero requests and no export while its scan runs; the genuine export: zero requests before the confirm, one after; another value refused `Argument`); the tier refusals' positive control "a request on each view handle" runs with its `check` confirmed; a mutant that drops the gate killed by the zero-requests case.

**Restated from the spec (2026-12-14; owner: yes; the PQZ re-read's C-1):** `zether_anon_view_key_import`'s display says, for a per-version handle, that it issues for its token (a carried
entry dedicates it) or that it watches only (ZAP-0087's Change of 2026-12-14); where this task's tests issue a
request on a per-version view handle, its bytes carry the token's entry. Test:
`per_version_import_display_says_issues_or_watch_only`; the three-status list and its notice are a shared or a full import's alone (fix re-read 4, Z-9), test `per_version_import_display_shows_no_unconfirmed_version_and_no_notice` (versions 1, shared, and 2, T → 2, both registered: the per-version handle of 2 shows no version as unconfirmed and no notice, and issues for T); the export's confirmation the same, for bytes with the entry
and with none (fix re-read Z-4): `per_version_export_display_says_issues_or_watch_only`.

**Restated from the spec (2026-12-14; the class of the PQZ fix re-read's P-1):** ZAP-0077's view-key row, ZAP-0087: a shared or a full export first makes the issuance's read of the UA's
`paymentKemVersions`; a version another device published since the last scan refuses it (`KemDedicationsUnconfirmed`) until confirmed on the spend handle (on a view handle until a new import, below; fix re-read 5, Z-15), a failed read exports nothing, a per-version export makes no such
read. Tests: `stale_store_shared_and_full_export_refused_until_the_new_version_is_confirmed` (red on a store-only
gate), `per_version_export_makes_no_version_read` (the control), `export_with_a_failed_version_read_exports_nothing`;
mutant `export-skips-the-version-read`.

**Restated from the spec (owner 2026-12-14; controller call 297; the PQZ fix re-read 3's P-7):** ZAP-0087's second
Change of 2026-12-14, ZAP-0077's request and view-key rows, ZAP-0078. Required properties: a shared or a full
export hands `ua-rs` the versions the store knows as `knownVersions`; a shared or a full import keeps the list with the handle's entries, both changed only by a new import; its display gives every listed version one of three statuses (dedicated,
shared, unconfirmed) and, with an unconfirmed one, says that the handle issues nothing until a new export; a request
on a shared or a full view handle is refused `KemDedicationsUnconfirmed` when the issuance's own read of
`paymentKemVersions` lists a version that neither `knownVersions` nor a carried entry names, nothing issued and no
`k` taken (the refusal is raised in Task 13's call; its tests are here, where the handles exist); the confirm call keeps nothing on a view handle (ZAP-0087's definition; Task 12's call) and so does not lift it; the handle's own export (a full handle's, of the shared incoming key) is refused the same way, before and after a confirm call, and from bytes that know every listed version carries the `knownVersions` its import carried, byte for byte (fix re-read 4, Z-10); the scan still takes such a version when the root rebuilds its `kemPkHash`; a per-version handle
is unchanged and makes no version read. Tests, each for a shared and for a full key:
`default_wallet_view_handle_issues` (version 1 shared, zero entries, `knownVersions` = {1}; the positive control),
`version_published_before_the_import_refuses_every_request` (device B publishes version 2 for another token after
A's export; red under "taken as shared"), `unconfirmed_version_shown_and_still_watched`,
`dedications_confirm_does_not_lift_a_view_handles_refusal`, `dedications_confirm_on_a_view_handle_keeps_nothing` (U → 2 and an empty list, on a shared and a full handle that show version 2 unconfirmed, and T → 2 on a per-version handle of version 2 for T imported with no entry: entries, `knownVersions` and each version's status as before, the per-version handle still watch-only and its request `KemVersionDedicated`; the same list on the spend handle added, the control), `stale_full_handle_export_refused_before_and_after_the_confirm` (a full handle alone; the shared incoming key: `KemDedicationsUnconfirmed`, no bytes), `full_handle_shared_export_carries_its_imported_known_versions` (a full handle alone, its import carrying `knownVersions` = {1, 3}, the registry listing version 1 alone: the export carries {1, 3} byte for byte, red when the list is rebuilt from the read; also the control of the refusal), `re_export_lifts_the_refusal`,
`version_published_after_the_import_refuses_from_the_issuance_read`, `import_naming_another_chain_refused` (the
control for the PQZ design's cross-chain case, which the named chain excludes here),
`per_version_handle_issues_with_no_version_read` (the control), `malformed_known_versions_refused_at_import` (out of
order, a duplicate, 2,049; `Argument`, nothing kept; 2,048 accepted). Mutants:
`view-handle-issues-past-an-unknown-version`, killed by the second; `export-drops-the-known-versions`, killed by the first; `view-handle-confirm-keeps-entries`, killed by `dedications_confirm_on_a_view_handle_keeps_nothing`; `view-handle-exports-past-an-unknown-version`, killed by `stale_full_handle_export_refused_before_and_after_the_confirm`.

- [ ] **Step 1: tests:** a full export from an incoming handle and a shared or another version's export from a
  per-version handle refused; a per-version export from a shared handle and the spend handle's exports as controls;
  the import display; `view_handle_call_table` (a table in the test, one row per call of ZAP-0077's last row and per
  tier, refused with zero sends or kept). Start with implemented calls and a spend-handle control for each
  refusal. Each later task adds its own row and control. Task 32 checks the full table.
  Run Task 13's view cases and ZAP-0077's first receive on a view handle (`AnonTierRefused`, zero sends).
  Refuse export after opting out at registration and for a member whose seed made no registered version.
  After first receive verify export and import succeed. Assert the notice precedes the first recorded
  lookup and every lookup uses the named UA, including a failed import with another UA's bytes.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk and G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=16`) cover `tier-export-above-scope`, `first-receive-on-view-handle`,
  Task 13's carried-entry check, export without a matching version and notice after the first read.
  Kill each with the corresponding refusal or trace.
- [ ] **Step 6: Commit** `zether-pool L4 T16: view keys and tier refusals`.

**Closes:** ZAP-0077's view-key row and the initial view-handle table. Task 32 checks the completed table.

## Part D — operations

### Task 17: Quotes over the pool's gas rows (ZAP-0078 "Quotes", "The row's key"; ZAP-0077's caps)

**Files:** Modify `src/op/gas.rs`, `src/op/quote.rs`; `gas/{generate.py,test_generate.py,inputs.json}` and
`gas/reference/` only where L2 Task 32 left the key out; Test `src/op/gas.rs`'s tests and a new `tests/` file

**Waits for:** L2 Tasks 26, 32.

**Required properties:** a pool row is keyed by the entry and its `variant`, the string of ZAP-0080's columns for
that entry in that table's order, each named by its value, beside CLI-SDK-0009's key (a direct pool call takes its
domain kind from the token and has no fresh-lane part); a key outside the format is `GasFieldUnknown`; the SDK
selects the variant from `poolConfig()`, the token's separate disclosure mode, the scan's `poolNextIndex()`
and `poolDepositCount()` for the first insert of each tree, and the operation's fields. A column requiring
a destination lookup (a first credit, a `pendC`-only `pending` of the recipient) takes the dearest row
over that column. The quote names its source (ZAP-0078). Every row is held
to both caps: regular gas over the per-transaction cap or regular + state over the block is `GasAboveTxCap`,
nothing sent. A token fee has no cap of the SDK's (ZAP-0077): no code adds one.

**Restated from the spec (round 2):** ZAP-0078 (round-2 review Z-9): test: a first `CHAIN_DERIVED` public deposit (`poolDepositCount() = 0`) quoted at its first-insert row, the next one at the steady row.

**Missing row** (ZAP-0078, B-27 / C-4). Try the module tables, the reference table if the chain profile
opts in, then the app's own figure with the margin (CLI-SDK-0009). Never request an estimate (OPL-0007).
With no figure, self-relay returns `GasUnquoted` with zero sends. A gateway quote proceeds with gas marked
unquoted. Test `no_row_no_figure_self_relay_is_gas_unquoted` and `no_row_no_figure_gateway_quote_is_unquoted`.
Assert zero estimate requests in each trace. Use a measured row and a named app figure as positive controls.
The trace must kill `gas-estimate-request-on-missing-row`.

<a id="pool-quote-gateways"></a>**Added (coordinator 2026-12-22, from the review of Task 18, `bda7b0375`; built with the merge of that branch, before
Task 20).** A pool entry's quote names in `gateways` where the post will go and no other: for a relayer-bound entry the
one gateway it is built for (`op/pool_door.rs` `Door`), for a fee-0 entry the gateways whose announce lists it in
`fee0_entries` for the token. A fee-0 entry no gateway lists (a ragequit, a public deposit, an ASP root) is refused
`SubmitPathNone` at the quote, before the review, and again at `submit`, whose own read decides. The announces
(`wallet/families/mod.rs` `announces`) are read side by side within one bound: a gateway that does not answer in it is
passed over and delays no other. Tests: `pool_quote_names_its_gateways` (a bound withdraw with two eligible gateways;
a ragequit listed by the second alone; an operation outside the pool, its list as before, the control);
`unlisted_ragequit_refused_at_the_quote` (zero signatures, proofs and posts; listed, the control);
`hanging_gateway_delays_no_post` (one gateway that never answers beside one that does: the post made within one bound,
not one a gateway; every gateway silent: refused within it). Mutants: `quote-names-every-gateway`,
`quote-takes-an-unlisted-entry`, `announces-read-in-turn`, each killed by its test.

- [ ] **Step 1: tests:** each entry quoted with the row of its variant on a fixture table; the dearest-row rule
  with no recipient read in the trace; an unknown key field refused; a depositor kind whose verify is over 2^24 and
  a deposit over the block `GasAboveTxCap`, one under both caps quoted. Include the missing-row cases.
  Give adjacent fixture rows distinct regular and state figures. Hold configuration and operation fixed
  while varying just disclosure mode for each applicable hidden entry, then each scan counter separately
  between zero and nonzero for deposits. Assert the exact ZAP-0080 variant and both figures. For each
  selected row accept equality at both caps, then exceed each separately by one with zero sends.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace. Run the gas generator tests if changed.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=17`): `gas-variant-ignored`; `gas-cheapest-on-unreadable-column`;
  `gas-state-left-out-of-block-cap` and `gas-recipient-read-for-first-credit`. The adjacent rows must
  also kill ignoring disclosure mode or using one counter for both trees.
- [ ] **Step 6: Commit** `zether-pool L4 T17: pool quotes`.

**Closes:** ZAP-0078's quotes and row key; ZAP-0077's cap sentence.

### Task 18: The wallet's door: the announce, the id, the status, one relayer (ZAP-0059; ZAP-0089 … ZAP-0091)

**Files:** Modify `clients/scaas-rpc/src/node.rs`, the SDK's gateway choice (`src/wallet/families/mod.rs`'s
announce reader or its EVM twin), `src/op/submit.rs`; `tests/common/fake_chain.rs`; Test new tests in both crates

**Waits for:** Task 2; L3 Task 4. The node's side is the node's round (controller call 7).

**Required properties:** the SDK reads, per gateway of its list, the announce's `pool_tokens` object for the token
(`relayer`, `fee_min.withdraw`, `fee_min.withdraw_hidden`, `fee_min.deposit_hidden`, `fee0_entries`; ZAP-0089), bounded and with unknown fields refused
as the client refuses them today. Withdraws use their own schedule. For a hidden deposit derive each
candidate's effective inner fee from its announced `relayer` under ZAP-0077's hidden-deposit row.
Use the native id of `fee_recipient` (address left-padded with zeros to 32 bytes, zero when unset).
Require `fee_min.deposit_hidden` at or below that effective fee. Post a pool entry at `POST /v1/op` as named
fields; a relayer-bound entry (either withdraw, a hidden deposit) is posted to its relayer only, never as the same
bytes to another gateway, even at zero fee. Fan out only entries listed in `fee0_entries`. The `intent_id` is
computed locally from L3's digests as ZAP-0090's table says and sent with the post; the status's `reason` is read
as a hint that changes what is shown and never ends an operation (ZAP-0091).

**Restated from the spec (round 2):** ZAP-0077 (ZAP-0089, ZAP-0120): a public deposit, a ragequit or an ASP root (fee 0) goes only to a gateway whose announce lists it in `fee0_entries`; with none of the wallet's gateways listing it, `SubmitPathNone`, zero sends (round-2 reread Z2-5); its signature is checked at door A before any proof work (ZAP-0120: the node's, no SDK check). Test: a ragequit with no listing gateway refused `SubmitPathNone` with zero sends, the same with one listing gateway sent there as control.

**Added (spec fix of 2026-12-14, controller calls 302, 304, the second replacing 303; the Codex full read, B-21, B-22).** The announce's
`fee_min` is read by entry: `withdraw` for the public-amount withdraw, `withdraw_hidden` for the hidden-amount one
(ZAP-0089); a gateway without the entry's key is passed over. Test: `fee_minimum_selected_by_entry` (2 and 5, both
orders). Mutant: `fee-min-withdraw-for-both`. The standalone registry writes (`setPaymentKemKey`,
`setPaymentRequest`; Tasks 11, 14) take no gateway route: a native payer self-relays them to `holderOf(ua)`
(NODE-GW-0003 "A registered UA's standalone write"). Test `standalone_registry_write_has_no_gateway_route`
with prepared registry fixtures for both writes. Without a payer, even with every gateway route announced,
expect `SubmitPathNone`, zero sends and zero posts. With a payer self-relay to the holder. Kill
`standalone-write-posted-to-ua-register` here. Tasks 11 and 14 exercise the public calls.

- [ ] **Step 1: tests:** parse the announce, refuse a missing required field and an oversized body.
  With `confidentialFee() = 5`, skip a missing hidden-deposit minimum and a minimum of 6. Accept
  a nonzero recipient at 5. For an unset recipient skip a minimum of 1 and accept 0. Check the native
  beneficiary bytes and one post even with two eligible zero-fee gateways. Use prepared fixtures
  for all post tests until the pool calls exist. Post a withdraw to one gateway only and fan out a public deposit.
  Check per-gateway counters and compare `intent_id` to the vector digest for the same fields.
  With an unspent nullifier, `POOL_REPROVE` leaves the row live.
- [ ] **Steps 2–4:** red, implement, green; G-rpc, G-sdk.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=18`): `door-relayer-bound-fans-out`; `door-status-ends-row`;
  `door-intent-id-from-gateway` (the id taken from the answer). The unset-recipient test also kills
  selection against the configured fee alone.
- [ ] **Step 6: Commit** `zether-pool L4 T18: the wallet's door`.

**Closes:** ZAP-0078's write rule and its exception; the client side of ZAP-0089 … ZAP-0091.

### Task 19: The reference string (ZAP-0078 "The reference string")

**Files:** new code under `src/confidential/`; Test a new `tests/` file reading
`smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json`

**Waits for:** L3 Task 15.

**Required properties:** the release's final transcript (the extracted file of 3,552,323 bytes, never the
published 254 MB one) reaches the facade once per release. **The download** (ruling 12; ZAP-0078's Change of
2026-12-09): the chain profile names where the file is; the SDK fetches it through `scaas-rpc`'s node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): failover by default, never two sources mixed into one file),
bounded in length before the bytes are kept, then compares its sha256 with the release's row
(`POOL_TRANSCRIPT_SHA256` as the release data carries it; the SDK's source holds no hash constant of its own) and
only then hands it to the facade, which checks again. A file that fails either check is discarded, never cached
and never handed on; with no source left the proving calls answer the refusal by name, zero sends. No truncated
file is accepted. The fetch is a public read fixed by the configuration alone, made outside any preview (it joins
Task 4's trace and is never started between a `prepare` and its confirmation).

- [ ] **Step 1: tests:** the vector file served by the fake source the profile names, fetched once and reused by
  a second proving call with no second fetch; negatives, each beside that control: a file one byte off (refused at
  the SDK's hash check, the facade not called, nothing cached); a file a byte short; an oversized answer cut off
  at the bound; the first source serving a wrong file and the second the right one (the right one used, the wrong
  one's bytes nowhere); every source wrong (the named refusal, zero sends of the operation); a profile naming no
  source (the named refusal, no request); a release row changed by one byte (the genuine file refused: the check
  reads the row); the fetch absent from the request trace of a `prepare`.
- [ ] **Steps 2–4:** red, implement, green; G-sdk.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=19`): `srs-cached-before-check`, killed by the one-byte-off test (nothing
  cached); `srs-hash-check-skipped` (the SDK hands the bytes on unchecked: the facade-not-called assertion red);
  `srs-url-from-caller-not-profile`; `srs-fetch-outside-node-list` (no failover: the second-source test red);
  `srs-two-sources-mixed`. A hash constant in the SDK's source is a review item, not a mutant.
- [ ] **Step 6: Commit** `zether-pool L4 T19: the reference string`.

**Closes:** ZAP-0078's reference-string sentence with its Change of 2026-12-09.

### Task 20: `zether_anon_deposit_public` (ZAP-0077; ZAP-0056; ZAP-0059)

**Files:** new code under `src/confidential/`, `src/op/prepared.rs`; Test a new `tests/` file

**Waits for:** Tasks 2, 5, 7, 14–18. L3 Tasks 10, 11, 16 and 19 and L2 Task 17.

**Required properties:** inputs token, denomination, payee (a request, a payee UA alone whose published request the
SDK reads and verifies by Task 14, or none for self); the SDK's own refusals are `AnonRequestForeign`,
`KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`, each with zero sends, and nothing the contract
enforces; on an off-chain request the trace holds no read keyed by the payee; the review shows what the step
reveals (ZAP-0059, §12's row) and ZAP-0075's terms, which `ua-rs` checks against the struct before it signs; under
`CREATOR` for another owner `passed = 1` and the creator memo; under `NAMED_ASP` for another owner the warning of
ZAP-0046; the outgoing deposit and the paid request with the payee's `kemPk` are kept sealed; the output is the
label at preparation and the leaf index on landing. Refuse view handles. Apply Task 15's member
attestation to `msig`. For MuSig2, FROST and `bls12381-multi` no member attestation exists. Before any
participant signs, each wallet shows the proposed builder as unverified, that only the builder holds the
opening and can recover it, and that the builder alone can withdraw a self-deposit (ZAP-0053, ZAP-0075).
**The dummy delivery record** (ruling 11; ZAP-0052's Change of 2026-12-09): a named input the caller sets, off
unless set; set on a self-deposit, the SDK has `ua-rs` build a dummy record of a real record's lengths and the
deposit carries it, so its delivery slot is written as a payment's is; the quote prices it (its state gas is in
the gas row's variant) and the review names it; set with a payee, `Argument`, zero sends (controller call 11).

**Restated from the spec (2026-12-14; the PQZ re-read's class A-1):** the confirmation's payee, when it comes from a request, shows the request's `kemPkHash` and `k` beside the
recipient UA, the KEM version and `a_k` (ZAP-0075). Test: `confirmation_shows_the_request_kem_hash_and_k`; `deposit_with_request_replaced_after_confirmation_sends_nothing` (the `kemPk` and `kemPkHash` pair, and `k`;
L3 Task 16's refusal).

- [ ] **Step 1: tests:** a self-deposit, a deposit on a request and one by UA alone, each landed on the fake chain
  and found by the payee's scan; each refusal with zero sends beside its control (another token, another
  `chainUid`; a `kemPk` one byte off; none published; an unverified record); the trace rule on an off-chain
  request; the kept records; the view-handle row; `self_deposit_dummy_record` (the input set: the delivery record
  present on the fake chain with a payment's lengths, the own scan still finding the note once, the quote above
  the unset one by the row's state gas; unset: no record, the control); the input set with a payee refused, zero
  sends. Run Task 14's payer cases through the public deposit, including the older genuine request,
  majority reads and the A/B and zero-hash matrix. With node A alone pay the single-signature payee's
  signed address. With A, B and C require `AnonRequestNone` with zero gateway posts and RPC writes.
  Assert actual payments and zero sends on mismatch. Run the late-dedication cases through payment by UA,
  including the accurate count-zero refusal and the genuine unlanded request served as latest. Check which version the payer
  uses and ZAP-0077's old-request and new-key recovery outcomes.
  For a FROST self-deposit assert the disclosure on each device before the first signature share, with
  no member check. Use an attested `msig` as control. After setup reset the counters. For each view
  tier require `AnonTierRefused` with zero signing calls, gateway posts and RPC writes. On the same
  fixture the spend handle signs and posts to the listing gateway.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=20`): `dp-dummy-input-ignored`; `dp-dummy-written-unasked`;
  `dp-chain-word-unchecked`; `dp-kem-hash-unchecked`;
  `dp-payee-key-read-on-request` and `dp-creator-passed-zero-for-other-owner`. Kill skipping the
  published-hash comparison and signing before disclosure with the hash and signature-order tests.
  For `dp-tier-wrong-error` map the SDK's view-handle refusal to `Argument`. The named-error assertion
  must fail with the L3 handle types unchanged and all three counters still zero.
- [ ] **Step 6: Commit** `zether-pool L4 T20: public deposit`.

**Closes:** ZAP-0077's public-deposit row.

### Task 21: `zether_anon_deposit_hidden` (ZAP-0077; ZAP-0059; CTR-ZTH-0005's Change of 2026-12-08)

**Files:** new code under `src/confidential/`, `src/op/prepared.rs`; Test a new `tests/` file and
`tests/confidential.rs`'s paired traces

**Waits for:** Tasks 2, 5, 14 and 17–20, plus L3 Tasks 10, 11, 16, 19 and L2 Tasks 18, 35.

**Required properties:** inputs token, amount, payee (as the public deposit's), the dummy delivery record's input
as Task 20's (ruling 11, repeat both mutants), the relayer selected by Task 18 and optional `auditor`
(`ZetherAuditorChoice`, CTR-ZTH-0042). Bind `t.beneficiaryUA` to that gateway's announced native id.
Use Task 18's effective fee in the transfer proof and review. Add no beneficiary kind or registration
check. Show the resolved auditor choice before signing. Absent means include for `FULL` and
`OPTIONAL`, omit for `NONE`. Follow
`Include` or `Omit` on `OPTIONAL`. Refuse `Omit` on `FULL` or `Include` on `NONE` with `Argument` before
proving. Apply Task 20's four request refusals with zero sends. The entry's
transfer debits the depositor's Zether account, so its `prepare` follows CLI-SDK-0010's order of a decrypting
operation: every request before the facade's prove call, none after, on success or refusal; the review quote makes
no request; `submit` checks freshness, the gateways and the payer after the confirmation. The entry is
relayer-bound (Task 18). A rebuild for another relayer re-signs at the same `sendCounter` with a fresh `t.salt`
(ZAP-0053's `ρ` rule: the two builds share no `ρ`), Task 28's.

**Restated from the spec (2026-12-14; the PQZ re-read's class A-1):** the confirmation's payee, when it comes from a request, shows the request's `kemPkHash` and `k` beside the
recipient UA, the KEM version and `a_k` (ZAP-0075). Test: `confirmation_shows_the_request_kem_hash_and_k`; `deposit_with_request_replaced_after_confirmation_sends_nothing` (the `kemPk` and `kemPkHash` pair, and `k`;
L3 Task 16's refusal).

<a id="door-fee-and-relayer"></a>**Added (coordinator 2026-12-22, a security requirement from the review of Task 18, `bda7b0375`; Tasks 21, 22 and
23).** The fee and the relayer an entry commits to are the ones of the gateway the person confirmed. `admit`
(`op/pool_door.rs`) compares the relayer alone today, and `Door.fee` is read by nothing after the prepare. Required, for
a hidden deposit and for either withdraw: (1) **before the proof is built**, at the prepare and at every later build, the
fee and the relayer handed to `ua-rs` are the confirmed `Door`'s, field by field, else `Argument`, zero proofs; (2)
**before the post**, at `submit` and at every resend of the row, the fee and the relayer named in the signed message or in
the proof's public words (a withdraw's `w.fee` and `w.relayer`; a hidden deposit's inner fee and `beneficiaryUA`) equal
the confirmed `Door`'s, else `Argument`, zero posts, the row unchanged; read from what is posted, never from the
caller's inputs kept beside it. **The announce is another question** (corrected 2026-12-22): (3) read again before a post, it
stops the post only when the gateway's relayer is not the committed one or its minimum for the entry is above the committed
fee; a minimum at or below that fee, lowered or raised, posts the same bytes. A stopped post keeps the row and tells the
person why; another fee or relayer takes a new confirmation and a new build (ZAP-0059). (4) An operation already posted is
never ended or freed by a changed announce: its note stays held and its state is read from the chain (ZAP-0091). Tests, each
for the three entries: `entry_fee_is_the_confirmed_doors` (a build one unit above and one below, at the prepare: zero proofs;
the message changed after the prepare: zero posts; the equal fee, the control); `entry_relayer_is_the_confirmed_doors`
(another gateway's relayer, the same two places); `announce_since_the_confirmation` (at a committed fee of 5: the minimum
lowered to 2, and raised from 2 to 5: the same bytes posted once; raised to 6, then the relayer changed: zero posts, zero
proofs, the row kept with its reason, and a new confirmation at the new values builds and posts; a hidden deposit's fee is
the token's `confidentialFee`, so a minimum above it leaves that gateway no path, `SubmitPathNone` without another one);
`announce_changed_after_the_post_ends_nothing` (each change after a first post: the operation still in flight, its note not
free for another; landed on the chain, landed here).
Mutants: `door-fee-uncompared-at-build`, `door-fee-uncompared-at-post`, `door-relayer-uncompared-at-build`,
`door-relayer-uncompared-at-post`, `door-compared-with-kept-inputs`, `announce-lowered-minimum-stops-the-post`,
`announce-raised-minimum-posts`, `announce-changed-relayer-posts`, `announce-change-ends-a-posted-row`, each killed by its
test in each of the three tasks.

- [ ] **Step 1: tests:** land and scan each payee form through `zether_anon_deposit_hidden`. Repeat
  Task 20's refusal cases beside their successful controls. Change the token or `chainUid` separately
  (`AnonRequestForeign`), alter one key byte (`KemHashMismatch`), use a UA with no published request
  (`AnonRequestNone`) or corrupt the published signature (`AnonRequestUnverified`). Assert zero sends
  on the gateway and RPC list for each. Repeat Task 14's A/B and explicit-zero payment cases. As in
  Task 20, pay the signed address with A alone. With A, B and C require `AnonRequestNone` and zero sends.
  On a hidden self-deposit set the dummy input and check a payment-sized delivery, one own note
  on scan and the extra state gas in the quote. Leave it unset and check no delivery, one own note
  and the lower quote. Set it with a payee and require `Argument` with zero sends.
  With `confidentialFee() = 5`, skip an overpriced gateway with zero posts there. For a nonzero
  recipient test minima 5 and 2, both paying 5. For an unset recipient at minimum 0 require a zero
  beneficiary and fee 0. Check the signed beneficiary, reviewed fee, proof input and actual debit
  in each case. Cross all three modes with absent, `Include` and `Omit`. Check the review and built
  copy for each accepted choice and zero proofs and sends for incompatible choices. Check the paired request traces at `prepare`
  and at the review quote, beside `zether_prepare_requests_equal_for_every_outcome` (a covered and an uncovered deposit, and each refusal of the facade,
  make the same multiset of requests; BCF-0003, OPL-0007); the source-order scan of `confidential/mod.rs` covering
  the new function.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=21`): `dh-read-after-prove` (one request added after a successful proof);
  `dh-quote-reads-head`, `dh-pays-minimum`, `dh-first-gateway`, `dh-wrong-beneficiary`,
  `dh-ignores-omit`, `dh-accepts-incompatible-choice` and `dh-skips-published-hash`. Kill each with
  the corresponding trace, signed fields or refusal. The unset recipient kills `dh-always-charge-fixed-fee`.
  Kill `dh-dummy-input-ignored` and `dh-dummy-written-unasked` with the two self-deposits and
  `dh-dummy-with-payee` with the payee refusal.
- [ ] **Step 6: Commit** `zether-pool L4 T21: hidden deposit`.

**Closes:** ZAP-0077's hidden-deposit row; CTR-ZTH-0005's Change at this layer; BCF-0001 and BCF-0003 for the
class.

### Task 22: `zether_anon_withdraw` (ZAP-0077; ZAP-0052; ZAP-0059)

**Files:** new code under `src/confidential/`, `src/op/prepared.rs`; Test a new `tests/` file

**Waits for:** Tasks 2, 4, 7, 8, 17, 18, 19; L3 Tasks 2, 17, 19; L2 Tasks 19, 21.

**Required properties:** inputs token, note, leg (`PUBLIC` or `ZETHER`), recipient, amount, relayer and fee
schedule, under `CREATOR` an in-pool payee's request (checked as a deposit's: `AnonRequestForeign`,
`KemHashMismatch`) and the optional chosen change `q` (ZAP-0059), kept with the operation. Before proving either withdraw obtain both paths where applicable under Task 4
and Task 8. Without a head witness show the final scan's note state and make no proof or post.
`validUntilBlock` comes from a fixed set of offsets from the current block, never a free value. The set is a
`Limits` value (ruling 9; ZAP-0052's Change of 2026-12-24), by default {256, 1024, 4096} blocks (owner 2026-12-24),
which a chain profile may override; the
`ctx` binds the relayer and the fee; the review shows the fee in token units (the only guard, ZAP-0077) and warns
before a full public withdraw of a hidden deposit and on a recipient linked to the depositor (ZAP-0052); the SDK
only warns and takes the amount the caller gives: it neither rounds nor splits (ruling 10). The class decrypts in
`prepare` (ruling 7): its `prepare` follows CLI-SDK-0010's order as Task 21's does (every request before the
facade's prove call, none after; a request-free review quote), tested by Task 29. The
withdraw is approved, not signed: the confirmation is CLI-SDK-0009's; by default it goes through a relayer's door;
a self-relay only on the user's explicit choice after the display names the link, without it zero sends.
Apply this to Task 23 too. Task 28 covers generic `resend`. A view handle is refused.

**Restated from the spec (round 2):** ZAP-0077's stated limit (owner 2026-12-13, review B-1): a plain public-amount withdraw whose note another withdraw of the same seed (another device's, or this device's own second call, fix re-read 5, Z-R25) spends with the same amount and fee leaves no record of who was paid; no event read or record field is added to decide it (`payout: unproven` as before).

**Restated from the spec (2026-12-14; the PQZ re-read's class A-1):** the confirmation's payee, when it comes from a request, shows the request's `kemPkHash` and `k` beside the
recipient UA, the KEM version and `a_k` (ZAP-0075). Test: `confirmation_shows_the_request_kem_hash_and_k` (a `CREATOR` in-pool transfer). The payee terms and the amount the payee receives are handed to L3's proving call as named
fields: at the prepare the terms proposed for the review, at a later build the approved five terms kept with the operation and the amount under that build's fee (with a chosen change, `q` on every build), a new fee's amount shown and confirmed as ZAP-0059 states (ZAP-0075; Codex fix re-read of 2026-12-14, Z-1; re-read 3, Z-5; fix re-read 4, Z-13, its test in Task 28; L3 Task 17).

**Added (coordinator 2026-12-22, security).** The fee and the relayer the proof commits to are the confirmed gateway's,
checked before the proof is built and before every post: [Task 21's requirement](#door-fee-and-relayer), the
announce read apart from them: its tests and mutants repeated here for this entry.
**Owed from Task 18 (its review, finding 1):** `withdraw_path_by_its_statement` holds the path rule on both withdraw
statements alone. This task's first test takes a prepared withdraw through `submit`: posted to the gateway it was built for,
`Argument` when the statement's `w.relayer` is not that gateway's, `ConfirmationMissing` on a self-relay without the
confirmation.

- [ ] **Step 1: tests:** a withdraw on each leg landed; the in-pool payee's refusals; a free `validUntilBlock`
  impossible by the call's inputs and an offset outside the configured set refused (a `Limits` set of the test's
  own, so the test names no default); the two warnings present as review items; a full public withdraw sent at
  exactly the caller's amount after the warning (no rounding, no split: one operation, one amount);
  the self-relay sent only after the confirmation that names the link, zero sends without it; the trace: no read
  keyed by the note, the root from the head, nothing of the head shown.
  Repeat Task 8's `NAMED_ASP` scan with more than 30 posts. Prove from the retained list whose root is in
  the head ring alone, land the withdrawal and check that the note's displayed state stays the final scan's.
  Under `CHAIN_DERIVED` put more than 30 deposits between finality and the first proof. Land with the
  head's paths. Change `assocEpoch` behind the cursor and verify the full reread, then exclude the
  selected label and assert zero proofs and posts. Repeat both modes in Task 23.
  `chosen_change_mismatch_at_the_first_build_refused` (re-review 5, Z4-32, Codex and Opus): a `CREATOR` pass from a
  note of 100 with `q = 7`, `w = 90` and fee 2 (residual 8): `Argument`, zero proofs and zero sends, and L3 never
  receives 8; `w = 91` at fee 2 the control. Repeat it in Task 23. The stale-root half of Codex Z4-32 is Task 28's
  `chosen_change_kept_on_a_stale_root_rebuild`.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=22`) include `first-build-hands-the-residual` (killed by the first-build
  mismatch test, in both tasks), `wd-old-root` (stale note root),
  `wd-final-association-path`, `wd-proves-without-witness`, `wd-free-expiry`,
  `wd-self-relay-without-confirmation`; `wd-full-withdraw-warning-dropped`; `wd-amount-rounded-by-sdk`;
  `wd-offsets-constant-in-code` (the set read from a constant, not `Limits`); `wd-path-from-keyed-read`; each killed
  by its test.
- [ ] **Step 6: Commit** `zether-pool L4 T22: withdraw`.

**Closes:** ZAP-0077's withdraw row; ZAP-0052's root, fee, expiry and recipient rules; ZAP-0059's self-relay rule.

### Task 23: `zether_anon_withdraw_hidden` (ZAP-0077; ZAP-0056)

**Files:** as Task 22; Test a new `tests/` file

**Waits for:** Task 22; L2 Task 22.

**Required properties:** inputs token, note, the recipient Zether UA with its key `Y_rcpt` (an input from the
recipient, with no read keyed by the recipient), amount, relayer and fee schedule, `auditorCopy`
(read under `OPTIONAL` only, included by default,
always built under `FULL`, never under `NONE`), under `CREATOR` an optional change payee's request, which may name
another UA than the credit's recipient, and the optional chosen change `q` as Task 22's; the gas row takes the dearest variant over the recipient's unreadable
columns (Task 17).

Apply Task 22's initial proof and self-relay checks. A mismatched recipient pair fails in the prover
(ZAP-0065). Surface `AnonRecipientKeyMismatch` locally without simulation or send.

**Restated from the spec (Codex fix re-read of 2026-12-14, Z-1, Z-4):** the confirmation of a `CREATOR` in-pool transfer shows the payee's five terms here as Task 22's does, and they are
handed with the payee's amount to L3's proving call as named fields, proposed at the prepare and the approved five terms at a later build with the amount under that build's fee, as Task 22's (ZAP-0075; L3 Task 17; re-read 3, Z-5; fix re-read 4, Z-13). Test:
`hidden_withdraw_confirmation_shows_the_request_kem_hash_and_k`.

**Added (coordinator 2026-12-22, security).** The fee and the relayer the proof commits to are the confirmed gateway's,
checked before the proof is built and before every post: [Task 21's requirement](#door-fee-and-relayer), the
announce read apart from them: its tests and mutants repeated here for this entry.

- [ ] **Step 1: tests:** a hidden-amount withdraw landed and its credit found by the recipient; `auditorCopy` under
  the three modes. Give the prover another UA's `Y_rcpt` and assert the local refusal. With the correct
  pair prove and self-relay successfully after confirmation. In a fresh run change only the fake
  simulation response to `BadCreditSigma`.
  Require one simulation, the unchanged contract error and zero broadcasts. Test the change payee's
  refusals, the recipient-free read trace and Task 22's window and confirmation cases.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=23`): `wh-recipient-key-read`; `wh-copy-dropped-under-full`;
  `wh-copy-built-under-none`, `wh-maps-local-error-to-simulation` and `wh-relabels-bad-credit-sigma`.
  Kill each with its test and repeat Task 22's path and self-relay mutants for this entry.
- [ ] **Step 6: Commit** `zether-pool L4 T23: hidden-amount withdraw`.

**Closes:** ZAP-0077's hidden-amount row; ZAP-0056's `Y_rcpt` sentence.

### Task 24: The ragequit and the cooperative exit (ZAP-0077; ZAP-0022; `HandoffMismatch`)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 2, 4, 7, 17, 18; L3 Tasks 3, 18, 19; L2 Task 20.

**Required properties:** `zether_anon_ragequit` takes token and note or label and builds the entry with no keyed
read: the depositor and the payout source from the label's deposit record in the scanned pages, the leaf index, the
opening and the stored leaf from the selected live note of the locally rebuilt line (a change note at the preceding
spend's `changeIndex`, never at the record's `leafIndex`). `zether_anon_ragequit_prove` (the owner) takes the two
shown terms and returns the handoff: the public fields it proved over and the proof, its fixed length checked.
`zether_anon_ragequit_sign` (the depositor) answers `HandoffMismatch` before it signs for each case ZAP-0077 lists,
the proof checked by `poolVerifyRagequit` against the statement rebuilt from the handoff's fields and the stored
leaf; a wallet sharing no private state with the owner's builds the entry from the handoff alone. View handles are
refused all three.

- [ ] **Step 1: tests:** a ragequit of a deposit's note and of a change note built from the live note's index and
  opening, landed, paying its remaining value (R2-2); preparing and cancelling each with the trace held to Task 4's
  rule (RR-3); the cooperative exit across two SDK instances over separate stores; `HandoffMismatch` for another
  label, a `leafIndex ≥ nextIndex`, a spent nullifier, one `≥ r`, another amount, a passed `validUntilBlock`, a
  proof a byte short and one failing locally, each with zero sends beside the matching handoff.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=24`): `rq-index-from-deposit-record`; `rq-keyed-deposit-read`;
  `hand-proof-unverified`; `hand-depositor-unchecked`; `hand-amount-unconfirmed`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L4 T24: ragequit and the cooperative exit`.

**Closes:** ZAP-0077's ragequit row; ZAP-0056's "Building an entry reads nothing keyed".

### Task 25: When a pool operation ends (ZAP-0077 "When an operation ends"; CLI-SDK-0018)

**Files:** Modify `src/op/follow.rs`, `src/op/state.rs`; Test a new `tests/` file

**Waits for:** Tasks 2, 4, 20–24.

**Required properties:** decide ZAP-0077's terminal facts at a final block using Task 4's pages and own-UA
counters. No read singles out a note. A gateway status never settles a row and no pool entry has a cancel.

- For a withdraw compare each attempt separately. Require the nullifier, kind, fee and
  `leaves[changeIndex]` of that attempt. For kind 1 also match `amount`. For kind 3 match both `Y_rcpt`
  and the credit in `R_w` and the attempt's `wMemo` in `withdrawMemos[nf]`. For either kind with an
  in-pool transfer also match the change's delivery bytes. Name every complete match. A used nullifier
  matching no attempt means consumed. Kind 2 lands a ragequit and shows the `CREATOR` payee's note revoked.
- A deposit lands on its label and the built leaf at the record's `leafIndex`. Another leaf consumes it.
  An absent label also means consumed if the depositor's `sendCounter` (hidden) or `poolNonce(ua)`
  (public) has passed the build's counter.
- Compare ASP sequences without subtraction. Below `seq` the post is pending regardless of slot contents.
  While `seq ≤ aspSeq < seq + 30`, the slot's matching root means landed and a different one consumed.
  At `aspSeq ≥ seq + 30` show **sequence passed** when state alone cannot identify the post.
  Where available the `PoolAspRoot` event decides it. **Its stored value** (ZAP-0077's spec fix of 2026-12-22):
  the row is Ended and stored `consumed`, shown "sequence passed"; stored `landed` only where a final read holds
  `PoolAspRoot(root, seq)` with the publication's own root; no other value. Tests:
  `asp_post_rotated_out_stored_consumed`, `asp_post_rotated_out_with_its_own_root_event_stored_landed`,
  `asp_post_rotated_out_with_another_roots_event_stored_consumed`; mutant `asp-rotated-out-landed-on-any-event`
  (`landed` stored on any event at that `seq`), killed by the third.
- With the record absent and no consumption, expire an attempt only past its `validUntilBlock` at
  finality. For a hidden deposit use the earlier of the entry's and `t.validUntilBlock`. Expire the
  operation only when every attempt has expired.
- Use CLI-SDK-0018's registry facts for KEM writes and router event and nonce for relayed exclusions.
  A native holder's direct exclusion follows the native transaction's `tx_state` under ZAP-0077,
  including after restart.

**Added (spec fix of 2026-12-14, the Codex full read, C-2, B-24; controller calls 300, 301).** ZAP-0077 "When an operation ends": (1) every kind-1
withdraw is landed with `payout: unproven`; with an in-pool transfer the result adds `change: proven` (the matched
delivery proves the transfer, not the public payout); only a hidden-amount withdraw is `payout: proven`. Test:
`in_pool_withdraw_with_a_repeated_delivery_is_payout_unproven` (two devices of one seed, two recipients, the second
repeating the first's delivery bytes). Mutant: `payout-proven-on-matched-delivery`, killed by it. Test (fix re-read 5, Z-R25; controller call 309):
`two_calls_of_one_device_one_record_both_payout_unproven` (a plain withdraw whose job read `dead` while its attempt
can still land, then a second call for the same note, amount and fee to another recipient; each landing order:
both operations landed with `payout: unproven`, neither recipient reported as paid; a second call at another
amount, the control: one landed, one consumed). Mutant (fix re-read 6, Z-R31):
`payout-proven-on-matched-plain-record` (a plain withdraw whose landed record matches the local attempt reported
`payout: proven` for the local recipient), killed by it. (2) When several
attempts match the landed record (a plain public-amount withdraw built for two relayers at one fee), the operation is
landed once, the result names every matching attempt and says the relayer paid is not known from state; no event read
is made. Test: `two_relayers_one_fee_both_attempts_named` (each inclusion order, no logs; fees 2 and 5 naming one
attempt, the control). Mutant: `landed-names-first-matching-attempt`, killed by the order in which the second lands.

- [ ] **Step 1: tests:** one per fact and class; a `CREATOR` withdraw consumed by the depositor's ragequit shown
  revoked, never landed; a withdraw past its block bound shown expired, never cancelled, and not expired while the
  bound is only below the head; a landed nullifier with another change leaf not "landed" for this row; the follow's
  trace under Task 4's rule.
  - Use two devices of one seed with identical note, amount, fee and change but distinct recipients.
    Land each first in separate runs. Both public records give `payout: unproven`. With two hidden
    recipients only the matching operation lands with `payout: proven`, the other is consumed. Change
    one comparison field at a time on the matching fixture, including each credit field, memo and
    applicable delivery. Also reject a record matching parts of two attempts but neither in full.
  - For each deposit compare its own landing, another leaf at its label, and an absent label with the
    counter equal and one past. Advance `sendCounter` with a plain transfer. Vary both deadline orders
    and equal deadlines, checking the earlier block and its successor. Keep a second attempt live past
    the first expiry.
  - With no logs check a post of 42 at 41 with 12's root still in the slot. For 12 test both roots
    at 12, 13 and 41, then `sequence passed` at 42.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=25`): `end-kind-unchecked`; `end-change-leaf-unchecked`;
  `end-expired-at-head`, `end-follow-keyed-nullifier` and `end-cancel-offered`. Drop each remaining
  attempt comparison separately and mix fields across attempts. Kill those mutants with the matching
  fixtures. Kill ignoring the advanced counter, using only the outer deadline, premature operation
  expiry and treating a rotated slot as current with the boundary cases.
- [ ] **Step 6: Commit** `zether-pool L4 T25: terminal facts`.

**Closes:** ZAP-0077's terminal facts; OPL-0003's sentence on a row's block deadline for the pool's rows.

### Task 26: The issuer's and the ASP's calls (ZAP-0077's issuer and ASP rows)

**Files:** Modify `src/admin.rs`, `src/surface.rs`, `tests/completeness.rs`; Test `src/admin_tests.rs` and a new
`tests/` file

**Waits for:** Tasks 2, 4, 17, 18; L3 Tasks 2, 19; L2 Tasks 23, 24, 25.

**Required properties:** `admin::zether_anon_exclude` (direct `poolExclude`, or the router's `mtxZetherPoolExclude`)
takes token, label and the issuer's nonzero case `ref`. Derive only the 32 `siblings` from state through
L3. Follow [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md) and ZAP-0077's admin path, direct for a native
holder and otherwise through the router (`SubmitPathNone` without a route). On `AssociationPathStale`
refresh only the siblings, preserve `ref` and show ZAP-0075's row for fresh confirmation before signing
again. `admin::zether_anon_set_asp_root` takes token, root and `seq`. Use that token for ZAP-0075's
confirmation, the signing domain and Task 18's gateway selection and submission. Both calls take their own keys.
`UAZetherPoolExclude` leaves `PLANNED` in `src/surface.rs` and has exactly one entry point.

- [ ] **Step 1: tests:** an exclusion direct and relayed, landed, the label `excluded`; an ASP root landed at its
  `seq`; `AssociationPathStale` from the simulation: no second signature before a second confirmation (the facade's
  sign counter), then the rebuilt entry landing. Assert the same issuer reference and updated siblings
  on both paths. Compare the router digest in fee mode `NONE` with nonzero unbound `relayer` and
  `feeRecipient`, separately and together, to the zeroed vector. Changing `ref` alone must change the
  digest. For two tokens on one chain with the same ASP, root, next `seq` and expiry, change only the
  token input. Check the displayed token, root and `seq`, distinct digests and the target of each
  `mtxPoolSetAspRoot` post. Give each token a different listing gateway. Check that only the selected
  token's ring changes in each run. Run `completeness.rs` with the pair as an entry point.
- [ ] **Steps 2–4:** red, implement, green; G-sdk including the new completeness test.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=26`) cover `excl-resign-unseen`, `excl-replace-issuer-ref`,
  `excl-reuse-stale-siblings` and binding either unbound field. Kill each with its corresponding assertion.
  The two-token test kills reuse of the first token for the second ASP confirmation or post, separately.
- [ ] **Step 6: Commit** `zether-pool L4 T26: exclusion and ASP root calls`.

**Closes:** ZAP-0077's issuer and ASP rows.

### Task 27: `zether_anon_audit_scan` (ZAP-0077's auditor row; ZAP-0040; ZAP-0013)

**Files:** new code under `src/confidential/`; Test a new `tests/` file

**Waits for:** Tasks 4, 6; L3 Task 23; L2 Tasks 21, 22.

**Required properties:** follow the [stateless auditor scan](../../decisions/ARCH-POS-0031.md#zether-auditor-scan)
with the auditor's own key. Read Task 4's whole pages from zero, including the labels from `poolDeposits`,
each withdraw's link and any hidden credit with their epochs from `poolSpends` and the token keys for
those epochs. Read public denominations
directly. For every hidden deposit, including unspent ones, read `R` by `entryRef` with
`entryAuditorEpoch[entryRef]` and the corresponding token key at the same final block. Supply the
location, deposit position and raw deposit, transfer, mode and auditor words and code to
[`zetherPoolDepositRead`](../specs/2026-11-30-zether-anonymity-ua-rs.md#deposit-auditor-read).
It checks the reference and the auditor epoch and key before key use and preserves the typed search
result that standalone `openDisclosure` collapses on exhaustion. Reserve `zetherPoolLinkRead` for
spends, checking link and hidden credit independently under their own epochs. Keep each local refusal
at the deposit or spend position and continue. No request, event or timing observable by the source
depends on recovery.

- [ ] **Step 1: tests:** a fresh auditor recovering `state.json`'s history against the log-less recording node,
  the trace under Task 4's rule. Run ZAP-0077's rotation with only A, then only B, each in a fresh process
  over the same plain `SecureStore`. Assert position by position the expected local refusals and recoveries,
  including B's records after A's, and equal request traces. Repeat with the link off and credit present.
  Interrupt mid-scan and restart with the same key and with its replacement. Assert a full read from zero,
  no auditor state read or written and no wallet handle. A failed page read after exhausting the node list
  fails the scan before either recovery call. Check an absent copy shown `absent` and a genuine zero shown 0.
  Run ZAP-0077's hidden deposit controls on both storage
  forms, checking the exact reference sequence after unrelated transfers and no search by sender counter.
  Include unspent deposits at counter zero and after rotation. Assert one lookup per hidden record,
  no spend dependency, and identical external traces across local outcomes. Verify the bound pair,
  retained record and uniform `Argument` before key use on a changed reference, counter, epoch or key.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=27`): `aud-keyed-link-read`, `aud-absent-as-zero`, a reader using the
  deposit index as sender counter, one skipping unspent deposits, one ignoring the deposit epoch and
  one mapping every `Argument` to `above bound`, each killed by its test. Kill aborting at the first
  foreign record with B's later results and persisting an auditor cursor with the store trace.
- [ ] **Step 6: Commit** `zether-pool L4 T27: auditor scan`.

**Closes:** ZAP-0077's auditor row; ZAP-0056's auditor sentences.

### Task 28: Another relayer, the window, the cells (ZAP-0059 "Another relayer"; ZAP-0060; OPL-0002, OPL-0006, OPL-0008)

**Files:** Modify `src/op/submit.rs`, `follow.rs`, `state.rs`, `handoff.rs`; Test new `tests/` files and
`src/op/tests.rs`

**Waits for:** Tasks 2, 18, 21–25.

**Required properties:** on a relayer's refusal or a timeout the SDK builds again for the next relayer of its list
(a withdraw: `ctx` bound to that relayer and its fee, a new proof; a hidden deposit: Task 21's re-sign), each new
fee shown and confirmed again unless the first confirmation covered the whole list at one fee; each attempt is a
row of its own in a state of S3's §3, the rows of one operation sharing a group id (ruling 5; OPL-0001's Change of
2026-12-09), with no state added and no row holding two builds; the operation's public state is read over its
group under ZAP-0077. Earlier attempts remain live until they land, are consumed or expire at their respective
block bounds. A landing consumes the other live attempts. On `POOL_ROOT_STALE`,
`UnknownRoot` or `UnknownAspRoot` the SDK checks the note window and any association window at the same head
([ZAP-0060](../specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0060)). When both roots remain, it handles the
relayer's refusal under ZAP-0059. A missing root requires rebuilding the affected path before proving again.
While the label has no witness at the head, the SDK makes no new proof or post. It keeps following each sent
attempt until it lands, is consumed or expires, showing the note's final scan state alongside the operation.
For the pool's classes every cell of S3 §5 that Task 2 wrote has a test asserting
its outcome and its request count, zero for a refusal (OPL-0002): `hand_off` and `drop_unsent` `Argument`, a second
`submit` `PreparedUnknown`, `resend` on an Ended row `Argument`, an imported row passed by until
`follow_imported`; each row of §5's crash table that the classes can reach has its interruption test (OPL-0006: a
store that fails the next write, or a fresh `Sdk` over the same store, then `resume`); a self-relayed withdraw's
payer nonce follows OPL-0004's row for a decrypting or a non-decrypting operation as Task 2 placed the class; the
operation's public state says, for a sent pool row, that it may still land until its block bound or until its
record is written, whatever a relayer answered, and never "failed" or "cancelled" (OPL-0008, ZAP-0077).

**Gateway to self-relay.** Apply ZAP-0059 to generic `resend` for both withdraws. Keep the envelope
`relayer_bound` guard in `src/op/submit.rs`. A direct withdraw's proof binds the fee recipient and fee,
while ZAP-0084 permits another sender. Require an explicit choice after showing the link between the
public payer account and the withdrawal. Re-quote for that payer and sign only the outer transaction.
Preserve the stored call bytes, proof, relayer and fee. Never forward them to another gateway.
For imported rows also require OPL-0002's `follow_imported` and `resend_imported` confirmation naming
the displayed contract ([CLI-UPR-0018](../../clients/scaas-sdk.md#CLI-UPR-0018)).

**Restated from the spec (Codex fix re-read of 2026-12-14, Z-1):** ZAP-0059: a build for the next relayer and a re-proof on a stale root hand the proving call the in-pool payee's terms and the
request the user confirmed, kept with the operation, never ones taken again from the caller; a request the caller
replaces between two attempts is not read, and one that reaches the proving call other than the confirmed terms is
`Argument` at ZAP-0075's comparison, no proof, zero sends. Tests (re-read 3, Z-6: two cases), each for
`zether_anon_withdraw` and `zether_anon_withdraw_hidden`, with `kemPk` and its matching `kemPkHash` replaced, then
`k` alone, after a relayer's refusal and after a stale root:
`second_build_keeps_the_confirmed_request_when_the_callers_copy_changes` (the second build made from the kept
request and sent), `second_build_refused_on_a_request_other_than_the_confirmed_terms` (the request replaced at the
proving call's input, the confirmed terms unchanged: `Argument`, no proof, zero sends),
`second_build_with_the_confirmed_request_sent` (the control); mutant `rebuild-takes-the-request-again`, killed by the first. The payee's amount follows the build's fee (ZAP-0059, ZAP-0075; fix re-read 4, Z-13): `second_build_at_another_fee_hands_the_new_payee_amount`, for both withdraws (a note of 100, a payout of 30: the first build at fee 2 hands 68, the build for the next relayer at fee 5 hands 65 with the kept five terms, shown and confirmed before it is sent; a second build at fee 2 hands 68 again, the control).
**Added (re-review 4, Z-16; ZAP-0059's chosen change, QR §3 "Requested output").** For both withdraws, a
`CREATOR` pass at scale 1 with distinct payout and change recipients, a note of 100, `w = 91`, fee 2 and chosen
change `q = 7`: the first build hands 7 and its relayer refuses. In
`chosen_change_kept_when_the_next_relayers_fee_changes_it`, the next relayer quotes fee 5: no proof, no
simulation and zero sends, `Argument`, and the proving call never receives 4. Then, as two separate cases, the payer
explicitly chooses `q = 4`, or revises `w` to 88 and keeps `q = 7`: each is quoted and confirmed again showing both
outputs and the fee, and the build hands the confirmed `q` and is sent; declining either sends nothing. After each decline, a restart (a fresh `Sdk` over the same
store, then `resume`): the kept choice is still `w = 91`, `q = 7`; the next relayer at fee 5 gives `Argument` with
zero proofs and posts, and at fee 2 builds with 91 and 7 and sends, the control (re-review 7, Codex Z4-39). Mutant
`revision-kept-before-confirmation` (the declined `q = 4` or `w = 88` written to the operation before the
confirmation), killed by it. Control:
the next relayer at fee 2 builds with 7 and sends. Without a chosen change
`second_build_at_another_fee_hands_the_new_payee_amount` stays as above. Mutant
`retry-hands-the-residual-for-a-chosen-change`, killed by the first case.
**Added (re-review 5, Z-19, Opus Z-18, Z4-33).** From the same pass, for both withdraws:
`chosen_change_kept_on_a_stale_root_rebuild` (Z-19): the fee-2 attempt's admitted job held at the first relayer
with its note root gone from the ring, a free second relayer quoting fee 5: `Argument`, zero new proofs and zero
posts, the earlier attempt still shown live; the free second relayer at fee 2 builds with 7 and sends, the control.
Mutant `stale-root-rebuild-hands-the-residual` (`q` kept on ordinary failover, the residual handed on the stale-root
rebuild alone), killed by it. Beside it (re-review 7, the twin of Codex P4-27): after the fee-2 stale-root rebuild has
built with 7 and been sent, that attempt times out too and the next relayer quotes fee 5: `Argument`, zero new proofs
and posts; at fee 2 it builds with 7 and sends, the control. Mutant `stale-root-rebuild-clears-the-chosen-change`
(`q` dropped once the stale-root rebuild has been sent), killed by it. `chosen_change_revised_after_a_timeout` (Opus Z-18): the first relayer times out, its
attempt live, and the next quotes fee 5: `Argument`. As two separate cases the payer revises to `q = 4`, or to
`w = 88` keeping `q = 7`, through the kept operation's re-confirmation, never a new withdraw call: one operation
holding both attempts, the earlier shown live beside the revised one. Then, each in its own run (Z4-33), land the
fee-2 attempt: the result reports `w = 91`, fee 2, change 7; or land the revised attempt: `w = 91`, fee 5, change 4,
or `w = 88`, fee 5, change 7. Mutants `revision-starts-a-new-operation` (killed by the operation count) and
`landed-report-uses-the-latest-choice` (killed by the `q = 4` case whose fee-2 attempt lands).
`landed_attempt_matched_beyond_its_fee` (re-review 7, Codex Z-23), for both withdraws: attempts A `(w, fee, q) =
(91, 2, 7)`, B `(91, 5, 4)` after a revision of `q`, and C `(94, 2, 4)` after a revision of `w` keeping 4, all in one
operation; each in its own run, land A, then C: the result reports A's `w = 91`, change 7, and C's `w = 94`, change 4,
matched by ZAP-0077's facts. Mutant `landed-amount-by-fee-alone` (the first attempt with the record's fee taken),
killed by the C run.
`chosen_change_kept_after_a_revision` (re-review 6, Z-21), for both withdraws: after the revision to `q = 4` is confirmed
at fee 5 with `w = 91`, that attempt times out too, then a restart (a fresh `Sdk` over the same store, then `resume`);
a third relayer quoting fee 6: `Argument`, zero new proofs and zero posts; in a separate run a third relayer at fee 5 builds with 4 and sends,
the control. Mutant `revision-clears-the-chosen-change` (the revised `q` handed to its own build, then dropped from
the operation), killed by it. The same with the payout revised (re-review 7, the twin of Codex P4-33): after the
revision to `w = 88` with `q = 7` is confirmed at fee 5, that attempt times out, then a restart and `resume`; a third
relayer at fee 5 builds with 88 and 7 and sends; in a separate run a third relayer at fee 2 gives `Argument`, zero new
proofs and posts. Mutant `revision-restores-the-original-payout`, killed by it.
`revision_after_a_dead_job_is_a_new_withdraw` (re-review 6, Opus Z4-34, the twin of PQZ Task 31's), for both
withdraws: from the same pass, a job of the operation reads `dead`; the kept operation builds nothing (zero proofs
and zero posts); the caller's new withdraw call with `w = 88` and `q = 7` at fee 5 is a new operation, quoted,
confirmed, built with 7 and sent, the earlier attempt still shown live; the two operations carry distinct group ids
(re-review 7, Codex Z-24 = Codex Z4-38). Mutant `new-withdraw-joins-the-dead-operation` (the new call's attempt given
the earlier group id), killed by the group ids. Mutant `new-withdraw-refused-after-a-dead-job`
(a new withdraw call refused while the note's earlier operation carries `q`), killed by it.
`chosen_change_sealed_not_in_state` (re-review 6, Z4-36; re-review 7, Codex Z4-37 = Opus Z4-37), for both
withdraws: a `CREATOR` pass whose `v`, `w` and `q` are distinctive (each a random 8-byte pattern in the pool's amount
range, `v = w + fee + q`), after the first submission and after a revision of `q`, then of `w` on the hidden form.
The decoded public operation rows of `sdk.state` hold only their allowed public fields, and no field holds `q` or the
hidden form's `w`. A byte search finds neither value in its binary or its decimal-text encoding, with Task 5's
clear-store positive control on the same values. After a restart both are read back from the sealed store. Mutants
`chosen-change-in-public-row` (`q` copied into the operation's `sdk.state` row) and `hidden-payout-in-public-row`
(the hidden `w` copied there), each killed by it in its own run.
**Added (re-review 5, Opus Z4-33).** In `chosen_change_kept_when_the_next_relayers_fee_changes_it`, for both
withdraws, restart between the refused attempt and the next relayer (a fresh `Sdk` over the same store, then
`resume`): the same `Argument`, zero proofs and zero sends. Mutant `chosen-change-not-persisted` (`q` held in memory
only), killed by it.

**Added (re-review 7, Codex L6-15 = Opus L6-17; the twin of the PQZ plan's Task 31).** The revision is the shared public call
`Op::revise` on `Op`, one call for both pools, for both withdraws, built once by whichever pool's round comes first (the
other adds its own cases). It is recorded in the coverage inventories (Coverage until L6) and in OPL §5's row.
Required properties: it takes the operation id and the caller's revised `change`, revised `payout` or both. It
acts only on a pool withdraw operation that carries a chosen change, none of whose jobs has read `dead` (ZAP-0060)
and none of whose attempts has landed. There it returns the next attempt with the revised values as an operation
object: quoted, its review showing both outputs, the fee and every live earlier attempt with its outputs and fee, and confirmed
and submitted as CLI-SDK-0009's re-confirmation of a new fee. Only that submit replaces the kept `q` or `w`
(sealed, as the chosen change is kept) and adds the attempt to the same operation group. Declined, nothing is kept
or sent. Anywhere else (a job read `dead`, a landed or ended operation, another class, a revision whose
`v − w − fee` at the quoted fee differs from the revised `q`) it is `Argument` with zero proofs and posts. It
never calls the withdraw. Red first: the binding check and `one_command_per_sdk_call_both_ways` fail by name until
the shared exception is recorded. The revisions of `chosen_change_revised_after_a_timeout` and
`chosen_change_kept_after_a_revision` go through this call. Test `revise_refused_outside_a_live_withdraw`
(`Argument`, zero proofs and posts, on an operation with a job read `dead`, on a landed one and on a deposit), beside the live
revision as the control. Mutant `revise-builds-after-dead`, killed by it.

**Added (re-review 8; Codex Z-25, Z-26 = Z4-45, Z-27 = Z4-42, Z-28 = Z4-41 = Opus Z4-41, Z4-43, Z4-44).** Further
properties of `Op::revise` (OPL §5's row), for both withdraws. With every relayer of the list holding a live job of
the operation it answers `NoFreeRelayer`, zero proofs and posts, the kept choice unchanged.
`NoFreeRelayer` is a new `SdkError` variant; its stable `code()` and its appended row in the SDK's error table
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) come with `Op::revise`, in whichever pool's round builds it
first (re-review 9, RR9-6).
Its `submit` checks
eligibility again. Its quote is fetched before the arithmetic check, its request trace is equal for a success and
each refusal, and if it proves before the confirmation it is a preview under BCF-0006, on wasm32 paused until
`submit` or `Op::end_preview`. The sealed choice and the attempt's public row commit together: a crash between their
writes recovers one consistent pair. Tests, each beside its control:
`revise_with_every_relayer_busy_builds_nothing` (Z-25): one relayer holding the live job, then two each holding one:
`NoFreeRelayer`, zero proofs and posts; a free next relayer the control; mutant `revise-builds-for-a-busy-relayer`.
In `landed_attempt_matched_beyond_its_fee`, C's review while A and B are live (Z-26 = Z4-45) lists A `(91, 2, 7)` and
B `(91, 5, 4)` with C; mutant `review-shows-the-latest-attempt-only`, killed by it.
`revise_submit_after_dead_adds_nothing` (Z-27 = Z4-42): a revision prepared and quoted while live, then a job of the
operation reads `dead` before its `submit`: `Argument`, zero new posts, the kept `w` and `q` unchanged and no
attempt added; the uninterrupted submit the control; mutant `revise-checked-at-prepare-only`.
`revise_crash_between_writes_recovers_a_pair` (Z4-43): a failure injected after the sealed choice's write and, in its
own run, after the row's write; the restart recovers the old or the new pair whole and sends no orphan attempt; an
uninterrupted submit the control; mutant `revise-writes-choice-and-row-apart`. `revise_combined_fields` (Z4-44):
`v = 100`, fee 5, `w = 90` and `q = 5` revised together, quoted, confirmed and sent; then only `q` changed to 6:
`Argument`, zero proofs and posts, the original choice kept; a live withdraw without a chosen change: `Argument`;
mutants `revise-drops-one-field` and `revise-accepted-without-chosen-change`. In Task 29 `Op::revise` on both
withdraws is a class row (Z-28 = Z4-41 = Opus Z4-41).

**Restated from the spec (round 2):** ZAP-0059 (round-2 review Z-6): the wait is for an admitted job only: an intake refusal (`POOL_ROOT_STALE` among them) queues nothing and leaves no job (NODE-GW-0003), so the re-proved attempt goes to the same relayer at once. Tests: one relayer, a stale root refused at intake: the re-proved attempt sent to it at once; the same relayer holding an admitted stale job: nothing proved or posted while it is held, nor after it reads `dead` (the paragraph of calls 306 and 308 below).

**Added (spec fix of 2026-12-14; controller call 306, replacing 305, and call 308, replacing 307, 306's reading of a
`dead` job and the B-23 rule; fix re-reads Z-R11, Z-R12, Z-R16 to Z-R18, Z-R20 to Z-R22).** ZAP-0060, two
properties.
(1) "Where another attempt goes": no attempt is proved ahead and held unsent; an attempt is built only for a relayer
of the list that holds no live job of this operation and is sent when built, with nothing posted to a relayer that
holds one; with no such relayer (one relayer; two or more, each holding a job) nothing is built. This holds for an
operation none of whose jobs has read `dead`.
(2) "A job read `dead` ends the SDK's work on that attempt": whatever its error and whether or not `queued` was
read before, nothing is proved or posted because of it, no cause is read from it, no relayer is taken as free by
it, and no further attempt of that operation is built by the SDK. The status ends no row (a row ends by ZAP-0077's
facts) and no operation; the result carries the operation's state and the job's status and error. A new attempt
starts only with the caller's new withdraw call: a new operation and a first submission from state read then. The
SDK posts it and passes on the gateway's answer, which is the node's rule alone (ZAP-0090; controller call 309).
Tests: `job_held_by_every_relayer_proves_nothing` (one relayer, its admitted job read `queued` under
`POOL_ROOT_STALE`, the note root out of the ring: zero proofs and zero posts while queued, with and without a
restart and a `resume` between two polls; two relayers each holding a job: the same);
`free_relayer_gets_the_next_attempt_at_once` (two relayers, one free: one proof bound to the free one and sent,
zero posts to the other; the control; the refusal `POOL_NOT_ADMITTED: pending` is the node plan's test, ZAP-0090);
`dead_job_builds_nothing` (a job read `dead`: zero proofs and zero posts, the counts unchanged after the same
terminal job is polled again and after a restart and a `resume`; parametrized over the error, `POOL_REPROVE` and
"expired before submit", over the job read `queued` before or never, over the state, the note root out of the ring
and both roots held, and over the list: one relayer, a second one free, a second one holding a live job; the result names the operation's state and the job's error; with no attempt
landed, the dead attempt's row live until its block bound and expired after it, then the caller's second call: one
proof, one post, a first submission, the control; with the second relayer's job landed, the operation landed and
the caller's second call refused for the spent note, zero proofs and zero posts, fix re-read 5, Z-R27).
Mutants: `reprove-while-a-relayer-holds-the-job`, killed by the first's proof counts (its variant that reads the
list's length alone, by the two-relayer case); `build-after-dead`, killed by the third's zero counts.
Removed with call 307's build after `dead` (call 308): the tests `job_held_by_every_relayer_proves_nothing_until_dead`
(its cases before `dead` are the first test above), `after_dead_the_next_build_is_a_first_build` and
`dead_attempt_expires_its_own_row_only`, and the mutants `dead-read-by-its-error` and
`dead-expiry-ends-the-operation`.
Removed earlier, with the dispatch (call 307): the tests `dead_reprove_seen_first_reproves`,
`dead_reprove_past_the_bound_expires`, `dead_reprove_with_the_note_spent_proves_nothing`,
`stale_job_at_the_only_relayer_proves_nothing_until_dead`, `stale_job_reproves_for_a_free_relayer_at_once` and
`dead_reprove_expires_its_own_attempt_only` and the mutants
`reprove-only-after-queued-stale` and `reprove-ahead-of-the-dead-job`; with call 305's held attempt, earlier:
`dead_reprove_sends_the_held_attempt`, `…_after_a_restart`, `dead_reprove_rebuilds_when_the_held_root_left`,
`dead-reprove-builds-again`.

- [ ] **Step 1: tests:** the first relayer refusing, a second build bound to the second relayer, both attempts
  shown live until one lands, the other then `consumed`; `attempts_are_rows_of_one_group` (two rows, one group id,
  each with its own relayer, fee and block bound; an unrelated operation in another group; the group id public
  and holding nothing of the note); a restart between the attempts: both rows resumed; a new fee shown again, and not shown when the first
  confirmation covered the list at that fee; `POOL_ROOT_STALE` with both roots held triggers no stale-root
  re-proof and follows the next-relayer rule.
  With a free relayer and a valid witness, losing just the note root or just the association root gives one new
  proof in each case. With `UnknownAspRoot` and an excluded label, show the note's state and keep the sent attempt
  live. In `asp_reposts_root_and_original_attempt_lands`, the ASP drops the label and the old root leaves the
  window while the note root remains valid. The admitted job waits under `POOL_ROOT_STALE`. Even with a second
  relayer free, assert zero new proofs and posts and a live attempt before and after restart and `resume`.
  The ASP posts the original root again before the block bound. The first attempt lands and the SDK reports
  `Landed` on the matching final record (ZAP-0077). Run the cell tests and interrupt before the write ahead,
  between that write and the send, and after the send before recording `sent`.
  For each withdraw test a local and an imported gateway row. Before `follow_imported` expect `Argument`.
  After it, missing or wrong contract confirmation gives `ConfirmationMissing`. With all other approvals
  present withhold the link confirmation alone. Assert zero payer signatures and sends on each refusal.
  With all confirmations present self-relay the unchanged calldata once, with no new proof or gateway post.
  A relayer-bound envelope still refuses the switch with `Argument`.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=28`): `fo-same-bytes-to-second-relayer`; `fo-new-fee-unconfirmed`;
  `fo-earlier-attempt-shown-dead`; `fo-second-attempt-overwrites-row`; `fo-attempts-in-two-groups`;
  `win-reprove-on-any-stale`; `win-reprove-after-excluded-label`;
  `win-missing-witness-ends-attempt` killed by `asp_reposts_root_and_original_attempt_lands`;
  `cell-drop-unsent-accepts-pool-row` and `crash-resume-skips-sent-write`. Kill treating a direct proof
  as a bound envelope, bypassing either confirmation or rebuilding the call with the resend cases.
- [ ] **Step 6: Commit** `zether-pool L4 T28: failover, the window, the machine's cells`.

**Closes:** ZAP-0059's relayer paragraph; ZAP-0060's SDK rules; OPL-0002, OPL-0006 and OPL-0008 for the pool's
classes.

## Part E — before the confirmation, events

### Task 29: One request trace for every outcome, and nothing kept of a preview (S4; OPL-0007)

**Files:** Test `tests/confidential.rs` and a new `tests/` file; code only where a test goes red

**Waits for:** Tasks 20–24. Controller call 2. Rulings 7 and 13.

**Required properties:** the decrypting classes are ruling 7's (OPL-0007's Change of 2026-12-09): both withdraws,
the ragequit, the cooperative exit's proof and the hidden deposit. What is built is ruling 13's: what binds today,
plus BCF-0005's SDK test as a test of today's behaviour; the wider outcome set of BCF-0003 and BCF-0002, BCF-0004
wait for the owner's ruling of CLI-SDK-0038. For each of those classes, both paired comparisons exist, at
`prepare` and at the review quote, over the outcomes BCF-0003 names as far as they bind (CLI-SDK-0010 today: a
refused preview and a successful preview cancelled at confirm; each refusal of the facade once CLI-SDK-0038 is
ruled); for every pool class, a prepared value that is never submitted leaves no row in `sdk.state`, no sealed
record and nothing in a profile export (the SDK writes an operation's row only in `submit`; BCF-0005 binds the
layers above once ruled); nothing built from a preview (a statement, a proof, a calldata, their sizes or hashes, an
L1 price asked of an endpoint) reaches any endpoint before `submit`.

- [ ] **Step 1: tests:** the paired traces per class, five classes at both steps (a note that proves and one the
  facade refuses make the same multiset of requests), and `Op::revise` on both withdraws as a sixth row, its success
  and each refusal at both steps (Task 28; re-review 8, Codex Z-28 = Z4-41, Opus Z4-41); the source-order scan
  covering the five prepare functions and `Op::revise`;
  `cancelled_pool_preview_leaves_nothing` (stores and an export
  searched after a cancelled preview, beside a submitted one as control); a chain profile with an L1 fee: the quote
  of a pool operation computed locally.
- [ ] **Steps 2–4:** red where a class misses the order, fix, green; G-sdk, G-trace.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=29`), S4 §6's: one request added after a successful preview of each class, and `revise-requotes-on-success-only` (a request
  added only after a successful revision);
  a draft written to the sealed store at `prepare`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L4 T29: pool previews leave nothing`.

**Closes:** BCF-0001, BCF-0003 and OPL-0007 for the pool's classes at the SDK; BCF-0005's SDK row.

### Task 30: The watch during a preview (BCF-0006; owner 2026-12-08)

**Files:** Modify `src/watch.rs`, `src/lib.rs` (`heavy`) and the wasm32 surface. Add the `wasm_preview`
library tests in `src/op/tests.rs` or a new test module.

**Waits for:** Task 21. Controller call 2: if the tree has the pause, this task adds the pool's prepare to its
tests and nothing else.

**Required properties:** natively a watch read that falls due inside a preview is issued at its scheduled time,
whatever the preview's outcome (the prove call runs off the executor). On wasm32 the watch issues no read from the
start of a preview of a decrypting operation until the application's call on the holder's act. The application
calls `submit` or `Op::end_preview`. The latter ends a preview without sending, acknowledges a refused preview
and does nothing when none is paused. The pause never ends at `prepare`'s return, at the prepared value's
expiry or on a timer. No worker is required.

- [ ] **Step 1: tests** (S4 §6) use a fake clock with reads due throughout a pool preview. On native
  check on-time reads during success and refusal. Execute the wasm32 scheduler's three cases under
  G-wasm. An unacknowledged refusal and an unanswered success each issue zero reads through and past
  expiry. Acknowledging each resumes reads. Cover `end_preview` and successful `submit`, plus an idle
  `end_preview` as a no-op.
- [ ] **Steps 2–4:** red, implement, green. Run G-sdk, G-wasm and focused G-bind tests.
- [ ] **Step 5: Mutants** (`ZPL4_TASK=30`) remove the pause or resume on refusal return, expiry or
  a timer. Run each through the same pool-enabled wasm32 scheduler and require its fake-clock test to fail.
- [ ] **Step 6: Commit** `zether-pool L4 T30: the watch during a preview`.

**Closes:** BCF-0006 at the SDK.

### Task 31: Events by subscription (ZAP-0078's last sentence; CLI-SDK-0011)

**Files:** Modify `src/events.rs` and the emit points; Test `tests/history.rs` or a new file

**Waits for:** Tasks 7, 25, 28.

**Required properties:** events for a deposit landed, a note received, revoked or excluded, a withdraw landed,
consumed, expired or re-proved after `POOL_ROOT_STALE`; an event carries public data and ids only; a note-received
event is emitted only from a final block; a dropped delivery emits none.

Apply Task 5's hidden-set exception throughout event delivery and watch scheduling.

- [ ] **Step 1: tests:** one per event on the fake chain; the event stream of a scan over records that are not
  the wallet's equal to an empty scan's. Subscribe during a hidden account's receive and spend,
  leave an operation in flight and lock. Assert Task 5's lock list, zero persistent writes, no export
  residue, log, cursor or event. Reopen and recover from seed. Require `KemDedicationsUnconfirmed` before
  fresh confirmation and issue after it. Repeat with an ordinary account that emits and persists.
- [ ] **Steps 2–4:** red, implement, green; G-sdk, G-bind (the event type is exported).
- [ ] **Step 5: Mutants** (`ZPL4_TASK=31`) cover `ev-received-at-head`, `ev-on-dropped-delivery`,
  emitting a hidden event, persisting a hidden cursor and restoring confirmation across lock.
- [ ] **Step 6: Commit** `zether-pool L4 T31: pool events`.

**Closes:** ZAP-0078's events.

## Part F — parity, docs, the round

### Task 32: Refusal parity for the SDK's readers, and the refusal table of ZAP-0077 (S6; ZAP-0077 "Tests")

**Files:** Modify `scripts/vector_refusals.py` (its table) when it exists; Create
`runs/2026-12-09-zether-pool-l4-refusals.txt`

**Required properties:** every refusal list the SDK reads (Task 3) has the SDK's reader in its table line, or "no
entry point" (RFP-0008); and, from the tree, not from this plan's text, one record line per refusal of ZAP-0077's
last column: the code, its negative test, its positive control, its killed mutant, and for each "zero sends" the
counters asserted.

- [ ] **Step 1:** after all calls exist, check Task 16's tier table against ZAP-0077 in both directions and
  run every row with its control. Build the record from the tests and the mutant records. A refusal with a
  missing cell is a finding, fixed in the task that owns it.
- [ ] **Step 2:** G-refusals; commit `zether-pool L4 T32: refusal parity and the refusal record`.

**Closes:** ZAP-0077's "Tests" paragraph as one checked table; RFP-0008's lines for the SDK.

### Task 33: Component docs and status tags

**Files:** Modify `docs/clients/scaas-sdk.md` (the pool's rules at new `CLI-SDK` anchors; the OPL rules this plan
built, under `CLI-SDK` ids as S3 asks, with the two sentences of CLI-SDK-0010 S3 found behind the code corrected),
`docs/decisions/<ID>.md` for each (`scripts/decisions_split.py` keeps the index), the L4 spec's status line, the
overview's layer table, `docs/superpowers/specs/README.md`'s row; `docs/decisions/CLI-SDK-0038.md` only if the
owner ruled it.

- [ ] **Step 1:** write each built rule at its anchor, BUILT only where code and tests exist, with the commit;
  SPECIFIED stays on what waits (an open point's answer, CLI-SDK-0038's ruling, the node's door).
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `zether-pool L4 T33: docs`.

### Task 34: The local end-to-end (what CI does not run)

**Files:** Modify `clients/scaas-sdk/tests/e2e.rs` (ignored tests, as today's)

**Waits for:** Tasks 1–33 and L2 Task 31 merged. The real gateway run belongs to the round landing
second (controller call 7).

**Required properties:** on local anvil with L2's deployed pool token exercise public and hidden deposits,
a payee scan, both withdraw legs, a hidden-amount withdraw, ragequit, exclusion and fresh-wallet recovery.
Check each operation's final chain fact. Use a node serving ZAP-0089 … ZAP-0091 when available. Otherwise
use a local gateway fixture that lists the token, priced entries and accepted `fee0_entries`, receives the
actual SDK posts and submits their calls on anvil. Check per-entry posts and landings. Label fixture
coverage separately and record the real-node run as deferred. Keep ZAP-0077's admin routes and require
ZAP-0059's explicit choice for any self-relayed withdraw.

- [ ] **Step 1:** add the ignored cases under a common `zether_anon_` prefix. In `clients/scaas-sdk`
  set `F` to the feature list from `runs/2026-11-17-scaas-sdk-gates.sh`'s `sdk-e2e` recipe.
  Run `CAPPED_MEM=6G ../../scripts/capped cargo test --locked --offline -j2 --features
  "$F,zether-anon" --test e2e -- --ignored zether_anon_` alone. Ask the owner before running if other
  sessions are busy. Assert the named cases and expected nonzero executed count against the test output.
  A filtered, missing or skipped case fails the gate. Take no timings.
- [ ] **Step 2:** record `step | commit | rc | counts` and gateway type. Commit `zether-pool L4 T34: local e2e`.

### Task 34a: A public destination; the regular figure on the pool's entries (ZAP-0077)

**Waits for** Step 1 of Task 36a of the [PQZ pool's L4 plan](2026-12-09-pqz-anonymity-l4.md), which changes the
quote's regular figure in `src/op/` for every entry; this task holds the Zether pool's own cases.

**Files:** Modify `clients/scaas-sdk/src/confidential/pool_withdraw.rs` and its tests.

**Required properties** (SPECIFIED, controller calls 2026-12-27):
- ZAP-0077 "A public destination is checked before the proof": on each leg of `zether_anon_withdraw` a recipient
  without its registry record is `ReceiverUnregistered`, and one whose record is of a kind the leg does not accept
  `ReceiverKindNotAccepted` (the SDK spec's §7.1), before any proof and any send; the hidden-amount withdraw makes no
  such read.
- The pool's entries hold [CLI-SDK-0009](../../decisions/CLI-SDK-0009.md)'s regular figure: a withdraw, a
  hidden-amount withdraw and a ragequit quoted on a chain profile that names the cap pass where their
  `max(floor, standard)` is under it and are `GasAboveTxCap` one gas over; their gas limit is the whole figure plus
  half of it, cut to the total cap and never below the whole figure; the taxed fits (ZTX-0030, ZPX-0014) decide on
  the same figures as the quote of the same payment.

- [ ] **Step 1:** the tests of ZAP-0077's paragraph, both names on both legs, and those of the figures, red; implement
  the check before the proof; green.
- [ ] **Step 2: Mutants** (`ZPL4_TASK=34a`): the three of ZAP-0077's paragraph; a record of another kind passing on
  leg `ZETHER`; the taxed fit keeping a figure of its own; a limit cut below the whole figure.
- [ ] **Step 3:** G-sdk with `zether-anon`, G-fmt, G-docs. **Commit** `zether-pool L4 T34a: a public destination`.

### Task 35: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** check the group records and each task's local mutant record. On the owner's word scan the
  outgoing diff for secrets (including `runs/` and JSON), read the hits and push the final SHA explicitly in
  a separate step.
- [ ] **Step 2:** dispatch both workflows on the branch at that SHA.
  - `gh workflow run ci.yml --ref zether-pool-l4 -f full=ci-full`
  - `gh workflow run mutants.yml --ref zether-pool-l4 -f runner=runs/2026-12-09-zether-pool-l4-mutants.py -f selector=ZPL4_TASK -f tasks=all`
- [ ] **Step 3:** run Task 34 locally on the final tree.
- [ ] **Step 4:** record both URLs and tables in `runs/2026-12-09-zether-pool-l4-summary.txt` with the local
  results (`step | commit | rc | counts`). Check the sharded sweep for missing tasks and survivors.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the SDK layer, a cross-layer area (L3 ↔ L4, L4 ↔ the node's door, L4 ↔ what L5 will call), a cryptography area,
  an adversarial area: the lying node, the colluding relayer, the payer who chose the delivery), looped until no
  P0, P1 or P2 is open; each P0–P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Until an AI audit round covers it: **UNAUDITED**.
- [ ] **Step 6:** report only when `gh run view <run id> --json headSha,conclusion` shows success for both
  runs on the branch's final SHA with every mutant killed. Rerun infrastructure failures. After any edit
  repeat from Step 1 on the new final SHA. Only the owner merges into `dev`. L5 starts once this layer
  is merged and reviewed clean (ZAP-0071).

---

## Execution notes

- **Order.** Nothing starts before L3 is merged and reviewed clean (ruling 1). Then 1, then 2 (a spec edit, reviewed) and 3 side by side. Part B: 4 → 5 → 6 → 7; 8 and 9 after 7. Part C
  starts after 5 and the review of 2. Run 10, 12 and 15 in parallel. Start 17, 18 and 19 after 2.
  After 10, 12, 15, 17 and 18 run 11, then 13 (also needs 7), 14 and 16 (also needs 9).
  After the [first group closes](#gate-recipes), run 20 → 21, 22 → 23, 24, 26 and 27.
  Run 25 after 20–24 and 28 after 25. In Part E run 29 after 20–24, 30 after 21 and 31 after 28.
  Close the second group before Part F, then run 32 through 35 in order.
- **No full PQZ gate, no `pqz-gate.yml` run, no `proofSystemId` move:** nothing under `pqz-core/` and no transcript
  or relation moves. A task that finds it needs a change below `ua-rs`'s surface stops and reports: that is L3's or
  L0's.
- **A call the SDK needs and `ua-rs` lacks** is an L3 finding: it goes back to that layer with its property and
  test; the SDK grows no cryptography to bridge it (CLI-SDK-0001).
- **The trace test is the layer's spine.** Task 4's recorder is extended by every task that adds a read; a task
  that adds a request and does not add it to the trace's expected set is not done.
- **Gas rows:** this plan measures nothing. A row Task 17 needs and L2 Task 32 did not write is reported to that
  task. Follow Task 17's missing-row rule until it exists.

## What belongs to L5–L7

Named so that no task above grows into it; none of it is built here.

- **L5, the app cores:** fetching an ASP's posted list and handing it over with its size limit (ZAP-0056), any
  channel for a payment request or a resend, what is shown at the review beyond the SDK's items (a price, a name),
  BCF-0004's own trace test at the app core's boundary, timers of its own on the wasm32 thread.
- **L6, the CLI and the bindings:** every command; ZAP-0086's rows (each call of ZAP-0077 bound, or named in
  `tests/binding.rs`'s Rust-only list); S4's trace test through the CLI's commands; the view key's import file.
  [Coverage until L6](#coverage-until-l6) applies from the first public call. Task 10 covers the account
  module's registration (`review_register`, its twin and the two commands) under G-bind.
- **L7, the clients:** the signing screens (ZAP-0083), the wording of each note state and warning, the choice of a
  rounded or split amount.
- **The node:** the announce's values, the intake's checks, `POOL_*` reasons, the pool read route for server-side
  clients.
- **S6's own round:** the script `scripts/vector_refusals.py` and the retrofit of today's lists.

## Rulings applied (owner 2026-12-09)

The open points this plan listed, as ruled; each is applied in the tasks named. The numbers are the rulings'.

- **Ruling 1, build order (was open point 1).** No early start: no task starts before L3 is merged and reviewed
  clean (ZAP-0071 as written). Applied: § Prerequisites, Task 1, Execution notes.
- **Ruling 2, the sealed store (was open point 6).** Any `SecureStore` suffices without a user profile. Task 5
  applies ZAP-0078's Change of 2026-12-14 to each sealed entry.
- **Ruling 5, the attempts in S3 (was open point 2).** One S3 row per attempt (each signed build); the rows of one
  operation share a group id; S3 gains only that field. Applied: Tasks 2, 28.
- **Ruling 6, a second step that waits for a chain fact (was open point 3).** It is signed only after the record
  has landed; no signed transaction is held; no new S3 state. Applied: Tasks 2, 11, 12.
- **Ruling 7, which classes decrypt in `prepare` (was open point 4).** Every `prepare` that proves over a received
  note, and the hidden deposit. Applied: Tasks 2, 22, 29 (Tasks 23 and 24 through Task 29's scan and traces).
- **Ruling 8, registration without the other pool's signer (was open point 9).** Refused `FeatureMissing`; the
  shared row is built once, by whichever L4 round comes first. Applied: Task 10.
- **Ruling 9, the `validUntilBlock` offsets (was open point 10).** A `Limits` value; its default is {256, 1024, 4096}
  blocks, and a chain profile may override the set (owner 2026-12-24). Applied: Task 22.
- **Ruling 10, public amounts (was open point 11).** The SDK warns only; the caller chooses. Applied: Task 22.
- **Ruling 11, the dummy delivery record (was open point 14).** A named input the caller sets; the SDK writes the
  dummy record. Applied: Tasks 20, 21.
- **Ruling 12, the transcript (was open point 8).** The SDK downloads it, its source named in the chain profile,
  through `scaas-rpc`'s node list, then checks the hash against the release's row. Applied: Task 19.
- **Ruling 13, CLI-SDK-0038 (was open point 7).** Build only what binds today plus BCF-0005's SDK test; the rest
  waits for the owner's ruling of that entry. Applied: Task 29.

Answered by controller calls (grounded in existing rules; the owner may override each): the verdict-only rules of
S3 (was open point 5; controller call 6), the node's door (was 12; call 7), the call names (was 13; call 8), the
beneficiary's line (was 15; call 9).

## Readings for the round-end review

Two places where the built `poolRecover` (`clients/ua-rs/src/wallet/pool/recover.rs`) reads its rule in its own way.
Kept by the coordinator until the round-end review rules on each.

1. **A change at or below the spent note's position** ([ZAP-0074](../specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s
   Change of 2026-12-22 (3)). The rule: `Argument`, "decided before any key is used". Built: `Argument`, but decided in
   the walk (`walk`), after the nullifier is computed: which note a record spends is known only by its nullifier, which
   needs the key. The other half, a change at or above the leaf count, needs no note and is decided first (`words_ok`).
2. **`LineRoot::Continued`** (the same Change, (2) and (3); [ZAP-0053](../specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)'s
   outcomes). The rule names no outcome for a line continued from an entry whose owner is none of the seed's addresses in
   the versions given. Built: a new outcome `Continued` beside the line; the caller keeps the outcome of its own record.

Ruled (controller's call of 2026-12-22; the owner may override): **a checkpoint read under another source or read policy.**
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy) holds. A checkpoint, with the pages kept beside it,
whose reads the current node list and agreement setting would not take is a discarded checkpoint: a reread from position 0,
ZAP-0078's cause (d). An agreed read names the nodes that agreed first, not every node that would have: taking one of
those off the list may force a reread although another honest node stays (the safe direction, accepted). Built with Task 7 (`cached_inputs_held_to_the_read_policy`); ZAP-0078's Change gets the sentence.

## Closed item: the versions a scan tries

Closed: a scan reads the UA's published version list under the decryption-read rule and tries every version whose key the
handle holds (`version_of_another_seed_skipped`, `version_list_above_the_bound_refused_before_any_element`). The text below
is the item as it stood.

Task 7 scans payment KEM version 1 alone (`VERSIONS` in `clients/scaas-sdk/src/confidential/pool_notes.rs`), so a delivery
under a dedicated version is not found. Closing it needs the `UAStore` rows ZAP-0056 names (the version list, each
`payKemHash`, the registration rows) in `smartcontracts/evm/test/v2/layout/namespaces.json`, written and checked by a forge
test, and the constants of `ua-rs` checked against them. What waits for it:

- the tests `version_list_above_the_bound_refused_before_any_element`, `version_of_another_seed_skipped`,
  `version_list_read_under_the_decryption_read_rule`, and Task 7's omitted-version and substituted-record cases, with the
  part of the majority restart where the nodes disagree on the registry; the mutant `version-list-elements-before-length`;
- the coverage key's `kemPkHash` (`1:<version>` until then);
- the UA's public Zether key a full view handle reads its own hidden deposits and credits by (its caller's input until then).

## Open points for the owner

None. The default set of `validUntilBlock` offsets was answered on 2026-12-24 (ruling 9).

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0052 | 13, 18, 21, 22 | the fresh index, the schedule, the root, expiry, the warnings (the SDK only warns, ruling 10); the dummy record: 20, 21; the offsets' default: ruling 9 |
| ZAP-0056 integrity, block, privacy | 4, 7, 24, 25 | every later read joins Task 4's trace |
| ZAP-0056 nothing secret of the destination, paying by UA | 14, 20, 21, 23 | |
| ZAP-0056 checkpoints, per delivery, before showing, ASP lists | 6, 7, 8 | fetching a list: L5 |
| ZAP-0059 | 5, 7, 18, 20, 22, 28 | screens: L7 |
| ZAP-0060 | 22, 28 | the ceiling per prover target: the owner's run |
| ZAP-0077 feature, caps, own refusals | 1, 17, 32 | |
| ZAP-0077 table | 7–16, 20–24, 26, 27 | one task per row or pair of rows |
| ZAP-0077 terminal facts | 25 | |
| ZAP-0077 tests | each task; 32 | the record |
| ZAP-0078 kept, states, tiers | 5, 7, 12–16, 31 | hidden sets use session storage only |
| ZAP-0078 reads, writes, reference string, quotes, events | 4, 18, 19, 17, 31 | |
| ZAP-0079 (the SDK as reader) | 3 | no row generated here |
| ZAP-0080 gas rows | 17 | measured by L2 Task 32 |
| ZAP-0054 wallet rule, ZAP-0087 SDK side | 10–16, 20, 21 | |
| ZAP-0089 … ZAP-0091 (client side) | 18 | the node: its own plan |
| CTR-ZTH-0005's Change of 2026-12-08 | 21 | no pre-check |
| S3 OPL-0001 | 2, 28 | one row per attempt, a group id (ruling 5) |
| S3 OPL-0002, -0006, -0008 (pool classes) | 28 | |
| S3 OPL-0007 | 21, 22, 29 | five decrypting classes (ruling 7) |
| S3 OPL-0003, -0004, -0005, -0009 (verdict rows) | — | controller call 6 (the PQZ pool's L4 plan); the block deadline: 25; the self-relay nonce: 28 |
| S4 BCF-0001, -0003, -0005 (SDK) | 21, 29 | CLI-SDK-0038 open: what binds today only (ruling 13) |
| S4 BCF-0006 | 30 | |
| S4 BCF-0002, -0004, -0007 | — | -0002, -0004 PROPOSED, layers above; -0007 adds nothing |
| S5 | — | PQZ's; not read |
| S6 RFP-0004, -0005, -0008 (SDK readers) | 3, 32 | the script: S6's round |
| ZAP-0077, a public destination; CLI-SDK-0009's Change of 2026-12-27 on the pool's entries | 34a | SPECIFIED; the shared quote code is the PQZ pool's L4 plan's Task 36a |
