# PQZ anonymity, L5 (app cores) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09); checked on 2026-12-26 against the SDK as drafted, read and not run at
`6b287242d` on branch `pqz-pool-l4-draft` (L4's second pull request, not in `dev`): its names hold but for the lines
marked "as drafted", and a task reads the merged L4 again before it writes. The spec is SPECIFIED; nothing here is
built.
Reviewed: the L5–L7 round ended with no P0–P2 at `1ea979f9d` (re-read 12, 2026-12-13). Everything cryptographic below this layer is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: this is the PQZ pool; the classical
Zether pool's L5 is [its own plan](2026-12-09-zether-anonymity-l5.md).

**Goal:** build layer L5 of the PQZ anonymity design. By the spec L5 builds **tests only and adds no crate**
(PQP-0138; spec "Build when"): one dependency test, in the crates that exist, that fails when an app core reaches the
pool below the SDK or the SDK names an app core (§28.3), shown able to fail by its positive control and one mutant
per guard.

**What it does not build:** no crate, no feature and no source line of `pqchat-core` or `pqvault-core` (PQP-0121:
neither gains pool logic); no app module in the SDK (PQP-0138); no store test for PQP-0139 and no test of
PQP-0141's "no keyed read" (§28.3: held by review until an app core makes a pool call); nothing for a payment request
carried as a PqChat message or a QR payload
(SPECIFIED in [PQP-0121](../specs/2026-11-30-pqz-anonymity-app.md#PQP-0121), outside this plan); no command or
binding row (L6); no screen (L7); nothing of the Zether pool.

**Architecture:** none is added. The pool is a token operation and its code is the SDK's `confidential` module under
the existing feature `pqz` (PQP-0138; the L4 plan's controller call 1: `clients/scaas-sdk/src/confidential/pqz_pool/`,
no new crate, no new feature). An app core is a crate above `scaas-sdk`
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)); the two built ones are `clients/pqchat-core` and
`clients/pqvault-core`. Each already holds a test of its direct dependencies (`clients/pqchat-core/tests/deps.rs`
`no_key_node_or_matrix_crate_of_its_own`; `clients/pqvault-core/tests/core.rs` `depends_on_the_sdk_only`), and the
SDK holds `no_app_core_below_the_sdk` (`clients/scaas-sdk/tests/app_core.rs`). L5 widens those three to the names
§28.3 gives and adds the missing controls.

**Tech stack:** Rust 1.100.1; `cargo tree` (read by the tests, offline and locked); Python 3 stdlib (the mutant
runner).

**Spec (the authority):** [L5 app cores](../specs/2026-11-30-pqz-anonymity-app.md) (PQP-0121, PQP-0138, PQP-0139,
PQP-0141; §28.1 … §28.4; revision 2). Read with it: the [overview](../specs/2026-11-30-pqz-anonymity.md) (PQP-0107),
the [L4 SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md) (PQP-0116, PQP-0117, PQP-0092), the
[L3 spec](../specs/2026-11-30-pqz-anonymity-ua-rs.md) (PQP-0112, PQP-0126), the
[L4 plan](2026-12-09-pqz-anonymity-l4.md) and the [L3 plan](2026-12-09-pqz-anonymity-l3.md), the component docs
[pqchat-core.md](../../clients/pqchat-core.md) and [pqvault-core.md](../../clients/pqvault-core.md), and the
cross-layer specs, final: [before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here: a task cites a rule by
id and does not restate it.

**Branch:** `pqz-pool-l5`, its own worktree from `dev` once L4 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what L5 waits for

**The rule as ruled** (PQP-0107, build order (b); owner 2026-12-09, Q1: no early start): no task of this plan starts
before L4, the SDK layer, is merged into `dev` and reviewed clean. The table says what each task reads; it gives no
task an earlier start. Lower outputs are taken by name; the task numbers are those of the L3 and L4 plans as they
stood when this plan was written (`17ec1c0a1`, `6fee47c20`) and follow those plans if they are renumbered.

| Lower-layer output | From | Read here by |
|---|---|---|
| the package names of `pqz-core` that `ua-rs`'s `pqz` feature links (today `pqz-ffi`; what L0 and L3 add behind it) | L3 Task 0's entry gate; `clients/ua-rs/Cargo.toml` | 1, 2 |
| the pool module of `ua-rs` (the L3 plan's `F/`), reached only through `scaas-ua` | L3 Task 22 | 1, 2 (controller call 2) |
| the pool module `src/confidential/pqz_pool/` under `pqz`, no new feature | L4 Task 6; the L4 plan's controller call 1 | 3 |
| the pool's calls on `Confidential` and `Admin` (PQP-0116's table), the note reads (`pqz_anon_notes`), the view-key export (`pqz_anon_view_key_export`) | L4 Tasks 10 … 17, 27 … 33 | 4 (read, to record that no app core calls one) |
| the SDK's own refusal `AnonTierRefused` for a third party's app core | L4 Task 16 | — (the SDK's test; nothing added) |
| L4 merged into `dev` and reviewed clean | L4 Task 38 | every task |

**L4 closes twice** (owner 2026-12-09, Q14: §20's client and every `OFFCHAIN` step are built after the
verifier-service round). Nothing here reads a §20 output; which of the two merges opens this layer is open point 3.

Already in `dev`, read and not rebuilt: the three dependency tests named under "Architecture"; `pqz-core` as crates
of this repository; CI's jobs `pqchat-core`, `pqvault-core` and `scaas-sdk`, which run those tests.

## Global Constraints

- AGENTS.md in full; "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo build`, `test`, `clippy`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop. `cargo tree` and `cargo metadata` may run in
  `systemd-run --user --scope -p MemoryMax=1G`.
- **No mechanism the spec does not ask for.** §28.3 names one test in three places. No source scan for a keyed read,
  no store test, no trace recorder and no lint is added at this layer: §28.3 says which rules have no test and why.
- **No edit under `clients/pqchat-core/src/` or `clients/pqvault-core/src/`,** and no feature in either manifest
  (PQP-0121, PQP-0138). A task that finds it needs one stops and reports.
- **Built once.** The Zether pool's L5 plan widens the same three tests. Each task starts by reading the tree: where
  the Zether round came first, the per-name controls, `pqvault-core`'s control frame and the SDK's second control
  exist, and the task adds only PQZ's names and their controls; where this round is first it builds them, and the
  Zether round adds its names. No test, helper or list is built twice differently.
- **Red first:** each widened check is run before its guard exists and must fail with the failure the task names;
  each negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-pqz-pool-l5-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in
  `runs/mutants/pqz-pool-l5/<task>.py` chosen by `POOL_TASK=<n>` (the L3 and L4 plans' form), record
  `runs/2026-12-09-pqz-pool-l5-<n>-mutants.txt`. Each mutant names its killing test and that test's failure text;
  "killed elsewhere" is a survivor. The guard refuses a target that differs from `HEAD`: the task's commit is made
  first, the mutants run against that SHA, the last commit holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): names of test
  functions, constants and files are the build's unless the spec fixes them (§28.3 fixes
  `no_app_core_below_the_sdk`, `clients/pqchat-core/tests/deps.rs` and `clients/scaas-sdk/tests/app_core.rs`).
- PQZ ≠ Zether in code, tests and prose. No consumer or client-specific name in a crate of this repository.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.

### Gate recipes

Sized per AGENTS.md "Verify": a task runs the suite it edits and its mutants; the matrix runs once at the round end.

- **G-pqc** (Task 1), from `clients/pqchat-core`: `../../scripts/capped cargo test --locked --test deps`, then
  `../../scripts/capped cargo clippy --locked --all-targets -- -D warnings`.
- **G-pqv** (Task 2), from `clients/pqvault-core`: `../../scripts/capped cargo test --locked` for the test file the
  check lives in, then clippy as above.
- **G-sdk** (Task 3), from `clients/scaas-sdk`: `../../scripts/capped cargo test --locked --features <cell> --test
  app_core` in the L4 plan's G-sdk cell (`vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin` with what
  the test's `[[test]]` row requires) and in CI's cell as it is.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `clients/pqchat-core/tests/deps.rs` | the direct-dependency check, widened to §28.3's names | 1 |
| `clients/pqvault-core/tests/` (the file `depends_on_the_sdk_only` lives in), `clients/pqvault-core/Cargo.toml` (its comment naming the test file) | "the same dependency check added to `pqvault-core`" | 2 |
| `clients/scaas-sdk/tests/app_core.rs` | `no_app_core_below_the_sdk` with the pool built in | 3 |
| `runs/2026-12-09-pqz-pool-l5-*`, `runs/mutants/pqz-pool-l5/` | the mutant runner and lists, the records, the review record of Task 4, the summary | 1–6 |
| `docs/superpowers/specs/2026-11-30-pqz-anonymity-app.md`, `docs/superpowers/specs/2026-11-30-pqz-anonymity.md`, `docs/superpowers/specs/README.md` | status tags | 5 |

## Controller calls (the owner may override each)

1. **Where `pqvault-core`'s check lives.** The spec says "the same dependency check added to `pqvault-core`"; the
   crate has `depends_on_the_sdk_only` in `tests/core.rs`, and its manifest's comment names a `tests/deps.rs` that
   does not exist. Task 2 widens the test where it is and corrects the comment; it moves no test. The same call as
   the Zether L5 plan's: whichever round is first makes the correction.
2. **"`ua-rs`'s pool module, `pqz-core` or `scaas-rpc`" as dependencies.** A crate cannot depend on a module; an
   app core reaches `ua-rs`'s pool module only by a direct dependency on `scaas-ua`. The check names `scaas-ua`,
   `scaas-rpc` and every package of `pqz-core` among the **direct normal** dependencies
   (`cargo tree -e normal --depth 1`, as today). The `pqz-core` names are read from the tree at Task 1 (the
   packages under `pqz-core/` that `scaas-ua`'s `pqz` feature links, and `pqz-offchain`, which PQP-0116's handoff
   check names), not copied from this plan. Dev-dependencies stay as they are: both app cores' tests use `scaas-ua`
   and `scaas-rpc`.

---

### Task 1: `pqchat-core`: no pool crate below the SDK (PQP-0138, PQP-0141; §28.3)

**Files:** Modify `clients/pqchat-core/tests/deps.rs`

**Required properties:** the crate's direct normal dependencies name `scaas-sdk` and none of: `scaas-ua`,
`scaas-rpc`, a package of `pqz-core` (with what the list forbids today, unchanged); the check reads `cargo tree`'s
real output; for **each** forbidden name the list holds, a positive control shows the check sees it (the same
output with that one line added, as the test's controls do today for three names). `one_pqz_set_at_most` stays as
it is. The crate's source and manifest do not change.

**As drafted (2026-12-26).** `scaas-ua`'s `pqz` feature links `pqz-ffi` and, with a set that has a pool, `pqzh-ligero`
(the witness types of the pool's taxed payout): both are names of the list. The task still reads them from the tree at
its base (controller call 2).

- [ ] **Step 1: test:** add the `pqz-core` names the list lacks and one control per name. Red: the control for each
  added name fails ("not seen") before the list holds it.
- [ ] **Steps 2–4:** the list; green; G-pqc.
- [ ] **Step 5: Mutants** (`POOL_TASK=1`): `pqc-deps-pqz-crate-dropped` (one `pqz-core` name removed from the
  list), killed by its control; `pqc-deps-direct-pqz-ffi` (`pqz-ffi` added to the crate's `[dependencies]` in the
  scratch tree), killed by the check itself with the crate named.
- [ ] **Step 6: Commit** `pqz-pool L5 T1: pqchat-core depends on no pool crate`.

**Closes:** §28.3's row for `pqchat-core`.

### Task 2: `pqvault-core`: the same check (§28.3 "the same dependency check added to `pqvault-core`")

**Files:** Modify the test file of `depends_on_the_sdk_only`, `clients/pqvault-core/Cargo.toml` (the comment)

**Required properties:** as Task 1's, for `pqvault-core`: `scaas-ua`, `scaas-rpc` and the same `pqz-core` names
refused among the direct normal dependencies, `scaas-sdk` present, and one positive control per name (today's test
has none: it would pass if it parsed nothing but the SDK's line). The crate's source does not change; the manifest
changes in its comment only (controller call 1).

- [ ] **Step 1: test:** the names and their controls. Red: a control fails before the check can see an added line.
- [ ] **Steps 2–4:** the check; green; G-pqv.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `pqv-deps-pqz-crate-dropped` (one name removed), killed by its control;
  `pqv-deps-direct-ua` (`scaas-ua` moved from `[dev-dependencies]` to `[dependencies]` in the scratch tree), killed
  by the check.
- [ ] **Step 6: Commit** `pqz-pool L5 T2: pqvault-core depends on no pool crate`.

**Closes:** §28.3's row for `pqvault-core`.

### Task 3: The SDK names no app core, with the pool built in (PQP-0138; CLI-SDK-0019)

**Files:** Modify `clients/scaas-sdk/tests/app_core.rs` only if a property below is not held

**Required properties:** `no_app_core_below_the_sdk` holds with the pool module built (`pqz` and one set): the
SDK's lock names no app core and no Matrix SDK, with its control (it names `scaas-ua`); the test is among the tests
the pool's cell runs (its `[[test]]` row's required features do not leave it out of that cell); a second control
shows the check sees an app core's name when one is there (the lock's text with one such package line added).
PQP-0138's "the SDK gains no app module for it" is read from L4's tree: the pool's files sit under
`src/confidential/pqz_pool/` and `src/admin.rs`, none under `src/app_core/`; a file found elsewhere is a finding
for L4, not fixed here.

**As drafted (2026-12-26).** The pool's files sit under `src/confidential/pqz_pool/` and in `src/admin/pqz_anon.rs`,
with two files both pools use (`src/confidential/receive.rs`, the receive plan's engine, and `src/admin/exclusion.rs`)
and lines in the modules that carry the pool, among them `account`, `admin`, `op`, `events`, `config` (the signers'
paths of PQP-0097) and `lib.rs`; `src/admin.rs` above reads so. Nothing under `src/app_core/` names a pool call. The
pool's cell is the SDK's cell with `pqz` and one set: there is no pool feature to add to it.

- [ ] **Step 1: test:** the second control. Red only if the check cannot see an added name; if it is green at once
  (or the Zether round built it), the task records that and goes to Step 5 (the mutant is then the proof it can
  fail).
- [ ] **Steps 2–4:** what Step 1 showed missing, nothing else; G-sdk in both cells.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `sdk-appcore-name-dropped` (one app core's name removed from the test's
  list), killed by the second control; `sdk-appcore-dep` (the scratch lock given one `[[package]]` entry named
  `pqvault-core`, no manifest edit: `pqvault-core` depends on the SDK, so a real dependency would be a cycle Cargo
  refuses before the check runs; review P-10), killed by the check with the name in its failure.
- [ ] **Step 6: Commit** `pqz-pool L5 T3: the SDK names no app core with the pool built in`.

**Closes:** §28.3's row for the SDK.

### Task 4: What is held by review, recorded (PQP-0139, PQP-0141; S4's row for an app core)

**Files:** Create `runs/2026-12-09-pqz-pool-l5-review.txt`. No code, no test.

**Required properties of the record**, each line read from the tree at a named commit, not from this plan: no file
under `clients/pqchat-core/src/` or `clients/pqvault-core/src/` names a `pqz_anon_` call, the view-key export or a
pool record (so PQP-0139's store test and PQP-0141's keyed-read rule have nothing to bind today, as §28.3 says); no
app core makes a chain read or a node call for the pool and none runs a scan (PQP-0141); no app core calls a
`prepare` of a decrypting confidential operation, the pool's among them as OPL-0007's Change of 2026-12-09 lists
them (so S4's test "at that layer's own boundary" has no subject at L5 today: it is "written with the layer", with
the first app core that makes such a call, as PQP-0139's store test is). The record names the commit and the search
it ran. A line that does not hold is a finding: an app core that makes a pool call brings PQP-0139's store test,
PQP-0141's review and S4's paired trace in the same change, under its own plan.

- [ ] **Step 1:** run the searches; write the record (`what | commit | result`).
- [ ] **Step 2:** G-docs; commit `pqz-pool L5 T4: what L5 holds by review`.

**Closes:** §28.3's last paragraph as a dated record; S4 §6's app-core row for the PQZ pool, as "no subject today".

### Task 5: Status tags

**Files:** Modify the L5 spec's status line, the overview's layer table (§0), `docs/superpowers/specs/README.md`'s
row. No rule moves to a component doc: `pqchat-core` and `pqvault-core` gain nothing, and CLI-SDK-0019 is unchanged.

- [ ] **Step 1:** §28.3's test BUILT with its commits; §28.1 and §28.2 stay SPECIFIED (rules held by review); the
  payment request's transport stays SPECIFIED.
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `pqz-pool L5 T5: docs`.

### Task 6: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; the whole mutant list once more
  (`POOL_TASK=all`), the summary committed.
- [ ] **Step 2:** the matrix on CI, dispatched by hand on the branch after the owner's word to push (secret scan of
  the outgoing diff first, `runs/` and JSON included, read the hits, then push by explicit SHA): `gh workflow run
  ci.yml --ref pqz-pool-l5 -f full=ci-full` (the jobs `pqchat-core`, `pqvault-core`, `scaas-sdk` and the docs job
  are the ones this layer moves). Nothing of this layer runs only on the machine.
- [ ] **Step 3:** record `runs/2026-12-09-pqz-pool-l5-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL). Any edit after it restarts it.
- [ ] **Step 4:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the app-core layer, a cross-layer area (L4 ↔ L5: what an app core could reach through the SDK's app-core
  surface), a cryptography area (nothing new: stated, not skipped) and an adversarial area: a third party's app
  core with a view handle), looped until no P0, P1 or P2 is open; each P0–P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- [ ] **Step 5:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch. No merge by an agent: the owner
  merges into `dev`.

---

## Execution notes

- **Order.** 1, 2 and 3 side by side (three crates, no shared file); 4; 5; 6. All after L4's merge (Q1).
  Three agents at most, one a crate: Task 1 owns `clients/pqchat-core/tests/deps.rs`, Task 2 `clients/pqvault-core`'s
  test file and manifest comment, Task 3 `clients/scaas-sdk/tests/app_core.rs`; 4, 5 and 6 by one agent after the
  three are joined. L4 is not in `dev` on 2026-12-26.
- **The round is small on purpose.** The spec cut every rule beyond the frame (§28.4); a task that grows beyond a
  test file is outside this plan.
- **With the Zether L5 round.** The two rounds edit the same three test files. They run one after the other, or as
  one agent on one branch if the owner folds them; never two writers on one file.
- **L5 may ride with L6's round.** Nothing above reads an L5 output (the spec's "Offers above: nothing new"), so
  the owner may fold Tasks 1–5 into the L6 branch and run one matrix; the plan assumes its own branch.
- **No PQZ gate, no forge run, no vector moves, no `proofSystemId` moves:** no file of the gate's paths is edited.

## Open points for the owner

Each is a point this plan does not decide; until answered the task named follows the reading marked "planned". The
L5 spec has no open-question section of its own.

1. **PQP-0092 against PQP-0121 / PQP-0141: who fetches an ASP's posted leaf list.** `pqz_anon_scan` takes "each
   posted root's leaf list from the caller, with its size limit"; the L5 spec builds tests only and says no app core
   makes a read for the pool. Reading A (planned): the fetch is the caller's above the bindings (the CLI's input, a
   client), and L5 builds nothing for it. Reading B: an app core or a shared helper fetches it, which needs a rule
   the L5 spec does not have.
   Reading A is now the L6 and L7 specs' rule (§28.9 and PQP-0123: the client takes each posted root's whole leaf list from a
   file the user names; controller call 2026-12-13, review P-7).
2. **§28.3's "an app core depends on `ua-rs`'s pool module, `pqz-core` or `scaas-rpc` directly".** Reading A
   (planned, controller call 2): direct normal dependencies only, by package name. Reading B: also a transitive
   path that does not pass through `scaas-sdk`, and also the app cores' `scaas-sdk` feature list (a test that
   `pqz` is not asked for by an app core; `pqchat-core` has `one_pqz_set_at_most` today, which allows one), which
   §28.3 does not list.
3. **PQP-0107 and Q1 against Q14: which merge of L4 opens L5.** L4 closes on `PRECOMPILE` tokens first and on
   `OFFCHAIN` tokens after the verifier-service round. Reading A (planned): L5 starts after L4's first merge,
   reviewed clean; no task here reads a §20 output. Reading B: "merged and reviewed clean" means the whole of L4,
   so L5 waits for the verifier-service round too.
4. **S4 §6, "written with the layer (L5 to L7 are frames today)".** No app core calls a decrypting `prepare`, and
   BCF-0004 is PROPOSED ([CLI-SDK-0038](../../decisions/CLI-SDK-0038.md), `owner: no`; owner 2026-12-09, Q13: only
   what binds today is built). Reading A (planned, Task 4): no trace test at L5 until an app core makes such a
   call; the record says so. Reading B: a tripwire now (a test that fails when an app core's source names a
   decrypting `prepare`), a mechanism neither spec asks for.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| PQP-0121 | 4, 5 | nothing built in an app core; the payment request's transport SPECIFIED, no task here |
| PQP-0138 | 1, 2, 3 | no crate, no feature, no app module |
| PQP-0139 | 4 | held by review; its store test comes with the first app core that makes a pool call |
| PQP-0141 | 1, 2, 4 | the dependency half tested; "no keyed read" held by review (§28.3) |
| §28.3's test, its control and mutant | 1, 2, 3 | |
| §28.4 | — | the cut rules stay cut; ARCH-POS-0013 applies as everywhere |
| S3 | — | no app core holds an operation's state; the SDK's (L4 Tasks 2 … 4, 26) |
| S4 BCF-0004, -0005 at an app core | 4 | no subject today; open point 4 |
| S6 | — | no app core reads a refusal row of the pool |
