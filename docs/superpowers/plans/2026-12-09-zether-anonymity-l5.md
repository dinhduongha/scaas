# Zether anonymity, L5 (app cores) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09); checked against the built SDK on 2026-12-26, at `0cafbfc68` (the L4 head
on branch `zether-l4-fix`): its names hold but for the lines marked "as built". L4 is in `dev` since 2026-12-26 (PR
#182, `67e74fe59`), with no public call of the SDK changed between the two, so "L4 merged" below is met and a task's
base is `dev`. The spec is SPECIFIED; nothing here is built.
Reviewed: the L5–L7 round ended with no P0–P2 at `1ea979f9d` (re-read 12, 2026-12-13). Everything cryptographic below this layer is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool;
the PQZ pool's L5 has its own plan.

**Goal:** build layer L5 of the Zether anonymity design. By the spec L5 builds **tests only and adds no crate**
(ZAP-0096; spec "Build when"): one dependency test, in the crates that exist, that fails when an app core reaches the
pool below the SDK or the SDK names an app core (§23.3), shown able to fail by its positive control and one mutant
per guard.

**What it does not build:** no crate, no feature and no source line of `pqchat-core` or `pqvault-core` (ZAP-0081:
neither gains pool logic); no app module in the SDK (ZAP-0096); no store test for ZAP-0097 and no test of
ZAP-0099's "no keyed read" (§23.3: held by review until an app core makes a pool call); nothing for a payment request
carried as a PqChat message or a QR payload
(SPECIFIED in [ZAP-0081](../specs/2026-11-30-zether-anonymity-app.md#ZAP-0081), outside this plan); no command or
binding row (L6); no screen (L7); nothing of the PQZ pool.

**Architecture:** none is added. The pool is a token operation and its code is the SDK's `confidential` module under
feature `zether-anon` (ZAP-0096). An app core is a crate above `scaas-sdk`
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)); the two built ones are `clients/pqchat-core` and
`clients/pqvault-core`. Each already holds a test of its direct dependencies (`clients/pqchat-core/tests/deps.rs`
`no_key_node_or_matrix_crate_of_its_own`; `clients/pqvault-core/tests/core.rs` `depends_on_the_sdk_only`), and the
SDK holds `no_app_core_below_the_sdk` (`clients/scaas-sdk/tests/app_core.rs`). L5 widens those three to the names
§23.3 gives and adds the missing controls.

**Tech stack:** Rust 1.100.1; `cargo tree` (read by the tests, offline and locked); Python 3 stdlib (the mutant
runner).

**Spec (the authority):** [L5 app cores](../specs/2026-11-30-zether-anonymity-app.md) (ZAP-0081, ZAP-0096, ZAP-0097,
ZAP-0099; revision 2). Read with it: the [overview](../specs/2026-11-30-zether-anonymity.md) (ZAP-0071),
the [L4 SDK spec](../specs/2026-11-30-zether-anonymity-sdk.md) (ZAP-0077, ZAP-0078), the
[L4 plan](2026-12-09-zether-anonymity-l4.md) and the [L3 plan](2026-12-09-zether-anonymity-l3.md), the component
docs [pqchat-core.md](../../clients/pqchat-core.md) and [pqvault-core.md](../../clients/pqvault-core.md), and the
cross-layer specs, final: [before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here: a task cites a rule by
id and does not restate it.

**Branch:** `zether-pool-l5`, its own worktree from `dev` once L4 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what L5 waits for

The spec's "Build when": L4, the SDK layer, is merged (ZAP-0071). The table says what each task reads
**technically**; whether a task may start before the merge is the L4 plan's open point 1, not decided here.

| Lower-layer output | From | Read here by |
|---|---|---|
| the pool crate `ua-rs`'s `zether` feature links, by its package name (as built: `zether-pool`, in `clients/zether-prover/pool`) | L3 Task 1 | 1, 2 |
| feature `zether-anon` of `scaas-sdk`, its bit in `Sdk::features` | L4 Task 1 | 3 |
| the pool's calls on `Confidential` and `Admin` (ZAP-0077's table), the note reads (`zether_anon_notes`), the view-key export (`zether_anon_view_key_export`); as built, with them the view handle's own calls (`zether_anon_view_scan` and its four siblings), the pool's taxed pair (`zether_anon_tax_review`, `zether_anon_tax_pay`) and, under `zether`, the taxed payment from a balance (`zether_tax_review`, `prepare_zether_tax_payment`) with its seller's reads | L4 Tasks 7–16, 20–27; the [taxed plan](2026-12-22-zether-taxed-payment.md)'s Tasks Z20 to Z22 | 4 (read, to record that no app core calls one) |
| the SDK's own refusal `AnonTierRefused` for a third party's app core | L4 Tasks 1, 16 | — (the SDK's test; nothing added) |
| L4 merged into `dev` and reviewed clean | L4 Task 35 | every task (ZAP-0071) |

Already in `dev`, read and not rebuilt: the three dependency tests named under "Architecture"; `zether-prover` as a
crate of this repository; CI's jobs `pqchat-core`, `pqvault-core` and `scaas-sdk`, which run those tests.

## Global Constraints

- AGENTS.md in full; "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo build`, `test`, `clippy`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop. `cargo tree` and `cargo metadata` may run in
  `systemd-run --user --scope -p MemoryMax=1G`.
- **No mechanism the spec does not ask for.** §23.3 names one test in three places. No source scan for a keyed read,
  no store test, no trace recorder and no lint is added at this layer: §23.3 says which rules have no test and why.
- **No edit under `clients/pqchat-core/src/` or `clients/pqvault-core/src/`,** and no feature in either manifest
  (ZAP-0081, ZAP-0096). A task that finds it needs one stops and reports.
- **Red first:** each widened check is run before its guard exists and must fail with the failure the task names;
  each negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-zether-pool-l5-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task chosen by
  `ZPL5_TASK=<n>`, record `runs/2026-12-09-zether-pool-l5-<n>-mutants.txt`. The runner reads each task's list from
  that task's own file `runs/mutants/zether-pool-l5/<n>.py`, as L4's does, so no two tasks write one file. Each
  mutant names its killing test and that test's failure text; "killed elsewhere" is a survivor. The guard refuses a
  target that differs from `HEAD`:
  the task's commit is made first, the mutants run against that SHA, the last commit holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): names of test
  functions, constants and files are the build's unless the spec fixes them (§23.3 fixes
  `no_app_core_below_the_sdk`, `clients/pqchat-core/tests/deps.rs` and `clients/scaas-sdk/tests/app_core.rs`).
- Zether ≠ PQZ in code, tests and prose. No consumer or client-specific name in a crate of this repository.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.

### Gate recipes

Sized per AGENTS.md "Verify": a task runs the suite it edits and its mutants; the matrix runs once at the round end.

- **G-pqc** (Task 1), from `clients/pqchat-core`: `../../scripts/capped cargo test --locked --test deps`, then
  `../../scripts/capped cargo clippy --locked --all-targets -- -D warnings`.
- **G-pqv** (Task 2), from `clients/pqvault-core`: `../../scripts/capped cargo test --locked` for the test file the
  check lives in, then clippy as above.
- **G-sdk** (Task 3), from `clients/scaas-sdk`: `../../scripts/capped cargo test --locked --features <cell> --test
  app_core` in the pool cell of the L4 plan's G-sdk (CI's list with `zether-anon`) and in CI's cell as it is.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `clients/pqchat-core/tests/deps.rs` | the direct-dependency check, widened to §23.3's names | 1 |
| `clients/pqvault-core/tests/` (the file `depends_on_the_sdk_only` lives in, or a `deps.rs` beside it), `clients/pqvault-core/Cargo.toml` (its comment naming the test file, and a `[[test]]` row only if a file is added) | "the same dependency check added to `pqvault-core`" | 2 |
| `clients/scaas-sdk/tests/app_core.rs` | `no_app_core_below_the_sdk` with the pool feature in the tree | 3 |
| `runs/2026-12-09-zether-pool-l5-*` | the mutant runner, its records, the review record of Task 4, the summary | 1–6 |
| `docs/superpowers/specs/2026-11-30-zether-anonymity-app.md`, `docs/superpowers/specs/2026-11-30-zether-anonymity.md`, `docs/superpowers/specs/README.md` | status tags | 5 |

## Controller calls (the owner may override each)

1. **Where `pqvault-core`'s check lives.** The spec says "the same dependency check added to `pqvault-core`"; the
   crate has `depends_on_the_sdk_only` in `tests/core.rs`, and its manifest's comment names a `tests/deps.rs` that
   does not exist. Task 2 widens the test where it is and corrects the comment; it moves no test.
2. **"`ua-rs`'s pool module" as a dependency.** A crate cannot depend on a module; an app core reaches the pool
   module only by a direct dependency on `scaas-ua` or on the pool crate behind it. The check names both, with
   `zether-prover` and `scaas-rpc`, among the **direct normal** dependencies (`cargo tree -e normal --depth 1`, as
   today). Dev-dependencies stay as they are: both app cores' tests use `scaas-ua` and `scaas-rpc`.

---

### Task 1: `pqchat-core`: no pool crate below the SDK (ZAP-0096, ZAP-0099; §23.3)

**Files:** Modify `clients/pqchat-core/tests/deps.rs`

**Waits for:** L3 Task 1 (the pool crate's package name).

**Required properties:** the crate's direct normal dependencies name `scaas-sdk` and none of: `scaas-ua`, the pool
crate, `zether-prover`, `scaas-rpc` (with what the list forbids today, unchanged); the check reads `cargo tree`'s
real output; for **each** of the four names a positive control shows the check sees it (the same output with that
one line added, as the test's controls do today for three names). The crate's source and manifest do not change.

- [ ] **Step 1: test:** add the two names the list lacks and one control per name. Red: the control for the pool
  crate and for `zether-prover` fails ("not seen") before the list holds them.
- [ ] **Steps 2–4:** the list; green; G-pqc.
- [ ] **Step 5: Mutants** (`ZPL5_TASK=1`): `pqc-deps-pool-crate-dropped` and `pqc-deps-prover-dropped` (one name
  removed from the list), each killed by its control; `pqc-deps-direct-pool` (the pool crate added to the crate's
  `[dependencies]` in the scratch tree), killed by the check itself with the crate named.
- [ ] **Step 6: Commit** `zether-pool L5 T1: pqchat-core depends on no pool crate`.

**Closes:** §23.3's row for `pqchat-core`.

### Task 2: `pqvault-core`: the same check (§23.3 "the same dependency check added to `pqvault-core`")

**Files:** Modify the test file of `depends_on_the_sdk_only`, `clients/pqvault-core/Cargo.toml` (the comment)

**Waits for:** L3 Task 1. Controller call 1.

**Required properties:** as Task 1's, for `pqvault-core`: the same four names refused among the direct normal
dependencies, `scaas-sdk` present, and one positive control per name (today's test has none: it would pass if it
parsed nothing but the SDK's line). The crate's source does not change; the manifest changes in its comment only.

- [ ] **Step 1: test:** the four names and their controls. Red: a control fails before the check can see an added
  line.
- [ ] **Steps 2–4:** the check; green; G-pqv.
- [ ] **Step 5: Mutants** (`ZPL5_TASK=2`): `pqv-deps-rpc-dropped` (one name removed), killed by its control;
  `pqv-deps-direct-ua` (`scaas-ua` moved from `[dev-dependencies]` to `[dependencies]` in the scratch tree), killed
  by the check.
- [ ] **Step 6: Commit** `zether-pool L5 T2: pqvault-core depends on no pool crate`.

**Closes:** §23.3's row for `pqvault-core`.

### Task 3: The SDK names no app core, with the pool built in (ZAP-0096; CLI-SDK-0019)

**Files:** Modify `clients/scaas-sdk/tests/app_core.rs` only if a property below is not held

**Waits for:** L4 Task 1.

**Required properties:** `no_app_core_below_the_sdk` holds in the pool cell as in CI's: the SDK's lock names no app
core and no Matrix SDK, with its control (it names `scaas-ua`); the test is among the tests the pool cell runs (its
`[[test]]` row's required features do not leave it out of that cell); a second control shows the check sees an app
core's name when one is there (the lock's text with one such package line added). ZAP-0096's "the SDK gains no app
module for it" is read from L4's tree: the pool's files sit under `src/confidential/` (`pool_*.rs`), in
`src/admin/zether_anon.rs` and `src/op/pool_door.rs`, with guarded lines in the modules that carry the pool (`account`,
`admin`, `op`, `events`, `watch`, `vault`, `user_profile`, `config`, `lib.rs`); nothing under `src/app_core/` names the
feature (as built, `0cafbfc68`). A pool file or a guarded line under `src/app_core/` is a finding for L4, not fixed
here.

- [ ] **Step 1: test:** the second control. Red only if the check cannot see an added name; if it is green at once,
  the task records that and goes to Step 5 (the mutant is then the proof it can fail).
- [ ] **Steps 2–4:** what Step 1 showed missing, nothing else; G-sdk in both cells.
- [ ] **Step 5: Mutants** (`ZPL5_TASK=3`): `sdk-appcore-name-dropped` (one app core's name removed from the test's
  list), killed by the second control; `sdk-appcore-dep` (the scratch lock given one `[[package]]` entry named
  `pqchat-core`, no manifest edit: `pqchat-core` depends on the SDK, so a real dependency would be a cycle Cargo
  refuses before the check runs; review Z-12), killed by the check with the name in its failure.
- [ ] **Step 6: Commit** `zether-pool L5 T3: the SDK names no app core with the pool built in`.

**Closes:** §23.3's row for the SDK.

### Task 4: What is held by review, recorded (ZAP-0097, ZAP-0099; S4's row for an app core)

**Files:** Create `runs/2026-12-09-zether-pool-l5-review.txt`. No code, no test.

**Waits for:** L4 merged.

**Required properties of the record**, each line read from the tree at a named commit, not from this plan: no file
under `clients/pqchat-core/src/` or `clients/pqvault-core/src/` names a `zether_anon_` call (the view
handle's and the pool's taxed pair are among them), the view-key export or
a pool record (so ZAP-0097's store test and ZAP-0099's keyed-read rule have nothing to bind today, as §23.3 says);
neither manifest asks the SDK for `zether-anon`; no app core calls a `prepare` of a decrypting confidential
operation, the taxed payment's two calls from a balance (`zether_tax_review`, `prepare_zether_tax_payment`) among
them (so S4's test "at that layer's own boundary" has no subject at L5 today: it is "written with the layer",
with the first app core that makes such a call, as ZAP-0097's store test is). The record names the commit and the
search it ran. A line that does not hold is a finding: an app core that makes a pool call brings ZAP-0097's store
test, ZAP-0099's review and S4's paired trace in the same change, under its own plan.

- [ ] **Step 1:** run the three searches; write the record (`what | commit | result`).
- [ ] **Step 2:** G-docs; commit `zether-pool L5 T4: what L5 holds by review`.

**Closes:** §23.3's last paragraph as a dated record; S4 §6's app-core row for the pool, as "no subject today".

### Task 5: Status tags

**Files:** Modify the L5 spec's status line, the overview's layer table (§0), `docs/superpowers/specs/README.md`'s
row. No rule moves to a component doc: `pqchat-core` and `pqvault-core` gain nothing, and CLI-SDK-0019 is unchanged.

- [ ] **Step 1:** §23.3's test BUILT with its commits; §23.1 and §23.2 stay SPECIFIED (rules held by review); the
  payment request's transport stays SPECIFIED.
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `zether-pool L5 T5: docs`.

### Task 6: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; the whole mutant list once more
  (`ZPL5_TASK=all`), the summary committed.
- [ ] **Step 2:** the matrix on CI, dispatched by hand on the branch after the owner's word to push (secret scan of
  the outgoing diff first, `runs/` and JSON included, read the hits, then push by explicit SHA): `gh workflow run
  ci.yml --ref zether-pool-l5 -f full=ci-full` (the jobs `pqchat-core`, `pqvault-core`, `scaas-sdk` and the docs
  job are the ones this layer moves). Nothing of this layer runs only on the machine.
- [ ] **Step 3:** record `runs/2026-12-09-zether-pool-l5-summary.txt` (`step | commit | rc | counts`, the CI run's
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

- **Order and owners.** At most three agents. 1, 2 and 3 side by side, one agent each: each owns its crate's test
  file (Task 2 also `clients/pqvault-core/Cargo.toml`), its own mutant list `runs/mutants/zether-pool-l5/<n>.py` and
  its record; the runner file is written by Task 1's agent in its first commit, before 2 and 3 start, and nobody else
  writes it. 1 and 2 wait for nothing of this plan (the pool crate's name is known); 3 waits for the SDK's pool
  feature in its tree. 4 after L4's merge, one agent, its record alone; then 5 (the three docs files), then 6.
- **The round is small on purpose.** The spec cut every rule beyond the frame (§23.4); a task that grows beyond a
  test file is outside this plan.
- **L5 may ride with L6's round.** Nothing above reads an L5 output (the spec's "Offers above: nothing new"), so
  the owner may fold Tasks 1–5 into the L6 branch and run one matrix; the plan assumes its own branch. None of its
  files is an L6 lane's, so riding costs only an agent's place among that round's three.
- **No PQZ gate, no forge run, no vector moves.**

## Open points for the owner

Each is a point this plan does not decide; until answered the task named follows the reading marked "planned".

1. **ZAP-0056 against ZAP-0081 / ZAP-0099: who fetches an ASP's posted list.** The L4 plan ("What belongs to
   L5–L7") leaves "fetching an ASP's posted list and handing it over with its size limit" to L5; the L5 spec builds
   tests only and says no app core makes a read for the pool. Reading A (planned): the fetch is the caller's above
   the bindings (the CLI's input, a client), and L5 builds nothing for it. Reading B: an app core or a shared
   helper fetches it, which needs a rule the L5 spec does not have.
   Reading A is now the L6 and L7 specs' rule (§23.9 and ZAP-0083: the client takes each posted root's whole leaf list from a
   file the user names; controller call 2026-12-13, review Z-6).
2. **§23.3's "an app core depends on `ua-rs`'s pool module".** Reading A (planned, controller call 2): direct normal
   dependencies only, by package name. Reading B: also a transitive path that does not pass through `scaas-sdk`,
   and also the app cores' `scaas-sdk` feature list (a test that `zether-anon` is not asked for), which §23.3 does
   not list.
3. **ZAP-0071 "Build when L4 is merged" for tests that read only L3 Task 1's crate name** (Tasks 1, 2): the L4
   plan's open point 1 (start on a branch from the lower layer's branch, or wait for the merge) applies unchanged.
4. **S4 §6, "written with the layer (L5 to L7 are frames today)".** No app core calls a decrypting `prepare`, and
   BCF-0004 is PROPOSED ([CLI-SDK-0038](../../decisions/CLI-SDK-0038.md), `owner: no`). Reading A (planned, Task
   4): no trace test at L5 until an app core makes such a call; the record says so. Reading B: a tripwire now (a
   test that fails when an app core's source names a decrypting `prepare`), a mechanism neither spec asks for.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0081 | 4, 5 | nothing built in an app core; the payment request's transport SPECIFIED, no task here |
| ZAP-0096 | 1, 2, 3 | no crate, no feature, no app module |
| ZAP-0097 | 4 | held by review; its store test comes with the first app core that makes a pool call |
| ZAP-0099 | 1, 2, 4 | the dependency half tested; "no keyed read" held by review (§23.3) |
| §23.3's test, its control and mutant | 1, 2, 3 | |
| S3 | — | no app core holds an operation's state; the SDK's (L4 Tasks 2, 25, 28) |
| S4 BCF-0004, -0005 at an app core | 4 | no subject today; open point 4 |
| S6 | — | no app core reads a refusal row of the pool |
