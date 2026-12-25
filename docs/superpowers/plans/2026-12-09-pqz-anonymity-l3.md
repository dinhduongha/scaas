# PQZ anonymity, L3 (the signer layer, `ua-rs`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build layer L3 of the PQZ anonymity design: in `ua-rs`, the pool's seed derivations and key tiers, the view
keys, the payment request checks, the delivery's seal and open, the typed builders and signatures, proving through
the `pqz` facade with witnesses that never leave it, the four reading calls, the public tree calls and the verdict
assembly; in `clientkeys`, the vector rows those read; in every `ua-*` wrapper, the same calls and the same rows.

**Architecture:** one new module of the existing PQZ facade, `clients/ua-rs/src/facade/pqz_pool/`, under the feature
`pqz` and one `pqz-set-<set>` per build, as the facade is today. Secrets stay in the wallet's arena (`SecretStore`):
a handle holds a slot, never bytes. Three handle tiers (spend, full view, incoming view); what a tier may not do is
absent from its type and refused at the command door. Commands are the facade's named-field JSON commands (bounded
reader, a per-command allow-list), which is how `ua-c` and the other wrappers already reach the facade. Statements
are `pqz-stmt`'s builders, proofs `pqz-ffi`'s `prove`; this plan writes no relation, no transcript and no encryption.
Typed data goes through the existing EIP-712 tables (`wallet/eip712.rs`) and the signing policy (`wallet/policy.rs`
`Expect`), so a shown term that differs from the struct is `PolicyRefused` as it is for every other signature.

**Tech Stack:** Rust 1.100.1 (root `rust-toolchain.toml`), Node (`clientkeys`, `node --test`), Python 3 stdlib (the
mutant runner), the wrappers' own toolchains (C, C++ / CMake, Qt 6.12, .NET, Python, Go, Dart), `wasm-bindgen-cli`
0.2.130 with Node for the wasm32 run.

**Spec:** [L3 `ua-rs`](../specs/2026-11-30-pqz-anonymity-ua-rs.md) (the authority for every rule: PQP-0064,
PQP-0090, PQP-0112 … PQP-0115, PQP-0126), the [overview](../specs/2026-11-30-pqz-anonymity.md) (§0 PQP-0107, §1
rulings 4 and 17, §13 privacy, §15 vectors and PQP-0119), the layers below
([L0 core](../specs/2026-11-30-pqz-anonymity-core.md), [L2 contract](../specs/2026-11-30-pqz-anonymity-contract.md):
PQP-0080, PQP-0081, PQP-0109), the Zether anonymity spec's ZAP-0054 (the payment KEM record, one definition for both
designs) and the [verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md) (VS-0002, VS-0003). Four
cross-layer specs, final and not reviewed again:
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6),
[verdict wire fixture](../specs/2026-12-08-verdict-wire-fixture.md) (S5),
[operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[before confirmation](../specs/2026-12-08-before-confirmation.md) (S4); what each asks of this layer is in
"The cross-layer specs" below. The specs are not reopened here: a task cites a rule by its id and restates only the
values a test asserts.

**Status:** BUILT through Task 25 on branch `pqz-pool-l3-build` (2026-12-24; Tasks 0-13 merged by PR #152; Task 26's review and
CI runs are next); PLAN of 2026-12-09. The spec was SPECIFIED when this plan was written. Every
derivation, key tier, seal and proof call this plan builds is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: the Zether pool's signer layer has its own plan;
the pieces the two share are named in controller call 6.

**Plan review of 2026-12-14** (Codex, areas A, B, D, E and F; each row verified by a fresh agent before its fix,
[ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)): rows P-1 … P-28 are applied in this text and marked `(P-n)`, with no
qualifier, where they changed it (a row of an earlier round always carries its round's name: "round-2 review P-15",
"verdict P-1"). The fixed text is not re-reviewed. Task 1's all-sets pool hash moved to the L2 plan's Task 4b that
day (P-16); Task 1's own text follows it with the commit that moved it. **Fix round 5** (the same day): rows
X5-1 … X5-6 carry over the Zether plan's round-5 rows R5-1 … R5-6, each checked against this plan and the PQZ
specs first, and are marked `(X5-n)`.

**Branch:** `pqz-pool-l3`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`,
then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` (`rtk proxy git …` where the
hook rewrites), `git diff --cached --name-only` read before each commit, the session's attribution lines, no
`Signed-off-by`. No push and no merge: the owner says so.

**What it builds, and what it does not.**

| Builds | Does not build (the layer that does) |
|---|---|
| PQP-0090's derivations and PQP-0064's payout seed, inside the key worker | the reads that feed them, their failover and majority (L4; `ua-rs` takes raw words and the caller's statement that its reads agreed) |
| PQP-0126's three tiers, the view-key export and import, the dedication entries carried | the dedication list's store, its refusals (`KemVersionDedicated`, `KemDedicationsUnconfirmed`), the confirm call (L4, PQP-0116, PQP-0117) |
| the payment request's issuance check, the payer's checks, the published-request check | choosing a request, paying by UA, republishing after a late dedication (L4) |
| the delivery's seal and open, the creator memo | where a delivery travels; the off-chain resend's transport (L4) |
| the builders, digests and signatures of PQP-0112 and PQP-0113; the terms checked before each (PQP-0114) | showing the terms to a person; the confirmation of the unsigned spends (L4's CLI-SDK-0009, L7) |
| proving for ops 1 (to the sink), 8, 9, 10, 11, 12, 14 | the entries' calldata, quotes, gas, sending, the job (L4, the node) |
| `poolScan`, `poolRecover`, `poolImport`, `poolLinkRead` over raw words | the pages, the traversal, checkpoints, the merge of a resend with a scanned note, balances; handing a `poolRecover` run the leaf word at each followed spend's change position and, under `CREATOR`, the delivery pages, the ordinal of their first record and the delivery count of its read, and a run that answered waiting given again with them (fix round 6, X6-1; fix round 7, X7-1, X7-2); the leaf count of the read with every run handed a spend record, and a waiting position's carry handed back with the next fragment of the same read (Codex re-read 2, R3-2, R3-3) (L4, PQP-0091, PQP-0092) |
| the public tree calls; the verdict assembly (PQP-0099) as a pure function | the verdict request, its renewal, the `eth_call` that checks an assembled verdict (L4, PQP-0096 … PQP-0105) |
| every `ua-*` wrapper's calls and row readers | the SDK's generated bindings an app uses (L6, PQP-0125) |

## Prerequisites

**The rule as stated** (PQP-0107, build order (b); the L3 spec's "Build when"): L3 is built once L2 is merged and
reviewed clean. L2 is the [L2 plan](2026-12-05-pqz-anonymity-l2.md); its Part S (Tasks 2, 3, 25) is in `dev`;
nothing else of it is merged (2026-12-14: Part U, Tasks 0, 1, 4 … 24, 4b, 25d and 26 … 30; P-28). L2 itself waits for L0, L1 and the calibration
([L0 / L1 plan](2026-12-02-pqz-anonymity-l0-l1.md)). Task 0 checks each line below in the merged code; none is
assumed.

**What L3 consumes, by source.**

| Artefact | From | Used by |
|---|---|---|
| the payment KEM record, the published request, `attrs.paymentKems`: `payment_kem_record_*`, `check_payment_kem_record`, the `setPaymentKemKey` / `setPaymentRequest` rows of `wallet/entries/registry.rs`, `smartcontracts/vectors/ua/payment_request.json`, `ua/portable.json`, `ua/nested.json` | L2 Part S (Task 25), **in `dev` today** | Tasks 4, 6, 7 |
| the router's `UAPqzPoolExclude` typed row and calldata builder in `ua-rs` and `clientkeys` | L2 Part S (Task 2), **in `dev` today** | Task 20 |
| the pool hash per set and matrix in Rust, through `pqz-ffi` (`pqzh`'s module `pool`); `vectors/pqz-pool/<set>/hash-{mds,p2}.json` | L0 Tasks 1, 2 | Tasks 1, 2, 10 |
| `pqz-stmt`'s pool builders and length table; `pqz-ffi`'s pool `prove` with a typed Rust witness (L0 controller call 9) and its verifier | L0 Tasks 5, 6, 16 | Tasks 12 … 15, 19, 21 |
| `clients/clientkeys/src/pqz-pool.js`, `scripts/pqz-pool-vectors.mjs` (stages `derive`, `typed`, the `--check` with `STALE_INPUT`), `derive.json`, `typed.json` (PQP-0109's type strings, typehashes, one `ctx` per fixture, the folded `memoHash`) | L0 Tasks 17, 19 | Tasks 1, 3, 5, 8, 9, 11 |
| `notes.json` (the key chain's words from fixed test `ask`, `nk`, `d_k`; `nf`, `cm`, roots, `cw`, `linkCommit`; every ciphertext), `stmts.json`, `proofs/`, `step1.json`, `max-proof-len.json` | L0 Tasks 18, 20 | Tasks 1, 12 … 15, 17 |
| the pool's storage layout (the namespace `scaas.pqz.pool` in `test/v2/layout/namespaces.json`) and PQP-0042's views and pages, as raw words | **L2** Tasks 5, 21 | Tasks 16 … 19 |
| `PqzPoolDelivery`'s ABI and the delivery record's stored form | **L2** Task 12 | Task 16 |
| the delivery log (PQP-0009's paragraph of 2026-12-14, owner; PQP-0042, PQP-0081): `poolDeliveries(from, count)` by index in landing order, the count view `poolDeliveryCount()`, `depositNo` rising among the deposits' records, `leafIndex` rising strictly among the records that carry their leaf (a public deposit's, a withdraw's change), a hidden deposit's record keeping `2^32 − 1`, no record for the empty delivery | **L2** Tasks 12, 21 | Task 17 |
| the token's pinned typehashes equal to `typed.json`'s; the common checks' order | **L2** Task 8 | Task 11's closing step |
| `UAPqzPoolDepositHidden`'s row in `smartcontracts/vectors/typed/typed_ops.json` and the entry `mtxPoolDepositHidden` | **L2** Task 10 | Task 20 |
| `vectors/pqz-pool/<set>/{entries-fixture,entries}.json`: per token an ordered script of calls with each call's named arguments, statement, fixed-seed proof, leaf and root | **L2** Task 9 | Tasks 13 … 15 (the entry-bound step), 16 … 19 |
| the statement views (`pool…Statement`), byte-equal to the Rust builder | **L2** Tasks 10 … 17 | Task 21 |
| the pool payout's stored ciphertext (a pool `entryRef`, PQP-0027) | **L2** Task 14 | Task 19 |
| `PqzSet.HAS_POOL`, `POOL_MERGED_WITHDRAW` per set | L0 Task 4, L2 Prerequisites | Tasks 0, 14 |
| the request record's `kemPkHash` (ZAP-0054, owner 2026-12-13): `UAPaymentRequestRecord` with the word, its typehash and digest in `ua-rs` and `clientkeys`, the registry's stored word, `ua/payment_request.json`'s rows with a zero and a non-zero word | **L2** Task 25d (branch `request-kem-hash`; P-1) | Tasks 6, 7, 9, 20 |
| the pool hash constants of all three pool sets in every `pqz` build | **L2** Task 4b (a core change L2 carries; P-16) | Tasks 1, 3 |
| `poolPsid()`, `poolWithdrawForm()`, `poolAssocStep()`, as raw words | **L2** Task 7 | Tasks 6, 10, 14 |
| the packed wire form of an output and of a link ciphertext (PQP-0027: each component its own stored-form `bytes` field), its rows in `entries.json`, `linkHash` over the packed tuple | **L2** Tasks 14 … 17; L0's packed link rows | Tasks 14, 15, 19, 21 |
| `merkle-op.json` (op 13's `APPEND` and `PATH` rows, the `scenarios`); the association tree's two forms and the exclusion's two path forms | the Merkle hash plan, **in `dev` today**; **L2** Tasks 5, 18 | Task 10 |
| `auth.json` (L0's proof-bound `PqzPoolRagequitAuth` digest over a stored proof; read, never regenerated) | L0 (the stage `auth`), **in `dev` today** | Tasks 11, 15 |
| the `poolSpends` pages: a nullifier record under its key `keccak256(abi.encode(nf))`, its `outBlob` and `auditorEpoch`; the step-A record `poolStepA(nf)` | **L2** Tasks 14 … 16, 21 | Tasks 19, 21 |

**Made by this plan, so not an entry prerequisite** (P-17): `PqzVerifyRequest`'s typed rows per pool class, written by
the stage `signed` (ruling 4; PQP-0119's Change of 2026-12-09) and used by Task 21.

**No early start** (owner 2026-12-09, ruling 1): no task of this plan starts before L2 is merged into `dev` and
reviewed clean, whatever it consumes; the plan starts at Task 0 after L2. The owner's rulings of 2026-12-09 on this
plan's open points are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)); the specs are read with
their Changes of that day (branch `specs-l2-l7` at `11fbe1b27`) and with the Changes since, on `dev`: the owner's rulings
of 2026-12-13 (the request record's `kemPkHash`, `registration_build` / `registration_sign`, the all-sets pool hash)
and of 2026-12-14 (`ua-dart`, the web). **L2 here includes its Task 4b and its Task 25d**, each merged before Task 0
(P-1, P-16): 25d has its own branch and merge, and no task of this plan that builds, signs or checks the request
record's digest (6, 7, 9, 20) starts without it.

**What waits for this plan:** L4, the SDK (PQP-0107). The node and the verifier service wait for nothing here.

## The cross-layer specs: what lands in L3

| Spec | In `ua-rs` and the vectors it reads | Left to its layer |
|---|---|---|
| S6 refusal parity (RFP-0001 … RFP-0009) | every refusal list this plan adds records each row's outcome under `error` (a code of the wallet surface: `Argument`, `PolicyRefused`, `AnonRequestUnverified`, `KemHashMismatch`, `PqzSetMismatch`, `KeyRevoked`), written by `clientkeys`' generator from its own answer (RFP-0001 … RFP-0003); each boundary row has its accept twin in the same file (RFP-0006); every reader runs every row, asserts the list's length, the code and that nothing was produced, and holds no outcome table of its own (RFP-0004, RFP-0005); on the decrypting commands a refusal before the key is the one code `Argument` and the reader asserts the key unused (RFP-0009); a difference found between `clientkeys` and `ua-rs` becomes a shared row first (RFP-0007) | `scripts/vector_refusals.py` and its table, the outcome fields of today's lists (§5.3), the readers of the existing lists: S6's own round. Controller call 4 says how this plan's lists join the table |
| S5 verdict wire fixture (VWF-0001 … VWF-0012) | nothing. `ua-rs` sends and reads no verdict exchange; what is signed (`pqz/<set>/verdict.json`, read by `tests/wallet_typed.rs`) is unchanged. The verdict assembly (Task 21) takes parts as typed values, not wire text | the file, its generator, the SDK's and the node's readers and fakes: the service, L4, the node |
| S3 operation lifecycle (OPL-n) | one property the lifecycle's step 6 leans on: a signing call signs exactly the prepared value under its `ua-rs` check (Tasks 11, 13, 15, 20), and every pool refusal of the facade has one stable code (so L4's OPL-0007 can enumerate them from the refusal lists) | the machine, the interruption tests, the paired traces: L4 |
| S4 before confirmation (BCF-n; PROPOSED but for its §9) | nothing added. BCF-0001 names the `ua-rs` facades as making no request at all; that holds by the facade's shape (a named location and raw words in, public outputs out; CLI-UAL-0021) and this plan keeps it: no pool command takes an endpoint, a URL or a callback that reads | every trace test and BCF-0004 … BCF-0006: L4 and above, after the owner rules CLI-SDK-0038 |

## Global Constraints

- Sets by name: pool sets `n2048-kmax1024`, `n2304-kmax4096` (the default build), `n2560-kmax16384`;
  `n2816-kmax65536` has no pool (`PqzSet.HAS_POOL` false; controller call 8). Hash instances in PQP-0010's order: each
  pool set, Cauchy then Poseidon2.
- **`ua-rs` is the one signer** (CLI-UAL-0001). `clientkeys` writes vector rows and holds no production key path of
  the pool; a wrapper adds custody and the ABI, no cryptography (CLI-UAL-0006).
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). Every decrypting or recovering
  command takes a named location and raw words, binds the leg to the handle and refuses once, with `Argument`,
  before the key (CLI-UAL-0020 … CLI-UAL-0026). Its test has `tests/no_oracle.rs`'s form: the key-use counter at 0
  on every refusal, the landed input as the positive control.
- **No secret leaves** but by PQP-0126's export. A command's answer holds the proof, the statement and public
  outputs; never `ask`, `nk`, `d_k`, a `ρ`, an owner `a`, a pad, a seed or a witness. `poolScan`'s nullifier is the
  one secret-derived value returned, and not on an incoming handle.
- **This plan edits no file under `pqz-core/`** and no file a gate step reads, so it asks for no pqz gate. A task
  that finds it needs a change there (a missing export of `pqz-ffi`, a witness form) stops and reports it: that
  change is L0's, on its own branch, with its own gate (AGENTS.md "Gate once").
- **Every command is bounded** (P-19; PQP-0115's length rule). The facade's caps are not raised: `CMD_MAX`,
  `CMD_DEPTH` and the C ABI's output bound (1,052,672 B) hold for every pool command and answer. A command takes a
  bounded run of records, leaves or pages; work longer than one command continues from public outputs and, where a line's state is
  secret, from a sealed head entry, handed back as named inputs (controller call 11; fix round 2, R2-2), and two
  runs give what one whole run gives. A task that adds a command writes its
  largest input and answer into its record and tests the bound and one over it (`Argument`, before any parse, no key
  used).
- **No signature under a pool purpose without its check** (P-9): controller call 12 says what that binds and which
  existing routes it does not reach.
- **Explicit parameters:** every command takes named, typed fields; only a proof, a ciphertext, a key and a
  signature stay bytes. A form that comes from another party (a payment request, a resend, a view key) is checked
  by length before any parse (PQP-0115).
- **Interfaces are stated as properties and their tests.** No task fixes a function signature; the spec's call
  names (`poolScan`, `poolRecover`, `poolImport`, `poolLinkRead`, `poolViewKeyExport`, `poolViewKeyImport`) are the
  commands' names.
- **Vectors:** rows are written by `clients/clientkeys/scripts/pqz-pool-vectors.mjs` in new stages (controller call
  1), read in place, never edited. A new row lands with `clientkeys`' test and `ua-rs`' reader in one commit; the
  wrappers' readers land in Task 23, before the branch is offered for merge. A row changed after Task 23 moves
  every reader in that commit. A commit that adds a stage or a file extends, in the same commit, the scratch-copy
  fixtures of `CK/test/pqz-pool.test.js` and `CK/test/pqz-pool-typed.test.js` with the new stage and its inputs,
  so their `--check` controls stay green and a missing and a stale input are each still shown red (P-24).
- **Test features:** a caller-supplied salt and every fixed-randomness entry exist only under `vectors`
  (CLI-UAL-0025); `python3 scripts/check_test_features.py` stays green.
- Heavy commands (`cargo`, `npm`, `dotnet`) through `scripts/capped`, foreground, never inside `timeout`; no
  `sleep` or `until` loop; after a capped `dotnet`, `dotnet build-server shutdown`.
- Mutants: one runner, `runs/2026-12-09-pqz-pool-l3-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in `runs/mutants/pqz-pool-l3/<task>.py`
  selected by `POOL_TASK=<n>`, record `runs/2026-12-09-pqz-pool-l3-<n>-mutants.txt`. Each mutant names the test
  that must kill it and that test's failure text; "killed elsewhere" counts as a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit
  (code, passing tests, the task's mutant list) is made first; the mutants run against that SHA; a survivor's fix
  is committed, then the mutants run again; the last commit of the task holds the mutant record only.
- Negative tests can fail: the positive control first, one change per negative.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file; full output in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Gate recipes

Sized per AGENTS.md "Verify" and [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md) (owner 2026-12-09, which supersedes
the per-task part of the round rule of 2026-11-18; P-20): **a task** runs its test red first, its own tests green at the default cell, its mutants and the build; **a group
of tasks** runs once, at its end, every recipe below but G-round, in every cell, the other pool sets among them, and
every pin the group moved, old → new, in a commit of its own (fix round 2, R2-11: the suite sweeps, the other sets
and the broad Clippy passes are a group end's, not a task's; a recipe named in a task's Steps line means its
per-task part below); the full matrix and the whole mutant list run once, at the round's end, on CI (Task 26). **Groups, by
membership**; a group's end runs when the last of its tasks has committed and before the first task named after it
starts:
- **G1, keys and bytes:** Tasks 1–11. Its end comes before Task 12 starts.
- **G2, proving:** Tasks 12–15. Its end comes before Task 16 starts.
- **G3, reading and the L2-bound signatures:** Tasks 16–21. Its end comes before Task 22 starts.
- **G4, the surface and the wrappers:** Tasks 22, 23, 23b, 24 (the last source edit). Its end comes before Task 25
  starts.

A red found at a group end is fixed in its own commit and traced to its task. **CI selection:** on `dev` the path
`smartcontracts/vectors/pqz-pool/` selects `contract-evm`, `pqz`, `clientkeys` and the FFI builders only
(`.github/ci_changes.py`); a task that adds a reader of it in `ua-rs` or a wrapper adds that reader's job to the
selection in the same commit, with the script's own test (P-27).

- **G-ua** (every task of Parts B … E). Per task: from `clients/ua-rs`, `../../scripts/capped cargo test --locked
  --test <the task's test files>` and the same with `--features vectors`; a task with `compile_fail` doc tests
  (Task 2) also runs `cargo test --locked --doc`: `--test` runs none of them (P-20). At a group end: every pool
  test file both ways, then `../../scripts/capped cargo clippy --locked --all-targets -- -D warnings` and the
  same with `--features vectors`.
- **G-sets** (Tasks 1, 2, 10, 12 … 19, whose bytes differ per set). At a group end only: every pool test at
  the two other pool sets, `--no-default-features --features wallet,zether,pqz,pqz-set-<set>,mlock` with and
  without `vectors`. A task whose own test is written for another set's cell runs that one test there.
- **G-nopool** (every group end; per task, Task 22's own test of controller call 8 alone; P-20): the
  `n2816-kmax65536` cell, `--no-default-features
  --features wallet,zether,pqz,pqz-set-n2816-kmax65536,mlock` with and without `vectors`: the build, and the
  tests that pin controller call 8 there, the same commands at a pool set as their control.
- **G-wasm** (the ends of G2 and G4; per task, Task 24's own run; controller call 13): `../../scripts/capped cargo build --locked --lib
  --target wasm32-unknown-unknown` for the default pool cell; from Task 24 the Node run.
- **G-facade** (the end of a group that edited `src/facade/pqz.rs`, `pqz_path.rs` or `wallet/{eip712,policy}.rs`;
  per task, only a test file the task itself edited): the existing suites those files hold, `--test facade_pqz --test facade_pqz_state --test facade_pqz_proof --test
  no_oracle --test wallet_typed --test entries --test sign_scaas`, default and `vectors`.
- **G-ck** (Codex re-read 2, R3-7). Per task: `cd clients/clientkeys && node scripts/pqz-pool-vectors.mjs --check`, then the
  test files the task added or edited, through `scripts/capped` and the package's own runner. At a group end: the
  whole `../../scripts/capped npm test`.
- **G-wrappers** (Tasks 22, 23, 23b; Codex re-read 2, R3-7). Per task: the tests the task added to its wrapper, at
  the default pool set's rows, through `scripts/capped`. At G4's end: each `ua-*` job's commands as the header of
  `.github/workflows/ci.yml` lists them, each through `scripts/capped`, and, for a wrapper whose build links one
  set (`ua-c`, `ua-cxx`, `ua-dart-frb`), the set-dependent rows in one test build per pool set; no product build
  takes `vectors` (P-22).
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`.
  **G-feat:** `python3 scripts/check_test_features.py`.
- **G-round:** Task 26.

## Review Focus

1. **A view handle that proves or signs.** Any path from a full or incoming handle to a proving call, a signature
   or an export above its tier, through the Rust type, the JSON command door or a wrapper: Tasks 2, 3, 22.
2. **A branch that leaks upward.** A value of the spend branch (`ask`, `ρ_w`, `ρ_l`, the link group's seed)
   derivable from `fvkSeed`, or a full-branch value from `ivkSeed`, by a swapped branch argument: Task 1's
   `branch_of_every_row` and `view_key_fields_by_tier` (Task 3).
3. **An opening before a check.** `poolScan`, `poolImport` and `poolLinkRead` using a key on words that fail a
   public check, or answering two refusals with two codes: Tasks 16, 18, 19.
4. **A request that passes on length alone.** A payment request whose `kemPk` matches its `kemPkHash` while the key
   data does not hash to the payee's UA; an `msig` payee read from one node: Task 7.
5. **Randomness reused across key sets.** A step B re-proved after an auditor-only rotation with the first build's
   `(r, e1, e2)`; a retry refused `SeedReused`: Task 12.

## File Structure

`F` = `clients/ua-rs/src/facade/pqz_pool/`, `T` = `clients/ua-rs/tests/`, `V` =
`smartcontracts/vectors/pqz-pool/<set>/`, `CK` = `clients/clientkeys/`.

| Path | Responsibility | Task |
|---|---|---|
| `F/mod.rs` | the module (declared by Task 1's first commit, P-17), its command table (names, per-command field allow-lists), the three handle types | 1, 2, 22 |
| `F/derive.rs` | PQP-0090's table as one function over (branch, `info`, output) and `W_s`; PQP-0064's `seed_out`; the key chain `ask → ak → o → a_k` | 1, 12 |
| `F/keys.rs` | the tiers in the arena, what each derives and refuses; the family-2 payment KEM key | 2, 4 |
| `F/viewkey.rs` | PQP-0126's wire form, export, import, the dedication entries' count and form | 3 |
| `F/wire.rs` | PQP-0115's forms: the payment request, its bundle, the resend; length before parse | 5 |
| `F/request.rs` | the issuance check, the payer's checks, the published-request check | 6, 7 |
| `F/delivery.rs` | PQP-0081: `deliveryKey`, the sealed note, the creator memo; seal and open | 8 |
| `F/custody.rs` | `PqzPoolCustody`: digest, signing, the cosigner's check | 9 |
| `F/tree.rs` | the public tree calls (no secret) | 10 |
| `F/prove.rs` | one proving command per op; the witness derived inside; the salt rule | 12 … 15 |
| `F/read.rs` | `poolScan`, `poolRecover`, `poolImport`, `poolLinkRead`; the pool payout's location | 16 … 19 |
| `F/verdict.rs` | the verifier request's check and signature; PQP-0099's assembly | 21 |
| `clients/ua-rs/src/wallet/eip712.rs`, `wallet/policy.rs`, `wallet/entries/pqz.rs` | PQP-0109's rows in the existing op table; one `Expect` variant per signed pool struct; the `UAPqzPoolDepositHidden` entry row if L2 did not move it | 11, 20 |
| `clients/ua-rs/src/ua_portable.rs`, `src/json.rs` | `registration_args` takes the families on and builds `attrs.paymentKems`; its JSON form | 4 |
| `clients/ua-rs/src/facade/{mod,pqz}.rs`, `src/wallet/mod.rs` | `pub mod pqz_pool`, the pool commands reached through the existing `call` door, new error codes appended | 2, 22 |
| `T/pqz_pool_*.rs` (one file per task), `T/no_oracle.rs`, `T/facade_pqz_state.rs`, `T/entries.rs`, `T/wallet_typed.rs` | the readers and guards; `no_oracle.rs` gains the pool commands; `facade_pqz_state.rs` gains the pool payout's state row | 1 … 21 |
| `CK/src/pqz-pool.js`, `CK/scripts/pqz-pool-vectors.mjs`, `CK/test/pqz-pool-{seeds,forms,delivery,signed}.test.js` | the stages `seeds`, `forms`, `delivery`, `signed` (begun by Task 11, P-17), each with its `inputs` and `--check` | 1, 3, 5, 8, 11, 9, 21 |
| `V/seeds.json`, `V/viewkeys.json`, `V/requests.json`, `V/delivery.json`, `V/typed-signer.json` | the generated rows (controller call 1) | the same |
| `clients/ua-c/src/lib.rs`, `include/`, `cbindgen.toml`; `clients/ua-{cxx,qt,dart-frb,py,go,cs}` | the commands through the C ABI, the status codes appended, each wrapper's calls and row readers | 22, 23 |
| `clients/ua-dart` | the pool's builders, both digests and the display check in Dart, their row readers; no secret and no signing, derivation, delivery, proving or reading call (PQP-0115's Change of 2026-12-14; P-8) | 23b |
| `clients/ua-rs/tests/fndsa/wasm/` | the wasm32 run gains the derivation and delivery rows, the wire forms among them | 24 |
| `.github/workflows/ci.yml` | the `ua-rs` cells: the pool tests at `n2560-kmax16384`, the wasm run; its header | 24 |
| `smartcontracts/vectors/README.md`, `docs/clients/ua-libraries.md`, `docs/clients/signers-clientkeys.md`, `docs/decisions/` | the `pqz-pool/` row; the built rules, tagged BUILT, **UNAUDITED** | 25 |
| `runs/2026-12-09-pqz-pool-l3-mutants.py`, `runs/mutants/pqz-pool-l3/` | the runner and the lists | 1 … 23 |

## Controller calls (the owner may override each)

1. **New rows go to new files.** PQP-0119 gives the derivation, delivery and typed rows to `clientkeys`. L0 fixed
   `derive.json` and `typed.json` as inputs of its `notes` and `proofs` stages, each pinned by sha256
   (`STALE_INPUT`). Adding a row to either would regenerate L0's statement and proof files, which the gate reads.
   So this plan's rows are written by four new stages of the same script into files no L0 stage reads: `seeds`
   → `seeds.json`; `forms` → `viewkeys.json`, `requests.json`; `delivery` → `delivery.json`; `signed` →
   `typed-signer.json`. Each file carries `"inputs"` (the sha256 of every file it read) and `--check` refuses a
   stale or missing input, as L0's stages do. No L0 row is copied: a stage reads the note words, the ciphertexts
   and the typehashes from L0's files.
2. **One home for the pool code:** `src/facade/pqz_pool/`, a child of the PQZ facade, compiled under `pqz`. No new
   crate and no new feature.
3. **The pool commands take the facade's command form** (named-field JSON, the bounded reader, a per-command
   allow-list) **through a door of their own, on a pool handle** (P-18). The existing C door takes a PQZ account key
   handle, which a pool handle is not, so `ua-c` gains, beside the three handles' constructors and frees, the pool's
   call door; what a command needs of a handle is the command's own (Task 22; fix round 2, R2-4): a pool handle of
   a tier that has the call, the auditor's three-key handle for `poolLinkRead`, or no handle for a public call; `poolViewKeyImport` is a
   constructor, which takes the view-key bytes and no existing pool handle and returns the handle it makes
   (Codex re-read 2, R3-6). A secret that enters or
   leaves a command (the view-key bytes) is not a JSON field in a binding whose codec copies it: there it crosses as
   the binding's Rust-owned secret buffer (`ua-dart-frb`'s `SecretBytes`; CLI-UAL-0005; Task 23). New error codes are
   appended to `ua-c`'s status table; no existing number moves.
4. **S6's table.** If `scripts/vector_refusals.py` exists at Task 0, each task that adds a refusal list adds its
   line (file, JSON path, class, `error`, the code vocabulary, one reader per signer) in the same commit. If it
   does not, Task 25 writes the lines into the round's record for S6's round to take; the lists follow
   RFP-0001 … RFP-0007 and RFP-0009 either way.
5. **Signatures in rows.** A row of `typed-signer.json` carries the struct's named fields, its `hashStruct`, the
   digest under its domain and what the signer signs, **by the signer's form** (P-13): a derived UA, the
   `uaMessage(kind, purpose, digest)`; a native id (an EOA: the `poolNoteOut` relayer's lane key), the form by which a
   native subject is authorized, which on `dev` is the registry-domain `UAAuth(id, purpose, digest)` typed digest of
   `ua_sig`'s native route, its domain in the row; a native `msig` member's custody attestation, the typed digest
   itself (PQP-0112). A row names its form, the reader verifies it by that form's path, and a signature of one form
   offered as another is a negative row. Task 21 pins the native form against VS-0003's check of a native subject; a
   difference is a finding, not a choice. A signature is compared byte for byte only where the kind signs
   deterministically under `vectors`; for every kind the reader verifies it with the existing verifier
   (`src/verify.rs`, `src/pq.rs`).
6. **Shared with the Zether design.** ZAP-0054's seed path, the entry at registration and the published-request
   check are one rule for both families. They are written once, with the family as a named input. If the Zether
   signer layer built one of them first (Task 0 looks), the task here adds family 2's rows and tests and no second
   implementation. Which family-1 rows exist when this plan lands first is controller call 9.
7. **The verdict assembly's home** is `F/verdict.rs` although PQP-0099 is not a pool rule: it is the first user
   in `ua-rs`. It takes the structure, its version and the parts as typed values and reads nothing.
8. **A build at `n2816-kmax65536`** (no pool): every pool command answers `PqzSetMismatch`, the existing rule for a
   `proofSystemId` the build does not have. The commands exist in the build; no variant by dropped code (Task 22)
   (2026-12-09).
9. **"Both by default" holds from this plan on.** `registration_args` carries both KEM families (PQP-0115). If this
   plan lands before the Zether signer layer, Task 4 builds both families from ZAP-0054's one path and pins family
   1's root and version-1 seed in a row of `ua/payment_request.json`'s generator, the registry's file, which
   already carries both families' records (2026-12-09).
10. **`ua-py`, `ua-go`, `ua-cs` and `ua-qt` reach the pool through `ua-c`'s pool door** (controller call 3).
    `ua-dart` carries, in Dart, the builders, both digests and the display check and nothing else of the pool: no
    secret (owner 2026-12-14; Task 23b; P-8).
11. **The kept entries and a run** (owner 2026-12-14, PQP-0112's Change of that day; fix round 2, R2-2, R2-6; P-5,
    P-19). It replaces this call's count limit of 4,096 entries and its capacity rule; the same rule in the
    Zether plan drew new P2 rows in three review rounds. **No limit, no eviction.** The kept entries rest in the
    caller's store, like the other sealed data. The facade seals each entry on its own, in PQP-0112's form and
    under its box key and associated data, at one fixed length set by the build, and returns it named by public
    fields: the delivery's identity of its line's root, its own identity and its mark. "The box" in the tasks
    below is the set of a handle's sealed entries; "the box given" to a call is the entries the caller hands it,
    and "the box returned" the entries the call made or changed, beside the names of those it found unmatched.
    The store has no count limit, and no entry is removed, replaced or refused to make room: there is no full
    box. **What a call takes:** only the entries of the lines or identities it names, never the set: a proving
    call the entries of its note's line; `poolImport` the entry at the resend's identity, if the store holds
    one; a scan or a recovery run the entries at the identities of its records and the heads of the lines it is
    to follow. The facade trusts no name: it reads an entry's identity and mark inside the seal and rechecks the
    entry against the canonical words (Tasks 16, 18) before any use. An entry whose identity lies at or past the
    canonical end (a leaf index at or above the tree's leaf count, a deposit number at or above the deposit
    count) is unmatched as one whose position holds other words, whatever its mark (Task 16's rule; fix round 5,
    X5-3). A command takes at most a stated count of
    entries, fixed by the build so that the largest command and the largest answer (that count beside a run at
    its bound) fit `CMD_MAX` and the C ABI's output bound, which are not raised; an entry of another length, or
    one entry more than the count, is `Argument` before any parse. A caller with more lines than one command
    takes follows them in further commands over the same records: the bound is a command's, never the store's.
    **What an entry is:** **reopenable** (the `ρ` and `seedLeg` of an opened delivery: its delivery record opens
    it again); **imported** (a replacement opening `poolImport` took: no record opens it, PQP-0092's stated
    limit); **head** (Task 17: the live state of a line past its first spend, which is secret and which only a
    replay of the whole line gives again); **head, value unknown** (Task 17: the continuation of a line whose
    value the handle does not know; it holds no value and no proving call takes it). **No outgoing entry**
    (checked against the Zether plan, which keeps one under `LINEAGE`): here a deposit's `ρ` comes from the
    handle's own branch and the record's salt, and the payee's `a` from the creator memo of the deposit's
    delivery record, in both modes (PQP-0091), so the seed and the records give an outgoing deposit's opening
    again; a passed change's `ρ′` is its line's and comes with the line's head. A line's later head supersedes
    its earlier one: the caller may drop the earlier, and an earlier one handed back is rechecked and followed
    from again, to the same result. **Runs:** a reading or tree command carries a bounded run (records, leaves,
    the records of one line); no command carries a line's past.
12. **What "no signature under a pool purpose without its check" binds** (2026-12-14; P-9; fix round 2, R2-7: the
    record routes, classes (b′) and (d) and the claim in full, as the Zether plan's call 13 after its rounds 3 and
    4; the routes are `ua-rs`'s own and both pools share them). `ua-rs` has signing routes that never see a
    struct. On `dev`: `sign_ua` and `ua_sig` (its native `UAAuth` route too) take a purpose and a digest, and
    every wrapper exports them (`ua-c`, `ua-cxx`, `ua-dart-frb`); `sign_member` and `sign_bls_multi` take a
    finished `uaMessage`. Task 11 Step 1 takes the inventory from the tree, not from this list. The property is
    set by what a route sees: **(a)** a route that takes a pool struct or record checks its PQP-0114 row, and
    PQP-0090's seed check where PQP-0112 asks it, building any nested hash itself, or refuses. **A route handed a
    typed record is such a route, whatever its purpose:** on `dev` the `msig` builders, for one slot and for a
    quorum, take the record a native member signs under a portable record purpose and require only its domain
    and its digest, so under `PURPOSE_PAYMENT_KEM` a native `evm-eoa` member signs a `UAPaymentKemRecord` or a
    published request as supplied, without PQP-0114's rows for them. Required: a route handed a
    `UAPaymentKemRecord` or a published request, under that purpose or under any other (fix round 5, X5-5: the
    native member's route reads the record's domain and digest, not the purpose, so a native member signs the
    same bytes under every purpose whose native members sign the record), checks the record's PQP-0114 row and
    the group UA's custody terms or refuses the record, whether or not a native slot signs in that call: the
    check goes by the record's type; the checked calls (Tasks 4, 6, 9) sign it by a path no
    caller reaches. The check is written once for both families (controller call 6); **(b)** a route that takes
    a purpose and a digest, and a route that takes an explicit purpose with a typed record (the chain-bound app
    route; fix round 5, X5-4: on `dev` it refuses the purposes of a list generated from `UAKinds.sol` alone,
    which holds neither pool tag, so here its refusal of them is built and is red first; the route refuses both
    tags whichever file declares them), refuses `PURPOSE_PQZ_POOL` and `PURPOSE_PQZ_VERIFY_REQUEST`, which only the pool's
    structs, `PqzPoolCustody` and `PqzVerifyRequest` use: the two tags join no list the generic purpose check
    accepts, so among the routes told a purpose the checked calls alone sign under them; **(b′)** a route whose
    purpose is fixed inside it and is not the pool's (a proof-of-possession command, which takes no digest and
    signs its own transcript; a portable app route, whose purpose comes from its app id) has no purpose input to
    open: what it signs is under its own purpose;
    **(c)** a route given a purpose other operations share (`PURPOSE_METATX`: the envelope and the exclusion;
    `PURPOSE_PAYMENT_KEM`: the KEM record and the published request; op 1's purpose: step 1's `PqzAuth`) and no
    record, or a finished `uaMessage` (`sign_member`, `sign_bls_multi`, an external signer's request), cannot
    tell a pool struct from another operation and stays as it is: the signer's existing door for a caller that
    built and showed the digest itself (CLI-UAL-0017), listed in Task 22's table as "sees no struct"; **(d)** a
    native key's opt-in doors sign what `ua-rs` does not interpret: a raw digest and a raw message behind their
    marker (`sign_digest`, `sign_message` and their `…_by` forms, the native transaction signers; CLI-SGN-0040,
    CLI-UAL-0044) and typed data as supplied (`sign_typed` under `Expect::Any`, CLI-UAL-0013). Through them a
    native id (a `poolNoteOut` relayer's lane key, a native `msig` member) can sign the registry-domain `UAAuth`
    digest of a pool struct or of a `PqzVerifyRequest`, and a `PqzPoolCustody` digest, that its caller built.
    They are left as they are (each is an owner rule's explicit opt-in; a UA key has no such door), listed in
    Task 22's table as "opt-in, uninterpreted". **The claim, in full:** no route that is told it signs a pool
    struct, is handed a pool's record, or is told a pool purpose, signs without the check; PQP-0114's check is
    not claimed for classes (c) and (d), where the route is handed a digest or a message the caller built and
    nothing to check it against. Closing class (c) or (d) would change the signer's general surface
    (CLI-UAL-0017, CLI-UAL-0013, CLI-SGN-0040), beyond this plan: the owner's to ask for.
13. **Proving on wasm32** (2026-12-14; P-8). L0's pool `prove` does not exist on wasm32 (it draws OS randomness);
    there L0 offers its host-randomness entry. The pool module compiles for `wasm32-unknown-unknown`: on that target a
    proving command takes its 32 bytes from the facade's own randomness source of the target (the one its salt draw
    uses) through that entry, and a source that fails or leaves the buffer zero gives no proof (the facade's
    randomness error). No browser binding is built here (PLANNED; owner 2026-12-14): Task 24's run is the FN-DSA
    harness's, under `vectors`, and is no product custody boundary.
14. **A line of unknown value under `CREATOR`** (fix round 5, X5-2; Task 17). The run that follows a spend of a
    note of unknown value tells the kept change from the passed one by PQP-0033's `vMemo`, read under each
    candidate `ρ′` and checked by the change leaf, and continues the change by an ordinary head; a `head, value
    unknown` entry of a change, keyed by its position, is written under `LINEAGE` only, where it holds `ρ′` and
    nothing else for the next step. A line of unknown value with no spend followed, at its root or with its
    deposit still in the sink, returns a `head, value unknown` entry in both modes (PQP-0112's Change of
    2026-12-22 (1)): it is keyed by its deposit, holds no value, takes its flag and its owner from the root, and
    is held to the deposit record's commitment.
    Reason: PQP-0112's Change of 2026-12-14 (4) has such a line followed across calls, the next secret under
    `CREATOR` takes a flag and a choice no record carries, and without a value no leaf tells the two candidates
    apart; the memo is the one stated read that gives the value (PQP-0033: the creator reads the change value of
    every note of its line whose `ρ′` it knows). The spec names the memo for a line whose later spends are
    another owner's and does not name it for a full handle's own line: that reading is this call's.
    **The memo gives the value and no owner** (fix round 6, X6-1): the kept candidate is settled by its leaf
    alone; the passed candidate's leaf takes the payee's `a′`, which only the creator memo of the delivery record
    at the change's position holds, so that run takes the delivery pages, the ordinal of their first record and the delivery count of its read
    (fix round 7, X7-1), and without them the spend is deferred, never dropped (Task 17).
15. **The delivery log across commands, and the inconsistent read** (Codex re-read 2, R3-2, R3-3, R3-4; Task 17).
    The log's order, its count view `poolDeliveryCount()` and the empty form are PQP-0009's (owner 2026-12-14)
    and no call. Three points no stated rule settles: **(a)** a closed run longer than one command is continued
    by a public carry of one fixed length (the change position, the delivery count of the read, the index after
    the last record examined), given only once the examined records are closed below the position. Reason: a
    hidden deposit's record closes nothing and any number of them can lie between two leaf-carrying records, so
    a bounded fragment alone never settles absence; the carry is public as the records are, and the facade
    keeps nothing between calls. **(b)** A carry is continued only under the delivery count it names and by a
    run that starts at its index. Reason: the count is the one word of the read the facade sees, and fragments
    of two reads may be of two branches. **(c)** A spend record whose `changeIndex` is at or above the leaf
    count of its read, and a public deposit's delivery record at a followed spend's change position, are an
    inconsistent read: `Argument` for the call (a public deposit's record as its words tell one, `leafIndex ≠
    2^32 − 1`; Task 17 states the tree's last leaf; Codex re-read 3, R4-2). Reason: one transaction writes the nullifier record and inserts
    its change leaf, and one index takes one insert, so no canonical read holds either; waiting would report a
    state no chain has.

## Part A — entry

### Task 0: The entry gate

**Files:** Create `runs/2026-12-09-pqz-pool-l3-entry.txt`.

- [ ] **Step 1:** on the branch's base: L0, L1 and L2 merged into `dev` (their merge SHAs recorded), each reviewed
  clean per its plan's round end; L2's Task 4b and Task 25d among them, each with its own merge SHA (P-1, P-16).
- [ ] **Step 2:** every artefact of the table "What L3 consumes" present: one line per row, the file or symbol and
  the commit that added it. A missing row stops the plan. (What this plan makes itself is under the table, not in
  it; P-17.)
- [ ] **Step 3: Inventory, no decision.** (a) Which digests `typed.json`, `entries.json` and `typed_ops.json`
  already hold for the signed structs of PQP-0112 (so the stage `signed` adds only the missing ones); (b) whether
  `wallet/entries/pqz.rs` already holds `UAPqzPoolDepositHidden` (L2 Task 10 moves `typed_ops.json`;
  `tests/entries.rs` `table_both_ways("pqz")` reads it); (c) whether `scripts/vector_refusals.py` exists
  (controller call 4); (d) whether the Zether signer layer built a piece of controller call 6; (e) whether
  `smartcontracts/vectors/pqz/verify_request.json` exists (recorded only: Task 21 writes the pool-class rows
  either way, ruling 4); (f) each set's `HAS_POOL` and
  `POOL_MERGED_WITHDRAW`.
- [ ] **Step 4:** the baseline: G-facade, G-ck and G-feat green on the base, their counts in the record.
- [ ] **Step 5: Commit** `pqz-pool L3 T0: entry record`.

## Part B — keys and bytes

### Task 1: The seed derivations and the key chain (PQP-0090)

Changed by Task 2 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `F/derive.rs`, `T/pqz_pool_seeds.rs`, `CK/test/pqz-pool-seeds.test.js`; Modify `CK/src/pqz-pool.js`,
`CK/scripts/pqz-pool-vectors.mjs` (stage `seeds`); Create (generated) `V/seeds.json` at the three pool sets.

**Prerequisite:** PQZ L2 Task 4b, the pool hash of all three sets in every build (PQP-0126), merged with L2.

**The pool hash of all three sets in every build:** Consumed from PQZ L2 Task 4b (moved there 2026-12-14).
**The export at the `ua-rs` level** (L2 Task 4b review A-7, left `UNSURE` there): this task's `ua-rs` test
`pool_hash_all_sets` (through `ua-rs`'s `pqz-ffi`, at each of CI's four set cells, `n2816-kmax65536` included: the
export answers the three pool sets' `hash-*.json` rows) is the check that every `pqz` build of `ua-rs` carries the
constants; the export's wasm32 run is Task 24's (`seeds_rows` under Node on `wasm32-unknown-unknown`, the chain
computed through the export, equal to native).
**The export's clearing as `ua-rs` compiles it** (L2 Task 4b re-review R1-2): the export keeps no operand and clears
its state (`clear`, `ext`'s `black_box`; best effort, PQP-0112), but no check can fail on it today: dropping a
`clear` survives the 15 mutants and the memcheck run, and the only evidence is one listing read of `pqz-ffi`'s own
release build at the default set. In this task, read the listing of `compress`, `tcompress` and `sponge` as `ua-rs`
compiles them, native (`cargo rustc --release -- --emit=asm`, `ua-rs`'s profile) and `wasm32-unknown-unknown`
(Task 24's build): no copy of an operand left on the stack, the state and the scratch cleared, no per-word branch on
canonicality; record the result (and the toolchain) beside the task's run.

**Interfaces:**
- Consumes: `hash-*.json`, `notes.json`, `step1.json`; `wallet::hkdf_sha256`; the pool hash through `pqz-ffi`;
  `clientkeys`' pool hash (L0 Task 17) and its existing leg-seed code (the three-key rows).
- Produces: one derivation function over PQP-0090's table (branch, `info`, output kind), with `W_s` as stated (8
  `u64be` words per block, masked to `LOG2Q`, kept when `< q`, the counter `u32be`); `poolSeed` per UA from the
  BIP-39 seed; the chain `a_k = C_3(C_14(H_13(ask), nk), d_k)` per hash instance. Rows: from one fixed mnemonic
  and two UAs, every line of the table with its inputs by name and at their stated widths; two addresses `k = 1,
  2`; `a_k` of one `k` under two payment KEM versions; ZAP-0054's family-2 root and per-version seed; the seed →
  chain rows that reuse `notes.json`'s test `ask`, `nk`, `d_k`; the step-1 recovery rows (a credit of `step1.json`,
  its seed, the digits; a self-deposit and a deposit to another owner).

- [ ] **Step 1: Write the failing tests.** `clientkeys`: `seeds rows reproduce`, `check refuses stale input`.
  `ua-rs`: `pool_hash_all_sets` (the line above); `seeds_rows` (every row, the count asserted); `branch_of_every_row` (each table line recomputed with
  each of the two other branches differs from the row: 2 negatives per line beside the row as control);
  `w_rejects_words_at_q` (a masked word equal to `q` is discarded, that word alone: the other words of its block
  are kept, in order; the row carries the sampler's blocks, built to hit it at each set; P-26);
  `two_uas_share_nothing` (no value of UA 1's rows equals one of UA 2's); `one_k_two_versions_two_addresses`;
  `chain_matches_notes` (the chain from `notes.json`'s test secrets gives its `ak`, `o`, `a_k`);
  `widths_as_stated` (`nf` as 8 × `u64be`, `salt` 16 B, `token` 20 B: a row with `token` left-padded to 32 B
  differs).
- [ ] **Steps 2–4:** red (`ua-rs`: the module is absent, a compile error; `clientkeys`: the stage is unknown);
  implement; `node …/pqz-pool-vectors.mjs seeds`, then G-ck, G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=1`): `nk-from-poolseed` and `rhow-from-fvkseed` killed by
  `branch_of_every_row`; `w-keeps-q` killed by `w_rejects_words_at_q`; `poolseed-omits-ua` killed by
  `two_uas_share_nothing`; `dk-from-ivkseed-root` (`d_k`, `k ≥ 1`, taken from `ivkSeed`) killed by
  `one_k_two_versions_two_addresses`; `chain-args-swapped` (`C_14(nk, ak)`) killed by `chain_matches_notes`.
- [ ] **Step 6: Commit** `pqz-pool L3 T1: pool seed derivations and key chain, stage seeds (PQP-0090)`.

Closes: PQP-0090's table, field elements and widths.

### Task 2: The three tiers in the key worker (PQP-0126's table, PQP-0112 "inside the key worker")

**Files:** Create `F/keys.rs`, `T/pqz_pool_tiers.rs`; Modify `F/mod.rs` and `clients/ua-rs/src/facade/mod.rs` (the
module's declaration is Task 1's first commit: a file outside a module compiles nothing; P-17), `src/wallet/mod.rs`.

**Interfaces:**
- Consumes: Task 1; the arena (`SecretStore`), the existing handle pattern of `PqzKey` (a slot, the store's
  generation, no secret bytes; `lock()` revokes: `KeyRevoked`).
- Produces: a spend handle made from the wallet's seed and a UA; a full view handle and an incoming view handle
  (shared or one version). Properties: a handle's type offers only its tier's calls (a full handle no proving and
  no signing call; an incoming handle also no `poolRecover` and no nullifier); `poolSeed` is its own branch of the
  key worker, never a signing, PQZ, KEM or Zether key; for an `msig` or group-key UA the seed is the building
  member's wallet seed with the group's `ua` in the `info`.

- [ ] **Step 1: Write the failing tests:** `spend_handle_derives_every_row` (through a `vectors`-only read of the
  arena, each of Task 1's rows); `full_handle_has_no_spend_branch` and `incoming_handle_has_no_full_branch` (the
  arena slots of a view handle hold none of the rows of a higher branch); three `compile_fail` doc tests (a
  proving call on a full handle, a signing call on a full handle, `poolRecover` on an incoming handle), the spend
  handle's same calls compiling as controls; `locked_wallet_revokes_pool_handles` (`KeyRevoked`);
  `poolseed_differs_from_every_other_key_of_the_seed` (against the wallet's UA, PQZ, KEM and Zether secrets of the
  same account); `msig_ua_keyed_by_member_seed` (two member seeds, one `msig` `ua`: two different `poolSeed`s).
- [ ] **Steps 2–4:** red (the handle types are absent); implement; G-ua with `--doc` (the three `compile_fail`
  tests), G-sets, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `full-handle-keeps-poolseed` killed by
  `full_handle_has_no_spend_branch`; `incoming-handle-keeps-fvkseed` killed by
  `incoming_handle_has_no_full_branch`; `pool-handle-ignores-lock` killed by
  `locked_wallet_revokes_pool_handles`.
- [ ] **Step 6: Commit** `pqz-pool L3 T2: pool key tiers in the key worker (PQP-0126)`.

Closes: PQP-0126's tier table (the handle side); PQP-0090's branch and `msig` rule.

### Task 3: View keys: export, import, the carried dedications (PQP-0126)

**Files:** Create `F/viewkey.rs`, `T/pqz_pool_viewkey.rs`, `CK/test/pqz-pool-forms.test.js`; Modify
`CK/scripts/pqz-pool-vectors.mjs` (stage `forms`); Create (generated) `V/viewkeys.json`.

**Interfaces:**
- Consumes: Tasks 1, 2 and 4 (the family-2 KEM key an import rebuilds; P-17); the registry's `paymentKemAt` /
  `paymentKemVersions` records as raw words handed by the
  caller, with the caller's statement that its reads agreed (ARCH-POS-0015's decryption-read rule is L4's to
  meet; `ua-rs` refuses when the statement is absent).
- Produces: `poolViewKeyExport` and `poolViewKeyImport` with PQP-0126's wire form (the fixed length by `scope` and
  the two counts, checked before any parse; `knownVersions` and the `check` domain `-V2`, restated below). Properties: no handle exports a tier or scope above its own; the export
  answers only when the shown terms the caller confirmed (tier, UA, scope and version, the dedication entries)
  equal what it would export; an import runs PQP-0126's checks in its order, each a refusal (`Argument`) with nothing kept (P-2): the length, before any parse; then the wire form's `check` recomputed over the bytes before it and compared with the carried one; then the bytes' `ua` against the UA the caller names (round-3 reread P3-2); then every key word `< q` of its set; then the carried
  KEM key rebuilt against the registered `kemPkHash` (a per-version key: its version; a shared or full key: at least one
  listed version, the others reported as outside the key; a full key of a UA whose seed made no family-2 version imports on no chain, the limit the export's row shows); at most 1,024 entries, at most one version per pool and, over every chain together, one pool per version (version `v` is one key on every chain; P-2), a scope-1 entry naming another version refused; entries carried byte for
  byte. Rows: the three exportable forms with entries (one with more than 255 entries and a version above 255, so the `u16be` and `u64be` widths are read whole; P-23), and each malformed form with `error: "Argument"` and its
  accept twin (an import naming another UA than the bytes' among them; the four stale-`check` forms below).

**Restated from the spec (round 2):** PQP-0126 (verdict P-1): `poolViewKeyImport` returns the `check` it recomputed beside the handle; the export returns and shows its bytes' `check` (all 32 bytes, 64 hex digits; PQP-0114's row); a handle's own export (a full handle's incoming key, a shared handle's per-version one) does the same. The confirmation and its refusal `ViewKeyCheckUnconfirmed` are the SDK's (PQP-0116, PQP-0117; L4 Task 16), not this layer's. Test: an export with `o` replaced by another canonical word, the KEM material genuine and `check` recomputed over the changed bytes, imports, and the returned `check` differs from the one the export's row showed, the genuine bytes returning the shown value as control.

**Restated from the spec (owner 2026-12-14, C-1):** PQP-0126's Change of 2026-12-14: a per-version view handle issues
only for a pool a carried entry dedicates to its version. The refusal (`KemVersionDedicated`) is the SDK's (L4 Task 13);
this layer adds no check and no byte. Required of this task, already among its properties: the import returns the
handle's scope and version and the carried entries byte for byte, so the SDK can decide; the PQP-0114 export row of a
per-version key says that the importing device issues only for the pools the bytes dedicate to it (the export's
shown terms, this task's). Test: `per_version_import_returns_scope_version_and_entries` (an export with T → 2 and one with no entry).

**Restated from the spec (owner 2026-12-14; controller call 297; fix re-read 3, P-7):** PQP-0126's second Change of
2026-12-14. Required properties: a scope-0 export (shared and full) carries `knownVersions` after `dedications`, the
versions the caller hands it, and a scope-1 export carries none; the list holds at most 2,048 versions, strictly
ascending, and one over the cap, out of order or with a duplicate is `Argument` at export and at import, before
anything else is read from it, nothing kept; the import returns the list beside the entries, byte for byte; `check`
is taken under `"SCAAS-PQZ-POOL-VIEWKEY-V2"` over every byte before it, the list included. This layer decides the
count and the form only: the refusal (`KemDedicationsUnconfirmed`) is the SDK's (L4 Tasks 13, 16). Rows of
`V/viewkeys.json`: the shared and the full form each with `knownVersions` = {1} and no entry (the default wallet), and
with more than 255 versions, one above 2^32, beside entries; the malformed rows (out of order, a duplicate, 2,049
versions, a scope-1 form with the field, a `check` taken under `-V1`, one version of the list changed, still ascending, under the original `check`), each `error: "Argument"` beside its accept twin (2,048 ascending among them). Tests: `known_versions_rows`, `known_versions_refusals`,
`import_returns_the_known_versions`, `scope_1_export_carries_no_known_versions`; mutants
`known-versions-order-unchecked`, `known-versions-outside-check` (the list left out of `check`'s input), each killed by its row: the second by the genuine rows of `known_versions_rows`, which must import and whose export must equal the row's bytes; the changed-version row is a refusal test and does not kill it (fix re-read 5, P-17).

**One export in every pool build (Codex re-read 4, F-4):** an export's bytes do not depend on the set a build is
compiled for. Required property: for identical inputs (seed, UA, tier, scope and version, dedication entries and, for a scope-0 form, `knownVersions`; fix re-read 4, P-12) every pool build exports the same bytes, with every instance PQP-0126 lists in the order PQP-0126 states (never
the build's own set first) and the same `check`. The expected value is one shared row per exportable form in
`V/viewkeys.json`, generated once and read as the same file bytes by every pool build, never a row per set or
a value the build under test computed. Test `export_same_bytes_in_every_pool_build`: each pool build exports from
the row's inputs and compares the complete `-V2` bytes, `knownVersions` and `check` included, with the shared row: every instance PQP-0126
lists, in its order, none skipped and none taken from the build's own set alone. It runs at the default cell with
the task and at the other pool sets at G1's end, where it is a named line of the group's record. Its negative,
in one build: the same export with two instances exchanged (both canonical, each still the genuine key of its
own instance) and `check` recomputed over the exchanged bytes fails the comparison, on the bytes and on `check`;
the unexchanged export passing in that build is the control.

- [ ] **Step 1: Write the failing tests:** `viewkey_rows` and `viewkey_refusals` (RFP-0004's three assertions);
  `view_key_fields_by_tier` (each form's exact fields against values computed from `seeds.json`, none a value of
  a higher tier, scope or the spend branch; the spend handle as issuer); `export_refused_unconfirmed` and
  `export_refused_on_changed_term` (one term changed per case); `no_export_above_own_tier` (full → full refused
  from an incoming handle; incoming from a full handle accepted); `import_length_before_parse` (one byte short and
  long, the parser's entry counter at 0); `import_word_at_q_refused`; `per_version_import_off_record_refused`;
  `shared_import_no_listed_version_refused`; `two_seed_msig_shared_key` (A's versions covered, B's reported
  outside); `dedications_1024_accepted_1025_refused` at export and at import; `dedication_list_form` (two versions
  for one pool; one version for two tokens of one chain; one version for a pool on each of two chains: each
  refused, at export and at import, P-2); `dedications_byte_for_byte`; `import_stale_check_refused` (P-2; four
  cases, each with the genuine KEM material and the old `check`: one word of `o` changed to another canonical
  word, the `seed` changed, the tier byte changed, a dedication entry changed: `Argument`, nothing kept; the
  unaltered bytes imported as the control); `full_export_of_ua_without_family2_version` (the limit in the
  export's row, the import refused; after one publication, imported); `export_same_bytes_in_every_pool_build`
  and its exchanged-instances negative (F-4, above).
- [ ] **Steps 2–4:** red; implement; stage `forms`, G-ck, G-ua, G-sets, G-nopool. At G1's end:
  `export_same_bytes_in_every_pool_build` green in every pool build against the one shared row (F-4).
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `import-skips-check` killed by the `o` case of `import_stale_check_refused`;
  `dedication-one-pool-per-version-per-chain` killed by the two-chain case of `dedication_list_form` (P-2);
  `export-skips-confirmation` killed by `export_refused_unconfirmed`;
  `export-tier-unchecked` killed by `no_export_above_own_tier`; `import-parses-before-length` killed by
  `import_length_before_parse`; `import-skips-kem-rebuild` killed by `per_version_import_off_record_refused`;
  `dedication-count-1025` killed by `dedications_1024_accepted_1025_refused`; `per-version-export-carries-root`
  killed by `view_key_fields_by_tier`.
- [ ] **Step 6: Commit** `pqz-pool L3 T3: view key export and import, stage forms (PQP-0126)`.

Closes: PQP-0126's calls, wire form, custody and restore; the dedication refusals stay L4's.

### Task 4: The family-2 payment KEM key and the entry at registration (PQP-0080, PQP-0112, PQP-0115)

**Files:** Modify `F/keys.rs`, `clients/ua-rs/src/ua_portable.rs` (`registration_args`), `src/json.rs`; Create
`T/pqz_pool_payment_kem.rs`.

**Interfaces:**
- Consumes: `payment_kem_record_message`, `check_payment_kem_record`, `KemKeyPair`, `registration_args`, the rows
  of `ua/payment_request.json` and `ua/portable.json` (Part S); `seeds.json`'s root and per-version seed.
- Produces: the family-2 payment KEM key of a version from ZAP-0054's path (a root per UA beside `poolSeed`, a seed
  per version), its decapsulation inside the key worker; the signature of `UAPaymentKemRecord` under
  `PURPOSE_PAYMENT_KEM`; `registration_args` taking the families on (both by default; controller call 9) and building
  `attrs.paymentKems`, each entry version 1 with its own signature, and the split's `setPaymentKemKey` arguments
  from the same entry; none by default for an `msig` and the group-key kinds (`0x0110` … `0x0113`, `0x0121`). The
  registration rows are Part S's; the one row this task may add is controller call 9's (family 1's root and
  version-1 seed in `ua/payment_request.json`'s generator, only when the Zether signer layer has not written it).

**Added (owner 2026-12-13; round-5 rereads P5-1, Z5-1):** `registration_build` and `registration_sign` (PQP-0115's registration paragraph; built once, by whichever L3 round comes first): the first returns the registration's fields with no signature made, the PQZ key's hedged proof made here and each payment KEM record unsigned; the second takes the list of records still to sign (a record held signed is not passed and is placed by its caller unchanged; round-13 reread Z13-2) and signs exactly those fields after checking the key, the PQZ key and each record are this handle's (input checks, not a binding to one build: that binding is the SDK's opaque value, ZAP-0077, and no build token bound to the handle is built; round-6 rereads Z6-2, P6-1), changes none and makes no proof; `registration_args` stays as the two in one call; a caller with no registration to sign signs a built record alone by the record's own signature, with no PoP (round-7 reread P7-3). Round 3's `payment_kem_hash` is not built: the unsigned record carries the hash. Tests: a built record signed alone, one signature byte-equal to `registration_sign`'s for it under the test's fixed signing randomness (a production signature is hedged) and the PoP count unchanged; the signature count unchanged by the build (the sign after it as the control); two builds give two proofs and the signed fields are the first build's, byte-equal; two records built and one passed: one signature for it and the PoP, counted apart, the PoP byte-equal to the one with both passed under the test's fixed signing randomness (the shorter list refused, or a second record signature: the red case; both passed, two: the control); family 2's record signed byte-equal to the built one; a field altered between the calls (another key, another `kemPkHash`, another family or version) `Argument`, the count unchanged. Mutants: `registration-build-signs` (a signature made in the build), killed by the count; `registration-sign-reproves` (the proof made again at signing), killed by the byte-equal case; `registration-sign-unchecked` (a foreign record signed), killed by the altered-field cases.

- [ ] **Step 1: Write the failing tests:** `payment_kem_key_from_rows` (the key of versions 1 and 7 equals
  `seeds.json`'s); `registration_digest_equal_with_and_without_entries`; `entry_signature_verifies` with
  `entry_for_other_family_or_version_refused` (`UAUnauthorized`, the existing vector's code);
  `split_arguments_byte_equal_entry`; `default_registration_carries_both_families` (family 1's entry from the
  pinned root and version-1 seed, controller call 9); `frost_registration_default_carries_no_entry` (and one case
  per group kind and for an `msig`); `family_switched_off_builds_no_entry`; `kem_secret_never_in_answer`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-facade, `--test ua_portable --test json`.
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `entry-signed-inside-pop` killed by
  `registration_digest_equal_with_and_without_entries`; `group-kind-builds-entry` killed by
  `frost_registration_default_carries_no_entry`; `split-resigns` (the split signs a second time) killed by
  `split_arguments_byte_equal_entry`; `kem-version-ignored` killed by `payment_kem_key_from_rows`.
- [ ] **Step 6: Commit** `pqz-pool L3 T4: family-2 payment KEM key, entries at registration (PQP-0115)`.

Closes: PQP-0112's two payment KEM rows; PQP-0115's registration paragraph. The auto-split's decision and the
first-receive fallback are L4's.

### Task 5: The wire forms: payment request, bundle, resend (PQP-0115)

**Files:** Create `F/wire.rs`, `T/pqz_pool_wire.rs`; Modify the stage `forms`; Create (generated) `V/requests.json`.

**Interfaces:**
- Produces: each form read from named fields of the stated fixed lengths (a request: `recipient`, `family`,
  `kemVersion`, `kemPkHash`, `chainUid`, `token`, `k`, `a_k`, `kemPk`, and `bundle` only on a request offering a
  hidden PQZ-account payout; a resend: `chainUid`, `token`, `depositNo`, `leafIndex`, `kemVersion`, `kemCt`,
  `sealedNote`), refused by length before any parse. The bundle's own fields and lengths are PQP-0115's (`scope` 1 to
  3, `version`, `pqzKey` of the set's key length, `pqzKeyHash`, and on the two `offchain` scopes `openKem`, 1,601 B and
  only on an opening scope, with `openKemHash`, zero without an opening key; a `registry` bundle has neither opening
  field). `k = 0` is refused before any derivation (0 is the unversioned self address, never a request's) and
  `k = 2^32 − 1` is taken (P-10). Rows: each form, and per field one byte short and one byte
  long, a `bundle` on a note-only request, `family ≠ 2`, an `a_k` word equal to `q`, `k = 0`, an opening field on a
  `registry` bundle; each refusal `error: "Argument"` beside its accept twin; and, as accepted rows the readers
  replay (fix round 2, R2-14), a request, a published record and a resend's delivery with `k = 2^32 − 1`, each
  beside its `k = 0` refusal: a value above the gap limit does not show that boundary.

- [ ] **Step 1: Write the failing tests:** `request_rows`, `resend_rows`, `wire_refusals` (every row, the count,
  the code, nothing returned); `length_checked_before_parse` (the field parser's counter at 0 on every length
  refusal); `ak_word_at_q_refused_below_q_accepted`; `sentinels_accepted` (`depositNo = 2^64 − 1`, `leafIndex =
  2^32 − 1`); `k_zero_refused_max_taken` (the derivation counter at 0 on the refusal; P-10).
- [ ] **Steps 2–4:** red; implement; G-ck, G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `wire-kempk-length-any`, `wire-sealednote-length-any` and
  `wire-bundle-on-note-only` each killed by `wire_refusals` on the named row; `wire-ak-allows-q` killed by
  `ak_word_at_q_refused_below_q_accepted`; `wire-k-zero-allowed` killed by `k_zero_refused_max_taken`.
- [ ] **Step 6: Commit** `pqz-pool L3 T5: payment request and resend wire forms (PQP-0115)`.

### Task 6: The issuance check and the payer's checks (PQP-0090, PQP-0092's part in `ua-rs`)

**Files:** Create `F/request.rs`, `T/pqz_pool_request.rs`.

**Interfaces:**
- Consumes: Tasks 2, 4, 5; the registered `kemPkHash` of `(ua, 2, version)` and, for a bundle, the issuer's own
  canonical record at the token's scope, as raw words with the caller's agreement statement; the existing
  registry vectors (`ua/kinds.json`'s `pqzKeyHash`, `ua/pqz3k_kat.json`'s `handles[0]` and
  `scopedKeyRecords[2]`).
- Produces: a request is issued, and a `UAPaymentRequestRecord` signed, only when `a_k` and the family-2 KEM key
  come from one seed and the rebuilt key's hash equals the registered one; a bundle only when it equals the
  record (the current version, `pqzKeyHash`, on an opening scope `openKemHash`), read under agreement; nothing
  issued otherwise. The payer's side: `a_k` words `< q`, `kemPk` against `kemPkHash` (`KemHashMismatch`), the chain word and the
  token; a note-only request refused for a hidden PQZ-account payout before any proving call.
- Produces, the bundle's checks on the payer's side (P-10; PQP-0092, PQP-0115): its chain word, token and `scope`
  against the token paid; `pqzKey`'s length against the set; `pqzKeyHash` recomputed from the bytes as the registry
  does (`keyHashOf(0x0142, pqzKey)`, never the raw `keccak256`) and `openKemHash` from the canonical key (zero without
  one, never the hash of empty bytes); and, where the caller hands the key it already holds from the pages for that
  `(ua, version)`, equality with it. Each is a refusal before any proving call.
- Produces, the hash instance (P-10; PQP-0092, Codex ALL-1): `a_k` is derived, and checked by the payer, for the
  instance the token's `poolPsid` word names, handed as a raw word; a set and `hashMatrix` the caller names that are
  not that instance's are `PqzSetMismatch` before any derivation. The two matrices give one key set two canonical
  addresses, and a note paid under the other is lost.
- Produces, the published request's `seq` (P-10; PQP-0090): the token's current `paymentRequestCount`, handed as a raw
  word under the agreement statement; a record with another `seq` is not signed.

**Restated from the spec (round 2):** The published request's `kemPkHash` (ZAP-0054, owner 2026-12-13; PQP-0090): by default the hash of the rebuilt key; the issuing handle signs a zero one only when the caller asks for it and no other value; an `msig` cosigner accepts zero or the hash of the version's registered record and refuses any other (round-2 reread Q2-4).

**Waits for:** L2 Task 25d, merged (Task 0; P-1). Required: the record's digest is built with the word, zero included,
and equals `ua/payment_request.json`'s rows for a zero and for a non-zero word; the issuing handle signs the rebuilt
key's hash by default, zero only on the caller's explicit named choice, and no other value; the cosigner's check takes
the record the issuing member built and the version's registered `kemPkHash` as raw words.

- [ ] **Step 1: Write the failing tests:** `issue_own_request` (the control);
  `issue_refused_kempkhash_of_other_seed`; `issue_refused_bundle_off_record` (version, `pqzKeyHash`,
  `openKemHash`, one at a time); `issue_refused_nodes_disagree`; `bundle_hashes_from_registry_vectors` (the row's
  `pqzKeyHash` accepted and the raw `keccak256` of the key refused; an opening scope's `openKemHash`; an
  opening-off record's zero hash accepted and `keccak256("")` refused); `group_bundle_from_record_not_seed` (a
  group whose operator drew the PQZ key fresh); `published_request_signed_after_check` with
  `published_request_ak_of_other_seed_not_signed`; `payer_refuses_other_token`, `payer_refuses_other_chain_word`,
  `payer_refuses_kempk_off_hash`; `note_only_request_refused_for_hidden_payout` (the prover-call counter at 0);
  `secp256k1_ua_issues_note_only_request`; `two_seed_msig_request` (member B's request under A's version refused,
  A's accepted); `request_digest_rows_zero_and_nonzero_word`; `issue_signs_key_hash_by_default_zero_on_request`
  with `issue_refuses_any_other_kempkhash`; `msig_cosigner_accepts_zero_or_registered_hash_only` (P-1);
  `issue_refused_seq_not_current_count`; `payer_refuses_bundle_field` (the scope, the key length, `pqzKeyHash`,
  `openKemHash`, one at a time, beside the genuine bundle) and `payer_refuses_bundle_off_held_key`;
  `address_at_the_psid_instance` (the other matrix named: `PqzSetMismatch`, no derivation; one key set, two
  matrices, two addresses) (P-10).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=6`): `issue-skips-same-seed` killed by
  `issue_refused_kempkhash_of_other_seed`; `issue-bundle-skips-openkemhash` killed by
  `issue_refused_bundle_off_record`; `issue-ignores-agreement` killed by `issue_refused_nodes_disagree`;
  `payer-skips-token` killed by `payer_refuses_other_token`; `note-only-allows-hidden-payout` killed by
  `note_only_request_refused_for_hidden_payout`; `request-signed-before-check` killed by
  `published_request_ak_of_other_seed_not_signed`; `request-digest-omits-kempkhash` killed by
  `request_digest_rows_zero_and_nonzero_word`; `issue-signs-any-kempkhash` killed by
  `issue_refuses_any_other_kempkhash`; `issue-seq-unchecked` killed by `issue_refused_seq_not_current_count`;
  `payer-skips-openkemhash` killed by `payer_refuses_bundle_field`; `address-matrix-from-caller` killed by
  `address_at_the_psid_instance`.
- [ ] **Step 6: Commit** `pqz-pool L3 T6: payment request issuance and payer checks (PQP-0090)`.

### Task 7: The published-request check (PQP-0115; controller calls 79, 93, 94, 102, 105 of the overview)

**Files:** Modify `F/request.rs`; Create `T/pqz_pool_published.rs`.

**Interfaces:**
- Consumes: the registry's request and KEM records as storage words at Part S's pinned layout;
  `ua_portable::check_*` and `check_*_current`; `registrationOf`'s key data handed by the caller; the caller's
  agreement statement (majority, at least three nodes).
- Produces: from the words read, both digests rebuilt (`seq` the index read, `kemPkHash` the word read) and both
  stored signatures verified under key data whose hash is the payee's UA; a failure there is `AnonRequestUnverified`
  with nothing built. Then the built request form through Task 6's payer checks: `kemPk` against the key record's
  stored `kemPkHash` and, when the request record's own `kemPkHash` word is non-zero, against that word too; a
  mismatch is `KemHashMismatch`, nothing built (P-1; ZAP-0054, owner 2026-12-13: two genuine records of one
  version on a group UA each pass their own signature check). A zero word adds no check (the stated limit, shown
  by Task 20's row). The record's `k` is refused at 0 and taken at `2^32 − 1` (P-10). The key data handed for the
  id check is bounded before it is read: its length, and for `bls12381-multi` the pointer's limb count, against
  the kind's form before any piece is hashed (P-19). **The payment KEM record's pieces are counted first** (fix
  round 2, R2-5; ZAP-0054 "The record's read"): the record's pointer list has its own length word, read from the
  nodes before any signature is checked, so it is bounded before any piece is taken: at most the pieces the key
  and the payee kind's largest stored signature need (one for every single-key kind; for an `msig` what its
  structure's limits allow, 256 members on two levels), a constant of `ua-rs` written once for both families and
  handed on to L4; a larger count is `AnonRequestUnverified` with no piece parsed or hashed. Refused in every case: a quorum needing an ERC-1271
  member; an `msig` payee, or a quorum using an `msig` member, without agreement; a stored key alone where the
  kind's id hashes the whole key data.

**Waits for:** L2 Task 25d, merged (Task 0; P-1).

- [ ] **Step 1: Write the failing tests:** `published_request_verified` (the control, one per single-signature
  kind class); `kem_record_piece_count_at_its_bound_read_one_over_refused` (a single-key kind at one piece and
  the two-level `msig` maximum, each read; one piece more: `AnonRequestUnverified`, the piece parser's counter at
  0; R2-5); `published_k_max_accepted` (the generated row of `k = 2^32 − 1`, beside the zero refusal; R2-14);
  `request_naming_key_a_read_with_record_b_refused` (a two-seed group UA with two genuine family-2
  records A and B of one version: `KemHashMismatch`, nothing built, red before the check; the same request with
  A's record built, the control; a request with a zero word built with either record); `published_k_zero_refused`;
  `key_data_over_its_bound_refused_before_hashing`; `substituted_ak_refused`; `substituted_kempk_with_matching_hash_refused`;
  `key_data_of_other_ua_refused`; `older_genuine_request_verified`; `msig_v0_record_at_current_v1_one_node_refused`;
  `msig_never_updated_refused_without_agreement_verified_with`; `msig_v0_before_update_with_agreement_verified`;
  `musig2_verified_from_key_data_refused_with_only_q`; `erc1271_member_refused`; `bls12381_multi_verified`.
- [ ] **Steps 2–4:** red; implement on `ua_portable`'s checks (no second verifier); G-ua, `--test ua_portable`.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `published-skips-request-sig` killed by `substituted_ak_refused`;
  `published-skips-kem-sig` killed by `substituted_kempk_with_matching_hash_refused`; `published-id-unchecked`
  killed by `key_data_of_other_ua_refused`; `published-msig-ignores-agreement` killed by
  `msig_never_updated_refused_without_agreement_verified_with`; `published-accepts-q-alone` killed by
  `musig2_verified_from_key_data_refused_with_only_q`; `published-skips-request-kemhash` and
  `published-kemhash-mismatch-as-unverified` (the mismatch answered `AnonRequestUnverified`) each killed by
  `request_naming_key_a_read_with_record_b_refused` (the refusal; its code); `published-piece-count-unbounded` and
  `published-piece-count-after-read` (one piece parsed before the count is checked), each killed by
  `kem_record_piece_count_at_its_bound_read_one_over_refused` (R2-5).
- [ ] **Step 6: Commit** `pqz-pool L3 T7: published payment request check (ZAP-0054's payer rule)`.

### Task 8: The delivery: seal, open, the creator memo (PQP-0081)

**Files:** Create `F/delivery.rs`, `T/pqz_pool_delivery.rs`, `CK/test/pqz-pool-delivery.test.js`; Modify the script
(stage `delivery`); Create (generated) `V/delivery.json`.

**Interfaces:**
- Consumes: Tasks 1, 4; `kem_encaps`, `KemKeyPair::decaps`, the AES-256-GCM-SIV of `wallet/aead.rs`; ZAP-0054's
  `deliveryKey` and AAD; `notes.json`'s leaves and commitments (the anchors).
- Produces: the payer's seal (`kemCt` 1,600 B, `sealedNote` 133 B over the 117-byte plaintext, `creatorMemo` 81 B
  under the creator memo key with its `id`), and the open inside the key worker, which returns no `ρ` and no
  `seedLeg`. The anchor is the deposit record's `commitment` for a record written by a deposit, else
  `leaves[leafIndex]`. Rows: fixed KEM test keys; a deposit's record, a pass, a hidden deposit on an opening token
  (`seedLeg` set); each malformed form (each length one short and one long; a flipped tag; another anchor;
  another `chainUid`, `token`; a sealed `k = 0`, P-10) with its outcome, and a sealed `k = 2^32 − 1` opened
  (the accepted twin; R2-14).

- [ ] **Step 1: Write the failing tests:** `delivery_rows` (seal under `vectors`' fixed encapsulation equals the
  row; open gives the row's public outputs); `delivery_refusals`; `anchor_binds_key` (the same plaintext under
  another anchor does not open); `aad_binds_anchor_under_a_fixed_key` (under `vectors`, the delivery key held
  fixed and the anchor changed in the associated data alone: no open; P-26); `creator_memo_id_single_use` (a rebuilt withdraw with another `a′` takes another
  key); `open_returns_no_rho_no_seedleg` (the answer's fields listed and asserted); `open_refusal_one_code` (every
  refusal `Argument`, no second code; the KEM key's use counter as RFP-0009 asks).
- [ ] **Steps 2–4:** red; implement; stage `delivery`, G-ck, G-ua, G-sets, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `delivery-aad-omits-anchor` killed by `aad_binds_anchor_under_a_fixed_key`
  (where the delivery key itself takes the anchor, `anchor_binds_key` cannot tell the two apart);
  `delivery-anchor-always-leaf` killed by `delivery_rows` on the deposit row; `creator-memo-id-omits-salt` killed
  by `creator_memo_id_single_use`; `open-returns-rho` killed by `open_returns_no_rho_no_seedleg`;
  `open-two-codes` killed by `open_refusal_one_code`.
- [ ] **Step 6: Commit** `pqz-pool L3 T8: delivery seal and open, creator memo, stage delivery (PQP-0081)`.

### Task 9: The custody attestation (PQP-0090, PQP-0112; controller calls 53, 83 of the overview)

**Files:** Create `F/custody.rs`, `T/pqz_pool_custody.rs`; Modify `F/derive.rs`, the script (stage `signed`),
`CK/test/pqz-pool-signed.test.js`, `V/typed-signer.json` (Task 11 begins the stage and its file; P-17).

**Waits for:** Tasks 4, 6 and 11, and L2 Task 25d merged (role 3 attests the request record's digest, built with
its `kemPkHash` word; P-1, P-17).

**Interfaces:**
- Consumes: Task 4 (role 2's key), Task 6 (role 3's same-seed check), Task 11 (the deposit structs' digests role 1
  attests). The deposit commitment from a record's salt (`c` of step 1, `p` of the public deposit), which role 1's
  own-seed check rebuilds, is derived here, held to `notes.json`'s commitments, and used again by Task 13.
- Produces: `PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` in the registry's
  portable domain, signed by the building member as itself (a native member the typed digest, a UA member
  `uaMessage(kind, PURPOSE_PQZ_POOL, digest)`); the cosigner's check, whose answer names the attesting member, or
  "not verified" when the cosigner hands no kept role-2 attestation for the version. Keeping the role-2
  attestation is the SDK's sealed store (PQP-0117); `ua-rs` takes it as a named input.

**Restated from the spec (round 2):** PQP-0090 and PQP-0112 (round-2 review P-15): the attesting call takes the record, never a bare digest; a record another member's seed built, handed as the record, is refused with nothing signed (role 1 another builder's commitment, role 2 another seed's `kemPkHash`, role 3 another seed's `a_k`), the own role shown and attested as the control; mutant: one that skips the seed check and attests the digest it rebuilds from the record it is handed, killed by the role-2 case.

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, C-1; controller call 298).** PQP-0112 "Role 1 binds the payee": the role-1 attesting call builds
`recordDigest` as the hash of `PqzPoolCustodyDeposit` over the deposit's signed digest and the five terms of the
request its role-1 check used (zero and empty for self); the cosigner's check takes, beside the record and the
attestation, the payee the cosigner is about to show (a request, or self) and rebuilds the record with it; the payee
returned for the display is the one the verified attestation binds. The custody rows gain the record's type string
and typehash, a payee row and a self row, and every role-1 custody row takes that hash as `recordDigest`;
`PqzPoolCustody`'s own type string and the role-2 and role-3 rows do not move. Tests, for a hidden and for a public
deposit: `role1_payee_swapped_in_the_proposal_refused` (X's deposit and attestation beside Y's request, then beside
self; X's request approved, the control); `role1_self_attestation_refused_beside_a_request`;
`role1_each_term_changed_alone_refused`. Mutant: `cus-role1-payee-unbound` (the record rebuilt from the deposit digest
alone), killed by the swap.

- [ ] **Step 1: Write the failing tests:** `custody_rows` (digest and message per role, both member forms);
  `proposal_names_c_attested_by_a_shows_a`; `attestation_naming_c_signed_by_a_refused`;
  `attestation_for_other_record_digest_refused` (roles 1, 2, 3); `role3_under_other_members_version_refused`;
  `role3_with_handed_role2_refused_against_kept`; `no_kept_role2_is_not_verified`;
  `attest_record_of_another_seed_refused` (roles 1, 2 and 3, nothing signed; the own record of each role attested
  as the control); `role3_digest_with_zero_and_nonzero_kempkhash` (P-1);
  `custody_in_the_membership_form_refused` (a derived member's attestation offered as `sign_member`'s
  `uaMessage(kind, member, memberDigest(msig, ·))`: the cosigner's check refuses it; the member's own
  `uaMessage(kind, PURPOSE_PQZ_POOL, digest)` as the control; P-9).
- [ ] **Steps 2–4:** red; implement on `wallet/eip712.rs`; the attestation is signed by this task's checked call
  alone, by the member as itself, never through `sign_member` or a purpose-and-digest route (controller call 12);
  stage `signed`, G-ck, G-ua.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `custody-digest-omits-role` killed by `custody_rows`;
  `custody-member-unchecked` killed by `attestation_naming_c_signed_by_a_refused`; `custody-record-unbound` killed
  by `attestation_for_other_record_digest_refused`; `custody-role3-trusts-handed-role2` killed by
  `role3_with_handed_role2_refused_against_kept`; `custody-attests-handed-record` (the seed check skipped) killed
  by the role-2 case of `attest_record_of_another_seed_refused`; `custody-accepts-membership-form` killed by
  `custody_in_the_membership_form_refused`.
- [ ] **Step 6: Commit** `pqz-pool L3 T9: custody attestation, stage signed (PQP-0112)`.

### Task 10: The public tree calls (PQP-0115; controller call 68 of the overview)

**Files:** Create `F/tree.rs`, `T/pqz_pool_tree.rs`.

**Interfaces:**
- Produces, per set and `hashMatrix`, from public inputs only: the leaf tree's root from an ordered run of leaf
  pages; the association root from the `poolDeposits` pages and the completion log; an ASP list's root; a label's
  membership path; the exclusion's path. No secret, no handle.
- Required (P-15; L2 Tasks 5, 7, 18; PQP-0007, PQP-0037): the roots are those of L2's tree, whose inserts are op 13's:
  every `APPEND` and `PATH` row and every scenario of `merkle-op.json`, per matrix. The association root follows the
  token's `poolAssocStep()` word: where 1, the insert at step 1 and at the public deposit, in `depositNo` order; where
  2, the leaf written at `depositNo` when step 2 or the public deposit lands, an excluded record writing nothing. The
  exclusion's path has the form of that step: 32 siblings where 1, empty where 2; the other form is refused.
- Required (P-19): each call is incremental. It takes a bounded run and the public carry of the run before it (the
  frontier and the count, or the stored nodes a path needs), and answers the next carry; two runs equal one whole run;
  a changed carry gives another root, which the caller's comparison with the token's root shows (public data: nothing
  is trusted).

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, C-5).** PQP-0115: the ASP list's root and path calls are sparse: computed from the listed leaves and
the empty-subtree hashes for every absent node, in work and memory bounded by the record count times the depth,
never by the highest position. Row: a one-record list at position `2^32 − 1`. Test: `asp_root_at_the_last_position`
(the root equal to the row, a wrong root refused, under a fixed memory bound). Mutant: `tree-asp-dense`, killed by
the bound. The path call the same (fix re-read P-R11): `asp_path_at_the_last_position` (the membership path of that
record asked and verified against the row's root under the same bound); mutant `tree-asp-path-dense` (the root
sparse, the path builder dense), killed by it.

- [ ] **Step 1: Write the failing tests:** `roots_after_0_to_5_inserts` and `empty_root` (the hash rows);
  `index_bounds` (the last valid and the first invalid index); `membership_path_verifies_against_root`;
  `association_root_after_out_of_order_completions`; `exclusion_path_then_inserts_equals_full_recompute`;
  `asp_list_duplicate_position_refused`; `asp_list_not_rebuilding_root_refused`;
  `merkle_op_rows_and_scenarios` (the counts asserted); `association_root_per_assoc_step` (1 and 2; an excluded
  record under 2); `exclusion_path_form_per_step` (the other form refused, beside the accepted one);
  `run_split_in_two_equals_whole`; `run_over_its_bound_refused` (the bound accepted).
- [ ] **Steps 2–4:** red; implement over the pool hash of `pqz-ffi`; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `tree-sibling-side-swapped` killed by
  `membership_path_verifies_against_root`; `tree-accepts-first-invalid-index` killed by `index_bounds`;
  `assoc-ignores-completion-order` killed by `association_root_after_out_of_order_completions`;
  `asp-allows-duplicate` killed by `asp_list_duplicate_position_refused`; `assoc-step-ignored` killed by
  `association_root_per_assoc_step`; `exclusion-path-form-any` killed by `exclusion_path_form_per_step`;
  `tree-carry-ignored` killed by `run_split_in_two_equals_whole`.
- [ ] **Step 6: Commit** `pqz-pool L3 T10: public tree calls (PQP-0115)`.

### Task 11: The typed builders, digests and the terms checked before a signature (PQP-0109, PQP-0112, PQP-0114)

**Files:** Modify `clients/ua-rs/src/wallet/eip712.rs`, `wallet/policy.rs`, the script (the stage `signed`, begun
here; P-17); Create `T/pqz_pool_typed.rs`, `CK/test/pqz-pool-signed.test.js`, (generated) `V/typed-signer.json` (its
first rows).

**Interfaces:**
- Consumes: `typed.json` (the type strings and typehashes; never a string of its own); `auth.json` (the
  proof-bound ragequit digest: read, not regenerated; P-21); Task 0's inventory.
- Produces, the signing routes (controller call 12; P-9): the inventory, taken from the tree, of every route of
  `ua-rs` and of each wrapper that returns a signature, each with its class, kept in the task's record for Task 22's
  table; `PURPOSE_PQZ_POOL` and `PURPOSE_PQZ_VERIFY_REQUEST` refused on every class (b) route, the chain-bound app
  route among them, which takes an explicit purpose with its typed record and so is no class (b′) route (fix
  round 5, X5-4); each class (b′) route shown to sign under its own purpose, by the input it really takes; each
  route handed a `UAPaymentKemRecord` or a published request, under `PURPOSE_PAYMENT_KEM` or under any other
  purpose, checking the record's PQP-0114 row and the custody terms or refusing it, by the record's type and
  not by the purpose it is handed with (fix round 5, X5-5); each class
  (c) and (d) route unchanged and named in the record with the limit of controller call 12: for class (d), which
  key kinds reach it and what a caller can have signed through it (fix round 2, R2-7).
- Produces: one builder pair per struct of PQP-0109 (CLI-SGN-0042); the signatures of `PqzPoolPublicDeposit`,
  `PqzPoolRagequitAuth` and `PqzPoolAspRoot` under `PURPOSE_PQZ_POOL` through the UA's own path, by a
  CTR-PQZ-0012 holder only; one `Expect` variant per signed struct carrying PQP-0114's shown terms, so a
  signature is made only when the terms the caller confirmed rebuild the struct's digest. `PqzPoolRagequitAuth`'s
  call takes the operation and the proof and computes `proofHash` itself. Rows added by `signed`: only the
  digests Task 0 found missing.

- [ ] **Step 1: Write the failing tests:** `typehash_rows` (eleven, from `typed.json`); `ctx_rows` (every `ctx`,
  with its non-zero relayer, fee recipient, recipient and salt); `signed_digest_rows`; per signed struct
  `sign_<struct>_as_confirmed` (the control) and `sign_<struct>_refused_on_changed_term` (each shown term of
  PQP-0114's row changed once: `PolicyRefused`, nothing signed); `ragequit_auth_needs_the_proof` (no proof, no
  signature; a proof with one byte changed gives another `proofHash`); `non_holder_kind_refused` (a `secp256k1`
  UA; an `msig` whose non-PQ weight reaches its threshold); `purpose_is_pqz_pool`; `ragequit_auth_row` (`auth.json`'s
  digest from its stored proof); `pool_purposes_refused_on_digest_routes` (per class (b) route of the inventory,
  the native `UAAuth` route among them, each of the two tags: the route's refusal, nothing signed; the checked pool
  call as the control; P-9); `record_routes_refuse_an_unchecked_payment_kem_record` (R2-7: each `msig` route of
  the inventory that takes a record, for one slot and for a quorum, handed a genuine family-2
  `UAPaymentKemRecord` and a genuine published request under `PURPOSE_PAYMENT_KEM` with no shown terms, on a
  structure with a native `evm-eoa` member and on one with derived members only: refused, the handle's signature
  count unchanged, red on `dev`; beside the same route signing a record of another portable record purpose, the
  control; each of the two records handed to the same routes under that other portable record purpose (X5-5):
  refused the same way, beside that purpose's genuine record signed, red while the check is made under
  `PURPOSE_PAYMENT_KEM` only; the positive rows that need a checked call, its signature over the same record
  with its terms, are Task 20's, where those calls and their terms exist (X5-6: Task 11 waits for Task 2 alone,
  the `UAPaymentKemRecord`'s call is Task 4's, the published request's Task 6's, which waits for L2 Task 25d,
  and their shown terms Task 20's));
  `fixed_purpose_routes_sign_their_own_purpose` (each class (b′) route by its own input: a proof-of-possession
  command over its own transcript, verified as that proof and as no signature under a pool tag; a portable app
  route under its app id's purpose, which is no pool tag); `chain_bound_app_route_refuses_the_pool_purposes`
  (X5-4: the route handed each pool tag as its explicit purpose with a typed record: refused, nothing signed,
  red on `dev`; an app's own purpose signed, the control; Codex re-read 2, R3-8: the route is compiled only
  under `app-core`, which neither the default nor the `vectors` cell enables, so this test and its mutant run
  with `app-core` enabled, here and at G1's end, and the task adds the test's target to CI's `app-core` cell
  in the same commit);
  `record_routes_refuse_an_unchecked_custody_record` (Codex re-read 2, R3-5: a native member signs
  `PqzPoolCustody` as a portable-domain typed digest, so the record routes reach it; each `msig` route of the
  inventory that takes a record, for one slot and for a quorum, handed a genuine `PqzPoolCustody` record under
  a portable record purpose the route accepts, with no attested role's check: refused, the handle's signature
  count unchanged; that purpose's genuine record signed by the same route, the control; the checked
  attestation over the same record is Task 20's row, Task 9's call not existing yet).
- [ ] **Steps 2–4:** red; implement in the existing tables; G-ua, G-facade, G-ck.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `expect-skips-denomination` (the public deposit) and
  `expect-skips-payout` (the ragequit) each killed by its `…_refused_on_changed_term`;
  `ragequit-auth-takes-caller-hash` killed by `ragequit_auth_needs_the_proof`; `pool-sign-any-kind` killed by
  `non_holder_kind_refused`; `pool-sign-purpose-metatx` killed by `purpose_is_pqz_pool`; `pool-purpose-in-generic-list`
  (a pool tag accepted by the generic purpose check) killed by `pool_purposes_refused_on_digest_routes`; one
  `record-route-signs-payment-kem-<route>` per `msig` route that takes a record (its check removed), the
  single-slot and the quorum route each, killed by `record_routes_refuse_an_unchecked_payment_kem_record`;
  one `record-route-checks-by-purpose-<route>` per such route (the check made only under `PURPOSE_PAYMENT_KEM`)
  killed by that route's other-purpose row (X5-5); the chain-bound app route, a class (b) route with no fixed
  tag, has `app-route-accepts-pool-purpose`, killed by `chain_bound_app_route_refuses_the_pool_purposes` in the
  `app-core` cell (R2-7, X5-4, R3-8); one `record-route-signs-custody-<route>` per record route (the check kept
  for the two payment records only), killed by `record_routes_refuse_an_unchecked_custody_record` (R3-5).
- [ ] **Step 6: Commit** `pqz-pool L3 T11: pool typed builders, signatures and their checked terms (PQP-0112)`.
- [ ] **Closing step, after L2 Task 8:** `typehash_rows` also asserts each typehash against the token's pinned
  constant as `entries-fixture.json` carries the domain; no code change is expected, a difference is a finding.

Closes: PQP-0112's rows for the public deposit, the ragequit and the ASP root; PQP-0114's rows for them.

## Part C — proving

Every task of this part: the caller names the op, the token, the note or deposit by its public position and the
payout; the facade derives the witness on the spend handle, calls `pqz-ffi`'s `prove` and answers the proof, the
statement and the public outputs. Each task has two test steps: against L0's rows (the statement byte-equal to
`stmts.json`'s for the vector seed; the proof verified by `pqz-ffi`), and, once L2 Task 9's rows exist, against
`entries.json` (the statement byte-equal to the one the token built). Common tests, one instance per command:
`<cmd>_answer_holds_no_secret` (the answer's fields listed), `<cmd>_refused_on_view_handle`,
`<cmd>_other_set_psid` (`PqzSetMismatch`), `<cmd>_refusal_before_key` (`Argument`, the key-use and prover-call
counters at 0).

**The ciphertext's two forms** (P-14; PQP-0112, PQP-0027). A command that makes an output or a link ciphertext (ops 10
and 11, the hidden ragequit, op 14) answers it twice: as the named packed fields the entry takes (each component its
own stored-form `bytes` field of exactly its length, every coefficient `< q`), and inside the statement, expanded.
`openingsHash` binds the openings, so the packing moves no statement of ops 10 to 12; the link's `linkHash` is over
the packed tuple, so op 14's `ctx` is built from the packed fields. Tests, per such command, at the three pool sets:
the packed fields equal the `entries.json` row's; the statement rebuilt from them by the expansion equals the answered
one; op 14's `ctx` equals the row's. Mutants: `packed-field-holds-expanded-form` and `linkhash-over-expanded-form`,
each killed by its command's row test.

**Two witness sources** (P-26). L0's rows were proved from fixed synthetic witness words, which no mnemonic derives.
The row tests against `stmts.json` and `proofs/` inject those words under `vectors` (the statement byte-equal, the
proof verified). The seed-derived path is tested end to end from the test mnemonic (derive, prove, verify, read back
with Part D's calls once they exist), with no L0 row as its expected value.

**The token's form** (P-15, P-27). A withdraw command takes the token's `poolWithdrawForm()` word (L2 Task 7) and
builds only what that token takes. Where L2's script row for an op is the named refusal (no statement and no proof: an
op the fixture token's form refuses), the entry-bound step asserts that this layer refuses to build it for that token.

**wasm32** (controller call 13): every proving command compiles for wasm32 and takes its randomness there through L0's
host-randomness entry; `prove_refused_when_randomness_fails_or_is_zero` (run natively on the same mapping: no proof,
the facade's randomness error) is one test of Task 12, with the mutant `prove-ignores-randomness-failure`.

### Task 12: The salt and the payout's randomness (PQP-0112 "the salt", PQP-0064)

Changed by Task 2 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md), which wins where they differ.

**Files:** Create `F/prove.rs`, `T/pqz_pool_payout.rs`; Modify `F/derive.rs`.

**Interfaces:**
- Consumes: `pqz_ffi::opening::Sealer::seal_leg` and `leg_seed` as they are; Task 1.
- Produces: the salt drawn from the OS RNG for every deposit, withdraw, step A and ragequit and returned as a
  public output; taken from a record's words only for step B and the link; from the caller only under `vectors`.
  `seed_out` over the keys and versions the payout encrypts to, with the label of a withdraw or of a ragequit's
  hidden payout; the openings sealed through the guarded `seal_leg` with `seed_out` as the parent seed and the
  zero `u_f`, `v_f` as the sender's own leg.

- [ ] **Step 1: Write the failing tests:** `caller_salt_refused_outside_vectors` (run in the default cell: the
  field is off the allow-list, `Argument`); `two_builds_two_salts`; `seed_out_rows` (`seeds.json`);
  `first_build_sealed_through_seal_leg`; `identical_retry_same_openings_no_seed_reused`;
  `auditor_only_rotation_new_seed_new_randomness` (a new guard entry, another `(r, e1, e2)`);
  `withdraw_and_ragequit_labels_differ`; `no_auditor_copy_uses_empty_key_and_version_0`;
  `recovery_rebuilds_the_same_leg_seed`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `salt-from-caller-in-release` killed by
  `caller_salt_refused_outside_vectors`; `seed-out-omits-auditor-key` killed by
  `auditor_only_rotation_new_seed_new_randomness`; `payout-sealed-unguarded` (`seal` in `seal_leg`'s place) killed
  by `first_build_sealed_through_seal_leg`; `seed-out-one-label` killed by `withdraw_and_ragequit_labels_differ`.
- [ ] **Step 6: Commit** `pqz-pool L3 T12: salt rule and payout randomness (PQP-0064)`.

Closes: PQP-0064.

### Task 13: Proving the deposits: step 1, step 2, the public deposit (PQP-0020, PQP-0021, PQP-0024)

**Files:** Modify `F/prove.rs`, `clients/ua-rs/src/facade/pqz.rs` (op 1's path takes the sink as receiver and the
folded `memoHash`; no second op-1 prover); Create `T/pqz_pool_deposit.rs`.

**Interfaces:**
- Produces: step 1 as op 1 to the sink (`to = POOL_SINK`, `pk_t = pk_pool`, no `openingTo`), its header carrying
  the folded `memoHash` over the commitment and the delivery, its `PqzAuth` signed after the proof under op 1's
  purpose with PQP-0114's step-1 terms checked; step 2 (op 8), unsigned; the public deposit's precommitment and
  its signed struct. A deposit for another owner takes the payee's request (Task 6), derives `ρ` and the creator
  memo key from the depositor's own `poolSeed` and seals the delivery (Task 8). The commitment's derivation is
  Task 9's (P-17).

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0114 (A-1): the payee shown for a deposit from a request names `kemPkHash` and `k` beside the UA, the KEM version and `a_k`. Test: `step1_refused_on_changed_term` also with the request's `kemPk` and its matching `kemPkHash` alone replaced, and with `k` alone replaced: not signed.

- [ ] **Step 1: Write the failing tests:** the common four per command; `step1_statement_rows` (`step1.json`, per
  class); `step1_memohash_folds_commitment_and_delivery` (each changed: another word, the row from `typed.json`);
  `step1_carries_no_opening_to`; `step1_auth_signed_after_proof` and `step1_refused_on_changed_term` (the payee,
  the amount, a fee, the mode lines); `step2_statement_row` and `step2_proof_verifies`;
  `deposit_for_other_owner_uses_depositors_seed`; `public_deposit_precommitment_row`;
  `step1_digits_recovered_by_reencryption` (PQP-0091's rows of `seeds.json`; the decrypt counter at 0).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `fold-omits-delivery` killed by
  `step1_memohash_folds_commitment_and_delivery`; `step1-auth-before-proof` killed by
  `step1_auth_signed_after_proof`; `step1-expect-skips-payee` killed by `step1_refused_on_changed_term`;
  `other-owner-rho-from-payee-request` killed by `deposit_for_other_owner_uses_depositors_seed`.
- [ ] **Step 6: Commit** `pqz-pool L3 T13: proving the deposits`.
- [ ] **Entry-bound step, after L2 Task 9:** `deposit_statements_equal_entries_rows`.

### Task 14: Proving the withdraws: public, step A, merged hidden, step B (PQP-0026 … PQP-0028)

Starts after Task 2 of [2026-12-23-pqz-pool-key-refresh.md](2026-12-23-pqz-pool-key-refresh.md).

**Files:** Modify `F/prove.rs`; Create `T/pqz_pool_withdraw.rs`.

**Interfaces:**
- Produces: ops 9, 10 and 11 in each variant the set has (`LINEAGE` / `CREATOR`, with and without the association
  path and the link; the merged form only where the token's `poolWithdrawForm()` word allows it, P-15), with the change note (`ρ′`,
  `vMemo`), the kept or passed change and its delivery, `wMemo` and `cw` at step A, the hidden payout sealed as
  Task 12. Step B takes its salt and plaintext from the step-A record's words and re-derives `ρ_w`. None is
  signed: the authority is the proof (ruling 4).
- Required, **the confirmed pass** (P-3; PQP-0114): a command that passes the change takes the payee the user was
  shown (its request's recipient UA, KEM version, `kemPkHash`, `k` and `a_k`; Codex re-read of 2026-12-14, A-1) and the shown change value as named fields, and compares
  them with the request it is handed and with the change it builds (`v − w − fee − feeB − feeL`). A difference is
  `Argument`: no proof, the prover-call counter at 0. The proof is the spend's whole authority, so a request replaced
  after the confirmation would otherwise pay another payee.
- Required, **the note's opening** (fix round 2, R2-2; controller call 11): never a caller's input. A note at its
  line's root: from the seed and its deposit record, from its delivery record, or from its reopenable or imported
  entry; a change note: from its line's head entry, which `poolRecover` returned (Task 17) and the caller hands,
  rechecked against `leaves[leafIndex]` and the tree's leaf count (Task 16's rule; X5-3: a head at or above the
  count is unmatched, `Argument`, no proof) before it is used; with no head handed, `Argument`, no proof. On a
  token with openings a received note, from an entry or its delivery record, is used only after its line's step-1
  credit passes the payee's check again (PQP-0112's Change of 2026-12-24): without the words
  `PqzSinkCreditNeeded`, on a failed check `Argument`, no proof. A `head,
  value unknown` entry proves nothing: `Argument`, no proof (owner 2026-12-14; its test is Task 17's, where the
  heads are made).

**Restated from the spec (round 2):** PQP-0114 (round-2 review P-13): the approval of a pass, for a hidden-deposit line on an opening token, shows that the payee learns the line's deposit number and its step-1 amount through the sealed `seedLeg` (§13, PQP-0081); pinned: that line shown for such a pass, absent for a public-deposit line and for a token without openings.

- [ ] **Step 1: Write the failing tests:** the common four per command; `withdraw_statement_rows` (every variant
  of `stmts.json` at the default set, the dearest per op at the two others); `proofs_verify`;
  `change_rho_is_h8_of_rho_with_first_pass_domain`; `passed_change_delivers_and_carries_creator_memo`;
  `note_passed_twice_refused` (`Argument`, no proof); `wmemo_inverts_to_w`; `step_b_reads_salt_from_record`;
  `step_b_after_rotation_reproved_at_new_version`; `two_step_b_builds_differ_only_in_auditor_key`;
  `merged_form_refused_where_set_has_none` (by the token's form word: a token whose form refuses it at a set
  whose constant allows it among the cases); `hidden_payout_to_note_only_request_refused` (Task 6's guard reached
  from here); `pass_as_confirmed` (the control), `pass_refused_on_replaced_payee` (the UA, the KEM version, `kemPkHash` with its matching `kemPk`, `k`, `a_k`:
  one at a time, the request replaced after the confirmation) and `pass_refused_on_other_change_value` (P-3); the
  packed-form tests of this part's head for ops 10 and 11.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `change-rho-domain-fixed` killed by
  `change_rho_is_h8_of_rho_with_first_pass_domain`; `step-b-fresh-salt` killed by `step_b_reads_salt_from_record`;
  `second-pass-allowed` killed by `note_passed_twice_refused`; `merged-form-any-set` killed by
  `merged_form_refused_where_set_has_none`; `wmemo-pad-not-inverted` (the pad added twice) killed by
  `wmemo_inverts_to_w`; `pass-skips-payee-term` killed by `pass_refused_on_replaced_payee`;
  `pass-skips-change-value-term` killed by `pass_refused_on_other_change_value`.
- [ ] **Step 6: Commit** `pqz-pool L3 T14: proving the withdraws`.
- [ ] **Entry-bound step, after L2 Task 9:** `withdraw_statements_equal_entries_rows`.

### Task 15: Proving the ragequit and the link (PQP-0030, PQP-0036)

**Files:** Modify `F/prove.rs`; Create `T/pqz_pool_exit.rs`.

**Interfaces:**
- Produces: op 12 (`PUB`, `HID`; `C0`, `C1`) and its `PqzPoolRagequitAuth` by the deposit record's depositor (Task
  11); the cooperative exit's owner proof, which takes the two shown terms (the depositor as payee of the whole
  note by payout 1; the note's value) as named fields and refuses when they differ from the record's depositor
  and the value it rebuilds; op 14 with `ρ_l` and the link group's seed from the spend branch.

- [ ] **Step 1: Write the failing tests:** the common four per command; `ragequit_statement_rows`,
  `link_statement_rows`, `proofs_verify`; `cooperative_proof_refused_on_other_depositor` and
  `…_on_other_value` (`Argument`, the prover-call counter at 0); `depositor_signs_handoff_op_and_proof_only`;
  `handoff_with_other_keyversion_or_openingshash_refused`; `two_wallets_encode_equal_ragequit_and_statement` (two
  wallets that share no private state); `link_seed_binds_auditor_key`; `link_refused_on_full_handle`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=15`): `coop-skips-depositor-term` and `coop-skips-value-term` killed by the
  two refusal tests; `ragequit-sign-ignores-handoff-proof` killed by
  `handoff_with_other_keyversion_or_openingshash_refused`; `link-seed-omits-auditor-key` killed by
  `link_seed_binds_auditor_key`.
- [ ] **Step 6: Commit** `pqz-pool L3 T15: proving the ragequit and the link`.
- [ ] **Entry-bound step, after L2 Task 9:** `exit_statements_equal_entries_rows`.

Closes (Tasks 13 … 15): PQP-0112's proving paragraph; PQP-0114's cooperative-ragequit paragraph.

## Part D — reading and the L2-bound signatures

Every command here takes a named location and the raw words the caller read (CLI-UAL-0021), parses them by L2's
pinned layout, checks public data, binds the leg to the handle and only then uses a key. Its inputs in the tests
come from `entries.json`'s scripted history replayed into words by the test support (`T/support/`), never from
hand-built fields. Each page set the support replays carries the delivery pages and the delivery count of the same
read (fix round 6, X6-1): a `CREATOR` passed change has its delivery record, with the creator memo, in those
pages; the same history is given once more with the delivery pages stopping below that record, and once with a
pass that carries no delivery, withdraw records before and after its position; kept changes have no record. **Added (fix round 7, X7-1, X7-2):**
the delivery pages of a page set come with the ordinal of their first record, and a continuation run's pages name
the leaf word at the head's position and the leaf word at the change's position apart, by their indices. Two more
histories, each with a pass that carries no delivery: a pool whose delivery count is 0, and a pool whose first
withdraw delivery record lies above that pass's change position. **Added (Codex re-read 2, R3-1 … R3-4):** a page
set carries `poolDeliveryCount()` and `poolNextIndex` of its read; the histories hold public deposits with a
delivery and with the empty form (no record), a pass with no delivery under a run of hidden deposits' records
longer than three runs at the bound, a pool with no leaf-carrying record, a received pass of a hidden-deposit
line on an opening token replayed with another step-1 credit under its deposit number, a received pass of a
public-deposit line on an opening token replayed with a hidden deposit under its deposit number and the change
leaf unchanged (R4-1), and a spend record given
with a leaf count at and below its `changeIndex`. A box handed to a call is rechecked before any entry of it is used (controller call 11; Tasks 16,
18).

### Task 16: `poolScan` and the received openings (PQP-0112, PQP-0092's per-record scan)

**Files:** Create `F/read.rs`, `T/pqz_pool_scan.rs`; Modify `T/no_oracle.rs`.

**Interfaces:**
- Produces: per delivery record, the decapsulation with each own family-2 version, the open, the leaf rebuild with
  `a_k`; on a hidden deposit still in the sink the step-1 commitment check; on an opening token the payee's sink
  check with `seedLeg`. It answers per accepted note its position, `v`, `β`, `k`, the payment KEM
  version of the key that opened it (P-11), the deposit number and its
  nullifier; on an incoming handle no nullifier, in both modes. A sealed `k = 0` is dropped. A received note's `ρ`
  and `seedLeg` are never returned.
- Required, **the kept entry's key** (P-4; PQP-0112): the delivery's identity. `(pool, depositNo)` for a deposit's
  delivery (`depositNo ≠ 2^64 − 1`), pending or completed; `(pool, leafIndex)` for a withdraw's change (`depositNo =
  2^64 − 1`). `2^32 − 1` is never a key of its own (every hidden deposit still in the sink carries it, and it is the
  tree's last leaf); an entry is not re-keyed when its step 2 lands.
- Required, **the kept form** (ruling 2; PQP-0112's Change of 2026-12-09; P-5): the facade seals each kept entry on its own, returns it and takes back as named inputs the entries a
  call needs (controller call 11; PQP-0112's Change of 2026-12-14); `ua-rs` writes nothing. A sealed entry has `seal_balance_cache`'s outer form (`{iv, ct}`, AES-256-GCM, a fresh 12-byte IV from the
  OS RNG at every seal and reseal) and nothing else of it: its key is PQP-0090's box-key row (the handle's own branch,
  the `ua` in the `info`), its associated data PQP-0112's (the box's tag with `chainUid` and `token`), it is opened
  only inside the pool calls that take it, and no call returns its plaintext. One refusal (`Argument`), nothing read,
  for each of: a balance-cache box; an entry of another UA, pool or handle tier; an entry changed in one byte; an
  entry of another length than controller call 11's, or one entry more than its count, before any parse. The
  length, the count and the marks are controller call 11's; there is no capacity rule (fix round 2, R2-6). An
  entry's identity is read inside the seal, never from the name the caller hands it under.
- Required, **the recheck before use** (P-4; PQP-0092, Codex E-6): a call that takes the box takes, for each entry it
  uses, shows or counts, the canonical words of that entry's identity and rebuilds the entry against every one of
  them first (fix round 2, R2-1; PQP-0092: "the replayed canonical leaf and deposit record"): for a deposit's
  delivery, the deposit record at its `depositNo`, pending or completed (its `commitment`, its leaf index once
  step 2 landed and, on an opening token, the sink credit's words the payee's sink check reads), and
  `leaves[leafIndex]` once the leaf is in the tree; for a change, `leaves[leafIndex]`, and, for a received
  `CREATOR` pass on an opening token (PQP-0020, PQP-0092), also the deposit record at the entry's sealed
  `depositNo`, whose `source` word, as this read gives it, decides the rest, whatever the line was when the
  entry was accepted (Codex re-read 3, R4-1). A hidden deposit's record (`source = 1`): the sink credit's
  words the step-1 check of the label reads, the check run again with the entry's `seedLeg`; an entry that
  holds no `seedLeg` (it was accepted on a public-deposit line) cannot pass that check and is unmatched. A
  public deposit's record (`source = 2`): no step-1 credit exists and the leaf settles it. With the deposit
  record not given, the entry is not used and not named unmatched, as for any word not given (X5-3). Reason
  (Codex re-read 2, R3-1): the change
  leaf takes the deposit only through its label `H_6(depositNo)`, so a replacement branch can keep the change
  leaf and hold another step-1 credit, with another auditor opening, under that number, or a hidden deposit
  where the entry's branch held a public one. A leaf that still matches
  under a deposit record that does not is no match: a replacement branch can keep the leaf and change the deposit
  it belongs to. An
  entry that no longer rebuilds (a reorganisation put other words there) is not used and not counted; the answer names
  it by its identity as unmatched, and it stays in the box, apart.
- Required, **an identity past the canonical end** (fix round 5, X5-3; controller call 11): a reorganisation can
  remove a leaf or a deposit and put none in its place. The read then shows no word there, or zero words (PQP-0007
  keeps every leaf in state and a slot past the end is unwritten; PQP-0042 names `poolLeaves` and `poolDeposits`
  and states no answer for a page past the end), and a missing or zero word does not say whether the position is
  gone or its word was left out. So a call handed an entry takes, with the words, the two counts of the same read:
  the tree's leaf count (the `nextIndex` word, `poolNextIndex`) and the deposit count (`poolDepositCount()`), as
  raw words; without them it is `Argument`, nothing read. An entry whose leaf index is at or above the leaf
  count, or whose deposit number (a pass's sealed one too, R3-1) is at or above the deposit count, is unmatched exactly as one whose position
  holds other words, whatever its mark and whatever word the caller hands for that position, the entry's own
  leaf word included: the count decides, and no word past it is read. An entry below the counts whose words the
  call was not given is not used, not counted and not named unmatched: an absent word is the caller's and says
  nothing of the chain. Tasks 14, 17 and 18 take this rule as it stands.
- Required, **the versions at each scan** (P-11; PQP-0126): a shared or a full handle takes the watched UA's
  `paymentKemVersions` words at each scan, with the caller's agreement statement, and takes a new version only when
  its root rebuilds that version's `kemPkHash`, as at import.

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-11): the box carries no counter (no rollback detection, by design): an older box handed back loses the entries added since; re-opening from the delivery records restores the opened deliveries' entries (`ρ`, `seedLeg`), the rest added since is gone as after a restore from the seed; PQP-0117's issuance rule keeps an older box from issuing a paid `k` again. Tests (round-2 review P-15), in separate fixtures each reachable under PQP-0007's capacity rule: a change delivered at leaf `2^32 − 1` with no reservation outstanding kept under `(pool, leafIndex)`, and a pending deposit kept beside a change at a lower leaf.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0112 (A-2): on an opening token a `CREATOR` pass's record is scanned in two calls. The first, after the leaf rebuilds, accepts and keeps nothing and returns only the sealed deposit number, marked as needing its record; the second takes the deposit record at that number, the read's deposit count and, for a hidden deposit's record, the step-1 credit's words, then runs the sink check. No number is returned before the leaf check; a number at or above the count is a bad record. Tests: `pass_first_scan_two_calls` (a label 10,000 deposits earlier; no RPC call between the calls), `pass_second_call_without_words_accepts_nothing`, `pass_with_other_deposits_credit_dropped`, `pass_on_public_line_accepted_on_the_record_alone`, `no_number_before_the_leaf_check` (its mutant). PQP-0112 (A-4; the overview's controller call 294): the SDK's own records are sealed in a second form (the box key and outer form; associated data `"pqz-pool-record"`, a record type and a scope, one pool or the UA; the type and scope encodings are this task's, stated in its commit, with one known-answer row of the associated data per type and per scope: controller call 11 fixes none, fix re-read P-5) whose call returns the plaintext to the SDK; a kept entry and a record never cross; a record of another UA, tier, type or scope, or changed in one byte, is `Argument`. Tests: `record_round_trip_after_restart` (a role-2 attestation, the UA's scope), `record_refused_under_other_ua_type_or_scope`, `entry_refused_by_the_record_call`, `record_refused_as_an_entry`; mutant `record-ad-omits-type`.

- [ ] **Step 1: Write the failing tests:** `scan_finds_received_notes` (the history's deliveries);
  `scan_incoming_handle_returns_no_nullifier` (both modes; the spend handle as control);
  `note_for_version_v_delivered_under_w_dropped` (the same note under `v` accepted);
  `sink_check_per_auditor_mode` (`NONE`, `OPTIONAL` with the leg present and absent, `FULL`, each with its
  control); `only_o_a_changed_record_dropped`; `unreadable_auditor_opening_on_creator_pass_dropped`;
  `sealed_k_above_gap_limit_accepted` (no search, no refusal by size); `scan_answer_holds_no_rho`;
  `kept_box_round_trips` (an entry kept by the scan is used by a proving call from the returned box alone, the
  record withheld); `kept_box_holds_no_clear_entry` (no `ρ` or `seedLeg` of the fixture in the box's bytes);
  `kept_box_of_another_handle_refused` and `kept_box_one_byte_off_refused`, each beside the accepted box;
  `scan_refusal_before_key` in `no_oracle.rs` (crafted words: `Argument`, key uses 0);
  `scan_returns_the_opening_version` with `requested_and_unsolicited_delivery_at_one_k_told_apart` (one `k` under
  two versions) and `scan_takes_a_new_version_only_when_the_root_rebuilds_it` (P-11); `sealed_k_zero_dropped`;
  `two_pending_deposits_kept_apart` (one payee, each under its own deposit number, each read after its step 2 with
  no re-keying; P-4); `kept_entry_rechecked_after_replay` (the leaf at an entry's position replaced: unmatched, not
  used, still in the box; the canonical leaf as the control; P-4); the box (P-5): `balance_cache_box_refused`,
  `full_handles_box_refused_on_the_spend_handle_of_one_ua`, `box_of_another_pool_refused`,
  `open_balance_cache_refuses_a_pool_box`, `two_seals_of_one_content_two_ivs`,
  `restored_spend_handle_opens_the_first_installs_box` (the control), `entry_over_its_length_and_one_entry_over_the_count_refused` (before any parse, each beside the accepted one),
  `no_entry_displaced` (entries made one call after another, more than one command takes: no call names an
  earlier entry as removed, and each earlier one, handed back alone, is still used; R2-6),
  `entry_under_another_name_not_used_there`; `kept_entry_with_unchanged_leaf_and_changed_deposit_record_unmatched`
  (a completed deposit's entry, the leaf word as kept and the deposit record at its `depositNo` holding another
  commitment, then another leaf index, then on an opening token another sink credit: unmatched each time, not
  used, not counted; the canonical record as the control; R2-1);
  `kept_entry_past_the_canonical_end_unmatched` (X5-3; the history replayed without its last insert, then
  without its last deposit: a completed entry with the leaf count at its leaf index and then below it, handed
  no leaf word, then zero words, then the entry's own leaf word: unmatched each time, not used, not counted,
  still in the box; a pending deposit's entry with the deposit count at its number and then below it: the same;
  red while a missing word reads as a word not given; the controls: the counts above the identity with the
  canonical words, used; the counts above it with the words withheld, not used and not named unmatched; no
  count given: `Argument`);
  `kept_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched` (R3-1; a received `CREATOR` pass of a
  hidden-deposit line on an opening token, kept by the scan: the change leaf word as kept, and the step-1
  credit at its label's deposit number holding another `O_a`, then another sink leg, then the deposit count at
  that number: unmatched each time, not used, not counted, still in the box; the canonical credit as the
  control; a pass on a token without openings rechecked by the leaf alone). R4-1, a received pass of a
  public-deposit line on an opening token, kept by the scan: with the public deposit's record at its number,
  used; the leaf word unchanged and the record at that number a hidden deposit's with a step-1 credit:
  unmatched, not used, not counted, still in the box; the deposit record withheld: not used, not named
  unmatched.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `scan-skips-leaf-rebuild` killed by
  `note_for_version_v_delivered_under_w_dropped`; `scan-incoming-returns-nullifier` killed by
  `scan_incoming_handle_returns_no_nullifier`; `scan-skips-sink-check` killed by `sink_check_per_auditor_mode`;
  `scan-key-before-checks` killed by `scan_refusal_before_key`; `box-unsealed` killed by
  `kept_box_holds_no_clear_entry`; `box-key-not-of-handle` killed by `kept_box_of_another_handle_refused`;
  `box-keyed-by-leaf-index` killed by `two_pending_deposits_kept_apart`; `box-recheck-skipped` killed by
  `kept_entry_rechecked_after_replay`; `box-aad-omits-pool` killed by `box_of_another_pool_refused`;
  `box-key-one-branch-for-all-tiers` killed by `full_handles_box_refused_on_the_spend_handle_of_one_ua`;
  `box-bound-after-parse` killed by
  `entry_over_its_length_and_one_entry_over_the_count_refused`; `box-entry-identity-from-name` killed by
  `entry_under_another_name_not_used_there` (R2-6); `box-recheck-leaf-only` (the deposit record not compared once
  the leaf is in the tree) killed by `kept_entry_with_unchanged_leaf_and_changed_deposit_record_unmatched`
  (R2-1); `box-recheck-ignores-leaf-count` (a leaf index at or above the count read as a word not given) and
  `box-recheck-ignores-deposit-count` (the same for a deposit number), each killed by its row of
  `kept_entry_past_the_canonical_end_unmatched`; `box-recheck-reads-word-past-count` (the handed word compared
  although its position is past the count) killed by that test's own-leaf-word row (X5-3);
  `box-recheck-pass-leaf-only` (a kept pass rechecked without its label's step-1 credit) killed by
  `kept_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched` (R3-1);
  `box-recheck-pass-source-from-entry` (the deposit record read only for an entry that holds a `seedLeg`)
  killed by that test's public-to-hidden row (R4-1);
  `scan-omits-opening-version` killed
  by `requested_and_unsolicited_delivery_at_one_k_told_apart`.
- [ ] **Step 6: Commit** `pqz-pool L3 T16: poolScan`.

### Task 17: `poolRecover` (PQP-0112, PQP-0091)

**Files:** Modify `F/read.rs`; Create `T/pqz_pool_recover.rs`.

**Interfaces:**
- Produces: own deposits by the step-1 digit recovery (the spend handle; a full handle by `c` and the leaf,
  without the amount); each note's line with `ρ′`, the change leaf check, `wMemo`'s inverse checked against `cw`
  (on a full handle by the change leaf, or marked unverified on a line of unknown value), the creator memo's open
  checked against `leaves[changeIndex]`; outgoing deposits by their public identity. It answers positions,
  values, `β` and `passed`, `k`, deposit numbers, the nullifiers the traversal matches and a recovered `w`; never
  `ρ`, `ρ′`, `a′`, an owner `a` or a pad. It does not exist on an incoming handle (Task 2).
- Required, **how a line crosses two calls** (P-19; controller call 11; fix round 2, R2-2; it replaces the
  continuation from public positions alone): one call takes a bounded run of a line's records, and no call
  replays a line's past. A line's live state is secret: a kept line's `v` and `ρ′`; a passed line's `ρ_i`, from
  which `ρ_(i+1) = H_8(ρ_i)`, its nullifier and its memo pad come (PQP-0091). Rebuilding it from the root replays
  every transition before it, which no bound of a command holds for a long line. So the run returns, per line, a
  **head** entry (controller call 11), sealed inside the key worker and of one fixed length whatever the line's
  length, and its position as a public output. The next call takes the head, its new records, the canonical
  words at the head's position and, named apart by its index, the leaf word at the change position of each spend
  it follows (the spend record's `changeIndex`; fix round 7, X7-2: every followed spend compares a rebuilt
  change leaf with that word, and no record holds it), rechecks the head against them (Task 16's recheck: the leaf rebuilt from the
  entry equals `leaves[leafIndex]`) and goes on from it. A head whose position holds other words (an earlier
  transition was replaced on the canonical branch) is unmatched: nothing is derived from it, and the line starts
  again at its root over the records now given. So is a head whose position is at or above the tree's leaf count
  of the call's read (fix round 5, X5-3; Task 16's rule: the spend that made the change was removed and no leaf
  took its place); a head below the count whose words the call was not given is not advanced and is not named
  unmatched. A spend whose change leaf word the call was not given is not followed (X7-2): the head is returned
  as it was (a line at its root stays at its root), nothing derived, no entry written, the line not dropped and
  not named unmatched, the change position named in the result as waiting, the outcome of an unsettled delivery
  below. A call handed no head for a line starts at its root.
- Required, **added (spec fix 2026-12-22; PQP-0112's Change of that day):** every line the call follows that ends
  live or waiting returns the sealed entry of its live opening, with or without a spend (a head at the root of an
  own deposit included), and the live note's nullifier (secret-derived, of `poolScan`'s class: the caller keeps it
  sealed, never logged or sent; no public output); a call handed such an entry continues
  the line with no input of its root, its result naming the line by the handed entry's position and the public
  field of the line the entry holds, with no root position the entry does not hold; the words named by index are at most one per entry and one per record
  handed, counted before any is read; a non-canonical word, an index named twice, one the page also covers and one
  at or above the leaf count each `Argument` before any key; any partition into calls equals the whole
  call. Tests: a line with no spend continued from its entry alone by a later call, the result naming it with no
  root input and no root position invented; the returned nullifier equal
  to the later spend record's; each of the four refusals alone with the whole input as control; an entry with no
  spend whose position holds other words unmatched, the genuine one followed (the control); the closed output list
  gains the live nullifier, marked secret-derived. Mutants: no entry for a line with no spend; the entry's recheck
  skipped, killed by the unmatched case; a continued line's root taken from the entry's own position.
- Required, **a followed spend's change lies below the leaf count** (Codex re-read 2, R3-3; controller call 15).
  A withdraw or a step A inserts its change leaf in the transaction that writes its nullifier record (PQP-0026's
  effects, PQP-0007, PQP-0009; a ragequit inserts none), so no one read holds a spend record whose `changeIndex`
  is at or above its leaf count (`poolNextIndex`). A run handed a spend record takes the leaf count of the same
  read as a raw word, whether or not it is handed an entry; without it, `Argument`, nothing read. A handed
  record of a withdraw or a step A whose `changeIndex` is at or above that count is an inconsistent read:
  `Argument` for the call, decided on the public words before any key is used, nothing derived, no entry
  written; the word handed for that position is not read, whatever it is. It is not waiting (no word is
  missing: two words contradict) and not unmatched (no kept entry is at fault). The rule for a head at or above
  the count stands as it is: there the entry is old and the read is whole.
- Required, **a line of unknown value** (owner 2026-12-14; fix round 2, R2-2): on a full handle an own hidden
  deposit's line has no value, so its change leaves cannot be rebuilt and no head as above can be made. It is
  continued by a **head, value unknown** entry: sealed and authenticated as every entry, it holds no value; it
  holds the line's root identity, the change leaf's position, the leaf word read there when the spend was
  followed and the change note's secret `ρ′`; no flag, no owner address, no value (fix round 5, X5-2; a test
  lists the fields). `ρ′` is all the next step takes under PQP-0091's change rule where every change is kept by
  its owner, which is `LINEAGE`: the note's nullifier is `C_10(ρ′, nk)` at the entry's position with the
  handle's `nk`, and the secret of the change its spend makes is PQP-0090's own-change row, the handle's
  `fvkSeed` over that nullifier and the spend record's salt. So each run that follows a spend from the entry
  writes the next entry, and the line is followed spend after spend. **At its root, or with its deposit in the
  sink, the line returns such an entry in both modes** (PQP-0112's Change of 2026-12-22 (1)), keyed by its
  deposit: it holds no value and no leaf word, its flag and its owner are the root's, and the deposit record's
  commitment is what it is held to. **Under `CREATOR` a run that follows a spend writes none** (controller call
  14). There the next secret takes more than `ρ′`: the note's `β′` and its spend's
  choice, kept (the own-change row) or passed (`H_8(ρ′)`, under `π` with the record's salt at a first pass and
  under `π` alone on a `β′ = 1` note; PQP-0033); no spend record carries the flag or the choice, and a passed
  change's owner `a′` is in the creator memo of its delivery record alone (PQP-0081). But every `CREATOR`
  withdraw publishes `vMemo` (PQP-0033), which the creator of a line reads with the `ρ′` it knows, and the
  handle's seed is the creator of its own deposit's line. So the run that follows a spend of a note of unknown
  value reads, for each candidate the rule allows, the change value `vMemo − pad` under that candidate's `ρ′`
  and rebuilds the change leaf with it (PQP-0091's creator traversal), the passed candidate with the `a′` its
  delivery record gives (fix round 6, X6-1, below); the candidate whose leaf equals
  `leaves[changeIndex]` is the change, and none, with the position settled, drops the line as every
  change-leaf mismatch does. That change
  has a value its leaf checks, so it is continued by an ordinary head, which rebuilds its leaf and so holds
  the note's whole opening (`v′`, `β′`, `a′`, `ρ′`). Only what takes the deposit's own amount stays `unknown`:
  that amount, and the first spend's `w`, `unverified`. A later call uses a `head, value unknown` entry
  keyed by its position only when the leaf word at its position in the words given equals the word it holds; else, and when its position is at or above the tree's
  leaf count (X5-3), it is unmatched and the line starts again at its
  root; below the count with the word not given it is not advanced and not named unmatched. From it the call goes on as from a head, each spend by its record's public values, `w` marked
  unverified, every value that takes the unknown one `unknown`. No proving call takes it (Task 14).
- Required, **under `CREATOR` the delivery pages settle a passed change's owner** (fix round 6, X6-1). The
  spend of a `β = 0` note makes a kept or a passed change, chosen by a witness bit (PQP-0033), and no spend
  record says which. `vMemo` gives the change's value and nothing of its owner: it is two words,
  `v′ + pad` (PQP-0033), and the leaf holds the owner only inside `p = C_7(a′, ρ′)` (the Core's tags 7 and 1), so
  no leaf and no memo word gives `a′` back. The passed change's `a′` is in one place, the `creatorMemo` of the
  delivery record at the change's position (PQP-0081; PQP-0091: "the passed change's owner `a′` from its
  creator memo"), which the whole run reads in the delivery pages. A continuation reads it there too. Required,
  for a line at its root, an ordinary head and a line of unknown value alike:
  - **The kept candidate takes no delivery.** Its opening is the note's own `a`, `β′ = 0`, the own-change `ρ′`
    and the value (`v − w` and the fees, or `vMemo − pad` on a line of unknown value); its leaf equal to
    `leaves[changeIndex]` settles the spend with no delivery page read. So does the spend of a `β = 1` note: it
    keeps its owner and its `ρ′` is chained.
  - **Where the kept candidate's leaf does not match**, the run takes one delivery input of three parts, as raw
    words: the delivery records of whole ordered pages as one run of the list, the ordinal of that run's first
    record, and the delivery count of the same read (fix round 7, X7-1). Handed without the ordinal or without
    the count, the records settle nothing. The change's position is **settled** by that input alone, in one of
    two ways. *Present:* a record of the run names it (a withdraw's change: `depositNo = 2^64 − 1` and `leafIndex` the
    position, PQP-0009): its memo is opened under the creator memo key over the spent note's `nf ‖ salt`
    (PQP-0090, both from the spend record), and the passed candidate's leaf, rebuilt with the `a′` it gives and
    `β′ = 1`, is compared with `leaves[changeIndex]`; equal, the change is passed and is continued by an
    ordinary head; a memo that does not open (another builder's pass, PQP-0033) or a leaf that differs drops
    the line as every change-leaf mismatch does. *Absent:* the log is PQP-0009's (owner 2026-12-14;
    Codex re-read 2, R3-4): append-only, a record's index the count before its append, so indexes follow landing
    order from 0; the empty delivery appends no record; and among the records that carry their leaf, a
    withdraw's change (`depositNo = 2^64 − 1`) and a public deposit's (`depositNo ≠ 2^64 − 1`, `leafIndex ≠
    2^32 − 1`), `leafIndex` rises strictly with the index, not contiguously. A hidden deposit's record
    (`depositNo ≠ 2^64 − 1`, `leafIndex = 2^32 − 1`, which its step 2 never rewrites) is outside that order, is
    found by its `depositNo` and closes nothing: no rule here reads leaf order across one (a public deposit at
    the tree's last leaf reads as one and closes nothing either; the count closes above it). So the position
    has no record exactly when no record of the run names it and the run is closed on both sides of it: below
    by a leaf-carrying record under the position or by starting at index 0, above by a leaf-carrying record
    over the position or by ending at the delivery count (`poolDeliveryCount()` of the same read). A count of
    0 is closed on both sides (X7-1). Absent, no candidate can match, and the line is dropped as above. A
    public deposit's record at the position itself contradicts the spend record, one index taking one insert:
    the inconsistent read above (`Argument`; controller call 15). **At the tree's last leaf** (Codex re-read 3,
    R4-2) the words do not tell: a deposit's record whose `leafIndex` word is `2^32 − 1` is a hidden deposit's
    or a public deposit's at that leaf, and only the deposit record, which this run does not take, says
    which. So for a change at `2^32 − 1` such a record names nothing and closes nothing, and is no
    inconsistent read: every hidden deposit's record carries that word, and refusing on it would refuse the
    canonical run of a withdraw's change at the last leaf. The position is settled by a withdraw's record that
    names it (present) or by the count (absent). No canonical read holds a public deposit and a spend's change
    at one leaf, so the rule decides a canonical read as the whole run does; a read of two branches is the
    caller's to discard (L4 pins its read's block).
  - **A closed run may be longer than a command** (Codex re-read 2, R3-2; controller call 15). Any number of
    hidden deposits' records can lie between two leaf-carrying records, and a pool with none of the latter is
    closed only by index 0 and the count, so the run that settles a position can pass every bound of a command
    (Global Constraints), and a fragment alone settles nothing. A deferred position whose examined records are
    closed below it, none naming it, is therefore answered with a **carry**: public words of one fixed length
    whatever the run's length, the change position, the delivery count of the read and the index after the
    last record examined. The next command takes the carry with a run whose first ordinal is the carry's index
    and whose count is the carry's, examines on from there, and settles the position (a record names it:
    present; a leaf-carrying record over it, or the run ends at the count: absent) or returns the carry moved
    on. A run that starts at another index (a page left out, an overlap), a run under another count and a
    carry of another position are not continued: the position is deferred as with no carry, and the carry is
    returned as it was. A fragment not closed below gives no carry. The carry holds no secret and shows no more
    than the records do: it is the caller's read, as they are, and the facade keeps nothing between calls. A
    command takes at most a stated count of carries, fixed by the build as the count of entries is (controller
    call 11); one more is `Argument` before any parse. The result over the fragments equals the whole run's.
  - A position not settled (no delivery input, a part of it missing, or a run not closed on a side of the
    position, with or without a carry) is **deferred**: the run does not follow that spend, returns the head as it was (a line at its
    root stays at its root), derives nothing, writes no entry, and names the position in its result as waiting
    for its delivery pages, an outcome apart from a dropped line, from unmatched and from a fault. A later run
    handed the evidence goes on from the same head. The run never takes a missing record for a mismatch: that
    would end, with nothing reported, a line the whole run follows.
  - A settled run's result equals the whole run's over the same pages.

- [ ] **Step 1: Write the failing tests:** `recover_one_history_on_spend_handle` (a public and a hidden
  self-deposit, a received note, a public withdraw, a step A with its step B, a `CREATOR` pass);
  `recover_rejects_altered_step1_credit` (PQP-0091). With a spend handle, recover the pending deposit from
  each genuine step-1 recovery row of `seeds.json` (self and other owner). Change just one byte of stored
  `u` so it still decodes canonically. Keep `v_t`, the seed and the commitment unchanged so
  the same digits reach the byte comparison. Assert that `poolRecover` rejects that credit and that the
  decrypt counter stays at zero in both runs.
  Also test `full_handle_trace_equals_spend_trace_but_q5` (the hidden self-deposit's amount `unknown`, a step A's `w` on
  that line `unverified`, a public withdraw on it with its record's amount); `change_leaf_mismatch_drops_line`;
  `wmemo_checked_against_cw`; `creator_memo_checked_against_leaf`; `restored_payee_finds_7_of_10_after_3`;
  `recover_answer_fields` (the answer's keys listed; none of the five forbidden values);
  `recover_in_two_runs_equals_one_run` (a kept and a passed line, a received note among them) and
  `recover_run_over_its_bound_refused` (the bound accepted; P-19); `line_longer_than_several_runs` (R2-2: a kept
  and a passed `CREATOR` line, each of more spends than three runs at the bound: every run given the head the
  run before returned, its own records, the delivery records, their first ordinal and the count that settle its passed change (X6-1, X7-1), the leaf
  word at each followed spend's change position (X7-2) and the
  words at the head's position, and none of the line's earlier
  records: equal to one whole run over a fixture small enough for one, the head's length the same after every
  run; red while a later run rebuilds from the root: the run's bound refuses it);
  `head_unmatched_after_a_changed_earlier_transition` (the words at the head's position replaced: nothing
  derived, the line again from its root; the canonical words as the control); `recover_answer_holds_no_head_secret`
  (no `ρ`, `ρ′` or value of the fixture in the answer's clear fields or in the head's bytes);
  `unknown_value_line_continued_and_never_proved` (a full handle's hidden self-deposit spent twice, each spend in
  its own run: the second run, given the entry, finds the second spend, equal to the whole run; the entry with
  the leaf word at its position changed: unmatched; the entry handed to Task 14's call: `Argument`, no proof,
  beside the ordinary head's proof on the spend handle; under `vectors` the entry's fields listed: none is a
  value); `unknown_value_line_three_spends_in_three_runs` (X5-2; the histories built by the test support, as
  `line_longer_than_several_runs`'; a full handle's hidden self-deposit spent three times, every run given only
  the entry the run before returned, its one spend record, the words and counts at the entry's position and the leaf word at the
  change's position (a second index, X7-2).
  Under `LINEAGE`: each run returns a `head, value unknown` entry, the third spend is found, the result equals
  the whole run, the entry's fields under `vectors` are the root identity, the position, the leaf word and
  `ρ′`; red while the second run writes no next entry. Under `CREATOR`, three lines: every change kept; the
  first spend's change passed and the payee's two spends read by the creator; a change kept and the next
  passed: each equal to the whole run and to the spend handle's trace but for the deposit's amount, `unknown`,
  and the first spend's `w`, `unverified`; every entry returned is an ordinary head and none carries the
  unknown-value mark; red while the first run writes an entry with `ρ′` alone: the third spend is not found on
  the passed line; the every-change-kept line's runs are handed no delivery page, and each run that follows a
  passed spend is handed the delivery records, their first ordinal and the count that settle its change, X6-1,
  X7-1);
  `passed_change_owner_from_the_delivery_pages` (X6-1; under `CREATOR`, on a line of unknown value and from an
  ordinary head on a line of known value, a `β = 0` note whose spend passes its change, the payee's spend after
  it: the run handed the change's delivery record continues by an ordinary head for the payee's `β = 1` note
  and the next run finds the payee's spend, equal to the whole run (red while a run takes only the head, the
  spend record and the leaf words: the kept candidate fails and the line is dropped); the same run with the
  delivery records withheld, with their first ordinal withheld, with the count withheld, and with records that
  stop below the change's position short of the count, each by itself (X7-1): the
  head returned as it was, not advanced, no entry written, the position named as waiting, not dropped, no
  fault; that head handed again with the pages: equal to the whole run; a kept change with the pages withheld:
  advanced, nothing named waiting; a passed change with no delivery record, canonical absence over each form (X7-1): a withdraw record below and
  one above its position, a run that ends at the delivery count with its last withdraw record below it, the
  pool whose delivery count is 0, and a run from the list's first record whose first withdraw record is above
  the position: each time the line dropped, as the whole run, nothing named waiting (red while absence needs a
  record below the position: the last two wait for ever); the control: that last run handed with a first
  ordinal above 0: waiting, not dropped; a delivery record at the position whose memo is another spend's (sealed under
  another `nf ‖ salt`): it does not open and the line is dropped; a deposit's delivery record between the two
  neighbours, its `leafIndex` word `2^32 − 1`: not read as a record above the position; R3-4: a public
  deposit's record under the position and one over it, no withdraw record in the run: closed, the line dropped
  as the whole run; a public deposit's record at the position: `Argument`; R4-2, a change at `2^32 − 1`, in
  fixtures reachable under PQP-0007's capacity rule: a withdraw's record that names it: present, continued; a
  pass with no delivery under a hidden deposit's record and the run ending at the count: absent, the line
  dropped as the whole run, no `Argument`; R4-4: a hidden deposit's record over the lower
  neighbour, no leaf-carrying record over the position and the run stopping short of the count: waiting, not
  dropped);
  `absence_over_a_gap_longer_than_several_runs` (R3-2; a `CREATOR` pass with no delivery, and between the
  leaf-carrying record under its change position and the next one over it hidden deposits' records of more than
  three runs at the bound; the same in a pool with no leaf-carrying record at all, closed by index 0 and the
  count: every run given the head, the carry the run before returned and the next fragment: waiting, the carry
  moved on and of the same length, then the line dropped, equal to one whole run over a fixture small enough
  for one; red while a fragment not closed above returns nothing to go on from: every run waits. One change
  each, the carry returned as it was and the position still waiting, not dropped, no fault: an intermediate
  fragment left out, a fragment that starts one record early, the carry's count changed by one, the carry of
  another position. A first fragment not closed below: no carry. The record that names the position placed in
  the third fragment: present, continued by an ordinary head as the whole run. One carry over the count:
  `Argument`);
  `followed_spend_change_past_the_leaf_count_refused` (R3-3; a spend record of a discarded branch with the
  change leaf word that matches it, from a line's root, an ordinary head and a `head, value unknown` entry:
  the leaf count equal to its `changeIndex`, then below it: `Argument`, key uses 0, no entry written; no leaf
  count given: `Argument`; the control: the count one above the `changeIndex`, the spend followed);
  `change_leaf_word_withheld_waits` (X7-2; a kept spend followed from an ordinary head under `LINEAGE` and under
  `CREATOR`, and from a `head, value unknown` entry: the run given the head, the spend record and the head's
  leaf word, the change's leaf word withheld: the head returned as it was, no entry written, the change position
  named as waiting, the line not dropped, not unmatched, no fault; handed again with the word: equal to the
  whole run; red while a word not given reads as a leaf that differs: the line dropped; the control, the head's
  word withheld and the change's given: not advanced, not named unmatched, as X5-3);
  `head_past_the_tree_end_unmatched` (X5-3, apart from the replaced leaf: the history
  replayed without its last spend, the tree ending at the removed change's position, given to the run after
  that spend was followed, for an ordinary head and for a `head, value unknown` entry, with no word, zero words
  and the head's own leaf word at that position: each unmatched, nothing derived, the result equal to a whole
  run over the words now given; the same head handed to Task 14's call with that count: `Argument`, no proof;
  red while a missing word reads as a word not given: the line never starts again; the control, a head below
  the leaf count with its word withheld: not advanced, not named unmatched).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`): `recover-skips-credit-comparison` omits only the byte comparison
  of the re-encrypted pair with stored `(u, v_t)`, leaving the commitment check intact.
  `recover_rejects_altered_step1_credit` must fail because the mutant accepts the altered credit.
  `recover-skips-change-leaf` killed by
  `change_leaf_mismatch_drops_line`; `recover-full-handle-claims-verified` killed by
  `full_handle_trace_equals_spend_trace_but_q5`; `recover-returns-rho-prime` killed by `recover_answer_fields`;
  `recover-skips-cw` killed by `wmemo_checked_against_cw`; `recover-continuation-unchecked` (a later run trusts the head without the recheck) killed by
  `head_unmatched_after_a_changed_earlier_transition`; `recover-head-grows-with-the-line` (the records followed
  carried in the head) killed by `line_longer_than_several_runs`' equal-length assertion;
  `recover-unknown-value-line-ends` (no continuation past the first spend) and `prove-takes-unknown-value-head`
  (the mark not read, in Task 14's call), each killed by `unknown_value_line_continued_and_never_proved`
  (R2-2); `recover-unknown-head-not-rewritten` (a run that follows a spend from the entry writes no next
  entry) killed by the `LINEAGE` row of `unknown_value_line_three_spends_in_three_runs`;
  `recover-creator-unknown-line-kept-only` (the passed candidates not tried) killed by its passed line,
  `recover-creator-unknown-line-passed-only` by its kept line, and `recover-creator-writes-unknown-head` (the
  memo not read: an entry with `ρ′` alone under `CREATOR`) by its mark assertion (X5-2);
  `recover-head-past-tree-end-kept` (a head at or above the leaf count read as a word not given) killed by
  `head_past_the_tree_end_unmatched`, on both kinds of head, and `prove-takes-head-past-tree-end` (the count
  not read in Task 14's call) by its proving row (X5-3); `recover-passed-change-keeps-old-owner` (the memo's
  `a′` not taken into the passed candidate's leaf and head) killed by `passed_change_owner_from_the_delivery_pages`'
  first row, on both kinds of line; `recover-delivery-unsettled-as-mismatch` (a change with no delivery evidence
  dropped as a mismatch) killed by its withheld rows; `recover-kept-change-waits-for-delivery` (a kept change
  deferred without pages) killed by its kept row; `recover-absence-reads-deposit-records` (a hidden deposit's
  `leafIndex` word taken as a neighbour) killed by its row of a hidden deposit's record over the lower
  neighbour in a run short of the count, which waits, and by the first fragment of
  `absence_over_a_gap_longer_than_several_runs` (X6-1; Codex re-read 3, R4-4: a hidden record between two
  closing neighbours changes no outcome and kills nothing); `recover-last-leaf-deposit-word-refused` (a
  deposit's record with the word `2^32 − 1` at a change position `2^32 − 1` answered `Argument`) killed by the
  last-leaf absence row (R4-2); `recover-delivery-open-run-as-absent` (a
  run not closed below the position read as absence) killed by the first-ordinal control,
  `recover-delivery-absence-needs-record-below` (a count of 0, or a first withdraw record above the position,
  never settled) killed by the absence rows (X7-1); `recover-missing-change-word-as-mismatch` (a change leaf
  word not given compared as a differing leaf) killed by `change_leaf_word_withheld_waits` (X7-2);
  `recover-absence-ignores-public-deposit-records` (only a withdraw's record closes a side) killed by the
  public-deposit row of `passed_change_owner_from_the_delivery_pages` (R3-4); `recover-no-carry` (a fragment
  closed below and open above answered without a carry), `recover-carry-skips-ordinal` (a run not starting at
  the carry's index continued) and `recover-carry-ignores-count`, killed by
  `absence_over_a_gap_longer_than_several_runs`' main row, its left-out-fragment row and its count row;
  `recover-carry-on-open-run` (a carry given with no closure below) killed by its first-fragment row (R3-2);
  `recover-change-ignores-leaf-count` (the `changeIndex` not compared with the count) and
  `recover-change-count-off-by-one` (only an index above the count refused), killed by the below-count and the
  equal-count row of `followed_spend_change_past_the_leaf_count_refused` (R3-3).
- [ ] **Step 6: Commit** `pqz-pool L3 T17: poolRecover`.

### Task 18: `poolImport` (PQP-0112, PQP-0039, PQP-0092)

**Files:** Modify `F/read.rs`; Create `T/pqz_pool_import.rs`.

**Interfaces:**
- Produces: a replacement opening in Task 5's resend form checked as PQP-0092 states: the leaf rebuilt with `a_k`
  of the sealed `k` under the UA and KEM version the request was issued under, against `leaves[leafIndex]`; for a
  hidden deposit still in the sink, first the commitment against the deposit record's `commitment`, then the leaf
  once step 2 lands; on an opening token the payee's sink check. It is kept in Task 16's box under the delivery's
  identity, marked imported (controller call 11: the imported entry is returned; no import is refused for room and
  no entry takes another's place; a refused import returns none; P-4, P-5; fix round 2, R2-6), rechecked as Task
  16 states, the deposit record with the leaf (R2-1) and, for an imported pass on an opening token, its label's
  deposit record and, where that is a hidden deposit's, the step-1 credit (R3-1, R4-1), answered with its position and `v`. The merge with what the scan
  holds, and whether a spent note is shown, are L4's.

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-10): `poolImport` refuses a sealed `k = 0` (`Argument`, as the scan drops it) and returns the opening's position, `v`, `k` and the payment KEM version of the key that opened it. Tests: a sealed `k = 0` refused beside an accepted opening; the returned `k` and version equal to the fixture's.

**Restated from the spec (Codex re-read of 2026-12-14):** PQP-0112 (A-3): `poolImport` returns what `poolScan` returns for an accepted note: beside the position, `v`, `k` and the version, `β`, the deposit number (for a pass the sealed one, by Task 16's two calls) and, on a handle that returns it, the nullifier. Tests: `import_of_unreadable_pass_returns_deposit_number_and_beta`, `import_on_incoming_handle_returns_no_nullifier_rho_or_seedleg`.

- [ ] **Step 1: Write the failing tests:** `valid_replacement_accepted`; `wrong_amount_refused` and
  `wrong_position_refused`; `same_opening_twice_one_kept_entry`; `imported_entry_used_from_the_box` (the box handed to a proving
  call, the record withheld); `refused_import_leaves_box_unchanged`; `import_on_incoming_handle_receipt_only` (no
  nullifier); `import_resend_for_other_kem_version_refused`; `import_refusal_before_key` in `no_oracle.rs`;
  `two_pending_replacements_completed_in_reverse_order` (two pending hidden deposits for one payee: each kept
  under its own deposit number and read after its step 2 with no re-keying; P-4);
  `pending_import_checked_against_the_commitment`; `imported_entry_rechecked_after_replay`;
  `import_never_displaces` (imports one after another, more than one command takes entries, beside reopenable
  entries: every import accepted, no call names an earlier entry as removed, each earlier one handed back alone
  still used; R2-6) and `imported_entry_with_unchanged_leaf_and_changed_deposit_record_unmatched` (R2-1);
  `imported_entry_past_the_canonical_end_unmatched` (X5-3: Task 16's rows on an imported entry, completed and
  pending: unmatched, not used, still in the box, so the opening no record gives again is not lost and is used
  again once the canonical branch holds its words);
  `imported_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched` (R3-1, R4-1: Task 16's rows on an
  imported pass, the public-to-hidden row among them).
- [ ] **Steps 2–4:** red; implement; G-ua, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `import-skips-leaf-check` killed by `wrong_amount_refused`;
  `import-position-from-resend-only` killed by `wrong_position_refused`; `import-key-before-length` killed by
  `import_refusal_before_key`; `import-keys-by-leaf-index` killed by
  `two_pending_replacements_completed_in_reverse_order`; `import-recheck-leaf-only` killed by
  `imported_entry_with_unchanged_leaf_and_changed_deposit_record_unmatched` (R2-1);
  `import-recheck-ignores-the-counts` killed by `imported_entry_past_the_canonical_end_unmatched` (X5-3);
  `import-recheck-pass-leaf-only` killed by
  `imported_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched` (R3-1).
- [ ] **Step 6: Commit** `pqz-pool L3 T18: poolImport`.

### Task 19: `poolLinkRead` and the pool payout's location (PQP-0112; PQP-0029, PQP-0036, PQP-0027)

**Files:** Modify `F/read.rs`, `clients/ua-rs/src/facade/pqz_path.rs` (the pool `entryRef` beside the sender form),
`clients/ua-rs/src/facade/pqz.rs` (the auditor's op-1 read: the sink branch; P-6);
Modify `T/no_oracle.rs`, `T/facade_pqz_state.rs`; Create `T/pqz_pool_link.rs`.

**Interfaces:**
- Consumes: `pqz-ffi`'s verifier, used inside and not exposed (CLI-UAL-0027's mechanism); the auditor's handle of
  the three-key model (`pqz3k`).
- Produces: `poolLinkRead` over the link record's location (`chainUid`, `token`, the link record's nullifier key
  `keccak256(abi.encode(nf))` as its `poolSpends` entry gives it, the reader's `ua`; never the raw `nf`, which no
  state page holds; P-6), its raw words and SSTORE2 ciphertext, and on an
  `OFFCHAIN` token the op-14 proof with its `PqzPoolLinkOpen`: the rebuilt statement's `pk_a` must be the handle's
  own auditor key, else one refusal before anything else; on `OFFCHAIN` the proof is verified over the rebuilt
  statement before the key is used; on `PRECOMPILE` `proof` and `ctx` are empty and the words are read as
  `auditRead`'s. It answers the deposit number `n`.
- Required, **a pool payout's location, by reader** (P-6; PQP-0112, PQP-0009): the spender, who holds `nf`, by
  `entryRef` as PQP-0027 derives it (no sender UA, no `sendCounter`); a reader without `nf` (the recipient's or the
  auditor's handle) by the nullifier key of the payout's `poolSpends` entry, whose record's `outBlob` is the blob and
  whose `auditorEpoch` is the epoch of its auditor copy. The auditor's read compares that epoch with its own before
  any secret is used and skips a payout of another epoch: two auditors, one replacing the other, can hold equal key
  versions.
- Required, **the auditor's sink read** (P-6; PQP-0020, PQP-0112): on a credit whose `toUA` is `POOL_SINK` the
  auditor's op-1 read takes the sink branch. The recipient-opening slot must be the `OPEN` zero bytes and is not
  opened; the read opens `O_a`, re-derives the leg, re-encrypts `v_t` under `pk_pool` and `v_a` under its own key at
  the recorded version, and answers the digits only when both agree byte for byte and `O_a` is the deterministic
  opening; else `Unreadable`, the key unused (it re-encrypts and compares, and decrypts nothing). Every other credit keeps the recipient-opening check (CLI-SGN-0051). L0's ordinary
  auditor check asks for a valid recipient opening, which a sink credit has not: if this branch needs an entry
  `pqz-ffi` does not export, the task stops and reports it (Global Constraints).
- Required, **the self-test first** (P-7; PQP-0051, PQP-0112): the facade runs its set's pool self-test before a
  process's first pool verification, here and in Task 21, and takes no verdict before it passed. A verifier that is
  not ready, a failed self-test and a resource limit are the facade's internal-fault error: never `Argument`, never a
  verdict, the key unused. `ua-rs` links `pqz-ffi` without its `test-hooks`, where the verifier never prepares itself
  on a first call, and these tests run in that build.

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-15): a fresh auditor reads a link on a `PRECOMPILE` token from the pages alone, and a link on an `OFFCHAIN` token from the pages with the retained proof and `ctx` of PQP-0036; without them it stays unread.

- [ ] **Step 1: Write the failing tests:** in `no_oracle.rs`: `link_crafted_uv_no_proof_refused`,
  `link_proof_of_another_link_refused`, `link_valid_proof_under_other_auditor_key_refused` (each `Argument`, key
  uses 0), `link_landed_pair_read` (the control, key uses 1), `link_valid_proof_other_ctx_than_landed`
  (the control of §15's ALL-3); `link_precompile_token_reads_words`; `link_local_verifier_fault_is_not_a_refusal`
  (a fault, key untouched); in `facade_pqz_state.rs`: `pool_payout_state_row` (the ciphertext reproduced from the
  pool location); `pool_entry_ref_row` (`keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`);
  the self-test (P-7), in `no_oracle.rs`: `link_before_the_verifier_is_ready_is_a_fault` and
  `link_after_a_failed_selftest_is_a_fault` (the fault error, key uses 0; the failure injected at the facade's own
  seam under `vectors`), then `link_landed_pair_read`; the pages (P-6): `link_located_by_nullifier_key`,
  `fresh_auditor_reads_a_payout_from_the_pages` (no `nf`, no logs),
  `payout_of_another_epoch_skipped_before_the_key` (two auditors holding equal key versions; the own epoch's
  payout read as the control), the packed link fields of Part C read back; the sink read (P-6):
  `genuine_sink_credit_read`, `sink_credit_with_altered_oa_unreadable`,
  `sink_credit_with_valid_oa_and_altered_ciphertext_unreadable` (R2-9: `O_a` left as landed, so the authenticated
  opening passes, and the recipient ciphertext `v_t` changed in one component: `Unreadable` by the
  re-encryption comparison; Codex re-read 2, R3-9: `v_a` is in `O_a`'s authenticated data, so with `v_a` alone
  changed the landed `O_a` fails its opening before any comparison; the auditor-side row takes an `O_a` made
  again over the altered `v_a` from the fixture's seed, asserts that it opens, then `Unreadable` by the
  comparison),
  `first_verification_in_a_fresh_process_succeeds` (R2-10: a fresh process, no fault injected, the landed pair
  read with a verdict; red without the self-test: the unready fault),
  `sink_credit_with_nonzero_recipient_slot_unreadable`, `ordinary_credit_with_zeroed_recipient_opening_unreadable`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `link-skips-proof-on-offchain` killed by
  `link_crafted_uv_no_proof_refused`; `link-proof-unbound-to-words` killed by
  `link_proof_of_another_link_refused`; `link-pk-a-unchecked` killed by
  `link_valid_proof_under_other_auditor_key_refused`; `pool-entryref-uses-sender-form` killed by
  `pool_entry_ref_row`; `payout-epoch-unchecked` killed by `payout_of_another_epoch_skipped_before_the_key`;
  `sink-read-skips-reencryption` killed by
  `sink_credit_with_valid_oa_and_altered_ciphertext_unreadable` (an altered `O_a` fails at the opening, before
  the comparison; R2-9); `sink-read-opens-recipient-slot`
  killed by `sink_credit_with_nonzero_recipient_slot_unreadable`; `verify-without-selftest` killed by `first_verification_in_a_fresh_process_succeeds` (without the self-test the
  product build answers the same unready fault the injected test expects; R2-10).
- [ ] **Step 6: Commit** `pqz-pool L3 T19: poolLinkRead, pool payout location`.

Closes (Tasks 16 … 19): PQP-0112's reading calls and "a pool payout's location".

### Task 20: Step 1's relayed envelope, the exclusion and the remaining display rows (PQP-0112, PQP-0114)

**Files:** Modify `clients/ua-rs/src/wallet/entries/pqz.rs` (only if Task 0 (b) found the row missing),
`wallet/policy.rs`; Create `T/pqz_pool_envelope.rs`.

**Interfaces:**
- Consumes: `typed_ops.json`'s `UAPqzPoolDepositHidden` row (L2 Task 10); the router's `UAPqzPoolExclude` rows
  (Part S); CTR-GOV-0034's vectors with a non-zero unbound `relayer` and `feeRecipient`; Tasks 9 and 13; the
  request record's digest with its `kemPkHash` word (L2 Task 25d, merged; P-1).
- Produces: the envelope `auth` under `PURPOSE_METATX`, signed only when its fields rebuild the step-1 `PqzAuth`
  digest shown (on a group UA, the `depositDigest` of the record the verified custody attestation binds, PQP-0112,
  never its `recordDigest`: fix re-read of 2026-12-14, P-R1; tests `group_envelope_signed_on_the_attested_deposit_digest`,
  `group_envelope_refused_on_another_pqzauth`; mutant `env-compares-the-record-digest`, killed by the first); the exclusion's relayed signature with
  PQP-0114's terms (the deposit number, `ref`, the chain word); the `Expect` rows of the payment KEM version, the
  group UA's version (PQP-0090's custody terms before any participant signs) and the published request.

**Restated from the spec (round 2):** PQP-0114's step-1 row (round-2 review P-2): on an `msig`, that a pending hidden deposit is recovered from the mnemonic and the vault or backup entry `(ua, keyVersion, pqzKeyHash)` of the key version it uses, not from the mnemonic alone (PQP-0091's stated limit, CLI-SGN-0049). The view key export row shows the export's `check` (verdict P-1; Task 3); the published payment request row shows `kemPkHash`, and on a group UA with it zero ZAP-0054's stated limit (round-2 reread Q2-6), with its pin.

**Restated from the spec (spec fix 2026-12-22; owner 2026-12-22 for the notice):** PQP-0126's Change of 2026-12-22,
PQP-0114's view key export row. It extends Task 3's restatement of the limit ("a full key of a UA whose seed made no
family-2 version imports on no chain"), which is true of every form: the import's KEM check binds the shared incoming
and the per-version key the same. Task 3 is built (G1) and is not reopened; this task carries the change, in Task 3's
files (the export's terms and `T/pqz_pool_viewkey.rs`). Required properties: the export's shown terms name the step
that makes the bytes importable, `pqz_anon_publish_kem`, for each of the three exportable forms (the full key, the
shared incoming key, a per-version incoming key), not for scope 0 alone; the step is one of the terms the caller
confirms, so an export confirmed on terms naming no step or another one returns no bytes; no byte of any form, no
`check` and no row of `V/viewkeys.json` moves, and no new refusal rule is added: the one refusal that changes is the
existing comparison of the confirmed terms with the shown ones (Task 3's `export_refused_on_changed_term`), which now
covers the step for a per-version export too, and the export of a UA with no registered version is made (a notice,
never a refusal). The notice's condition (what the exporting store knows) and its wording are the
SDK's (L4 Task 16); this layer reads no store and no chain for it. Tests:
`export_terms_name_the_publish_step_for_every_form` (the three forms; red on the per-version form before the change,
the full key's `full_export_of_ua_without_family2_version` of Task 3 still green as the control; each form's bytes
equal its `viewkeys.json` row), `export_refused_when_the_confirmed_step_differs` (a per-version export confirmed on
terms with the step removed: no bytes; the same terms with the step: the bytes, the control).

- [ ] **Step 1: Write the failing tests:** `envelope_row` (the digest of `typed_ops.json`);
  `envelope_not_signed_when_fields_rebuild_other_auth`; `envelope_signing_transfer_single_type_refused`;
  `envelope_unbound_relayer_nonzero_refused` (the policy's existing rule, a pool row); `exclude_row` and
  `exclude_refused_on_changed_term`; `group_kem_version_needs_custody_terms`;
  `published_request_terms` (chain, token, version, `k`, `kemPkHash`; a changed term `PolicyRefused`);
  `published_request_zero_word_on_a_group_ua_shows_the_limit` (the same request with the word set shows the key's
  hash instead: the control; P-1);
  `export_terms_name_the_publish_step_for_every_form` and `export_refused_when_the_confirmed_step_differs` (the
  restatement of 2026-12-22 above);
  `checked_calls_sign_the_records_the_routes_refused` (moved here from Task 11 by fix round 5, X5-6: beside
  Task 11's refusals and on their fixture, the checked call's signature over the same `UAPaymentKemRecord` and
  over the same published request with their terms, each with one shown term changed `PolicyRefused`; and Task
  9's checked attestation over the `PqzPoolCustody` record Task 11's routes refused, R3-5);
  `table_both_ways("pqz")` green with the row.
- [ ] **Steps 2–4:** red; implement; G-ua, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `envelope-skips-auth-rebuild` killed by
  `envelope_not_signed_when_fields_rebuild_other_auth`; `exclude-expect-skips-chainword` killed by
  `exclude_refused_on_changed_term`; `group-kem-version-default-signs` killed by
  `group_kem_version_needs_custody_terms`; `export-step-for-scope-0-only` killed by the per-version case of
  `export_terms_name_the_publish_step_for_every_form`.
- [ ] **Step 6: Commit** `pqz-pool L3 T20: relayed step-1 envelope, exclusion and KEM display rows`.

Closes: PQP-0112's envelope and exclusion rows; PQP-0114's remaining signed rows.

### Task 21: The verifier request and the verdict assembly (PQP-0113, PQP-0104's check, PQP-0099)

**Builds now** (ruling 4; PQP-0119's Change of 2026-12-09): the pool-class rows of `PqzVerifyRequest` are written
here, at the layer that signs them, and `requestId` gets its first implementation here, in `clientkeys` and
`ua-rs`. It waits for nothing of the verifier-service round.

**Files:** Create `F/verdict.rs`, `T/pqz_pool_verify_request.rs`, `T/pqz_pool_verdict_assembly.rs`; Modify
`CK/src/pqz-pool.js`, `CK/scripts/pqz-pool-vectors.mjs` (the stage `signed`), `CK/test/pqz-pool-signed.test.js`,
`V/typed-signer.json`.

**Interfaces:**
- Consumes: VS-0002's `requestId`, VS-0003's map of entry → class, field and subject; the statement builders;
  `pqz-ffi`'s verifier; `ua_portable`'s `msig` structure and version code; `pqz/<set>/verdict.json`.
- Produces, rows: in `typed-signer.json`, a list of `PqzVerifyRequest` rows, one per pool class and subject of
  VS-0003 (`poolNoteIn`; `poolNoteOut` by the relayer, a native id, and by the recipient; `disclose` of a pool
  payout by the leg-0 receiver and by the auditor where the entry carries the copies; P-12), each with the
  request's named fields (an output or link ciphertext in its packed fields, P-14), its `requestId` in VS-0002's
  encoding over VS-0007's canonical form, the struct's `hashStruct`, the digest and what the signer signs by its
  form (controller call 5; P-13), written by `clientkeys` from its own code; and a refusal
  list in S6's form (a request whose `requestId` does not recompute, one whose class does not match its entry),
  each boundary row with its twin. `requestId` is equal for two copies that differ only in the authentication
  field and moves with each bound field (`expiresAt`, `verdictValidUntil`, `pqzVerifierEpoch`, `verifier`, a field
  of `op`); the rows show both.
- Produces, code: the `PqzVerifyRequest` signature under `PURPOSE_PQZ_VERIFY_REQUEST` for the classes VS-0003
  authenticates by `requestSig` (`poolNoteIn`: the deposit record's depositor; `poolNoteOut`: the struct's
  `relayer` or the recipient, never the note's owner; `disclose` of a pool payout, which has no sender UA: the
  leg-0 receiver or, where the entry carries the copies, the auditor, never the sender's role, a relayer's or the
  node's key; P-12). **A disclosure's subject is established, not named** (fix round 2, R2-3; VS-0003): the
  leg-0 receiver is read from the entry's blob by the token's own layout and the auditor from the entry's auditor
  record, from the raw words the caller hands, and the auditor counts only when the blob carries the copies; the
  signer must be that subject. **The role must fit the kind:** on a token without the opening, `kind` 0
  (`SENDER_S`) takes role 1, `kind` 1 (`RECEIVER_X`) role 2, `kind` 2 (`AUDITOR`) role 3; on an opening token,
  whose one kind is `SENDER_S`, kind 0 takes any of the three roles; a pool payout has no role 1. Any other pair
  is not signed. The signature is made only after PQP-0104's check: the statement equals the
  one its own builder rebuilds from the entry's struct, both hashes recompute, the verifier and epoch equal the
  values the caller read, the times within the bounds the caller hands with `now` (no clock in `ua-rs`), the
  proof verified (after the self-test of Task 19; a verifier fault signs nothing and is the fault error, not a
  refusal of the request; a handed proof longer than its relation's `max_proof_len` is refused before it is
  hashed or verified; P-7, P-12). The recipient that signs for a step B or a link is the one read from the step-A
  record or the nullifier record, whose raw words the caller hands; a recipient the caller only names is not
  signed for (VS-0003; P-12). The assembly: a pure function from a structure, its version and parts to PQP-0099's `UASig`
  (parts at accepted and enabled slots that verify, one per slot, sorted, the shortest prefix reaching the
  threshold, the version tag). The `eth_call` that checks the result is L4's.

**Restated from the spec (round 2):** PQP-0114's verifier request row (round-2 review P-14): for `disclose`, that the request carries the amount in clear to the verifier asked, its RPC nodes and a TLS terminator, and goes on no store (VS-0062).

- [ ] **Step 1: Write the failing tests:** in `clientkeys`, the stage's own test and its `--check` (run twice,
  byte-identical); in `ua-rs`: `verify_request_rows` (per pool class: `requestId`, `hashStruct`, digest and
  message byte-equal to the row); `request_id_ignores_authentication_field`;
  `request_id_moves_with_each_bound_field` (one field at a time); the refusal list through RFP-0004's reader; per check of PQP-0104 one
  `request_not_signed_when_<check>_fails` beside `request_signed` (the control);
  `handed_proof_with_one_change_and_recomputed_hash_not_signed`; `handoff_naming_other_deposit_or_leaf_refused`;
  `note_owner_is_never_the_subject`; `recipient_signature_shows_the_link_term` (PQP-0114's last row);
  `disclose_rows`; `disclose_signed_by_the_receiver_and_by_an_auditor_with_copies` with
  `disclose_refused_for_sender_role_relayer_and_auditor_without_copy` (one at a time);
  `disclose_role_kind_matrix` (R2-3: per opening mode, every pair of role and kind, each one at a time: the pairs
  VS-0003 accepts signed, every other not signed; among them an auditor with copies asked for `RECEIVER_X` on a
  token without the opening);
  `disclose_subject_read_from_the_blob_and_the_auditor_record` (the receiver slot of the handed blob replaced,
  then the auditor record's word: not signed; the landed words as the control);
  `step_b_and_link_recipient_read_from_the_record` (a named recipient that differs from the record's: not
  signed); `handed_proof_over_max_len_refused_before_verify`; `request_not_signed_on_a_verifier_fault` (P-12);
  `native_relayer_row_verifies_in_its_form_only` (the native form verified by its path, refused as a `uaMessage`
  row, and a derived UA's row refused in the native form; P-13);
  assembly: `shortest_prefix_reaches_threshold`, `duplicate_part_counts_once`, `disabled_or_unaccepted_slot_dropped`,
  `invalid_part_dropped`, `fewer_than_threshold_gives_none`, `version_tag_empty_at_0_else_be8`,
  `parts_of_different_valid_until_never_combine`, `weighted_quorum_threshold_3_two_members_weight_3`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, `--test wallet_typed`.
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `request-id-covers-auth-field` killed by
  `request_id_ignores_authentication_field`; `request-id-drops-epoch` killed by
  `request_id_moves_with_each_bound_field`; `request-skips-statement-rebuild`, `request-skips-proof-verify`,
  `request-skips-epoch` each killed by its `request_not_signed_when_…`; `assembly-keeps-duplicates` killed by
  `duplicate_part_counts_once`; `assembly-takes-all-parts` (a member after the threshold) killed by
  `shortest_prefix_reaches_threshold`; `assembly-tag-always-empty` killed by `version_tag_empty_at_0_else_be8`; `disclose-any-subject` killed by
  `disclose_refused_for_sender_role_relayer_and_auditor_without_copy`; `recipient-taken-from-the-caller` killed
  by `step_b_and_link_recipient_read_from_the_record`; `native-signer-signs-uamessage` killed by
  `native_relayer_row_verifies_in_its_form_only`.
- [ ] **Step 6: Commit** `pqz-pool L3 T21: verifier request signing, verdict assembly (PQP-0113, PQP-0099)`.

Closes: PQP-0113; PQP-0099's function; PQP-0119's `PqzVerifyRequest` rows per pool class (its Change of
2026-12-09).

## Part E — the surface and the wrappers

### Task 22: The command door and the C ABI (PQP-0115)

**Files:** Modify `F/mod.rs`, `clients/ua-rs/src/facade/pqz.rs` (the command table), `src/json.rs`,
`clients/ua-c/src/lib.rs`, `include/`, `cbindgen.toml`, `clients/ua-c/tests/`; Create `T/pqz_pool_surface.rs`.

**Interfaces:**
- Produces: every call of PQP-0115's list as a named-field command, each with its own field allow-list (no `key`,
  `seed`, `ask`, `nk`, `ρ` or witness field passes at any depth); through the C ABI the three pool handles'
  constructors and frees and the pool's call door (controller call 3; P-18); **the handle a command needs is
  listed per command** (fix round 2, R2-4): a pool handle of a tier that has the call (Task 2's table); the
  auditor's three-key handle for `poolLinkRead` (Task 19), which no pool tier is; no handle for the public tree calls (Task 10) and every other call that uses no secret, which the door serves
  with none; `poolViewKeyImport`, a constructor, takes the view-key bytes as the binding's secret buffer and no
  pool handle, and returns one (R3-6). The door tells a handle's class
  before it reads through the pointer (on `dev` the C helper checks the pointer for null only): a handle of
  another class is `Argument`, nothing dereferenced as the wrong type; new
  codes appended to the status table with their names. Property: the exported surface is exactly PQP-0115's list.
- Produces, the signing routes' table (controller call 12; P-9): every route of `ua-rs` that returns a signature, with
  its class, from Task 11's inventory; a route the table does not list fails the test. A class (b) route names
  its refusal of the two pool tags, the chain-bound app route, listed there as taking an explicit purpose,
  among them (X5-4); a class (b′) route names
  its fixed purpose; a class (c) route carries "sees no struct" and takes no record (a route handed a
  `UAPaymentKemRecord` or a published request, under any purpose, is listed under class (a) with its check;
  X5-5); a class (d) route carries "opt-in,
  uninterpreted" with its marker; the table's last line is controller call 12's claim in full (R2-7).
- Produces, the bounds (P-19; controller call 11): each command's largest input and answer, from the tasks' records,
  against `CMD_MAX`, `CMD_DEPTH` and the C ABI's output bound.

**Waits for:** Tasks 7, 9, 19, 20 and 21 and G3's end: the surface is frozen only once every call it lists and
every policy guard exists (P-17).

- [ ] **Step 1: Write the failing tests:** `surface_is_exactly_pqp_0115` (the command names against a list in the
  test, both ways; an extra command fails); `secret_field_refused_at_any_depth` per command;
  `view_handle_commands_refused_at_the_door` (the tier table of Task 2 through the JSON door: `Argument`);
  `status_numbers_append_only` (the existing table's numbers against `ua-c`'s committed header);
  `release_build_has_no_vectors_commands`; `ua-c`'s reader of every pool row and refusal list (RFP-0004: every
  row, the count, the code, nothing produced, the key-use counter at 0 on a refusal before the key), as each
  wrapper's of Task 23, not a smoke test (P-22); `signing_routes_table_is_complete`;
  `largest_command_and_answer_fit_the_c_bounds` (through the C ABI: the largest accepted, the first refused);
  `pool_handle_on_the_pqz_door_and_pqz_key_on_the_pool_door_refused`;
  `each_command_with_its_handle_class` (R2-4: per command of the list, its own class accepted, the positive
  control: a pool handle of the right tier, the auditor's handle for `poolLinkRead`, no handle for a tree call;
  every other class of handle, and a null one where a handle is needed: `Argument`, no key used; R3-6:
  `poolViewKeyImport` through the C ABI from a process that holds no pool handle, the bytes through the secret
  buffer: a handle of the imported tier returned and used by one call of that tier);
  `handle_class_told_before_typed_access` (each class of handle passed where another is expected, through the C
  ABI: a refusal that reads no field of the expected type; how the door tells the class is the build's);
  `pool_commands_at_set_without_pool_answer_pqz_set_mismatch` (the `n2816-kmax65536` cell: every pool command of
  the list answers `PqzSetMismatch` and uses no key; the same commands at a pool set as control; controller call
  8).
- [ ] **Steps 2–4:** red; implement; G-ua, G-facade, G-feat, G-nopool, G-wrappers' per-task part for `ua-c` (Codex re-read 3, R4-3: the job's
  whole command list runs once, at G4's end).
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `door-allows-ask-field` killed by `secret_field_refused_at_any_depth`;
  `door-proves-on-full-handle` killed by `view_handle_commands_refused_at_the_door`; `door-extra-raw-command`
  killed by `surface_is_exactly_pqp_0115`; `door-no-pool-set-answers-argument` killed by
  `pool_commands_at_set_without_pool_answer_pqz_set_mismatch`; `route-missing-from-the-table` (a signing route
  added and not listed) killed by `signing_routes_table_is_complete`; `door-needs-pool-handle-for-tree-call`
  and `door-link-read-on-a-pool-handle` (the auditor's handle not asked), each killed by
  `each_command_with_its_handle_class`; `door-handle-class-unchecked` killed by
  `handle_class_told_before_typed_access` (R2-4).
- [ ] **Step 6: Commit** `pqz-pool L3 T22: pool command door and C ABI`.

### Task 23: Every signer wrapper (PQP-0115's last paragraph and its Change of 2026-12-09, PQP-0119, RFP-0004)

**Files:** Modify `clients/ua-cxx`, `clients/ua-qt`, `clients/ua-dart-frb`, `clients/ua-py`, `clients/ua-go`,
`clients/ua-cs`, each its library and its vector test (`ua-c` is Task 22's; `ua-dart` is Task 23b's).

**Interfaces:**
- Produces, per wrapper: **every pool call** of PQP-0115's list beside its PQZ calls (the builders and digests,
  the signing calls, the derivations, the delivery, the proving and reading calls, the view-key calls, the verdict
  assembly), with custody and the ABI and no cryptography; `ua-py`, `ua-go`, `ua-cs` and `ua-qt` through `ua-c`'s
  command door (controller call 10). Each wrapper in this task has a
  reader of the typed rows (`typed.json`, `typed-signer.json`, `auth.json`, the registry's request rows of
  `ua/payment_request.json`, the router's `UAPqzPoolExclude` rows, the `UAPqzPoolDepositHidden` envelope digest of
  `typed/typed_ops.json`, each read from its own file and generated once; P-21; fix round 2, R2-12), the derivation rows (`derive.json`,
  `seeds.json`, `viewkeys.json`) and the delivery rows (`delivery.json`, `requests.json`), and reads each refusal
  list as RFP-0004 states (every row, the count, the code through the wrapper's one code table, nothing produced;
  on a refusal before the key, the key-use counter at 0, RFP-0009; P-22). The counter is read in every wrapper
  that holds a key path (fix round 2, R2-13): its test build exposes the facade's test-only counter, the product
  build has no such export, and the landed row beside each refusal is the positive control (the counter at 1).
- Required (P-18; CLI-UAL-0005): the view-key bytes are a secret. Through a binding whose codec copies its arguments
  they enter and leave as the binding's Rust-owned secret buffer (`ua-dart-frb`: `SecretBytes`), never as a JSON
  string and never as a codec-copied byte list; in C and its dependents they sit in caller memory, which the header
  tells the caller to zeroize.
- Required (controller call 12; P-9; fix round 2, R2-7): the wrapper's purpose-and-digest door refuses both pool
  tags as `ua-rs` does, and a wrapper that exports an `msig` route taking a record refuses an unchecked
  `UAPaymentKemRecord` under `PURPOSE_PAYMENT_KEM` the same way (its test beside
  `pool_purposes_refused_on_the_digest_door`).

- [ ] **Step 1: Write the failing tests,** per wrapper, in its existing vector and wallet test files: the three
  row groups, each row through the wrapper's call; `refusal_rows_with_count`; one view-handle refusal through the
  wrapper; one proving and one reading call end to end against an `entries.json` row; `surface_is_full` (the
  wrapper's pool commands equal Task 22's list, read from it, not written by hand);
  `view_key_bytes_cross_as_a_secret_buffer` (`ua-dart-frb`: the parameter and return types of the export and the
  import, read from the generated binding; P-18); `pool_purposes_refused_on_the_digest_door` (the checked pool
  call as the control; P-9).
- [ ] **Steps 2–4:** red (the calls are absent); implement, one commit per wrapper; G-wrappers; after the `dotnet`
  run, `dotnet build-server shutdown`.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`; RFP's §6, on a scratch copy of the files, not the tree): one row's code
  replaced by another valid code, and one row appended with an unknown shape: each wrapper's reader goes red (the
  code assertion; the count assertion); a row's outcome removed, a refusal row removed, a boundary's accept twin
  made a refusal: red each (P-22); one pool command dropped from the wrapper: `surface_is_full` red. A wrapper's
  toolchain that its shard needs is added to `.github/workflows/mutants.yml` with its commit.
- [ ] **Step 6: Commit** per wrapper `pqz-pool L3 T23: <wrapper> pool calls and rows`.

### Task 23b: `ua-dart`: the pool's builders, digests and display check in Dart; no secret in Dart (PQP-0115's Change of 2026-12-14)

**Files:** Modify `clients/ua-dart/` (its library and tests; no native code is linked), `clients/ua-dart-frb/` (the
test of the signing path below only), `.github/workflows/ci.yml` (a `ua-dart` job, if none runs the header's
commands).

**No secret in Dart** (owner 2026-12-14, PQP-0115's Change of that date, which replaces the Dart implementations its
Change of 2026-12-09 named; P-8). `ua-dart` builds the pool structs, both digests of each and the display check, and
nothing else of the pool. No seed, no value derived from it, no KEM secret and no signing key lives on the Dart heap:
the derivations and the key chain, the payment KEM key, the delivery's seal and open, the creator memo, the wire
forms' checks, the view keys, every signature, every proof and every reading call are `ua-dart-frb`'s (Rust, through
`ua-rs`; Task 23), where a secret stays Rust-owned and never crosses the bridge's codec (CLI-UAL-0005). `ua-dart`
neither proves nor reads the pool (the owner's ruling, stated directly). On the web the pool runs through `ua-rs`
compiled to wasm, the PLANNED browser binding, which no task of this plan builds.

**Required properties:** `ua-dart` implements in Dart, and offers under its pool calls: the builders and both digests
of every struct of PQP-0109, of `UAPqzPoolExclude` and of `PqzPoolCustody`, from named fields, byte-equal to
`clientkeys`' rows (the typehash, `ctx`, the signed digest, the `uaMessage` digest, an unbound `relayer` and
`feeRecipient` zeroed, a nested hash built from the bytes and never taken from the caller); the display check of
PQP-0114 for every row of its table (each shown term against the struct's decoded named field; a differing term
refused, no digest returned). Each is held to the same rows as `ua-rs` through a reader of its own, nothing taken on
trust from another reader: every row of the typed lists (`typed.json`, `typed-signer.json`, `auth.json`, the
registry's request rows of `ua/payment_request.json`, the router's `UAPqzPoolExclude` rows and the
`UAPqzPoolDepositHidden` envelope digest of `typed/typed_ops.json`; fix round 2, R2-12), every
refusal row of them with its exact code and nothing produced, each list's count asserted, at each pool set. The
package has **no** call that takes, returns or derives a secret (a seed, a derived key, a KEM secret, a signing key)
and none that signs, derives, seals, opens, proves or decrypts; it gains no pool hash, KEM or AEAD code. **The path
through `ua-dart-frb`:** for every signing row, the digest `ua-dart` builds from the row's named fields is the digest
`ua-dart-frb`'s signing call signs for the same fields (the signature that call returns verifies under the row's key
over `ua-dart`'s digest). Task 25 records the readers for both packages under RFP-0008.

**Added (spec fix of 2026-12-14, the twin of the Zether design's Codex full read, A-3).** PQP-0115's Change of 2026-12-14: the Dart builders and both digests also cover the two
payment records PQP-0112's table signs, `UAPaymentKemRecord` and `UAPaymentRequestRecord` (rows
`smartcontracts/vectors/ua/payment_request.json`, family 2, the zero and the non-zero `kemPkHash` among them), and
`PqzPoolCustodyDeposit`. Test: `payment_record_digests_built_in_dart` (byte-equal to the rows; the signature
`ua-dart-frb` returns verifies over them). Mutant: one on the request record's `kemPkHash` word, killed by the
non-zero row.

- [ ] **Step 1: red first.** One reader test per list, written before any implementation and shown failing on the
  missing call (the failing output kept in the task's record): the typed rows (every struct's typehash and every row's
  digests, the row with a non-zero unbound `relayer` among them, each list's count asserted); the display rows (per
  row of PQP-0114's table the equal terms giving the digest, and one differing term refused with no digest returned);
  `dart_holds_no_secret` (the package's exported names, listed by the test from the library, hold no signing,
  derivation, KEM, seal, open, proving or reading call and no call with a seed, key or secret parameter; its
  dependency list holds no KEM, AEAD or signature package; a scratch export of one such call is the positive control);
  in `ua-dart-frb`'s test, the signing path: per signing row, the frb signature verified over the digest `ua-dart`
  built, and a field changed on the Dart side only giving a digest the signature does not verify over.
- [ ] **Step 2:** implement, one part per commit (the builders, the digests, the display check), each turning its rows
  green and no other.
- [ ] **Step 3:** green; G-wrappers' per-task part for `ua-dart` and `ua-dart-frb`, at the default pool set's rows (the
  other pool sets' rows at G4's end; R3-7); G-fmt for Dart.
  The signing-path test in `ua-dart-frb` is written and run only after Task 23's `ua-dart-frb` commit (its signing
  calls); the Dart-only parts run beside Task 23. The Dart toolchain is added to `.github/workflows/mutants.yml` for
  this task's shard.
- [ ] **Step 4: Mutants** (`POOL_TASK=23b`, through `scripts/mutant_guard.py`), in the Dart source: one typehash's
  field order swapped; an unbound `relayer` kept (the canonicalisation dropped); a nested hash taken from the caller
  in place of the bytes; the custody digest under the token's domain; the `uaMessage` digest under another purpose;
  the display check: one `disp-<row>-unchecked` per row of PQP-0114's table and one that returns the digest beside the
  refusal; a signing call exported from the package (`dart_holds_no_secret` red); each killed by a named row or test;
  and one row's outcome replaced in a scratch copy of a list (the reader red).
- [ ] **Step 5: Commit** per part `pqz-pool L3 T23b: ua-dart <part>`.

Closes: PQP-0115's Change of 2026-12-14 for `ua-dart`.

### Task 24: wasm32 and the CI cells (PQP-0115; CLI-UAL-0066's harness)

**Files:** Modify `clients/ua-rs/tests/fndsa/wasm/` (the crate, `run.sh`, `run.cjs`), `.github/workflows/ci.yml`.

- [ ] **Step 1:** the harness crate takes `pqz` and one `pqz-set-<set>` per run, at the three pool sets (on `dev`
  it builds `ua-rs` with `vectors` alone), and the pool module compiles for wasm32 (controller call 13; P-8). The
  wasm32 run gains the derivation and delivery rows under Node: `seeds_rows`, `viewkey_rows`, `request_rows`,
  `resend_rows` and `delivery_rows`, each with its refusal list (P-23); shown red once with one row's expected
  value changed in a scratch copy, a mutant of the task's list run through `scripts/mutant_guard.py` (P-25). The
  run is the harness's, under `vectors`: it is not the PLANNED browser binding and no product secret crosses its
  JS boundary.
- [ ] **Step 2:** `ci.yml`: the `ua-rs` matrix runs the pool tests in the default cell, the `pqz-n2048` cell and
  a new `pqz-n2560` cell (`wallet,zether,pqz,pqz-set-n2560-kmax16384,mlock`, with and without `vectors`) and a
  new `pqz-n2816` cell (G-nopool: the build and controller call 8's tests; P-20); the
  wasm job runs the new rows; `clientkeys`' job runs `pqz-pool-vectors.mjs --check`; the header lists each.
- [ ] **Step 3:** run locally what CI will: `./run.sh` in the wasm directory, directly (it calls `scripts/capped`
  itself; a second cap around it waits for the work tree's own slot; P-25), with the pinned `wasm-bindgen-cli`
  0.2.130; G-sets, G-nopool, G-wasm; then G4's end.
- [ ] **Step 4: Commit** `pqz-pool L3 T24: wasm32 rows and CI cells`.

## Part F — release and round end

### Task 25: Docs, the vectors README, S6's lines

**Files:** Modify `smartcontracts/vectors/README.md` (the `pqz-pool/` row: the four stages, their files and
readers), `docs/clients/ua-libraries.md`, `docs/clients/signers-clientkeys.md`; Create the `docs/decisions/<ID>.md`
entries of the rules that move into the component docs; Modify `scripts/vector_refusals.py` or the round's record
(controller call 4).

- [ ] **Step 1:** each built rule of the L3 spec gets its text in its component doc, tagged BUILT, **UNAUDITED**,
  with its decision entry (`scripts/decisions_split.py` keeps the index); the spec's status line says what is
  built.
- [ ] **Step 2:** the refusal lists of this plan: their lines in RFP-0008's table, or the same lines in
  `runs/2026-12-09-pqz-pool-l3-refusal-lists.txt` for S6's round; one reader per signer named in each line, `ua-c`
  among them. Under [PQP-0115's Change of 2026-12-14](../specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0115),
  name Task 23b's own `ua-dart` reader for each public struct builder, digest and display check. For every
  other pool operation record `no entry point` for `ua-dart` and name Task 23's `ua-dart-frb` reader (P-8, P-22).
- [ ] **Step 3:** G-docs, `python3 scripts/test_docs_check.py`, G-fmt.
- [ ] **Step 4: Commit** `pqz-pool L3 T25: docs and vector index`.

### Task 26: The round end: the review, then the matrix on CI

- [ ] **Step 1: The mutant ledger:** every task's record present, no survivor, no "killed elsewhere"; one summary
  `runs/2026-12-09-pqz-pool-l3-mutants-summary.txt` (`task | commit | mutants | killed`). These are the tasks' own
  local runs; the whole list runs once more on CI in Step 5.
- [ ] **Step 2: The review** (the skill `scaas-review`; [ARCH-POS-0022](../../review.md#ARCH-POS-0022)): a fresh
  Fable agent, then Codex for cryptography; one area per layer touched (`ua-rs`, `clientkeys` and the vectors,
  the wrappers), a cross-layer area (the rows against L0's and L2's), a cryptography area (the branches, the
  payout randomness, the delivery, the view keys) and an adversarial area (Review Focus 1 … 5). Each P0 – P2 is
  verified by a fresh Fable agent before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); the loop runs until no P0 – P2 is open.
- [ ] **Step 3: Local, what CI does not run:** nothing of this layer needs Docker or a localnet; the opt-in anvil
  test of `pqz-read` (`cargo test --test pqz_read --bin pqz-read -- --include-ignored`) through `scripts/capped`.
- [ ] **Step 4: Scan, then push** (P-20; the order is scan, the owner's word, push, dispatch): the outgoing diff
  scanned for secrets (the JSON rows and `runs/` included; the test mnemonic and KEM test keys are public test
  values and are named as such in their files), the hits read, then the push as a separate step by explicit SHA,
  on the owner's word.
- [ ] **Step 5: On CI, on the pushed tree** ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)), two manual
  dispatches: the full matrix, `gh workflow run ci.yml --ref pqz-pool-l3 -f full=ci-full`; and the whole mutant
  list, sharded by task, `gh workflow run mutants.yml --ref pqz-pool-l3 -f
  runner=runs/2026-12-09-pqz-pool-l3-mutants.py -f selector=POOL_TASK -f tasks=all`. Their tables and URLs go to
  `runs/2026-12-09-pqz-pool-l3-round.txt`, in commits that hold only `runs/` summary files. A red job or a
  survivor is a finding, fixed, then both again; any other edit restarts this step.
- [ ] **Step 6:** report to the owner, only when both runs show `conclusion = success` on one `headSha` and
  `git diff --name-only <headSha> HEAD` lists Step 5's summary files and nothing else: the SHAs, both runs, the
  open points still open. No merge.

## Execution notes

- **Order** (edges added by the plan review, P-17; "25d" and "4b" are L2's tasks, merged before Task 0). Task 0 first.
  Part B: 1 → 2 (Task 1's first commit declares the module: `F/mod.rs` with its `mod` line and `pub mod pqz_pool` in
  `facade/mod.rs`); 4 after 2; 3 after 2 and 4; 5 after 1 and 3 (Task 3 creates the script's stage `forms`, Task 5 extends it; fix round
  2, R2-8); 6 after 4 and 5; 7 after 6; 8 after 4; 10 after 1; 11 after
  2 (it begins the stage `signed`); 9 after 4, 6 and 11. Part C, after G1's end: 12 → 13 → 14 → 15 (one file,
  `F/prove.rs`). Part D, after G2's end: 16 → 17 → 18 → 19 (one file, `F/read.rs`); 20 after 9 and 13; 21 after 11, 15
  and 19 (it extends the stage `signed` and shares Task 19's self-test). Part E, after G3's end: 22 after 7, 9, 19, 20
  and 21; 23 and 23b after 22, 23b's signing-path test after Task 23's `ua-dart-frb` commit; 24 after both. Part F
  last. A test that needs a later task's call is that later task's test.
- **In parallel** (separate agents, one worktree each or `git commit --only` in one): once 1 and 2 are in, {4 → 3 → 5 → 6 → 7}, with {8} beside it once 4 is in, and {10}, {11}; {9} once 4, 6 and 11
  are in (the schedule follows the order above; R2-8); Task 20 beside 16 → 19; the six wrappers of Task 23 and Task 23b's
  Dart-only parts. Two tasks that edit `CK/scripts/pqz-pool-vectors.mjs` (1, 3, 5, 8, 11, 9, 21) do not run in
  parallel: one writer for the script.
- **Gates** (ARCH-POS-0043): each task runs red first, its own tests, its mutants and the build, in its own commit;
  each group G1 … G4 (§ Gate recipes) runs, once at its end, every recipe but G-round in every cell and every pin it
  moved; the
  full matrix and the whole mutant list run once, on CI, at Task 26.
- **One capped slot per work tree**; the three set cells of G-sets run one after another in a work tree.
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open points; it does not
  choose. A task that needs a change under `pqz-core/` or in a contract stops likewise.
- **The pqz gate is not run by this plan** (no file of its paths is edited: the all-sets pool hash is L2 Task 4b's,
  under L2's gate; P-16). L0's `pqz-vectors --check` and
  `pqz_kat.py --check` stay green by construction: Task 26's matrix shows it.

## Out of scope, with the reason

| Item | Why |
|---|---|
| PQP-0091, PQP-0092 beyond the per-record calls; PQP-0093; PQP-0096 … PQP-0105 but PQP-0099's function; PQP-0116 … PQP-0118 | L4, the SDK |
| the dedication refusals and their store | L4 (PQP-0116, PQP-0117); `ua-rs` carries the entries and checks the count and the list's form |
| the calldata of the pool entries, quotes, gas rows | L4; the contract's ABI is L2's |
| the verdict wire file (S5), the lifecycle machine (S3), the trace tests (S4) | the service, L4, the node; see "The cross-layer specs" |
| `scripts/vector_refusals.py`, the outcome fields and readers of today's lists | S6's own round |
| the Zether pool's signer layer | its own plan; PQZ ≠ Zether |
| other chain families | PLANNED (PQP-0108) |
| the SDK's generated bindings (UniFFI, `flutter_rust_bridge`) | L6 (PQP-0125) |
| the browser binding of `ua-rs` (wasm-bindgen; opaque handles over the wasm memory) | PLANNED (owner 2026-12-14, PQP-0115's Change); it names where the pool runs on the web and builds nothing |
| closing the signer's purpose-and-digest and finished-message routes for a shared purpose, and a native key's opt-in doors (a raw digest, a raw message, typed data under `Expect::Any`) | the signer's general surface (CLI-UAL-0017, CLI-UAL-0013, CLI-SGN-0040); controller call 12, classes (c) and (d) |
| a fuzz target per pool command | not asked by the spec; the commands sit behind the facade's existing bounded reader |

## Rulings applied (owner 2026-12-09)

The open points this plan listed, as ruled; each is applied in the tasks named. The numbers are the rulings'.

- **Ruling 1, build order (was open point 1).** No early start: no task starts before L2 is merged and reviewed
  clean (PQP-0107 as written). Applied: § Prerequisites; Task 0's Step 1 stands as written.
- **Ruling 2, where a received note's `ρ` and `seedLeg` are kept (was open point 4).** `ua-rs` returns a sealed
  box, in the way of `seal_balance_cache`; the caller stores it; no user profile is needed (PQP-0112's and
  PQP-0117's Changes). Applied: Tasks 16, 18.
- **Ruling 3, the wrappers (was open point 6).** `ua-py`, `ua-go`, `ua-cs`, `ua-qt` and `ua-dart` all get the full
  pool calls; `ua-dart` implements signing, derivation and delivery in Dart (PQP-0115's Change). Applied: Task 23,
  the new Task 23b. Its clause on `ua-dart` is replaced by the rulings of 2026-12-14, below.
- **Ruling 4, `PqzVerifyRequest`'s pool rows (was open point 2).** Written at L3, its signed stage; Task 21 builds
  now; `requestId`'s first implementation is L3 (PQP-0119's Change). Applied: Task 21, § Prerequisites.

**Rulings of 2026-12-13 and 2026-12-14** (recorded in the specs' Changes of those days; P-1, P-8, P-16):

- **The request record's `kemPkHash`** (owner 2026-12-13; ZAP-0054, PQP-0090, PQP-0115). Applied: Tasks 6, 7, 9 and
  20, each after L2 Task 25d.
- **Every `pqz` build carries the pool hash of all three pool sets** (owner 2026-12-13, Q1; PQP-0126). Built by L2
  Task 4b, a core change that plan carries (moved there 2026-12-14); consumed by Tasks 1 and 3.
- **`ua-dart` holds no secret** (owner 2026-12-14; PQP-0115's Change of that date; it replaces ruling 3's clause on
  `ua-dart`). `ua-dart` builds the pool structs, both digests and the display check in Dart; no seed, KEM secret or
  signing key lives on the Dart heap; the derivations, the delivery and every signature go through `ua-dart-frb`
  (Rust). `ua-dart` neither proves nor reads the pool: open point 1 is settled by it. Applied: Task 23b, Task 25.
- **The web** (owner 2026-12-14). On the web, for a JS client and for Dart compiled to the web alike, the pool runs
  through `ua-rs` compiled to wasm: the wasm-bindgen browser binding, PLANNED, which Dart reaches through
  `dart:js_interop`. A secret stays in the wasm linear memory behind an opaque handle; only public data crosses the JS
  or Dart boundary. No task of this plan builds the binding; Task 24's wasm32 run is the harness's (controller call
  13).

Answered by controller calls (grounded in existing rules; the owner may override each): a build at
`n2816-kmax65536` answers `PqzSetMismatch` (was open point 5; controller call 8); the registration carries both KEM
families (was open point 3; controller call 9).

## Open points for the owner

1. **`ua-dart` and the proving and reading calls**: settled by the owner (2026-12-14, stated directly): `ua-dart`
   neither proves nor reads the pool. The point asked whether `ua-dart` proves in Dart too (reading a) or leaves the
   proof lists to `ua-dart-frb` (reading b): reading (b), and the scan's open is `ua-dart-frb`'s too; on the web the
   pool runs through `ua-rs` compiled to wasm (§ Rulings applied). Task 23b builds accordingly.
2. **Derivation and the view-key export at `n2816-kmax65536`** (round-2 reread P2-3). Q1 makes every `pqz` build
   carry all three pool sets' hash constants; controller call 8 makes every pool command of the
   `n2816-kmax65536` build answer `PqzSetMismatch`. Reading (a): call 8 stays whole, and that build carries the
   constants but exports nothing (Task 1's test as written). Reading (b): call 8 exempts derivation and the view-key
   export, so that build exports the same bytes as the others. Task 1 builds reading (a) until the owner rules.

## Appendix: every rule of the L3 spec, and its task

| Rule | Subject | Task |
|---|---|---|
| PQP-0064 | the payout's parent seed, the guarded seal, its pins | 12 (rows in 1) |
| PQP-0090 | the derivation table, `W_s`, widths, the chain | 1; the branches in the key worker 2; the `msig` and group rule 2, 4 |
| PQP-0090 | the same-seed check, the bundle check, the published request's check before signing | 6 |
| PQP-0090 | the custody attestation and its vectors | 9 |
| PQP-0126 | tiers and handles | 2 |
| PQP-0126 | export, import, wire form, dedication entries' count and form | 3; the history test by tier 16, 17 |
| PQP-0112 | the signature table: public deposit, ragequit, ASP root | 11; step 1 13; the envelope and the exclusion 20; the payment KEM rows 4; the published request 6; custody 9; the verifier request 21 |
| PQP-0112 | inside the key worker; proving; the salt | 2, 12 … 15 |
| PQP-0112 | the reading calls; a pool payout's location | 16 … 19 |
| PQP-0113 | the verifier request by class; the assembly is pure | 21 |
| PQP-0114 | what is checked before each signature | 11, 13, 20, 21; the export's row 3, its publish step for every form 20; the cooperative ragequit 15 |
| PQP-0115 | the surface and nothing else | 22 |
| PQP-0115 | the entry at registration | 4 |
| PQP-0115 | the public tree calls | 10 |
| PQP-0115 | the wire forms; the published-request check | 5, 7 |
| PQP-0115 | the tests of review U-13 | each guard's task, its negative and its mutant |
| PQP-0115 | wasm32; every wrapper | 24, 23, 23b (`ua-dart`: builders, digests and the display check only, its Change of 2026-12-14) |
| PQP-0115 | the request's own `kemPkHash` and `KemHashMismatch` | 6, 7; its custody and display 9, 20 |
| PQP-0115 | the payer's bundle checks; `k = 0` refused | 5, 6, 7, 8 |
| PQP-0112 | the kept entries' key, the box's key and form, its bound (controller call 11), the recheck | 16, 18 |
| PQP-0112 | the auditor's sink read; a payout's location without `nf`, `auditorEpoch`; the self-test first | 19, 21 |
| PQP-0112 | the packed fields beside the expanded statement | 14, 15, 19, 21 |
| PQP-0113 | `disclose` of a pool payout; the signer's form per row | 21 (controller call 5) |
| PQP-0114 | the confirmed pass | 14 |
| PQP-0126 | the import's `check`; one pool per version over every chain; every build computes all six | 3; L2 Task 4b |
| PQP-0119 (overview) | the derivation, delivery and typed rows of this layer | 1, 3, 5, 8, 9, 11, 21 (controller call 1) |
