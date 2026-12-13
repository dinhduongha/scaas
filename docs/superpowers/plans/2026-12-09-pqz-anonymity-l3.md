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

**Status:** PLAN, not started (2026-12-09). The spec is SPECIFIED and not reviewed; nothing of L3 is built. Every
derivation, key tier, seal and proof call this plan builds is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: the Zether pool's signer layer has its own plan;
the pieces the two share are named in controller call 6.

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
| `poolScan`, `poolRecover`, `poolImport`, `poolLinkRead` over raw words | the pages, the traversal, checkpoints, the merge of a resend with a scanned note, balances (L4, PQP-0091, PQP-0092) |
| the public tree calls; the verdict assembly (PQP-0099) as a pure function | the verdict request, its renewal, the `eth_call` that checks an assembled verdict (L4, PQP-0096 … PQP-0105) |
| every `ua-*` wrapper's calls and row readers | the SDK's generated bindings an app uses (L6, PQP-0125) |

## Prerequisites

**The rule as stated** (PQP-0107, build order (b); the L3 spec's "Build when"): L3 is built once L2 is merged and
reviewed clean. L2 is the [L2 plan](2026-12-05-pqz-anonymity-l2.md); its Part S is in `dev`, its Tasks 0, 1 and
4 … 28 are not built. L2 itself waits for L0, L1 and the calibration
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
| the token's pinned typehashes equal to `typed.json`'s; the common checks' order | **L2** Task 8 | Task 11's closing step |
| `UAPqzPoolDepositHidden`'s row in `smartcontracts/vectors/typed/typed_ops.json` and the entry `mtxPoolDepositHidden` | **L2** Task 10 | Task 20 |
| `vectors/pqz-pool/<set>/{entries-fixture,entries}.json`: per token an ordered script of calls with each call's named arguments, statement, fixed-seed proof, leaf and root | **L2** Task 9 | Tasks 13 … 15 (the entry-bound step), 16 … 19 |
| the statement views (`pool…Statement`), byte-equal to the Rust builder | **L2** Tasks 10 … 17 | Task 21 |
| the pool payout's stored ciphertext (a pool `entryRef`, PQP-0027) | **L2** Task 14 | Task 19 |
| `PqzSet.HAS_POOL`, `POOL_MERGED_WITHDRAW` per set | L0 Task 4, L2 Prerequisites | Tasks 0, 14 |
| `PqzVerifyRequest`'s typed rows per pool class | this plan: the stage `signed` (ruling 4; PQP-0119's Change of 2026-12-09) | Task 21 |

**No early start** (owner 2026-12-09, ruling 1): no task of this plan starts before L2 is merged into `dev` and
reviewed clean, whatever it consumes; the plan starts at Task 0 after L2. The owner's rulings of 2026-12-09 on this
plan's open points are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)); the specs are read with
their Changes of that day (branch `specs-l2-l7` at `11fbe1b27`).

**What waits for this plan:** L4, the SDK (PQP-0107). The node and the verifier service wait for nothing here.

## The cross-layer specs: what lands in L3

| Spec | In `ua-rs` and the vectors it reads | Left to its layer |
|---|---|---|
| S6 refusal parity (RFP-0001 … RFP-0009) | every refusal list this plan adds records each row's outcome under `error` (a code of the wallet surface: `Argument`, `PolicyRefused`, `AnonRequestUnverified`, `PqzSetMismatch`, `KeyRevoked`), written by `clientkeys`' generator from its own answer (RFP-0001 … RFP-0003); each boundary row has its accept twin in the same file (RFP-0006); every reader runs every row, asserts the list's length, the code and that nothing was produced, and holds no outcome table of its own (RFP-0004, RFP-0005); on the decrypting commands a refusal before the key is the one code `Argument` and the reader asserts the key unused (RFP-0009); a difference found between `clientkeys` and `ua-rs` becomes a shared row first (RFP-0007) | `scripts/vector_refusals.py` and its table, the outcome fields of today's lists (§5.3), the readers of the existing lists: S6's own round. Controller call 4 says how this plan's lists join the table |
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
- **Explicit parameters:** every command takes named, typed fields; only a proof, a ciphertext, a key and a
  signature stay bytes. A form that comes from another party (a payment request, a resend, a view key) is checked
  by length before any parse (PQP-0115).
- **Interfaces are stated as properties and their tests.** No task fixes a function signature; the spec's call
  names (`poolScan`, `poolRecover`, `poolImport`, `poolLinkRead`, `poolViewKeyExport`, `poolViewKeyImport`) are the
  commands' names.
- **Vectors:** rows are written by `clients/clientkeys/scripts/pqz-pool-vectors.mjs` in new stages (controller call
  1), read in place, never edited. A new row lands with `clientkeys`' test and `ua-rs`' reader in one commit; the
  wrappers' readers land in Task 23, before the branch is offered for merge. A row changed after Task 23 moves
  every reader in that commit.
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

Sized to the change (AGENTS.md "Verify"; the round rule of 2026-11-18: a task runs its own suites and mutants, the
full matrix runs once at the round's end).

- **G-ua** (every task of Parts B … E): from `clients/ua-rs`, `../../scripts/capped cargo test --locked --test
  <the task's test files>`, the same with `--features vectors`, then `../../scripts/capped cargo clippy --locked
  --all-targets -- -D warnings` and the same with `--features vectors`.
- **G-sets** (Tasks 1, 2, 10, 12 … 19, whose bytes differ per set): G-ua's tests at the two other pool sets,
  `--no-default-features --features wallet,zether,pqz,pqz-set-<set>,mlock` with and without `vectors`.
- **G-facade** (every task that edits `src/facade/pqz.rs`, `pqz_path.rs` or `wallet/{eip712,policy}.rs`): the
  existing suites those files hold, `--test facade_pqz --test facade_pqz_state --test facade_pqz_proof --test
  no_oracle --test wallet_typed --test entries --test sign_scaas`, default and `vectors`.
- **G-ck:** `cd clients/clientkeys && node scripts/pqz-pool-vectors.mjs --check && ../../scripts/capped npm test`.
- **G-wrappers** (Tasks 22, 23, 23b): each `ua-*` job's commands as the header of `.github/workflows/ci.yml` lists
  them, each through `scripts/capped`.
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
| `F/mod.rs` | the module, its command table (names, per-command field allow-lists), the three handle types | 2, 22 |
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
| `CK/src/pqz-pool.js`, `CK/scripts/pqz-pool-vectors.mjs`, `CK/test/pqz-pool-{seeds,forms,delivery,signed}.test.js` | the stages `seeds`, `forms`, `delivery`, `signed`, each with its `inputs` and `--check` | 1, 3, 5, 8, 9, 11, 21 |
| `V/seeds.json`, `V/viewkeys.json`, `V/requests.json`, `V/delivery.json`, `V/typed-signer.json` | the generated rows (controller call 1) | the same |
| `clients/ua-c/src/lib.rs`, `include/`, `cbindgen.toml`; `clients/ua-{cxx,qt,dart-frb,py,go,cs}` | the commands through the C ABI, the status codes appended, each wrapper's calls and row readers | 22, 23 |
| `clients/ua-dart` | the pool's signing, derivations and delivery in Dart, their row readers (PQP-0115's Change of 2026-12-09) | 23b |
| `clients/ua-rs/tests/fndsa/wasm/` | the wasm32 run gains the derivation and delivery rows | 24 |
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
3. **The pool commands join the facade's existing command door** (named-field JSON, the bounded reader, a
   per-command allow-list), so the four Rust wrappers and `ua-c`'s dependents reach them with no new ABI function
   but the handle constructors. New error codes are appended to `ua-c`'s status table; no existing number moves.
4. **S6's table.** If `scripts/vector_refusals.py` exists at Task 0, each task that adds a refusal list adds its
   line (file, JSON path, class, `error`, the code vocabulary, one reader per signer) in the same commit. If it
   does not, Task 25 writes the lines into the round's record for S6's round to take; the lists follow
   RFP-0001 … RFP-0007 and RFP-0009 either way.
5. **Signatures in rows.** A row of `typed-signer.json` carries the struct's named fields, its `hashStruct`, the
   digest under its domain and the `uaMessage` the UA signs. Its signature is compared byte for byte only where
   the kind signs deterministically under `vectors`; for every kind the reader verifies it with the existing
   verifier (`src/verify.rs`, `src/pq.rs`).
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
10. **`ua-py`, `ua-go`, `ua-cs` and `ua-qt` reach the pool through `ua-c`'s command door** (controller call 3);
    only `ua-dart` carries implementations of its own (Task 23b), as the ruling names it alone.

## Part A — entry

### Task 0: The entry gate

**Files:** Create `runs/2026-12-09-pqz-pool-l3-entry.txt`.

- [ ] **Step 1:** on the branch's base: L0, L1 and L2 merged into `dev` (their merge SHAs recorded), each reviewed
  clean per its plan's round end.
- [ ] **Step 2:** every artefact of "What L3 consumes" present: one line per row, the file or symbol and the
  commit that added it. A missing row stops the plan.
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

**Files:** Create `F/derive.rs`, `T/pqz_pool_seeds.rs`, `CK/test/pqz-pool-seeds.test.js`; Modify `CK/src/pqz-pool.js`,
`CK/scripts/pqz-pool-vectors.mjs` (stage `seeds`); Create (generated) `V/seeds.json` at the three pool sets; Modify
`pqzh-ligero`'s pool hash (L0's module) for the all-sets constants below.

**First, the pool hash of all three sets in every build** (owner 2026-12-13, Q1; PQP-0126 "Every build computes all
six"). Required properties: every `pqz` build of `ua-rs` carries the pool hash constants (modulus and generated
constants, both matrices) of `n2304-kmax4096`, `n2560-kmax16384` and `n2048-kmax1024`, public constants only; the
prover and verifier of a build stay the one set it links; the verify path of the Nethermind plugin is not touched (no
file it compiles changes behaviour; its own tests and the plugin's KATs unchanged). Tests: `all_sets_hash_in_every_build`
(at each of the three pool-set builds, the six instances' `o` and `ak` of one fixed seed equal across builds: an export
byte-identical from every one; at the `n2816-kmax65536` build, which controller call 8 gives no pool command, the
carried constants byte-identical to the other builds', read in the library, while its pool commands answer
`PqzSetMismatch` as Task 22 pins; open point 2 asks whether call 8 exempts derivation and the view-key export there); `active_set_constants_identical` (the build's own set's constants byte-identical to
the one-set constants before the change, the positive control that nothing of the linked set moved). The edit is in
`pqzh/ligero/src`, so AGENTS.md's gate rule for that path applies (affected steps now; the full gate once, on the
round's final core tree).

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
  `ua-rs`: `seeds_rows` (every row, the count asserted); `branch_of_every_row` (each table line recomputed with
  each of the two other branches differs from the row: 2 negatives per line beside the row as control);
  `w_rejects_words_at_q` (a block whose masked word equals `q` is skipped; the row built to hit it at each set);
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
- [ ] **Step 6: Commit** `pqz-pool L3 T1: pool seed derivations and key chain, stage seeds (PQP-0090)`; the all-sets
  pool hash is its own earlier commit, `pqz-pool L3 T1: the pool hash of all three sets in every build (PQP-0126, Q1)`,
  with its mutant `hash-one-set-only` (the build's set only) killed by `all_sets_hash_in_every_build`.

Closes: PQP-0090's table, field elements and widths.

### Task 2: The three tiers in the key worker (PQP-0126's table, PQP-0112 "inside the key worker")

**Files:** Create `F/mod.rs`, `F/keys.rs`, `T/pqz_pool_tiers.rs`; Modify `clients/ua-rs/src/facade/mod.rs`,
`src/wallet/mod.rs`.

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
- [ ] **Steps 2–4:** red (the handle types are absent); implement; G-ua, G-sets, G-facade.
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
- Consumes: Tasks 1, 2; the registry's `paymentKemAt` / `paymentKemVersions` records as raw words handed by the
  caller, with the caller's statement that its reads agreed (ARCH-POS-0015's decryption-read rule is L4's to
  meet; `ua-rs` refuses when the statement is absent).
- Produces: `poolViewKeyExport` and `poolViewKeyImport` with PQP-0126's wire form (the fixed length by `scope` and
  the count, checked before any parse). Properties: no handle exports a tier or scope above its own; the export
  answers only when the shown terms the caller confirmed (tier, UA, scope and version, the dedication entries)
  equal what it would export; an import keeps nothing on a refusal; the bytes' `ua` equals the UA the caller names, else `Argument` (round-3 reread P3-2); every key word `< q` of its set; the carried
  KEM key rebuilds the registered `kemPkHash` (a per-version key: its version; a shared or full key: at least one
  listed version, the others reported as outside the key); at most 1,024 entries, per chain at most one version
  per pool and one pool per version, a scope-1 entry naming another version refused; entries carried byte for
  byte. Rows: the three exportable forms with entries, and each malformed form with `error: "Argument"` and its
  accept twin (an import naming another UA than the bytes' among them).

**Restated from the spec (round 2):** PQP-0126 (verdict P-1): `poolViewKeyImport` returns the `check` it recomputed beside the handle; the export returns and shows its bytes' `check` (all 32 bytes, 64 hex digits; PQP-0114's row); a handle's own export (a full handle's incoming key, a shared handle's per-version one) does the same. The confirmation and its refusal `ViewKeyCheckUnconfirmed` are the SDK's (PQP-0116, PQP-0117; L4 Task 16), not this layer's. Test: an export with `o` replaced by another canonical word, the KEM material genuine and `check` recomputed over the changed bytes, imports, and the returned `check` differs from the one the export's row showed, the genuine bytes returning the shown value as control.

- [ ] **Step 1: Write the failing tests:** `viewkey_rows` and `viewkey_refusals` (RFP-0004's three assertions);
  `view_key_fields_by_tier` (each form's exact fields against values computed from `seeds.json`, none a value of
  a higher tier, scope or the spend branch; the spend handle as issuer); `export_refused_unconfirmed` and
  `export_refused_on_changed_term` (one term changed per case); `no_export_above_own_tier` (full → full refused
  from an incoming handle; incoming from a full handle accepted); `import_length_before_parse` (one byte short and
  long, the parser's entry counter at 0); `import_word_at_q_refused`; `per_version_import_off_record_refused`;
  `shared_import_no_listed_version_refused`; `two_seed_msig_shared_key` (A's versions covered, B's reported
  outside); `dedications_1024_accepted_1025_refused` at export and at import; `dedication_list_form` (two versions
  for one pool; one version for two tokens of one chain); `dedications_byte_for_byte`.
- [ ] **Steps 2–4:** red; implement; stage `forms`, G-ck, G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `export-skips-confirmation` killed by `export_refused_unconfirmed`;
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
  `sealedNote`), refused by length before any parse. Rows: each form, and per field one byte short and one byte
  long, a `bundle` on a note-only request, `family ≠ 2`, an `a_k` word equal to `q`; each refusal `error:
  "Argument"` beside its accept twin.

- [ ] **Step 1: Write the failing tests:** `request_rows`, `resend_rows`, `wire_refusals` (every row, the count,
  the code, nothing returned); `length_checked_before_parse` (the field parser's counter at 0 on every length
  refusal); `ak_word_at_q_refused_below_q_accepted`; `sentinels_accepted` (`depositNo = 2^64 − 1`, `leafIndex =
  2^32 − 1`).
- [ ] **Steps 2–4:** red; implement; G-ck, G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `wire-kempk-length-any`, `wire-sealednote-length-any` and
  `wire-bundle-on-note-only` each killed by `wire_refusals` on the named row; `wire-ak-allows-q` killed by
  `ak_word_at_q_refused_below_q_accepted`.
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
  issued otherwise. The payer's side: `a_k` words `< q`, `kemPk` against `kemPkHash`, the chain word and the
  token; a note-only request refused for a hidden PQZ-account payout before any proving call.

**Restated from the spec (round 2):** The published request's `kemPkHash` (ZAP-0054, owner 2026-12-13; PQP-0090): by default the hash of the rebuilt key; the issuing handle signs a zero one only when the caller asks for it and no other value; an `msig` cosigner accepts zero or the hash of the version's registered record (round-2 reread Q2-4). L2 Task 25d is its prerequisite; this task is restated from the spec before it starts.

- [ ] **Step 1: Write the failing tests:** `issue_own_request` (the control);
  `issue_refused_kempkhash_of_other_seed`; `issue_refused_bundle_off_record` (version, `pqzKeyHash`,
  `openKemHash`, one at a time); `issue_refused_nodes_disagree`; `bundle_hashes_from_registry_vectors` (the row's
  `pqzKeyHash` accepted and the raw `keccak256` of the key refused; an opening scope's `openKemHash`; an
  opening-off record's zero hash accepted and `keccak256("")` refused); `group_bundle_from_record_not_seed` (a
  group whose operator drew the PQZ key fresh); `published_request_signed_after_check` with
  `published_request_ak_of_other_seed_not_signed`; `payer_refuses_other_token`, `payer_refuses_other_chain_word`,
  `payer_refuses_kempk_off_hash`; `note_only_request_refused_for_hidden_payout` (the prover-call counter at 0);
  `secp256k1_ua_issues_note_only_request`; `two_seed_msig_request` (member B's request under A's version refused,
  A's accepted).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=6`): `issue-skips-same-seed` killed by
  `issue_refused_kempkhash_of_other_seed`; `issue-bundle-skips-openkemhash` killed by
  `issue_refused_bundle_off_record`; `issue-ignores-agreement` killed by `issue_refused_nodes_disagree`;
  `payer-skips-token` killed by `payer_refuses_other_token`; `note-only-allows-hidden-payout` killed by
  `note_only_request_refused_for_hidden_payout`; `request-signed-before-check` killed by
  `published_request_ak_of_other_seed_not_signed`.
- [ ] **Step 6: Commit** `pqz-pool L3 T6: payment request issuance and payer checks (PQP-0090)`.

### Task 7: The published-request check (PQP-0115; controller calls 79, 93, 94, 102, 105 of the overview)

**Files:** Modify `F/request.rs`; Create `T/pqz_pool_published.rs`.

**Interfaces:**
- Consumes: the registry's request and KEM records as storage words at Part S's pinned layout;
  `ua_portable::check_*` and `check_*_current`; `registrationOf`'s key data handed by the caller; the caller's
  agreement statement (majority, at least three nodes).
- Produces: from the words read, both digests rebuilt (`seq` the index read) and both stored signatures verified
  under key data whose hash is the payee's UA, then the built request form through Task 6's payer checks. Any
  failure is `AnonRequestUnverified` with nothing built. Refused in every case: a quorum needing an ERC-1271
  member; an `msig` payee, or a quorum using an `msig` member, without agreement; a stored key alone where the
  kind's id hashes the whole key data.

- [ ] **Step 1: Write the failing tests:** `published_request_verified` (the control, one per single-signature
  kind class); `substituted_ak_refused`; `substituted_kempk_with_matching_hash_refused`;
  `key_data_of_other_ua_refused`; `older_genuine_request_verified`; `msig_v0_record_at_current_v1_one_node_refused`;
  `msig_never_updated_refused_without_agreement_verified_with`; `msig_v0_before_update_with_agreement_verified`;
  `musig2_verified_from_key_data_refused_with_only_q`; `erc1271_member_refused`; `bls12381_multi_verified`.
- [ ] **Steps 2–4:** red; implement on `ua_portable`'s checks (no second verifier); G-ua, `--test ua_portable`.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `published-skips-request-sig` killed by `substituted_ak_refused`;
  `published-skips-kem-sig` killed by `substituted_kempk_with_matching_hash_refused`; `published-id-unchecked`
  killed by `key_data_of_other_ua_refused`; `published-msig-ignores-agreement` killed by
  `msig_never_updated_refused_without_agreement_verified_with`; `published-accepts-q-alone` killed by
  `musig2_verified_from_key_data_refused_with_only_q`.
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
  another `chainUid`, `token`) with its outcome.

- [ ] **Step 1: Write the failing tests:** `delivery_rows` (seal under `vectors`' fixed encapsulation equals the
  row; open gives the row's public outputs); `delivery_refusals`; `anchor_binds_key` (the same plaintext under
  another anchor does not open); `creator_memo_id_single_use` (a rebuilt withdraw with another `a′` takes another
  key); `open_returns_no_rho_no_seedleg` (the answer's fields listed and asserted); `open_refusal_one_code` (every
  refusal `Argument`, no second code; the KEM key's use counter as RFP-0009 asks).
- [ ] **Steps 2–4:** red; implement; stage `delivery`, G-ck, G-ua, G-sets, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `delivery-aad-omits-anchor` killed by `anchor_binds_key`;
  `delivery-anchor-always-leaf` killed by `delivery_rows` on the deposit row; `creator-memo-id-omits-salt` killed
  by `creator_memo_id_single_use`; `open-returns-rho` killed by `open_returns_no_rho_no_seedleg`;
  `open-two-codes` killed by `open_refusal_one_code`.
- [ ] **Step 6: Commit** `pqz-pool L3 T8: delivery seal and open, creator memo, stage delivery (PQP-0081)`.

### Task 9: The custody attestation (PQP-0090, PQP-0112; controller calls 53, 83)

**Files:** Create `F/custody.rs`, `T/pqz_pool_custody.rs`, `CK/test/pqz-pool-signed.test.js`; Modify the script
(stage `signed`); Create (generated) `V/typed-signer.json` (its first rows).

**Interfaces:**
- Produces: `PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` in the registry's
  portable domain, signed by the building member as itself (a native member the typed digest, a UA member
  `uaMessage(kind, PURPOSE_PQZ_POOL, digest)`); the cosigner's check, whose answer names the attesting member, or
  "not verified" when the cosigner hands no kept role-2 attestation for the version. Keeping the role-2
  attestation is the SDK's sealed store (PQP-0117); `ua-rs` takes it as a named input.

**Restated from the spec (round 2):** PQP-0090 and PQP-0112 (round-2 review P-15): the attesting call takes the record, never a bare digest; a record another member's seed built, handed as the record, is refused with nothing signed (role 1 another builder's commitment, role 2 another seed's `kemPkHash`, role 3 another seed's `a_k`), the own role shown and attested as the control; mutant: one that skips the seed check and attests the digest it rebuilds from the record it is handed, killed by the role-2 case.

- [ ] **Step 1: Write the failing tests:** `custody_rows` (digest and message per role, both member forms);
  `proposal_names_c_attested_by_a_shows_a`; `attestation_naming_c_signed_by_a_refused`;
  `attestation_for_other_record_digest_refused` (roles 1, 2, 3); `role3_under_other_members_version_refused`;
  `role3_with_handed_role2_refused_against_kept`; `no_kept_role2_is_not_verified`.
- [ ] **Steps 2–4:** red; implement on `wallet/eip712.rs` and `sign_ua` / `sign_member`; stage `signed`, G-ck, G-ua.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `custody-digest-omits-role` killed by `custody_rows`;
  `custody-member-unchecked` killed by `attestation_naming_c_signed_by_a_refused`; `custody-record-unbound` killed
  by `attestation_for_other_record_digest_refused`; `custody-role3-trusts-handed-role2` killed by
  `role3_with_handed_role2_refused_against_kept`.
- [ ] **Step 6: Commit** `pqz-pool L3 T9: custody attestation, stage signed (PQP-0112)`.

### Task 10: The public tree calls (PQP-0115; controller call 68 of the overview)

**Files:** Create `F/tree.rs`, `T/pqz_pool_tree.rs`.

**Interfaces:**
- Produces, per set and `hashMatrix`, from public inputs only: the leaf tree's root from an ordered run of leaf
  pages; the association root from the `poolDeposits` pages and the completion log; an ASP list's root; a label's
  membership path; the exclusion's path. No secret, no handle.

- [ ] **Step 1: Write the failing tests:** `roots_after_0_to_5_inserts` and `empty_root` (the hash rows);
  `index_bounds` (the last valid and the first invalid index); `membership_path_verifies_against_root`;
  `association_root_after_out_of_order_completions`; `exclusion_path_then_inserts_equals_full_recompute`;
  `asp_list_duplicate_position_refused`; `asp_list_not_rebuilding_root_refused`.
- [ ] **Steps 2–4:** red; implement over the pool hash of `pqz-ffi`; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `tree-sibling-side-swapped` killed by
  `membership_path_verifies_against_root`; `tree-accepts-first-invalid-index` killed by `index_bounds`;
  `assoc-ignores-completion-order` killed by `association_root_after_out_of_order_completions`;
  `asp-allows-duplicate` killed by `asp_list_duplicate_position_refused`.
- [ ] **Step 6: Commit** `pqz-pool L3 T10: public tree calls (PQP-0115)`.

### Task 11: The typed builders, digests and the terms checked before a signature (PQP-0109, PQP-0112, PQP-0114)

**Files:** Modify `clients/ua-rs/src/wallet/eip712.rs`, `wallet/policy.rs`, the stage `signed`; Create
`T/pqz_pool_typed.rs`.

**Interfaces:**
- Consumes: `typed.json` (the type strings and typehashes; never a string of its own); Task 0's inventory.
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
  UA; an `msig` whose non-PQ weight reaches its threshold); `purpose_is_pqz_pool`.
- [ ] **Steps 2–4:** red; implement in the existing tables; G-ua, G-facade, G-ck.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `expect-skips-denomination` (the public deposit) and
  `expect-skips-payout` (the ragequit) each killed by its `…_refused_on_changed_term`;
  `ragequit-auth-takes-caller-hash` killed by `ragequit_auth_needs_the_proof`; `pool-sign-any-kind` killed by
  `non_holder_kind_refused`; `pool-sign-purpose-metatx` killed by `purpose_is_pqz_pool`.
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

### Task 12: The salt and the payout's randomness (PQP-0112 "the salt", PQP-0064)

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
  memo key from the depositor's own `poolSeed` and seals the delivery (Task 8).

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

**Files:** Modify `F/prove.rs`; Create `T/pqz_pool_withdraw.rs`.

**Interfaces:**
- Produces: ops 9, 10 and 11 in each variant the set has (`LINEAGE` / `CREATOR`, with and without the association
  path and the link; the merged form only where `POOL_MERGED_WITHDRAW` is true), with the change note (`ρ′`,
  `vMemo`), the kept or passed change and its delivery, `wMemo` and `cw` at step A, the hidden payout sealed as
  Task 12. Step B takes its salt and plaintext from the step-A record's words and re-derives `ρ_w`. None is
  signed: the authority is the proof (ruling 4).

**Restated from the spec (round 2):** PQP-0114 (round-2 review P-13): the approval of a pass, for a hidden-deposit line on an opening token, shows that the payee learns the line's deposit number and its step-1 amount through the sealed `seedLeg` (§13, PQP-0081); pinned: that line shown for such a pass, absent for a public-deposit line and for a token without openings.

- [ ] **Step 1: Write the failing tests:** the common four per command; `withdraw_statement_rows` (every variant
  of `stmts.json` at the default set, the dearest per op at the two others); `proofs_verify`;
  `change_rho_is_h8_of_rho_with_first_pass_domain`; `passed_change_delivers_and_carries_creator_memo`;
  `note_passed_twice_refused` (`Argument`, no proof); `wmemo_inverts_to_w`; `step_b_reads_salt_from_record`;
  `step_b_after_rotation_reproved_at_new_version`; `two_step_b_builds_differ_only_in_auditor_key`;
  `merged_form_refused_where_set_has_none`; `hidden_payout_to_note_only_request_refused` (Task 6's guard reached
  from here).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `change-rho-domain-fixed` killed by
  `change_rho_is_h8_of_rho_with_first_pass_domain`; `step-b-fresh-salt` killed by `step_b_reads_salt_from_record`;
  `second-pass-allowed` killed by `note_passed_twice_refused`; `merged-form-any-set` killed by
  `merged_form_refused_where_set_has_none`; `wmemo-pad-not-inverted` (the pad added twice) killed by
  `wmemo_inverts_to_w`.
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
hand-built fields.

### Task 16: `poolScan` and the received openings (PQP-0112, PQP-0092's per-record scan)

**Files:** Create `F/read.rs`, `T/pqz_pool_scan.rs`; Modify `T/no_oracle.rs`.

**Interfaces:**
- Produces: per delivery record, the decapsulation with each own family-2 version, the open, the leaf rebuild with
  `a_k`; on a hidden deposit still in the sink the step-1 commitment check; on an opening token the payee's sink
  check with `seedLeg`. It answers per accepted note its position, `v`, `β`, `k`, the deposit number and its
  nullifier; on an incoming handle no nullifier, in both modes. A received note's `ρ` and `seedLeg` are kept
  keyed `(pool, leafIndex)` and never returned. **The kept form** (ruling 2; PQP-0112's Change of 2026-12-09): the
  facade seals the kept entries into one box under a key of the handle, in the way of `seal_balance_cache`,
  returns the box and takes it back as a named input of every call that needs an entry; `ua-rs` writes nothing; a
  box of another handle, or altered, is refused before any entry is used, with nothing returned.

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-11): the box carries no counter (no rollback detection, by design): an older box handed back loses the entries added since; re-opening from the delivery records restores the opened deliveries' entries (`ρ`, `seedLeg`), the rest added since is gone as after a restore from the seed; PQP-0117's issuance rule keeps an older box from issuing a paid `k` again. Tests (round-2 review P-15), in separate fixtures each reachable under PQP-0007's capacity rule: a change delivered at leaf `2^32 − 1` with no reservation outstanding kept under `(pool, leafIndex)`, and a pending deposit kept beside a change at a lower leaf.

- [ ] **Step 1: Write the failing tests:** `scan_finds_received_notes` (the history's deliveries);
  `scan_incoming_handle_returns_no_nullifier` (both modes; the spend handle as control);
  `note_for_version_v_delivered_under_w_dropped` (the same note under `v` accepted);
  `sink_check_per_auditor_mode` (`NONE`, `OPTIONAL` with the leg present and absent, `FULL`, each with its
  control); `only_o_a_changed_record_dropped`; `unreadable_auditor_opening_on_creator_pass_dropped`;
  `sealed_k_above_gap_limit_accepted` (no search, no refusal by size); `scan_answer_holds_no_rho`;
  `kept_box_round_trips` (an entry kept by the scan is used by a proving call from the returned box alone, the
  record withheld); `kept_box_holds_no_clear_entry` (no `ρ` or `seedLeg` of the fixture in the box's bytes);
  `kept_box_of_another_handle_refused` and `kept_box_one_byte_off_refused`, each beside the accepted box;
  `scan_refusal_before_key` in `no_oracle.rs` (crafted words: `Argument`, key uses 0).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `scan-skips-leaf-rebuild` killed by
  `note_for_version_v_delivered_under_w_dropped`; `scan-incoming-returns-nullifier` killed by
  `scan_incoming_handle_returns_no_nullifier`; `scan-skips-sink-check` killed by `sink_check_per_auditor_mode`;
  `scan-key-before-checks` killed by `scan_refusal_before_key`; `box-unsealed` killed by
  `kept_box_holds_no_clear_entry`; `box-key-not-of-handle` killed by `kept_box_of_another_handle_refused`.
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

- [ ] **Step 1: Write the failing tests:** `recover_one_history_on_spend_handle` (a public and a hidden
  self-deposit, a received note, a public withdraw, a step A with its step B, a `CREATOR` pass);
  `full_handle_trace_equals_spend_trace_but_q5` (the hidden self-deposit's amount `unknown`, a step A's `w` on
  that line `unverified`, a public withdraw on it with its record's amount); `change_leaf_mismatch_drops_line`;
  `wmemo_checked_against_cw`; `creator_memo_checked_against_leaf`; `restored_payee_finds_7_of_10_after_3`;
  `recover_answer_fields` (the answer's keys listed; none of the five forbidden values).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`): `recover-skips-change-leaf` killed by
  `change_leaf_mismatch_drops_line`; `recover-full-handle-claims-verified` killed by
  `full_handle_trace_equals_spend_trace_but_q5`; `recover-returns-rho-prime` killed by `recover_answer_fields`;
  `recover-skips-cw` killed by `wmemo_checked_against_cw`.
- [ ] **Step 6: Commit** `pqz-pool L3 T17: poolRecover`.

### Task 18: `poolImport` (PQP-0112, PQP-0039, PQP-0092)

**Files:** Modify `F/read.rs`; Create `T/pqz_pool_import.rs`.

**Interfaces:**
- Produces: a replacement opening in Task 5's resend form checked as PQP-0092 states (against the leaf at its
  position), kept in Task 16's box (the box given is returned with the entry added; a refused import returns it
  unchanged), answered with its position and `v`. The merge with what the scan
  holds, and whether a spent note is shown, are L4's.

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-10): `poolImport` refuses a sealed `k = 0` (`Argument`, as the scan drops it) and returns the opening's position, `v`, `k` and the payment KEM version of the key that opened it. Tests: a sealed `k = 0` refused beside an accepted opening; the returned `k` and version equal to the fixture's.

- [ ] **Step 1: Write the failing tests:** `valid_replacement_accepted`; `wrong_amount_refused` and
  `wrong_position_refused`; `same_opening_twice_one_kept_entry`; `imported_entry_used_from_the_box` (the box handed to a proving
  call, the record withheld); `refused_import_leaves_box_unchanged`; `import_on_incoming_handle_receipt_only` (no
  nullifier); `import_resend_for_other_kem_version_refused`; `import_refusal_before_key` in `no_oracle.rs`.
- [ ] **Steps 2–4:** red; implement; G-ua, `--test no_oracle`.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `import-skips-leaf-check` killed by `wrong_amount_refused`;
  `import-position-from-resend-only` killed by `wrong_position_refused`; `import-key-before-length` killed by
  `import_refusal_before_key`.
- [ ] **Step 6: Commit** `pqz-pool L3 T18: poolImport`.

### Task 19: `poolLinkRead` and the pool payout's location (PQP-0112; PQP-0029, PQP-0036, PQP-0027)

**Files:** Modify `F/read.rs`, `clients/ua-rs/src/facade/pqz_path.rs` (the pool `entryRef` beside the sender form);
Modify `T/no_oracle.rs`, `T/facade_pqz_state.rs`; Create `T/pqz_pool_link.rs`.

**Interfaces:**
- Consumes: `pqz-ffi`'s verifier, used inside and not exposed (CLI-UAL-0027's mechanism); the auditor's handle of
  the three-key model (`pqz3k`).
- Produces: `poolLinkRead` over the link record's location, its raw words and SSTORE2 ciphertext, and on an
  `OFFCHAIN` token the op-14 proof with its `PqzPoolLinkOpen`: the rebuilt statement's `pk_a` must be the handle's
  own auditor key, else one refusal before anything else; on `OFFCHAIN` the proof is verified over the rebuilt
  statement before the key is used; on `PRECOMPILE` `proof` and `ctx` are empty and the words are read as
  `auditRead`'s. It answers the deposit number `n`. A pool payout is located by its nullifier, `entryRef` as
  PQP-0027 derives it (no sender UA, no `sendCounter`).

**Restated from the spec (round 2):** PQP-0112 (round-2 review P-15): a fresh auditor reads a link on a `PRECOMPILE` token from the pages alone, and a link on an `OFFCHAIN` token from the pages with the retained proof and `ctx` of PQP-0036; without them it stays unread.

- [ ] **Step 1: Write the failing tests:** in `no_oracle.rs`: `link_crafted_uv_no_proof_refused`,
  `link_proof_of_another_link_refused`, `link_valid_proof_under_other_auditor_key_refused` (each `Argument`, key
  uses 0), `link_landed_pair_read` (the control, key uses 1), `link_valid_proof_other_ctx_than_landed`
  (the control of §15's ALL-3); `link_precompile_token_reads_words`; `link_local_verifier_fault_is_not_a_refusal`
  (a fault, key untouched); in `facade_pqz_state.rs`: `pool_payout_state_row` (the ciphertext reproduced from the
  pool location); `pool_entry_ref_row` (`keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`).
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `link-skips-proof-on-offchain` killed by
  `link_crafted_uv_no_proof_refused`; `link-proof-unbound-to-words` killed by
  `link_proof_of_another_link_refused`; `link-pk-a-unchecked` killed by
  `link_valid_proof_under_other_auditor_key_refused`; `pool-entryref-uses-sender-form` killed by
  `pool_entry_ref_row`.
- [ ] **Step 6: Commit** `pqz-pool L3 T19: poolLinkRead, pool payout location`.

Closes (Tasks 16 … 19): PQP-0112's reading calls and "a pool payout's location".

### Task 20: Step 1's relayed envelope, the exclusion and the remaining display rows (PQP-0112, PQP-0114)

**Files:** Modify `clients/ua-rs/src/wallet/entries/pqz.rs` (only if Task 0 (b) found the row missing),
`wallet/policy.rs`; Create `T/pqz_pool_envelope.rs`.

**Interfaces:**
- Consumes: `typed_ops.json`'s `UAPqzPoolDepositHidden` row (L2 Task 10); the router's `UAPqzPoolExclude` rows
  (Part S); CTR-GOV-0034's vectors with a non-zero unbound `relayer` and `feeRecipient`.
- Produces: the envelope `auth` under `PURPOSE_METATX`, signed only when its fields rebuild the step-1 `PqzAuth`
  digest shown (on a group UA, the digest the custody attestation carries); the exclusion's relayed signature with
  PQP-0114's terms (the deposit number, `ref`, the chain word); the `Expect` rows of the payment KEM version, the
  group UA's version (PQP-0090's custody terms before any participant signs) and the published request.

**Restated from the spec (round 2):** PQP-0114's step-1 row (round-2 review P-2): on an `msig`, that a pending hidden deposit is recovered from the mnemonic and the vault or backup entry `(ua, keyVersion, pqzKeyHash)` of the key version it uses, not from the mnemonic alone (PQP-0091's stated limit, CLI-SGN-0049). The view key export row shows the export's `check` (verdict P-1; Task 3); the published payment request row shows `kemPkHash`, and on a group UA with it zero ZAP-0054's stated limit (round-2 reread Q2-6), with its pin.

- [ ] **Step 1: Write the failing tests:** `envelope_row` (the digest of `typed_ops.json`);
  `envelope_not_signed_when_fields_rebuild_other_auth`; `envelope_signing_transfer_single_type_refused`;
  `envelope_unbound_relayer_nonzero_refused` (the policy's existing rule, a pool row); `exclude_row` and
  `exclude_refused_on_changed_term`; `group_kem_version_needs_custody_terms`;
  `published_request_terms` (chain, token, version, `k`; a changed term `PolicyRefused`);
  `table_both_ways("pqz")` green with the row.
- [ ] **Steps 2–4:** red; implement; G-ua, G-facade.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `envelope-skips-auth-rebuild` killed by
  `envelope_not_signed_when_fields_rebuild_other_auth`; `exclude-expect-skips-chainword` killed by
  `exclude_refused_on_changed_term`; `group-kem-version-default-signs` killed by
  `group_kem_version_needs_custody_terms`.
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
  VS-0003 (`poolNoteIn`, `poolNoteOut` by the relayer, `poolNoteOut` by the recipient), each with the request's
  named fields, its `requestId` in VS-0002's encoding over VS-0007's canonical form, the struct's `hashStruct`,
  the digest and the `uaMessage` (controller call 5), written by `clientkeys` from its own code; and a refusal
  list in S6's form (a request whose `requestId` does not recompute, one whose class does not match its entry),
  each boundary row with its twin. `requestId` is equal for two copies that differ only in the authentication
  field and moves with each bound field (`expiresAt`, `verdictValidUntil`, `pqzVerifierEpoch`, `verifier`, a field
  of `op`); the rows show both.
- Produces, code: the `PqzVerifyRequest` signature under `PURPOSE_PQZ_VERIFY_REQUEST` for the classes VS-0003
  authenticates by `requestSig` (`poolNoteIn`: the deposit record's depositor; `poolNoteOut`: the struct's
  `relayer` or the recipient, never the note's owner), made only after PQP-0104's check: the statement equals the
  one its own builder rebuilds from the entry's struct, both hashes recompute, the verifier and epoch equal the
  values the caller read, the times within the bounds the caller hands with `now` (no clock in `ua-rs`), the
  proof verified. The assembly: a pure function from a structure, its version and parts to PQP-0099's `UASig`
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
  assembly: `shortest_prefix_reaches_threshold`, `duplicate_part_counts_once`, `disabled_or_unaccepted_slot_dropped`,
  `invalid_part_dropped`, `fewer_than_threshold_gives_none`, `version_tag_empty_at_0_else_be8`,
  `parts_of_different_valid_until_never_combine`, `weighted_quorum_threshold_3_two_members_weight_3`.
- [ ] **Steps 2–4:** red; implement; G-ua, G-sets, `--test wallet_typed`.
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `request-id-covers-auth-field` killed by
  `request_id_ignores_authentication_field`; `request-id-drops-epoch` killed by
  `request_id_moves_with_each_bound_field`; `request-skips-statement-rebuild`, `request-skips-proof-verify`,
  `request-skips-epoch` each killed by its `request_not_signed_when_…`; `assembly-keeps-duplicates` killed by
  `duplicate_part_counts_once`; `assembly-takes-all-parts` (a member after the threshold) killed by
  `shortest_prefix_reaches_threshold`; `assembly-tag-always-empty` killed by `version_tag_empty_at_0_else_be8`.
- [ ] **Step 6: Commit** `pqz-pool L3 T21: verifier request signing, verdict assembly (PQP-0113, PQP-0099)`.

Closes: PQP-0113; PQP-0099's function; PQP-0119's `PqzVerifyRequest` rows per pool class (its Change of
2026-12-09).

## Part E — the surface and the wrappers

### Task 22: The command door and the C ABI (PQP-0115)

**Files:** Modify `F/mod.rs`, `clients/ua-rs/src/facade/pqz.rs` (the command table), `src/json.rs`,
`clients/ua-c/src/lib.rs`, `include/`, `cbindgen.toml`, `clients/ua-c/tests/`; Create `T/pqz_pool_surface.rs`.

**Interfaces:**
- Produces: every call of PQP-0115's list as a named-field command, each with its own field allow-list (no `key`,
  `seed`, `ask`, `nk`, `ρ` or witness field passes at any depth); the handle constructors through the C ABI; new
  codes appended to the status table with their names. Property: the exported surface is exactly PQP-0115's list.

- [ ] **Step 1: Write the failing tests:** `surface_is_exactly_pqp_0115` (the command names against a list in the
  test, both ways; an extra command fails); `secret_field_refused_at_any_depth` per command;
  `view_handle_commands_refused_at_the_door` (the tier table of Task 2 through the JSON door: `Argument`);
  `status_numbers_append_only` (the existing table's numbers against `ua-c`'s committed header);
  `release_build_has_no_vectors_commands`; `ua-c`'s smoke test over one derivation and one delivery row;
  `pool_commands_at_set_without_pool_answer_pqz_set_mismatch` (the `n2816-kmax65536` cell: every pool command of
  the list answers `PqzSetMismatch` and uses no key; the same commands at a pool set as control; controller call
  8).
- [ ] **Steps 2–4:** red; implement; G-ua, G-facade, G-feat, `ua-c`'s commands of the CI header.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `door-allows-ask-field` killed by `secret_field_refused_at_any_depth`;
  `door-proves-on-full-handle` killed by `view_handle_commands_refused_at_the_door`; `door-extra-raw-command`
  killed by `surface_is_exactly_pqp_0115`; `door-no-pool-set-answers-argument` killed by
  `pool_commands_at_set_without_pool_answer_pqz_set_mismatch`.
- [ ] **Step 6: Commit** `pqz-pool L3 T22: pool command door and C ABI`.

### Task 23: Every signer wrapper (PQP-0115's last paragraph and its Change of 2026-12-09, PQP-0119, RFP-0004)

**Files:** Modify `clients/ua-cxx`, `clients/ua-qt`, `clients/ua-dart-frb`, `clients/ua-py`, `clients/ua-go`,
`clients/ua-cs`, each its library and its vector test (`ua-c` is Task 22's; `ua-dart` is Task 23b's).

**Interfaces:**
- Produces, per wrapper: **every pool call** of PQP-0115's list beside its PQZ calls (the builders and digests,
  the signing calls, the derivations, the delivery, the proving and reading calls, the view-key calls, the verdict
  assembly), with custody and the ABI and no cryptography; `ua-py`, `ua-go`, `ua-cs` and `ua-qt` through `ua-c`'s
  command door (controller call 10). No wrapper answers "no entry point" for a pool list (ruling 3): each has a
  reader of the typed rows (`typed.json`, `typed-signer.json`), the derivation rows (`seeds.json`,
  `viewkeys.json`) and the delivery rows (`delivery.json`, `requests.json`), and reads each refusal list as
  RFP-0004 states (every row, the count, the code through the wrapper's one code table, nothing produced).

- [ ] **Step 1: Write the failing tests,** per wrapper, in its existing vector and wallet test files: the three
  row groups, each row through the wrapper's call; `refusal_rows_with_count`; one view-handle refusal through the
  wrapper; one proving and one reading call end to end against an `entries.json` row; `surface_is_full` (the
  wrapper's pool commands equal Task 22's list, read from it, not written by hand).
- [ ] **Steps 2–4:** red (the calls are absent); implement, one commit per wrapper; G-wrappers; after the `dotnet`
  run, `dotnet build-server shutdown`.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`; RFP's §6, on a scratch copy of the files, not the tree): one row's code
  replaced by another valid code, and one row appended with an unknown shape: each wrapper's reader goes red (the
  code assertion; the count assertion); one pool command dropped from the wrapper: `surface_is_full` red.
- [ ] **Step 6: Commit** per wrapper `pqz-pool L3 T23: <wrapper> pool calls and rows`.

### Task 23b: `ua-dart`: the pool's signing, derivations and delivery in Dart (PQP-0115's Change of 2026-12-09)

**Files:** Modify `clients/ua-dart` (its library and tests); no native code is linked.

**Interfaces:**
- Produces, in Dart: the builders and digests of every struct of PQP-0109, of `UAPqzPoolExclude` and of
  `PqzPoolCustody`; the signing calls of PQP-0112 and PQP-0113 for every kind their tables let sign (owner
  2026-12-14, PQP-0115's Change of that date; the text read "the kinds `ua-dart` signs today", an empty set); PQP-0090's
  derivations and the key chain (with the pool hash they need, per set and matrix, held to the hash rows);
  ZAP-0054's family-2 payment KEM key; PQP-0081's seal and open and the creator memo; the wire forms' length
  checks; the tier refusals at its own door. Each is held to the same rows as `ua-rs` through a reader of its own
  (cryptography in a wrapper, the owner's exception for this wrapper alone, so nothing is taken on trust from
  another reader): every row of `seeds.json`, `viewkeys.json`, `delivery.json`, `requests.json`, `typed.json` and
  `typed-signer.json`, every refusal row with its exact code and nothing produced, each list's count asserted,
  at each pool set. A secret-dependent step keeps the constant-time rules the package already states for its
  signers; where Dart gives none, the residual is written in the package's README, not hidden. The proving and
  reading calls are open point 1.
- **Added (owner 2026-12-14; PQP-0115's Change of that date):** per signing kind (each SIGNING kind, the PQ kinds,
  a group kind's partial), the Dart signature over the typed rows is byte-equal to the row (under the row's fixed
  randomness where the scheme is hedged) and verified by `ua-rs`; `ua-dart-frb` (Task 23) is the second way: the
  cross-check runs every derivation, delivery and signing row through both and requires the same bytes; the
  package's README states the constant-time residual per scheme, and the Dart signers are UNAUDITED. **Build
  order** (same ruling): `ua-dart-frb` first: Task 23's `ua-dart-frb` commit (every pool call through `ua-rs`, its
  tests against `clientkeys`' and `ua-rs`'s rows) is made before this task starts, and this task uses that path as
  its cross-check oracle; the execution notes' "23 and 23b after 22" reads with that edge. This task is
  restated from the spec before it starts.

- [ ] **Step 1: red first.** One reader test per list, written before any implementation and shown failing on
  the missing call (the failing output kept in the task's record): the typed rows; every derivation row; every
  seal and open row; the wire forms' malformed rows; the refusal lists; per signing kind, its signing rows; the
  cross-check against `ua-dart-frb`.
- [ ] **Step 2:** implement, one primitive per commit (the pool hash, the derivations, the KEM, the seal and open,
  the signing calls), each turning its rows green and no other.
- [ ] **Step 3:** green; G-wrappers' `ua-dart` commands, at each pool set's rows; G-fmt for Dart.
- [ ] **Step 4: Mutants** (`POOL_TASK=23b`, through `scripts/mutant_guard.py`), in the Dart source: one `info`
  string of a derivation changed; one output width of `W_s` shortened; the leaf rebuild of the open skipped; the
  AEAD's associated data without the leaf; a length check of one wire form widened by one; one typehash's field
  order swapped; the hash's matrix taken from the other instance; per signing kind, one mutant on its nonce, one
  on its message binding (the purpose or the digest) and one on its encoding; each killed by a named row; and one row's
  outcome replaced in a scratch copy of a list (the reader red).
- [ ] **Step 5: Commit** per primitive `pqz-pool L3 T23b: ua-dart <primitive>`.

Closes: PQP-0115's Change of 2026-12-09 for `ua-dart`.

### Task 24: wasm32 and the CI cells (PQP-0115; CLI-UAL-0066's harness)

**Files:** Modify `clients/ua-rs/tests/fndsa/wasm/` (the crate, `run.sh`, `run.cjs`), `.github/workflows/ci.yml`.

- [ ] **Step 1:** the wasm32 run gains `seeds_rows` and `delivery_rows` (and their refusal lists) under Node;
  shown red once with one row's expected value changed in a scratch copy.
- [ ] **Step 2:** `ci.yml`: the `ua-rs` matrix runs the pool tests in the default cell, the `pqz-n2048` cell and
  a new `pqz-n2560` cell (`wallet,zether,pqz,pqz-set-n2560-kmax16384,mlock`, with and without `vectors`); the
  wasm job runs the new rows; `clientkeys`' job runs `pqz-pool-vectors.mjs --check`; the header lists each.
- [ ] **Step 3:** run locally what CI will: `./run.sh` in the wasm directory through `scripts/capped`; G-sets.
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
  `runs/2026-12-09-pqz-pool-l3-refusal-lists.txt` for S6's round.
- [ ] **Step 3:** G-docs, `python3 scripts/test_docs_check.py`, G-fmt.
- [ ] **Step 4: Commit** `pqz-pool L3 T25: docs and vector index`.

### Task 26: The round end: the review, then the matrix on CI

- [ ] **Step 1: The mutant ledger:** every task's record present, no survivor, no "killed elsewhere"; one summary
  `runs/2026-12-09-pqz-pool-l3-mutants-summary.txt` (`task | commit | mutants | killed`).
- [ ] **Step 2: The review** (the skill `scaas-review`; [ARCH-POS-0022](../../review.md#ARCH-POS-0022)): a fresh
  Fable agent, then Codex for cryptography; one area per layer touched (`ua-rs`, `clientkeys` and the vectors,
  the wrappers), a cross-layer area (the rows against L0's and L2's), a cryptography area (the branches, the
  payout randomness, the delivery, the view keys) and an adversarial area (Review Focus 1 … 5). Each P0 – P2 is
  verified by a fresh Fable agent before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); the loop runs until no P0 – P2 is open.
- [ ] **Step 3: Local, what CI does not run:** nothing of this layer needs Docker or a localnet; the opt-in anvil
  test of `pqz-read` (`cargo test --test pqz_read --bin pqz-read -- --include-ignored`) through `scripts/capped`.
- [ ] **Step 4: The full matrix on CI** ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)), on the final tree:
  `gh workflow run ci.yml --ref pqz-pool-l3 -f full=ci-full`, dispatched when the owner says the branch may be
  pushed. Its table and URL go to `runs/2026-12-09-pqz-pool-l3-round.txt`. A red job is a finding, fixed, then
  the matrix again.
- [ ] **Step 5:** before any push: the outgoing diff scanned for secrets (the JSON rows and `runs/` included; the
  test mnemonic and KEM test keys are public test values and are named as such in their files), the hits read,
  then the push as a separate step by explicit SHA, on the owner's word.
- [ ] **Step 6:** report to the owner: the SHAs, the matrix, the open points still open. No merge.

## Execution notes

- **Order.** Task 0 first. Part B: 1 → 2 → 3; 4 after 2; 5 after 1; 6 after 4 and 5; 7 after 6; 8 after 4; 9 and
  10 after 1; 11 after 9 (it shares the stage `signed`). Part C: 12 → 13 → 14 → 15 (one file, `F/prove.rs`).
  Part D: 16 → 17 → 18 → 19 (one file, `F/read.rs`); 20 after 13; 21 after 15 and 11 (it extends the stage `signed`). Part E: 22 after
  21, 23 and 23b after 22, 24 after both. Part F last.
- **In parallel** (separate agents, one worktree each or `git commit --only` in one): {3, 4 → 6 → 7}, {5}, {8},
  {9 → 11}, {10} once 1 and 2 are in; Part D beside Part C's entry-bound steps; the six wrappers of Task 23 and Task 23b.
  Two tasks that edit `CK/scripts/pqz-pool-vectors.mjs` (1, 3, 5, 8, 9, 11, 21) do not run in parallel: one writer
  for the script.
- **One capped slot per work tree**; the three set cells of G-sets run one after another in a work tree.
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open points; it does not
  choose. A task that needs a change under `pqz-core/` or in a contract stops likewise.
- **The pqz gate is not run by this plan** (no file of its paths is edited). L0's `pqz-vectors --check` and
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
  the new Task 23b.
- **Ruling 4, `PqzVerifyRequest`'s pool rows (was open point 2).** Written at L3, its signed stage; Task 21 builds
  now; `requestId`'s first implementation is L3 (PQP-0119's Change). Applied: Task 21, § Prerequisites.

Answered by controller calls (grounded in existing rules; the owner may override each): a build at
`n2816-kmax65536` answers `PqzSetMismatch` (was open point 5; controller call 8); the registration carries both KEM
families (was open point 3; controller call 9).

## Open points for the owner

1. **`ua-dart` and the proving and reading calls.** Ruling 3 gives every wrapper "the full pool calls" and names,
   for `ua-dart`, signing, derivation and delivery in Dart. The proving commands (ops 1, 8 … 12, 14: the PQZH
   prover) and the reading calls that verify a proof (`poolLinkRead` on an `OFFCHAIN` token) are not named.
   Reading (a): `ua-dart` proves in Dart too, a second prover held to `proofs/` and `entries.json`. Reading (b):
   `ua-dart` offers the named groups and the scan's open, and its line for the proof lists says "no entry point";
   an app that proves uses `ua-dart-frb`. Task 23b builds the named groups and waits for this on the rest.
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
| PQP-0114 | what is checked before each signature | 11, 13, 20, 21; the export's row 3; the cooperative ragequit 15 |
| PQP-0115 | the surface and nothing else | 22 |
| PQP-0115 | the entry at registration | 4 |
| PQP-0115 | the public tree calls | 10 |
| PQP-0115 | the wire forms; the published-request check | 5, 7 |
| PQP-0115 | the tests of review U-13 | each guard's task, its negative and its mutant |
| PQP-0115 | wasm32; every wrapper | 24, 23, 23b (`ua-dart`'s proving and reading calls: open point 1) |
| PQP-0119 (overview) | the derivation, delivery and typed rows of this layer | 1, 3, 5, 8, 9, 11, 21 (controller call 1) |
