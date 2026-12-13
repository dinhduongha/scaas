# Zether anonymity, L3 (`ua-rs`, the signer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09). The spec is SPECIFIED; nothing here is built. Every derivation, sealing,
proving call, reading call and check this plan builds is **UNAUDITED** until an AI audit round covers it at its commit
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool on BLS12-381; no
PQZ rule, set or gate applies, and the PQZ pool's signer layer has its own plan.

**Goal:** build layer L3 of the Zether anonymity design: in `clients/ua-rs`, under its feature `zether`, the seed
derivations and the three key tiers inside the key worker, the payment KEM key of family 1 with its record's
signature, the delivery's sealing and opening, the builders and both digests of every pool struct, the signatures of
ZAP-0074 with the terms of ZAP-0075 checked before each, proving through the `zether` facade over the pool crate
`zether-pool` and `zether-prover`, the reading calls, the public tree calls and the wire forms; in
`clients/clientkeys`, the reference that generates this layer's vector rows; in every signer wrapper, what ZAP-0076
asks of it.

**What it does not build:** no circuit, transcript, relation or key (L0, merged); no contract file under
`smartcontracts/evm/src/` (L2); no SDK call, quote, sealed-store record, note state, node read or refusal the SDK owns
(L4, [§ What belongs to L4](#what-belongs-to-l4)); no node file; no app, CLI or binding (L5–L7); nothing of the PQZ
pool; LegoGroth16 (circuit 19, PLANNED: the facade refuses it).

**Architecture:** `ua-rs` stays I/O-free ([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)): every call takes
named fields and raw words and makes no request. Secrets live in the wallet's arena behind handles, as the Zether key
does today (`clients/ua-rs/src/facade/zether.rs`); the pool adds handles of three tiers (ZAP-0087) whose refusals are
their types'. Proving links the pool crate (`clients/zether-prover/pool/`, arkworks 0.5) beside `zether-prover`
(arkworks 0.6); the two exchange bytes only and no arkworks type reaches the facade's surface (ZAP-0074). The wrappers
reach the facade through its command JSON, read by the bounded reader and checked against a per-command allow-list,
as today.

**Tech stack:** Rust 1.100.1 (`ua-rs`, `zether-pool`, `zether-prover`); Node 26 (`clientkeys`, the wasm32 run);
wasm32 through the harness of the FN-DSA gate ([CLI-UAL-0066](../../clients/ua-libraries.md#CLI-UAL-0066)); Foundry
1.9.0 only for Task 20's test-only state writer; Python 3 stdlib for the mutant runner; each wrapper's own toolchain.

**Spec (the authority):** [L3 `ua-rs`](../specs/2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0053, ZAP-0074 … ZAP-0076,
ZAP-0087). Read with it: the [overview](../specs/2026-11-30-zether-anonymity.md) (§0 ZAP-0071 build order (b), §1
rulings, §14 ZAP-0079), the [contract](../specs/2026-11-30-zether-anonymity-contract.md) for what this layer consumes
(§5 and ZAP-0085 the structs, ZAP-0054 the payment KEM record and its seed path, ZAP-0055 the delivery, ZAP-0066 the
pages, ZAP-0022 the ragequit), the [core](../specs/2026-11-30-zether-anonymity-core.md) (ZAP-0028 the key chain and
G1–G6, ZAP-0036, ZAP-0068, ZAP-0073), the [SDK](../specs/2026-11-30-zether-anonymity-sdk.md) only to place the
boundary, the [L0 plan](2026-12-02-zether-anonymity-l0.md), the L2 plan `2026-12-05-zether-anonymity-l2.md` (on
branch `zether-pool-l2` until that branch merges), and three cross-layer specs, final and not reviewed again:
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6, RFP-0001 … RFP-0009),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3) and
[before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4). The specs are not reopened here: a task
cites a rule by id and does not restate it. Where a spec is silent or contradicts code the plan lists the point
([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing. The owner's rulings of 2026-12-09
on the first list are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)).

**Spec revisions it follows:** the L3 spec and the overview as on branch `specs-l2-l7` at `11fbe1b27` (the O4
watch-only ruling of 2026-12-02 and the fix rounds through review R7; LegoGroth16 PLANNED, owner 2026-12-06; the
Changes of 2026-12-09 to ZAP-0074 and ZAP-0076); S3
revision 5, S4 with the owner rulings of 2026-12-08, S6 revision 4; `docs/contracts/zether.md` CTR-ZTH-0005's Change
of 2026-12-08 as on `zether-pool-l2` at `e5723d018`.

**Branch:** `zether-pool-l3`, its own worktree from `dev` once L2 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`; `clients/clientkeys/node_modules` a real directory). Commits local, staged by
explicit path, `git commit --only -- <paths>` after `git diff --cached --name-only`, the session's attribution lines,
no `Signed-off-by`. No push, no merge: the owner says so.

## Prerequisites: what L3 waits for from L2

ZAP-0071's build order (b): this layer is built once L2 is merged and reviewed clean. State on 2026-12-09: L2 Tasks
1–11 and 13–17 are done on `zether-pool-l2`, Tasks 18–35 pending. The table names each L2 output this plan reads and
the tasks here that read it. **No task starts before L2 is merged into `dev` and reviewed clean** (owner
2026-12-09, ruling 1); the last column says what each task reads, for the entry check.

| L2 output | L2 task | State | Read here by | Needs |
|---|---|---|---|---|
| the pool `opTag`s in the transfer verifier and `ZetherLib` | 2 | done | 16 | the L2 commit |
| the type strings and typehashes of §5 / ZAP-0085, `smartcontracts/vectors/zether-pool/typed.json` (10 structs, 9 rows) | 16 | done | 4, 7, 16–19 | the file |
| `delivery.json` (the empty form, lengths, `deliveryHash`), `struct ZetherPoolDelivery` with `sealedNote` | 15 | done | 6, 10 | the file |
| `PURPOSE_ZETHER_POOL` and the `ZetherPoolDepositPublic` rows already in `ua-rs` (`lib.rs` `PURPOSES`, `wallet/eip712.rs` `OPS`, `wallet/entries/zether.rs`, `wallet/policy.rs`), the node's row | 17 | done | 4, 16 | the L2 commit |
| the same rows for every later typed entry (`ZetherPoolDepositHidden`, `ZetherPoolRagequit`, `ZetherPoolAspRoot`) and the node's `typed.rs` / `NOT_ROWS` lines | 18, 20, 23 | pending | 4, 16, 18, 19 | the L2 task |
| `entries.json` (entry-bound proof rows: the statement digests, the hidden deposit's transfer under the pool `opTag`) and `entries-fixture.json` | 18–22 | pending | 16, 17, 18 | the L2 task |
| the spend, memo, credit and link records as stored (ZAP-0008, ZAP-0013, ZAP-0064) | 19–22 | pending | 20–23 | the L2 task |
| the ordered pages and the ABI (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings; ZAP-0066) | 24, 26 | pending | 20–23 | the L2 task |
| the storage layout pin of `scaas.zether.pool` (`test/v2/layout/namespaces.json`) | 4 | done | 20–23 | the L2 commit |
| the release key libraries and `POOL_TRANSCRIPT_SHA256` as the deployed constants (the release rows `keys-release.json`, `proofs-release.json` and `srs/eip4844-2p15.json` are L0's and are in the tree) | 31 | pending | 15 (the constant compared with the release's) | L0's rows suffice for the task; the equality with the deployed constant waits |
| the inner fee's beneficiary under CTR-ZTH-0051's rule | 35 | in progress | 16, 19 | the L2 task |
| component docs with BUILT tags | 33 | pending | 27 | the L2 task |
| L2 merged into `dev` and reviewed clean | 34 | pending | every task (build order (b)) | the entry condition of every task (ruling 1) |

Already in `dev` (Part S of the PQZ pool's L2 plan), read and not rebuilt: the registry's payment KEM record and
published request (`setPaymentKemKey`, `setPaymentRequest`, `paymentKems` at registration), `ua-rs`'s
`payment_kem_record_hash` / `_digest` / `_message`, `check_payment_kem_record` and `UAPaymentKemAttr`
(`src/ua_portable.rs`, which builds `payment_kems` empty today), `clientkeys`' `src/payment-request.js` and
`smartcontracts/vectors/ua/payment_request.json`, the router's `UAZetherPoolExclude` op with its `typed_ops.json` rows.

**Entry.** Task 1's first step records L2's merge SHA in `dev` and its clean review; without both, the plan does
not start.

## Global Constraints

- AGENTS.md in full; "Security", "Cryptography", "Clients and vectors", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `npm`, `forge`, `dotnet`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop. `cargo tree`, `deny`, `audit`, `metadata` may run in `systemd-run --user --scope
  -p MemoryMax=1G`. After `capped dotnet …`: `dotnet build-server shutdown`.
- **No timing by an agent.** Prover time and memory are the owner's run (ZAP-0048). A proving test runs under the
  cap as it is; one that does not fit goes to the owner with the numbers, the cap is not raised.
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): a call that decrypts takes a named
  location and raw storage words ([CLI-UAL-0021](../../clients/ua-libraries.md#CLI-UAL-0021)), binds them to the
  handle before the key is used, and has one refusal before the key (`Argument`, CLI-UAL-0023). A KEM decapsulation
  is outside ARCH-POS-0013 by its Change of 2026-11-13; what it opens is still never returned beyond the outputs
  ZAP-0074 lists.
- **Secrets never leave the worker:** no call returns `poolSeed`, `ask`, `nk`, a view seed, `ρ`, `ρ′`, `nsec`, an
  owner `a`, a pad, a KEM secret or the auditor's `x_a`; the one export is ZAP-0087's, after its confirmation. Named
  secret buffers are wiped on drop (`Zeroizing`, as the Zether facade).
- **Explicit parameters:** named, typed fields in every command and wire form; the only `bytes` are a proof, a
  ciphertext, a key, a signature. Every untrusted decode is bounded by length **and depth**, the length checked
  before any parse (ZAP-0076).
- **Reproducing a digest zeroes an unbound `relayer` / `feeRecipient`** as `MetaTxLib.canon`; every digest test
  carries a row with a non-zero unbound value.
- **Byte formats move everywhere at once:** a new or changed vector row names its generator and every reader
  (`clientkeys`, `ua-rs`, every `ua-*`, `zether-prover`, forge), and all move in one commit. No vector file is edited
  by hand; a generator with `--check` runs it.
- **Refusal rows** (S6, from this layer's first commit): a refusal row carries its outcome field, written by its
  generator (RFP-0001, RFP-0003); a boundary row has its accept twin in the same file (RFP-0006); each reader runs
  every row, asserts the count, the exact code and that nothing was produced (RFP-0004), and infers nothing
  (RFP-0005); a decrypting path's row also pins that the key was unused and no second code exists (RFP-0009).
- **The beneficiary of a confidential fee takes any UA** (CTR-ZTH-0005's Change of 2026-12-08): no code of this layer
  requires the beneficiary to be a Zether UA. A signer that builds or shows it follows CTR-ZTH-0051's unshield
  recipient rule as the contract enforces it; this layer adds no pre-check of what the contract refuses.
- **No test feature in a product build** (CLI-UAL-0025): fixed randomness and raw forms exist only under `vectors`
  (`zether-prover`: `hazmat`; `zether-pool`: `test-hooks`); `python3 scripts/check_test_features.py` stays green.
- Zether ≠ PQZ in code, tests and prose. No consumer or client-specific name in `ua-rs`.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files say "GENERATED
  by …, do not edit". No machine or temp path in a committed file. Full output in git-ignored `.log`; committed
  summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-09-zether-pool-l3-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task chosen by
  `ZPL3_TASK=<n>`, record `runs/2026-12-09-zether-pool-l3-<n>-mutants.txt`. Each mutant names its killing test and
  that test's failure text; "killed elsewhere" is a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit (the
  code, its passing tests, the task's mutant list) is made first; Step 5's mutants run against that SHA; a survivor's
  fix is committed, then the mutants run again; the last commit, `<title>: mutants`, holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): a task gives what
  a call must do and the tests that show it; names of functions, commands, files and tests are the build's unless a
  spec fixes them (`poolScan`, `poolRecover`, `poolImport`, `zetherPoolLinkRead`, `poolVerifyRagequit`,
  `poolViewKeyExport`, `poolViewKeyImport`, the error codes).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and the round rule (owner 2026-11-18): a task runs its own suites, its mutants and every
pin it moves; the full matrix runs once, at the round's end. No PQZ gate applies: this plan edits nothing under
`pqz-core/`.

- **G-ua** (every `ua-rs` task): from `clients/ua-rs`, for each cell the task's files compile in, `../../scripts/capped
  cargo clippy --locked --all-targets <features> -- -D warnings`, then `../../scripts/capped cargo test --locked
  <features> --lib --test <the task's tests>`. The cells, as CI's `ua-rs` matrix names them: default (the release
  cell), `--features vectors`, `zether-only` (`wallet,zether,mlock`). A task that edits a file outside the `zether`
  feature (`src/ua_portable.rs`, `src/json.rs`, `src/wallet/eip712.rs`, `src/wallet/entries/`, `src/wallet/kem.rs`)
  adds the cells that compile it: `pq` (`--test pq --test ua_portable`), `json`, verify-only
  (`--no-default-features`), and `--test entries --test wallet_typed`.
- **G-oracle** (Tasks 10, 21, 22, 23): `../../scripts/capped cargo test --locked --test no_oracle` in the default
  cell and with `--features vectors` (the positive control).
- **G-wasm** (Tasks 1, 8, 10, 24): `../../scripts/capped cargo build --locked --lib --target wasm32-unknown-unknown`
  for the `zether` cell, and from Task 24 the Node run of the derivation and delivery rows.
- **G-pool** (a task that edits `clients/zether-prover/pool/`): the L0 plan's R-pool and R-pool-lint, then
  `zether-pool-vectors --check`. **G-zp** (a task that edits `clients/zether-prover/src/`): its clippy and tests,
  default and `--features hazmat`, and `./wasm-smoke.sh`.
- **G-ck** (Tasks 5–7): `cd clients/clientkeys && ../../scripts/capped npm test`; each generator run twice into a
  `mktemp -d` directory and compared with the committed file.
- **G-wrap** (Tasks 25, 25b): each wrapper's commands from the header of `.github/workflows/ci.yml`.
- **G-deps** (Task 1, and any task that moves a lock): `cargo tree --locked -e normal` and `cargo deny --locked
  --all-features check` for `ua-rs` and each crate over it whose lock moves; `python3 scripts/deps_current.py`;
  `python3 scripts/check_test_features.py`.
- **G-forge-pool** (Task 20 only): `cd smartcontracts/evm && ../../scripts/capped forge test --match-path
  'test/zether/pool/**'`. The writer is a test file: no `src` bytecode moves, so no size gate and no per-set run.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language. **G-refusals:** `python3 scripts/vector_refusals.py --check` once
  that script exists (controller call 8).
- **G-round:** Task 28.

## Review Focus

1. **A refusal that is only the wallet's.** ZAP-0087 says so itself: a view handle's refusals bind the API, not the
   exported bytes. The review checks that each is a property of the handle's type (no proving, signing or
   `poolRecover` call exists on it), never a runtime flag a caller sets.
2. **A reading call as a decryption oracle.** `zetherPoolLinkRead` and the scan decrypt words a third party wrote:
   the epoch check before the key (Task 23), the record's proof checked on chain before the words existed, one
   refusal code, the key unused on every refusal.
3. **A payment made to an address the payee cannot rebuild.** The chain word, token, version and `k` of a request
   (Tasks 11, 12), the same-seed check of an `msig` (Task 12), the published request's signatures under key data
   hashed to the UA (Task 11).
4. **A value signed that was not shown.** Each signature of ZAP-0074 is refused when a shown term differs from the
   struct (Tasks 16, 18, 19; the cooperative ragequit's row in Task 18).
5. **`ρ` reuse across rebuilds** (ZAP-0053, Codex ALL-12, R2-2): a rebuilt deposit or a retried `CREATOR` transfer to
   another owner must not share `ρ` or `ρ′_free` (Task 8), and no nonce is taken from a caller (ZAP-0068; Tasks 16–18).

## File Structure

Roles are the spec's; names and homes are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `clients/ua-rs/Cargo.toml`, `Cargo.lock`, `deny.toml`, `scripts/deps_exceptions.toml` | the pool crate under feature `zether`; the `[[test]]` rows of the new tests (`required-features = ["zether"]`) | 1, each task |
| `clients/ua-rs/src/facade/zether_pool/` (new, under feature `zether`) | the pool facade: public tree calls, `poolVerifyRagequit`, wire forms, the handles, proving, the reading calls, the commands and their allow-lists | 2, 3, 11, 14–18, 21–24 |
| `clients/ua-rs/src/wallet/` (a new module beside `kem.rs`, and `kem.rs`) | ZAP-0053's derivations and the payment KEM key in the arena; the delivery's seal and open | 8, 9, 10 |
| `clients/ua-rs/src/wallet/{eip712.rs,policy.rs,entries/zether.rs}`, `src/lib.rs` | the struct rows L2 did not land (`ZetherPoolCustody`, the statement structs), the purpose of each, the display check | 4, 13, 19 |
| `clients/ua-rs/src/ua_portable.rs`, `src/json.rs` | `UAPaymentRequestRecord`'s digest, message and check beside the KEM record's; `registration_args` building `attrs.paymentKems` | 9, 11, 12 |
| `clients/ua-rs/src/facade/zether.rs` | the `COMMANDS` list and the bounded reader, shared with the pool commands | 24 |
| `clients/ua-rs/tests/` (new files), `tests/no_oracle.rs`, `tests/entries.rs`, `tests/wallet_typed.rs`, `tests/fndsa/wasm/` (the harness reused) | the tests; the counts L2's rows move are L2's | every task |
| `clients/zether-prover/pool/src/` | byte-level entries the facade calls, where the crate has only typed ones (no circuit, transcript or relation edit) | 2, 3, 15–18 |
| `clients/clientkeys/src/` (a Poseidon reader, the pool's derivations, the delivery), `scripts/zether-pool-derive-vectors.mjs` (new), `scripts/zether-pool-delivery-vectors.mjs` and `scripts/zether-pool-typed-vectors.mjs` (L2's, extended), `test/` | the reference and the generators of this layer's rows | 5, 6, 7 |
| `smartcontracts/vectors/zether-pool/derivations.json` (new; not `derive.json`, which is L0's `H_pool` / `poolId` / label file), `delivery.json` and `typed.json` (new lists appended, L2's lists byte-identical) | ZAP-0079's derivation, delivery and typed rows of this layer | 5, 6, 7 |
| `smartcontracts/vectors/zether-pool/state.json` (new) and its writer under `smartcontracts/evm/test/zether/pool/` | the pool's storage-word rows the reading calls are held to (controller call 6) | 20 |
| `clients/{ua-c,ua-cxx,ua-qt,ua-cs,ua-py,ua-go,ua-dart-frb}/` | ZAP-0076's last paragraph: every pool call and every row | 25 |
| `clients/ua-dart/` | the pool's signing, derivations and delivery in Dart, their row readers (ZAP-0076's Change of 2026-12-09) | 25b |
| `scripts/vector_refusals.py` (its table lines, when it exists) | RFP-0008 | 26 |
| `docs/clients/{ua-libraries,signers-clientkeys}.md`, `docs/contracts/accounts.md`, `docs/decisions/` | the rules written in, status tags | 27 |
| `runs/2026-12-09-zether-pool-l3-*` | the mutant runner, its records, the baseline, the summary | every task |

## Controller calls (the owner may override each)

1. **Names and homes.** The module `facade/zether_pool`, the file `derivations.json`, the test file names, the
   command names not fixed by the spec, the branch `zether-pool-l3`. The spec names the roles.
2. **L2's vector files grow by new lists, never by edits.** Tasks 6 and 7 extend L2's two `clientkeys` generators;
   the lists L2 wrote stay byte-identical (the task's first check is `git diff` over them), so the forge readers do
   not move. A row L2's readers must also read is added to that reader in the same commit.
3. **The family-2 rows of ZAP-0054's seed path and `deliveryKey` are written here** with family 1's, in
   `derivations.json`, because ZAP-0079's table puts both families in the one derivation row with `clientkeys` as its
   generator. This plan adds no family-2 reader: the PQZ pool's signer plan reads them or regenerates the list with
   the same generator, whichever round runs second.
4. **Entry-bound rows are reproduced, not regenerated.** `entries.json` is `zether-pool-vectors`' (the L2 plan's
   controller call 6). Under feature `vectors` the facade reproduces each row byte for byte from the row's seed and
   fixture (the pattern of `tests/facade_zether_state.rs`); `ua-rs` writes no proof row.
5. **L0 edits from this layer are API only.** Where the facade needs a bytes-in, bytes-out entry the pool crate does
   not export (a tree call, a prove entry returning the proof and public outputs as bytes), the task adds it in
   `clients/zether-prover/pool/src/` with no change to a circuit, a transcript or a relation; `zether-pool-vectors
   --check` must stay byte-identical, else the task stops.
6. **The pool's storage-word rows are written here,** by a test-only forge writer on the merged L2 tree (Task 20),
   as `ZetherStateVectors.t.sol` writes the classical facade's. ZAP-0079 names no generator for them and L2 writes
   none (2026-12-09).
7. **`clientkeys` gains a Poseidon `hash2`** and computes the key chain of its own derived keys, checked against
   L0's rows (Task 5): byte formats change everywhere at once, and `clientkeys` is a named reader of those rows
   (2026-12-09).
8. **S6's retrofit of L0's lists is S6's own round.** This plan's new lists follow RFP-0001 … RFP-0006 from their
   first commit; their table lines are added when `scripts/vector_refusals.py` exists; `proofs.json` `wrongLength`
   and `pok.json` `negatives` are not touched here (2026-12-09).
9. **The fee's beneficiary gets no display line of its own.** It is shown as a decoded named field (CLI-SDK-0008;
   CLI-TUI-0002 shows every named field), Task 16 (2026-12-09).
10. **ZAP-0074's citation of CLI-UAL-0024 was a wording fault,** corrected in the spec at `11fbe1b27`; Tasks 1 and
    24 follow the sentence's content, as before.
11. **The four wrappers without native key code today reach the pool through `ua-c`.** `ua-py`, `ua-go`, `ua-cs`
    and `ua-qt` get the pool commands by new C entries of `ua-c` over the facade's command door (Task 25); only
    `ua-dart` carries implementations of its own (Task 25b), as the ruling names it alone.

---

## Part A — the crate link and the calls without a secret

### Task 1: Baseline: the pool crate under feature `zether` (ZAP-0074 "Arkworks majors")

**Files:** Modify `clients/ua-rs/Cargo.toml`, `Cargo.lock`, `deny.toml`, `scripts/deps_exceptions.toml` (the `ark-*`
0.5 row's `path`, only if `deps_current.py` asks); Create `runs/2026-12-09-zether-pool-l3-baseline.txt`

**Required properties:** feature `zether` links `zether-pool` beside `zether-prover`, default features off, no test
feature (`test-hooks`) in a product build; a build without `zether` links neither; both arkworks majors appear in
`cargo tree` under `zether` and no third; every `ua-rs` cell and target of CI's `ua-rs` and `ua-rs-targets` jobs still
builds.

- [ ] **Step 1:** record L2's merge SHA in `dev` and its clean review (ruling 1: without both the plan stops
  here); then, before the change, for the `zether` cell: `cargo tree --locked -e normal` (the `ark-*`
  lines), the release size of `runs/fam-sizes.sh`'s probe and the wasm32 `--lib` build's size.
- [ ] **Step 2: test** `pool_crate_linked_without_test_hooks` (a `tests/` file: under `zether` the pool crate's
  version call answers; `scripts/check_test_features.py` extended by the `zether-pool` `test-hooks` name with its
  positive control). Red: the crate is not a dependency.
- [ ] **Steps 3–4:** add the dependency; G-ua (the three cells, `--lib` only), G-wasm, G-deps. Record the sizes
  after, old → new. An `ark-*` 0.5 line in `ua-rs`'s tree that `deps_current.py` reports: the existing exception
  row's `path` gains `clients/ua-rs/`, same reason, end and review date, named in the commit.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=1`): `dep-pool-test-hooks-on` (the dependency with `features =
  ["test-hooks"]`) killed by `check_test_features.py`.
- [ ] **Step 6: Commit** `zether-pool L3 T1: the pool crate under feature zether, baseline sizes`.

**Stop:** a third arkworks major, or a cell of `ua-rs-targets` that no longer builds: the numbers go to the owner.
**Closes:** ZAP-0074's arkworks paragraph (the link); ZAP-0077's stated cost, measured.

### Task 2: The public tree calls (ZAP-0076 "The public tree calls", controller call 68)

**Files:** Modify the pool facade, `clients/zether-prover/pool/src/tree.rs` only by controller call 5; Test a new
`tests/` file reading `smartcontracts/vectors/zether-pool/trees.json`

**Required properties:** from public bytes only, with no handle: the note tree's root from a run of leaf pages and a
leaf's path (ZAP-0007); the association root from the `poolDeposits` pages, a label's path and an exclusion's `ref`
(ZAP-0012, ZAP-0025); an ASP list's root (ZAP-0026). Each equals `trees.json`'s row; a list is parsed under a bound
(the overview's RR-7); a field element `≥ r` and a page of the wrong length are `Argument`.

- [ ] **Step 1: tests:** the empty root and every insert row with a frontier crossing; the path row; the association
  rows (inserts, an exclusion, inserts after it, equal to the tree rebuilt from scratch with the leaf at 0); an ASP
  list's root; `tree_call_refuses_noncanonical` (a word equal to `r`, beside `r − 1` accepted: the RFP-0006 twin).
- [ ] **Steps 2–4:** red (the calls do not exist: compile error), implement over `zether-pool`'s `tree` and
  `poseidon`, green; G-ua, G-pool if the crate moved.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=2`): `tree-exclusion-not-zeroed` killed by the association row;
  `tree-canonical-check-dropped` killed by `tree_call_refuses_noncanonical`; `tree-list-bound-dropped` killed by the
  bounded-list row.
- [ ] **Step 6: Commit** `zether-pool L3 T2: public tree calls`. If `trees.json` holds no ASP-list row, the row is
  added by `zether-pool-vectors` in this commit, existing rows byte-identical, G-pool.

**Closes:** ZAP-0076's public tree calls; ZAP-0079's tree rows read by `ua-rs`.

### Task 3: `poolVerifyRagequit` (ZAP-0074, ZAP-0073's strict entry)

**Files:** Modify the pool facade; Test a new `tests/` file reading `proofs.json`, `forged.json`, `keys.json`

**Required properties:** any handle or none; it reads no secret; it takes a ragequit's statement and proof bytes and
answers accept or one refusal from the pool crate's strict entry (`strict::verify_bytes`): the key bound to the
`circuitId`, the length, ZAP-0036's canonical and per-element checks, then the reference verifier. Circuits 16 and 17
only; another circuit is refused.

- [ ] **Step 1: tests:** the honest rows of circuits 16 and 17 accepted; each of ZAP-0036's fixtures that applies to a
  ragequit proof (`aliasNullifier`, `aliasPermNext`, the per-element point fixtures, a byte short and a byte long)
  refused; a withdraw circuit's proof refused; a key of another circuit refused (`KeyMismatch`).
- [ ] **Steps 2–4:** red (compile error), implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=3`): `vrq-reference-verifier-direct` (the facade calls the reducing reference
  verifier, skipping the strict checks) killed by the `aliasNullifier` row; `vrq-any-circuit` killed by the withdraw
  row.
- [ ] **Step 6: Commit** `zether-pool L3 T3: poolVerifyRagequit`.

**Closes:** ZAP-0074's `poolVerifyRagequit`. Its caller, ZAP-0077's `…_sign`, is L4's.

### Task 4: Builders and both digests of every pool struct (ZAP-0074, ZAP-0076; §5, ZAP-0085)

**Files:** Modify `src/wallet/eip712.rs`, `src/wallet/policy.rs`, `src/wallet/entries/zether.rs`, the pool facade;
Test a new `tests/` file reading `typed.json`, and `tests/wallet_typed.rs`, `tests/entries.rs`

**Waits for:** L2 Task 16 (done); the rows of L2 Tasks 18, 20, 23 as they land. This task adds a row only where L2
did not, and never a second copy of one L2 added.

**Required properties:** one builder pair per struct
([CLI-SGN-0042](../../clients/signers-clientkeys.md#CLI-SGN-0042)), from named fields, for every struct of §5 (the
ten of `typed.json`), for `UAZetherPoolExclude` (the router's, already in `OPS`) and `ZetherPoolCustody` (the
registry's portable domain); for a statement struct both digests (the statement's, which gives `ctx = digest mod r`,
and the signed one); the nested `ZetherMulti` hashed as the transfer entries hash it; `sigmaHash`,
`auditorLinkHash`, `creditHash` and `deliveryHash` built from the bytes, never taken as a hash from the caller; each
struct's purpose (`PURPOSE_ZETHER_POOL`; the router's for the exclusion).

- [ ] **Step 1: tests:** every `typed.json` struct's typehash and every row's statement digest, `ctx` and signed
  digest; a row with a non-zero unbound `relayer` and `feeRecipient` (the exclusion's relayed digest of
  CTR-GOV-0034's vectors); `no_caller_supplied_hash` (no builder has a hash parameter); the `uaMessage` digest under
  `PURPOSE_ZETHER_POOL` (Task 7's row).
- [ ] **Steps 2–4:** red (the rows L2 has not landed: an unknown struct), implement, green; G-ua with the `json`
  cell and `--test entries --test wallet_typed`.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=4`): `typ-ctx-unreduced`, `typ-unbound-relayer-kept` (the canonicalisation
  dropped) and `typ-custody-under-token-domain` each killed by its row of the digest test.
- [ ] **Step 6: Commit** `zether-pool L3 T4: pool struct builders and both digests`.

**Closes:** ZAP-0076's builders and digests; ZAP-0079's typed rows read by `ua-rs`.

## Part B — the reference and its rows (`clientkeys`)

Each row below is generated once by `clientkeys` and read by `ua-rs` (Parts C–E), every `ua-*` (Task 25) and, at L4,
the SDK (ZAP-0079's table). `clientkeys` is the JS reference, not a signer of the pool: it implements what its rows
need and no wallet.

### Task 5: Derivation rows (ZAP-0053, ZAP-0054's seed path, ZAP-0087's wire form)

**Files:** Modify `clients/clientkeys/src/` (a Poseidon `hash2` reader; the derivations); Create
`scripts/zether-pool-derive-vectors.mjs`, its test, `smartcontracts/vectors/zether-pool/derivations.json`

**Required properties of the rows:** `clientkeys`' `hash2` equals `poseidon.json`, `hash2.json` and `notes.json`'s
key chain (it is a reader of those rows, ZAP-0079; controller call 7). From fixed BIP-39 seeds: `poolSeed`; `F_s` with the
64-byte expansion and a re-draw (a row whose first draw is 0 cannot be found by search, so the re-draw is shown
through the function with an injected first output, marked so in the row); `fvkSeed`, `ivkSeed`, `ivkSeed_v`; `ask`,
`nk`, `d_0`, `d_k`; the chain `ak`, `o`, `a_0`, `a_k` for two addresses of one UA and two KEM versions; a deposit's
`ρ` (two payees at one nonce and salt give two values), `ρ′` under `LINEAGE`, `ρ′_free` for two owners; the creator
memo key; ZAP-0054's `paymentKemRoot`, a per-version seed, the key it gives (`kemPk`, `kemPkHash`) and `deliveryKey`,
for both families (controller call 3); the view-key wire form by tier and scope with dedication entries, and its
malformed forms (every field one byte short and one long, a key word `≥ r`, a scope-1 entry naming another version,
1,024 entries accepted and 1,025 refused, two versions for one `(chainUid, token)`, one version for two tokens of one
chain), each with `error: "Argument"` and its accept twin.

- [ ] **Step 1: tests** (`clientkeys`): the Poseidon reader against the three L0 files; the generator's rows against
  independently written expectations for one seed (HKDF by Node's `crypto`, the field reduction by `BigInt`).
- [ ] **Steps 2–4:** red (the module does not exist), implement, generate, green; G-ck; the generator run twice,
  byte-equal.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=5`): `drv-expand-32` (a 32-byte expansion) and `drv-no-redraw` killed by the
  `F_s` rows; `drv-rho-without-owner` killed by the two-payee row; `drv-dk-from-ivkseed` (no version branch) killed
  by the two-version row.
- [ ] **Step 6: Commit** `zether-pool L3 T5: derivation rows (clientkeys)`.

**Closes:** ZAP-0079's derivation row (the generator).

### Task 6: Delivery, request and resend rows (ZAP-0055, ZAP-0076 "Wire forms")

**Files:** Modify `clients/clientkeys/src/`, `scripts/zether-pool-delivery-vectors.mjs`, its test;
`smartcontracts/vectors/zether-pool/delivery.json` (new lists; controller call 2)

**Required properties of the rows:** with fixed KEM test keys and fixed encapsulation randomness: `kemCt` (1,600 B),
`deliveryKey(1, kemSecret, chainUid, token, leaf)`, the sealed note (77 B plaintext, 93 B) under AES-256-GCM-SIV with
ZAP-0054's AAD, the creator memo (33 B, 49 B) under ZAP-0053's key and ZAP-0055's AAD, the record's `deliveryHash`
equal to L2's function; opening rows: the right key opens, another version's key, another token's and another chain
word's AAD do not (`error`), a `passed = 0` record under `CREATOR`; the payment request and the resend in ZAP-0076's
fixed-length forms with every field one byte short and one long (`Argument`, with the exact-length twin), `a_k = r`
refused beside `r − 1`, a `kemPk` whose hash is not `kemPkHash`, a request for token A used for token B and for
another chain word.

**Restated from the spec (round 2):** ZAP-0076 (round-2 review Z-11): `kemCt`'s two parts, split as a delivery record's (ZAP-0055), pinned; the reversed order fails to open the authenticated delivery (`sealedNote`'s AES-256-GCM-SIV tag), not required to fail decapsulation (ML-KEM's implicit rejection returns a key there).

- [ ] **Step 1: tests:** each sealed row opened again from the row's key and AAD and equal to its plaintext; the
  decapsulation of each `kemCt` equal to the row's `kemSecret`; L2's lists byte-identical (`git diff --exit-code`
  over them after the run).
- [ ] **Steps 2–4:** red, implement (reusing `src/kem.js` for scheme 1), generate, green; G-ck.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=6`): `dlv-aad-without-token`, `dlv-anchor-not-leaf`, `dlv-family-byte-dropped`
  each killed by an opening row; `req-length-after-parse` killed by a malformed row.
- [ ] **Step 6: Commit** `zether-pool L3 T6: delivery, request and resend rows (clientkeys)`.

**Closes:** ZAP-0079's delivery row (the generator).

### Task 7: Custody, payment-request and payer's-check rows (ZAP-0053, ZAP-0054's payer rule)

**Files:** Modify `clients/clientkeys/scripts/zether-pool-typed-vectors.mjs`, `scripts/ua-payment-vectors.mjs`,
their tests; `typed.json` (a new list), `smartcontracts/vectors/ua/payment_request.json`

**Required properties of the rows:** `ZetherPoolCustody`'s typehash and digests for roles 1, 2 and 3, a native member
(the typed digest) and a UA member (`uaMessage` under `PURPOSE_ZETHER_POOL`); the custody negatives of ZAP-0053's
vector, each with its outcome: an attestation naming C signed by A, one bound to another record digest, for role 3
another request's digest, A's attestation for a request under a version B made, B's role-3 attestation handed with
B's own role-2 attestation while the cosigner holds A's, and a cosigner holding none ("not verified", nothing
approved); the published-request check's rows of ZAP-0076 as storage words at the pinned layout: the honest read, a
substituted `aK`, a substituted `kemPk` with its matching hash and key data of another UA, an older genuine request,
the `msig` rows (a version-0-tagged record at current version 1 from one node; never updated, without and with
agreement; a genuine version-0 record that landed before an `updateMsig`, with agreement), a MuSig2 payee from its
full key data and with only `Q`, a quorum needing an ERC-1271 member, a `bls12381-multi` payee; refusals
`AnonRequestUnverified`.

- [ ] **Steps 1–4:** the generators' tests, red, implement, generate, green; G-ck; the existing rows of both files
  byte-identical.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=7`): none of its own: the rows' guards are killed in Tasks 11 and 13. The
  record says so.
- [ ] **Step 6: Commit** `zether-pool L3 T7: custody and payer's-check rows (clientkeys)`.

**Closes:** ZAP-0079's typed row (`ZetherPoolCustody`) and the payer's verification rows.

## Part C — the key worker

### Task 8: Seed derivations and the spend handle (ZAP-0053)

**Files:** Modify `src/wallet/` (a new module; `aead.rs`'s `hkdf_sha256` reused); Test a new `tests/` file reading
`derivations.json`

**Required properties:** every derivation of ZAP-0053 runs inside the wallet's arena from the seed the UA key
handle's own store holds (no call combines a handle with another wallet's seed, as `kem.rs`); the spend handle is
keyed by `(ua, chainUid, token)` and holds no bytes outside the arena; `lock()` revokes it (`KeyRevoked`); a
derivation result that is a secret has no accessor outside `vectors`; `poolSeed`'s branch is never derived from or
into a signing, Zether, BLS or KEM key; `F_s` re-draws on 0; a deposit's `ρ` takes 16 fresh CSPRNG bytes per build
and never reuses them on a rebuild.

- [ ] **Step 1: tests:** every row of `derivations.json` under `vectors`; `secrets_have_no_product_accessor` (a
  compile-fail or symbol check in the default cell, as `runs/2026-11-27-key-handles-nm.py` does for signing
  symbols); `rho_salt_fresh_per_build` (two builds of one deposit differ); `handle_revoked_on_lock`.
- [ ] **Steps 2–4:** red (compile error), implement, green; G-ua, G-wasm.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=8`): `drv-pool-seed-from-kem-salt` and `drv-chainuid-dropped-from-ask` killed
  by the rows; `rho-salt-reused` killed by `rho_salt_fresh_per_build`; `handle-survives-lock` killed by
  `handle_revoked_on_lock`.
- [ ] **Step 6: Commit** `zether-pool L3 T8: ZAP-0053 derivations in the key worker`.

**Closes:** ZAP-0053's derivations; ZAP-0074 "Inside the key worker" (the derivations).

### Task 9: The payment KEM key of family 1, its record and the registration entries (ZAP-0054, ZAP-0074, ZAP-0076)

**Files:** Modify `src/wallet/kem.rs`, `src/ua_portable.rs`, `src/json.rs`; Test new `tests/` files and
`tests/ua_portable.rs`, reading `derivations.json`, `ua/payment_request.json`, `ua/portable.json`

**Required properties:** the payment KEM root and per-version seed follow ZAP-0054's path, the key pair is built by
`kem.rs`'s existing scheme-1 code from the 96-byte seed; any kind that signs `uaMessage` holds a payment KEM key, a
Zether UA included, while the chat KEM key keeps `KemHolder` (the restriction is lifted for the payment key only);
the decapsulation stays inside; the record's signature is the UA's own under `PURPOSE_PAYMENT_KEM`.
`registration_args` takes the families on (both by default) and builds `attrs.paymentKems`, each entry version 1 of
its family with its own signature, and the split's `setPaymentKemKey` arguments from the same entry; for an `msig`
and the group-key kinds (`0x0110`–`0x0113`, `0x0121`) it builds none by default.

**Added (owner 2026-12-13; round-5 rereads P5-1, Z5-1):** `registration_build` and `registration_sign` (ZAP-0076's registration paragraph; built once, by whichever L3 round comes first): the first returns the registration's fields with no signature made, the PQZ key's hedged proof made here and each payment KEM record unsigned; the second takes the list of records still to sign (a record held signed is not passed and is placed by its caller unchanged; round-13 reread Z13-2) and signs exactly those fields after checking the key, the PQZ key and each record are this handle's (input checks, not a binding to one build: that binding is the SDK's opaque value, ZAP-0077, and no build token bound to the handle is built; round-6 rereads Z6-2, P6-1), changes none and makes no proof; `registration_args` stays as the two in one call; a caller with no registration to sign signs a built record alone by the record's own signature, with no PoP (round-7 reread P7-3). Round 3's `payment_kem_hash` is not built: the unsigned record carries the hash. Tests: a built record signed alone, one signature byte-equal to `registration_sign`'s for it under the test's fixed signing randomness (a production signature is hedged) and the PoP count unchanged; the signature count unchanged by the build (the sign after it as the control); two builds give two proofs and the signed fields are the first build's, byte-equal; two records built and one passed: one signature for it and the PoP, counted apart, the PoP byte-equal to the one with both passed under the test's fixed signing randomness (the shorter list refused, or a second record signature: the red case; both passed, two: the control); family 1's record signed byte-equal to the built one; a field altered between the calls (another key, another `kemPkHash`, another family or version) `Argument`, the count unchanged. Mutants: `registration-build-signs` (a signature made in the build), killed by the count; `registration-sign-reproves` (the proof made again at signing), killed by the byte-equal case; `registration-sign-unchecked` (a foreign record signed), killed by the altered-field cases.

- [ ] **Step 1: tests** (ZAP-0076's list): the seed-path rows; a Zether UA's payment KEM key made and a Zether UA's
  chat KEM key still `KemHolder`; a FROST registration by default carrying no entry; the PoP's `registrationDigest`
  equal with and without entries; an entry's signature verified against its record and one over another family or
  version refused (`UAUnauthorized`'s vector); the split's arguments byte-equal to the entry; family 1's key never
  equal to the chat key or family 2's for one seed.
- [ ] **Steps 2–4:** red (`payment_kems` is built empty today: the entry tests fail on the count), implement, green;
  G-ua with the `pq`, `json` and verify-only cells.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=9`): `pkem-family-byte-dropped` and `pkem-chat-salt` killed by the seed rows;
  `pkem-holder-lift-for-chat` (the chat key's restriction lifted too) killed by the `KemHolder` test;
  `reg-group-entry-by-default` killed by the FROST test; `reg-split-resigned` (the split signs again) killed by the
  byte-equality test.
- [ ] **Step 6: Commit** `zether-pool L3 T9: payment KEM key, record signature, registration entries`.

**Closes:** ZAP-0054's seed path and the `KemHolder` lift (the signer's side); ZAP-0074's two payment-KEM rows;
ZAP-0076's registration paragraph. The wallet rule (on by default, the switch, the auto-split, the first receive) is
L4's.

### Task 10: The delivery's seal and open, the creator memo, the kept `ρ` (ZAP-0055, ZAP-0074)

**Files:** Modify `src/wallet/` and the pool facade; Test a new `tests/` file reading `delivery.json`, and
`tests/no_oracle.rs`

**Required properties:** the payer's seal takes a checked request (Task 11) and the note's public and secret parts
from inside the worker, encapsulates with fresh randomness (fixed only under `vectors`), and returns the delivery's
three byte fields; the open decapsulates with the handle's own family-1 version, rebuilds the leaf with `a_k` of the
sealed `k` and accepts only when it equals the leaf given; it returns the public outputs ZAP-0074 lists and never
`ρ`; a received note's `ρ` is kept sealed, keyed `(pool, leafIndex)`, or re-opened from the record. **Where it
rests** (ZAP-0074's Change of 2026-12-09): the facade seals the kept entries into one box under a key of the handle,
in the way of `seal_balance_cache`, returns the box, and takes it back as a named input of every call that needs an
entry; `ua-rs` writes nothing and no entry leaves in clear; a box sealed under another handle, or altered, is
refused before any entry is used, with nothing returned. The creator memo opens only for its leaf; every failure is
one local refusal with nothing returned.

**Restated from the spec (round 2):** ZAP-0074 (round-2 review Z-12, Z-14), for the self-deposit's populated delivery record (ZAP-0074's option, which no task of this plan named before: built here, with the delivery): its `kemCt` and `sealedNote` hold no sentinel, no fixed byte and no value derived from the seed, and nothing marks it a dummy (the scheme byte and, under `CREATOR`, the real creator memo are what every delivery of the mode carries); test: two builds of one leaf's creator memo byte-identical, a mutant that draws a fresh nonce for it killed.

- [ ] **Step 1: tests:** every seal and open row of `delivery.json`; `open_returns_no_rho`; a note for `a_k`
  delivered under another version dropped (R-6); under `CREATOR` a `passed = 0` delivery reported unpassed
  (controller call 110); `seal_refuses_unchecked_request`; the refusal rows through the reader of RFP-0004; the
  box: `kept_box_round_trips` (an entry kept by one call is used by the next from the returned box alone, with the
  record withheld), `kept_box_holds_no_clear_entry` (no `ρ` of the fixture in the box's bytes), `kept_box_of_another_handle_refused`,
  `kept_box_one_byte_off_refused`, each beside the accepted box.
- [ ] **Steps 2–4:** red, implement (AES-256-GCM-SIV is in the lock), green; G-ua, G-oracle, G-wasm.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=10`): `box-unsealed` killed by `kept_box_holds_no_clear_entry`;
  `box-key-not-of-handle` killed by `kept_box_of_another_handle_refused`; `open-skip-leaf-rebuild` killed by the wrong-leaf row;
  `open-returns-rho` killed by `open_returns_no_rho`; `seal-nonce-from-caller` killed by a test that the product seal
  has no randomness input; `memo-aad-without-leaf` killed by the memo row.
- [ ] **Step 6: Commit** `zether-pool L3 T10: delivery seal and open`.

**Closes:** ZAP-0055's request, KEM and sealing (the signer's side); ZAP-0074 "a received note's `ρ`" with its
Change of 2026-12-09 (the box).

### Task 11: Wire forms, the payer's checks and the published-request check (ZAP-0076, ZAP-0054)

**Files:** Modify the pool facade, `src/ua_portable.rs`; Test new `tests/` files reading `delivery.json`,
`ua/payment_request.json`

**Required properties:** a payment request, a resend and a view key are taken as named fields of fixed length and
refused by length before any parse (`Argument`); the payer's checks: `a_k < r`, `kemPk` against `kemPkHash`, the
request's `chainUid` and token equal to the pool paid. A published request read as storage words is built into the
request form and passes the same checks, after the published-request check: both digests rebuilt from the words
(`seq` the index read), both stored signatures verified by the portable record checks `ua-rs` already has
(`ua_portable::check_*`, `check_*_current` with CTR-UA-0074's reader rule), the key data hashed whole against the id,
the caller stating whether its reads agreed under ARCH-POS-0015's majority option with at least three nodes; any
failure `AnonRequestUnverified`, nothing built.

- [ ] **Step 1: tests:** every malformed row (one byte short, one long) with its twin; a request for token A refused
  for token B and for another chain word; a stored `kemPk` that does not match its hash refused, the matching one
  paid; every row of Task 7's published-request list with its outcome.
- [ ] **Steps 2–4:** red, implement (`check_payment_request_record` beside `check_payment_kem_record`, no second
  verifier), green; G-ua with the `pq` and verify-only cells.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=11`): `wire-length-after-parse`; `req-chainword-unchecked`;
  `pub-kemsig-unchecked`; `pub-msig-without-agreement-accepted`; `pub-stored-key-alone-accepted` (MuSig2 with only
  `Q`); each killed by its row.
- [ ] **Step 6: Commit** `zether-pool L3 T11: wire forms and the payer's checks`.

**Closes:** ZAP-0076's wire forms and published-request check; ZAP-0055's payer refusal (Codex ALL-8).

### Task 12: The issuance check, a payment request and a published request's signature (ZAP-0053, ZAP-0074)

**Files:** Modify the pool facade, `src/ua_portable.rs`; Test a new `tests/` file

**Required properties:** a request is issued only when the KEM public key rebuilt from this seed for `(ua, 1,
version)` hashes to the registry's `kemPkHash` the caller read, and `a_k` is this seed's for that version and `k`
(ZAP-0053 "One seed for both"); the same check runs before the wallet signs a `UAPaymentRequestRecord`; on a view
handle the KEM seed comes from the export and `a_k` from the handle's `o` and `ivkSeed_v`, the check unchanged. The
dedication refusals and the gap limit's bookkeeping are the SDK's.

**Restated from the spec (round 2):** The published request's `kemPkHash` (ZAP-0054, owner 2026-12-13; ZAP-0074): by default the hash of the rebuilt key; the issuing handle signs a zero one only when the caller asks for it and no other value; an `msig` cosigner accepts zero or the hash of the version's registered record (round-2 reread Q2-4). L2 Task 25d is its prerequisite; this task is restated from the spec before it starts.

- [ ] **Step 1: tests:** ZAP-0053's vector: a two-member `msig` with two seeds, member A's version published, member
  B's request for it refused, A's accepted; a `UAPaymentRequestRecord` whose `a_k` comes from another seed refused,
  the own one signed and verified by Task 11's check; three sparse versions published out of order, a request under
  the middle one issued (ALL-9).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=12`): `iss-kem-hash-unchecked` killed by the two-member vector;
  `iss-ak-from-shared-branch` (`d_k` without the version) killed by the sparse-version test;
  `pubreq-signed-before-check` killed by the other-seed test.
- [ ] **Step 6: Commit** `zether-pool L3 T12: issuance check and published request`.

**Closes:** ZAP-0053's issuance check; ZAP-0074's published-request row.

### Task 13: The custody attestation (ZAP-0053 "Custody attestation")

**Files:** Modify the pool facade, `src/wallet/eip712.rs`; Test a new `tests/` file reading Task 7's rows

**Required properties:** the building member signs `ZetherPoolCustody` as itself (a native member the typed digest, a
UA member `uaMessage` under `PURPOSE_ZETHER_POOL`); a cosigner's check accepts only an attestation that verifies
under that member's registered key, names a member of that `msig`, and carries the exact digest asked; the member
shown comes from the verified attestation, never from proposal text; for role 3 the member must be the one named by
the role-2 attestation the caller passes as the one it **kept** for that version, and with none kept the answer is
"not verified" and no approval.

**Restated from the spec (round 2):** ZAP-0053 (round-2 review Z-5): role 1's attesting call takes the prepared deposit: its signed struct, the payee's request it was built on or none for self, and its delivery; it rebuilds `rightPair` from this seed (the `ρ` for the owner the display names, own `a_0` or the given request's `a_k`) and `deliveryHash` from the given delivery, both equal to the struct's, else `Argument`, nothing signed (the struct alone names no payee).

- [ ] **Step 1: tests:** every custody row of Task 7 with its outcome; `member_shown_from_attestation` (the proposal
  names C, A attested: A is shown).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=13`): `cus-digest-unbound`; `cus-member-from-proposal`;
  `cus-role3-any-role2-accepted`; `cus-none-kept-approves`; each killed by its row.
- [ ] **Step 6: Commit** `zether-pool L3 T13: custody attestation`.

**Closes:** ZAP-0053's custody attestation; ZAP-0074's custody row. Keeping the approved role-2 attestations is the
SDK's sealed store (ZAP-0078).

### Task 14: View keys: tiers, export, import, handles (ZAP-0087)

**Files:** Modify the pool facade and the worker module; Test new `tests/` files reading `derivations.json`

**Required properties:** three tiers as ZAP-0087's table; `poolViewKeyExport` exists on the spend handle, on a full
handle for either incoming key and on a shared incoming handle for a per-version one, never above the handle's own
tier or scope, and returns bytes only after ZAP-0075's row was shown and confirmed; `poolViewKeyImport` returns a
handle of the bytes' tier after its two checks, each `Argument` with nothing kept: the length before any parse and
the key word `< r`; the carried KEM key rebuilt against the registered `kemPkHash` words the caller read (a
per-version key: its version; a shared or full key: at least one listed version, the others reported as outside the
key). A view handle has, by type, no proving and no signing call; an incoming handle has no `poolRecover` and its
scan returns no nullifier. `ua-rs` carries the dedication entries byte for byte and decides only their count (1,024)
and the list's form; every dedication refusal is the SDK's.

**Restated from the spec (round 2):** ZAP-0087 (verdict Z-1): `poolViewKeyImport` returns the `check` it recomputed beside the handle; the export returns and shows its bytes' `check` (all 32 bytes, 64 hex digits; ZAP-0075's row); a handle's own export does the same. The confirmation and its refusal `ViewKeyCheckUnconfirmed` are the SDK's (ZAP-0077; L4 Task 16), not this layer's. Tests: an export with `seed` and `key` replaced, and one made from the same UA's shared key for another token with this token named, each with a genuine KEM branch and `check` recomputed over the changed bytes, import, and the returned `check` differs from the genuine export's, the genuine bytes returning the shown value as control. ZAP-0074 (round-2 review Z-14): a box of a shared incoming handle refused by a per-version incoming handle of the same UA and token, and the reverse.

- [ ] **Step 1: tests** (ZAP-0076's list): an export refused unconfirmed; `view_key_fields_by_tier` (the three
  exportable forms' exact fields against `derivations.json`, the spend handle as issuer and control; no field of a
  higher tier or scope, no signing key); a per-version import whose KEM seed is off the registered record refused; a
  shared import whose root rebuilds no listed version refused; ZAP-0053's two-seed `msig` with A's shared key
  imported (A's versions covered, B's shown outside); a key for another token refused for this token's pool; a
  per-version key opens nothing delivered under another version, the shared key opens both; the entries carried
  through an export and an import byte for byte; a scope-1 entry for another version, 1,025 entries, two versions
  for one `(chainUid, token)` and one version for two tokens refused, 1,024 accepted; the type-level refusals as
  compile-fail tests with the spend handle as the positive control.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=14`): `vk-export-without-confirm`; `vk-export-above-tier`;
  `vk-incoming-carries-fvkseed` (killed by `view_key_fields_by_tier`); `vk-import-kem-unchecked`;
  `vk-count-unbounded`; `vk-scope1-other-version-accepted`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T14: view keys`.

**Closes:** ZAP-0087 (the signer's part); ZAP-0028's G2 at this layer.

## Part D — proving and signing

### Task 15: The proving keys (ZAP-0074 "Proving keys")

**Files:** Modify the pool facade; Test a new `tests/` file reading `srs/eip4844-2p15.json`, `keys-release.json`

**Required properties:** the PLONK keys come from the release's final transcript, a byte input the caller supplies;
the facade checks its sha256 against `POOL_TRANSCRIPT_SHA256` before use and refuses otherwise; each key it builds has
the digest `POOL_KEY_DIGESTS[circuitId]` of `keys-release.json`; a request to prove circuit 19 is refused.

- [ ] **Step 1: tests:** the transcript accepted and its 19 key digests equal to the release rows; a transcript one
  byte off refused; a circuit-19 request refused; the test-SRS keys usable only under `vectors`.
- [ ] **Steps 2–4:** red, implement over the pool crate's `setup` and `keys`, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=15`): `pk-transcript-digest-unchecked` killed by the one-byte-off test;
  `pk-circuit-19-proved` killed by its refusal test; `pk-test-srs-in-product` killed by the default-cell test.
- [ ] **Step 6: Commit** `zether-pool L3 T15: proving keys from the pinned transcript`.

**Closes:** ZAP-0074's proving-key paragraph. Downloading and caching the transcript is the SDK's (ZAP-0078).

### Task 16: The deposits (ZAP-0074 rows 1–2, ZAP-0075, ZAP-0015, ZAP-0017)

**Files:** Modify the pool facade, `src/wallet/policy.rs`; `clients/zether-prover/src/` only if its pool transfer
builder lacks a byte-level entry; Test new `tests/` files reading `entries.json`, `transfer_pool.json`, `sigma.json`,
`pok.json`

**Waits for:** L2 Tasks 18 and 35.

**Required properties:** the caller names the entry, the token, the amount or denomination, the payee's checked
request or "self", and the transfer's public fields; the facade derives the witness itself on the spend handle
(`d`, `ρ`, the leaf) and returns the proofs and public outputs, never a secret. Hidden: the transfer to `H_pool`
under the pool `opTag` in ZAP-0073's two steps, the deposit proof (circuit 18), its Σ link and opening PoK with every
nonce drawn inside (ZAP-0068), then, only after the proofs exist, the signature over `ZetherPoolDepositHidden` by the
depositor Zether UA's Schnorr. Public: the signature over `ZetherPoolDepositPublic` by any registered SIGNING UA or
an `msig` member. Each signature is refused when a shown term differs from the struct (ZAP-0075's two deposit rows,
the mode lines and the `msig` custody line included). The transfer's fee beneficiary is built and shown as given: a
native id and a SIGNING UA of another kind pass (CTR-ZTH-0005's Change of 2026-12-08).

- [ ] **Step 1: tests:** under `vectors`, each deposit row of `entries.json` reproduced byte for byte and its
  statement digest equal; the product path's outputs accepted by the pool crate's verifiers and `zether-prover`'s;
  `no_nonce_from_caller` (the product call has no randomness input; two proofs of one statement share no nonce,
  R2-1); `signed_after_proving` (no signing without the proof hashes); a shown amount, payee and fee each changed by
  one: refused, the equal terms signed; `beneficiary_any_ua` (a native id, a SIGNING UA of another kind and a Zether
  UA all built; no kind check in this layer); a receiver key other than the token's `H_pool` refused before anything
  is encrypted (ZAP-0073).
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-zp or G-pool where touched.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=16`): `dep-sign-before-proof`; `dep-shown-amount-unchecked`;
  `dep-shown-payee-unchecked`; `dep-beneficiary-zether-only` (a Zether-kind check added) killed by
  `beneficiary_any_ua`; `dep-sink-key-unchecked`; `dep-nonce-param`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T16: deposits, proving and signing`.

**Closes:** ZAP-0074's deposit rows and the deposit's proving; ZAP-0075's deposit rows.

### Task 17: The withdraws (ZAP-0074 "Proving", ZAP-0020, ZAP-0062)

**Files:** Modify the pool facade; Test new `tests/` files reading `entries.json`, `proofs.json`, `sigma.json`

**Waits for:** L2 Tasks 19, 21, 22.

**Required properties:** approved, not signed (ruling 5): the facade proves on the spend handle only; the caller
names the note by its public position, the payout, the relayer and fee, the variant's public fields and the pages
that give the path; the facade derives `ask`, `nk`, `d`, `ρ`, `ρ′` and the change leaf itself and returns the proof,
the public inputs and, for a hidden-amount withdraw, the credit, its Σ link and `wMemo`; under `CREATOR` an in-pool
transfer's delivery is sealed by Task 10. Every one of the 16 variants is served by one path.

- [ ] **Step 1: tests:** under `vectors`, each withdraw row of `entries.json` reproduced byte for byte; a product
  proof per variant bit accepted by the pool crate's verifier; two hidden withdraws of one note with different `w`
  give different masks (R-1); the auditor link built exactly when the token has one, and the hidden withdraw's copy
  following the caller's `auditorCopy` under `OPTIONAL`; a withdraw asked of a view handle does not compile.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=17`): `wd-change-rho-reused` (`ρ′` taken from the note's `ρ` under
  `LINEAGE`); `wd-wmemo-mask-constant`; `wd-copy-always`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T17: withdraw proving`.

**Closes:** ZAP-0074's withdraw proving. The confirmation that shows the leg, recipient, amount, relayer and fee is
the SDK's (CLI-SDK-0009).

### Task 18: The ragequit and the cooperative exit's owner proof (ZAP-0022, ZAP-0074, ZAP-0075)

**Files:** Modify the pool facade; Test new `tests/` files reading `entries.json`, `proofs.json`

**Waits for:** L2 Task 20.

**Required properties:** the ragequit's proof (circuits 16, 17) is made on the spend handle; `ZetherPoolRagequit` is
signed by the label's recorded depositor after ZAP-0075's row was checked. The cooperative exit's owner proof is
approved, not signed: the call takes the two shown terms as named fields (the label's depositor as payee of the
whole note, the note's value) and refuses (`Argument`, no proof) when they differ from the depositor of the label's
record and the value it rebuilds.

- [ ] **Step 1: tests:** each ragequit row of `entries.json` reproduced under `vectors`; the owner proof refused for
  a shown depositor and for a shown value other than the record's, made for the equal terms; a `CREATOR` ragequit
  proof from an opening an incoming key recovered is computable by the core's prover and is not signable from a view
  handle (ZAP-0028's G6: the authorization is the contract's); a change-note ragequit from the live note's index.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=18`): `rq-shown-depositor-unchecked`; `rq-shown-value-unchecked`;
  `rq-sign-by-owner-not-depositor`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T18: ragequit and the cooperative owner proof`.

**Closes:** ZAP-0074's ragequit row; ZAP-0075's ragequit row and cooperative paragraph. The handoff between two
wallets and `…_sign`'s `HandoffMismatch` are L4's (ZAP-0077).

### Task 19: The remaining signatures and the display check as one table (ZAP-0074, ZAP-0075)

**Files:** Modify `src/wallet/policy.rs`, the pool facade; Test a new `tests/` file

**Waits for:** L2 Tasks 23, 24, 35.

**Required properties:** `ZetherPoolAspRoot` signed by `aspUA`; `UAZetherPoolExclude` signed under the router's
domain and `PURPOSE_METATX`, fee mode `NONE`; for every row of ZAP-0075's table one check that each shown term equals
the struct's decoded named field, the nested transfer included
([CLI-SGN-0027](../../clients/signers-clientkeys.md#CLI-SGN-0027)): the payment KEM version, the registration with
entries, the group UA's KEM version (the custody terms required before any participant signs), the published
request, the custody attestation, the view-key export (confirmed, not signed). The text shown is the caller's; this
layer checks the terms and returns the decoded fields.

**Restated from the spec (round 2):** ZAP-0075's rows: the view key export row shows the export's `check` (all 32 bytes, 64 hex digits) and that the importing device shows the same value and must be told they are equal before it issues a request (verdict Z-1); the published payment request row shows `kemPkHash`, and on a group UA with it zero the stated limit of ZAP-0054 (round-2 reread Q2-6), with its pin.

- [ ] **Step 1: tests:** per row of ZAP-0075's table, the equal terms signed and one differing term refused; the
  exclusion's digest with a non-zero unbound `relayer` and `feeRecipient` equal to CTR-GOV-0034's row; a group UA's
  KEM record refused without the custody terms.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=19`): one `disp-<row>-unchecked` per row of the table, each killed by that
  row's negative; `excl-purpose-zether-pool` (the router op signed under the pool's purpose) killed by the vector.
- [ ] **Step 6: Commit** `zether-pool L3 T19: ASP root, exclusion and the display table`.

**Closes:** ZAP-0074's table; ZAP-0075.

## Part E — the reading calls

### Task 20: The pool's storage-word rows (CLI-UAL-0021; controller call 6)

**Files:** Create a test-only writer under `smartcontracts/evm/test/zether/pool/` (as
`test/zether/ZetherStateVectors.t.sol` writes `smartcontracts/vectors/zether/state.json`) and
`smartcontracts/vectors/zether-pool/state.json`

**Reads:** L2 Tasks 19–22, 24, 26. No file under `src/` is edited.

**Required properties of the rows:** from one fixed history on a BUNDLE and on a COMPACT token (ZAP-0053's recovery
list: a hidden and a public self-deposit, two partial withdraws, one hidden-amount, a ragequit, a received note, a
`CREATOR` deposit for another owner with the payee's withdraw and the creator's ragequit of the change, a `LINEAGE`
deposit for another owner, a hidden credit from an unrelated note, a hidden credit before a roll-over, an auditor key
replacement between two spends), the raw storage words at the pinned layout of every page and record the reading
calls take: leaves, deliveries (SSTORE2 code), `poolDeposits`, `poolSpends` with memos, credits and links and their
`keyEpoch`, the depositor's transfer records `R`, the auditor key words per epoch. The wallets of the history are
`derivations.json`'s seeds, so `ua-rs` rebuilds every note. The file names its writer and is compared by CI as
`zether/state.json` is.

- [ ] **Steps 1–4:** the writer's own test (the words read back through the views equal the views' answers), run,
  commit the file; G-forge-pool.
- [ ] **Step 5: Mutants:** none (a generator; its rows' guards are Tasks 21–23's).
- [ ] **Step 6: Commit** `zether-pool L3 T20: pool state rows`.

### Task 21: `poolScan` and `poolImport` (ZAP-0074, ZAP-0054 "Importing a replacement opening")

**Files:** Modify the pool facade; Test new `tests/` files reading `state.json`, `delivery.json`; `tests/no_oracle.rs`

**Required properties:** each call takes a named location and raw words and returns public outputs only. `poolScan`:
the decapsulation with each own family-1 version, the open, the leaf rebuild with `a_k`; per accepted note its
position, `v`, `label`, `passed`, `k` and its nullifier, the one secret-derived value returned; none on an incoming
handle, in both modes. `poolImport`: a resend in ZAP-0076's form, the leaf rebuilt and required equal to
`leaves[leafIndex]` of this pool in the words given, kept in Task 10's box (the box given is returned with the entry
added), its position and `v` returned; a failure is local:
dropped, nothing returned that depends on the opening.

- [ ] **Step 1: tests:** the received notes of `state.json` found; a record for another UA skipped with no output;
  an incoming handle's scan with no nullifier; a valid, a wrong (amount; position), a spent and a duplicate
  replacement opening (R2-4); the scan and an import of one note merged to one by `(pool, leafIndex)` as far as this
  layer answers (the same position returned); three sparse versions, a payment to the middle one found; an import
  whose box is then handed to a proving call that needs the entry, with the record withheld (the entry is found),
  and a refused import returning the box unchanged.
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=21`): `scan-nullifier-on-incoming`; `scan-accept-without-leaf-equality`;
  `imp-leaf-unchecked`; `imp-other-pool-accepted`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T21: poolScan and poolImport`.

**Closes:** ZAP-0074's `poolScan`, `poolImport`. Which pages are read, at which block, the merge with the sealed
store and what is shown are L4's (ZAP-0056, ZAP-0078).

### Task 22: `poolRecover` (ZAP-0053 "Recovery from the seed and state alone")

**Files:** Modify the pool facade; Test a new `tests/` file reading `state.json`

**Required properties:** on the spend and full handles only; from the seed and the words of whole ordered pages and
the wallet's own UA: own deposits (on a full handle an own hidden deposit's value excepted), each note's line
followed only with its owner's nullifier material, `wMemo`'s inverse, the creator memo's open checked against the
leaf, received hidden credits with their amounts as ZAP-0053 (3) says, outgoing deposits by their public identity. It
returns positions, values, labels, `passed`, `k`, the nullifiers the traversal matches and a recovered `w`; never
`ρ`, `ρ′`, `nsec`, an owner `a` or a pad.

- [ ] **Step 1: tests:** ZAP-0053's recovery list over `state.json`, on a BUNDLE and a COMPACT token, row by row; the
  full handle's trace equal to the spend handle's except the values the spec withholds (the hidden self-deposit's
  value `unknown`, a `wMemo` amount on that line `unverified`, a public withdraw on that line with its record's
  amount); a hidden credit from an unrelated note recovered by the spend handle and `unknown` on the full handle;
  member B's deposit on member A's request: outgoing for B, received and followed for A; an outgoing `LINEAGE`
  deposit restored with its payee `unknown` and no fault; `recover_returns_no_secret` (the output's field set is
  closed and listed).
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=22`): `rec-change-index-from-deposit-record`; `rec-lineage-follows-payee-note`
  (an outgoing deposit traversed without the payee's `nk`); `rec-full-handle-opens-own-hidden-value`;
  `rec-output-includes-rho`; each killed by its row.
- [ ] **Step 6: Commit** `zether-pool L3 T22: poolRecover`.

**Closes:** ZAP-0053's recovery (the computation); ZAP-0074's `poolRecover`. The log-less node, its request record
and ZAP-0056's privacy check are L4's test.

### Task 23: `zetherPoolLinkRead` (ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065)

**Files:** Modify the pool facade; Test `tests/no_oracle.rs` and a new `tests/` file reading `state.json`

**Required properties:** the auditor's handle; the call takes a spend record's location, its raw words and SSTORE2
bytes (the link with its `keyEpoch`, for a hidden-amount withdraw the credit record with its `keyEpoch`) and the
labels of the `poolDeposits` pages the caller holds. The record's `keyEpoch` must name the handle's own auditor key,
read in the same words and equal to the handle's, else one refusal (`Argument`) before the key is used. It returns
the label whose `[label]G` equals `cA − x_a·dA`, or none; for a credit it checks the copy's presence first: absent,
an explicit `absent` and nothing decoded; present, `w`. Never `x_a` or a pad.

- [ ] **Step 1: tests** (in `no_oracle.rs`'s form): a link and a credit of another `keyEpoch` refused with the key
  unused (the arena's use counter), the landed records read as the positive control; a non-zero payout without the
  copy returned `absent`, a genuine zero payout with it returned as 0 (Codex T-9); a bare ciphertext with no location
  refused; the refusal rows through RFP-0009's reader (one code, the key unused).
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=23`): `link-epoch-unchecked`; `link-epoch-checked-after-key`;
  `link-absent-as-zero`; `link-second-refusal-code`; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T23: zetherPoolLinkRead`.

**Closes:** ZAP-0074's `zetherPoolLinkRead`.

## Part F — the surface, the wrappers, the round

### Task 24: The commands, the closed surface and the wasm32 run (ZAP-0076; S4's BCF-0001)

**Files:** Modify `src/facade/zether.rs` (`COMMANDS`), the pool facade, `tests/fndsa/wasm/` (the harness reused);
Test new `tests/` files, `tests/json.rs`

**Required properties:** every call of Parts A–E a wrapper reaches is a command with its own allow-list, read by the
bounded reader (the existing caps), a nested object against its own list; no command takes a `key` object, a nonce
or a secret-returning flag; the exported surface under `zether` is exactly ZAP-0076's list and nothing else touches
a secret (a test lists the public items of the pool module and compares with a table in the test); the raw forms
exist only under `vectors`; the facade makes no request and links no network or file API (BCF-0001: "the `ua-rs`
facades … make no request at all"); the derivation and delivery vector tests run on wasm32 under Node through the
FN-DSA gate's harness.

- [ ] **Step 1: tests:** each command with an unknown field, a too-deep object and an oversized body refused;
  `pool_surface_is_closed`; `pool_facade_links_no_io` (the dependency closure of the pool module holds no socket,
  HTTP or filesystem crate: `cargo tree` against a deny table, with a positive control); the wasm32 Node run over
  `derivations.json` and `delivery.json`.
- [ ] **Steps 2–4:** red, implement, green; G-ua with the `json` cell, G-wasm.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=24`): `cmd-allowlist-dropped` for one command; `surface-extra-secret-getter`
  (a public accessor added) killed by `pool_surface_is_closed`.
- [ ] **Step 6: Commit** `zether-pool L3 T24: pool commands and the closed surface`.

**Closes:** ZAP-0076's first paragraph and its wasm32 sentence; S4 at this layer (nothing else of S4 is L3's).

### Task 25: The signer wrappers (ZAP-0076's last paragraph and its Change of 2026-12-09)

**Files:** Modify `clients/{ua-c,ua-cxx,ua-qt,ua-cs,ua-py,ua-go,ua-dart-frb}/`, each beside its Zether calls

**Required properties:** every one of the seven wrappers offers **every pool call** of ZAP-0076 (the builders and
digests, the signing calls, the derivations, the delivery's seal and open, the proving calls, the reading calls, the
view-key calls), with custody and the ABI only and no cryptography of its own
([CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006)); `ua-py`, `ua-go`, `ua-cs` and `ua-qt` reach them
through `ua-c` (controller call 11). No wrapper answers "no entry point" for a pool list: each reads ZAP-0079's
typed, derivation and delivery rows and every pool refusal list in its own test, by RFP-0004 and RFP-0005 (every
row, the count, the exact code through the language's one code table, nothing produced); a secret never crosses a
binding's codec (the existing rule of `ua-dart-frb`'s own Rust tests); a binding refuses to load a library built
with `vectors`.

- [ ] **Step 1: tests,** per wrapper: the typed rows' digests; every derivation row and every delivery row through
  the wrapper's call; one proving and one reading call end to end against an `entries.json` row; every refusal
  list; `surface_is_full` (the wrapper's pool commands equal the facade's command list, read from Task 24's list,
  not written by hand).
- [ ] **Steps 2–4:** red per wrapper (the row reader fails on the missing call), implement, green; G-wrap, one
  wrapper per commit; after the `dotnet` run, `dotnet build-server shutdown`.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=25`), per wrapper: one row's outcome replaced by another valid code in a
  scratch copy of the list (S6 §6): the wrapper's reader must go red; one pool command dropped from the wrapper:
  `surface_is_full` red.
- [ ] **Step 6: Commits** `zether-pool L3 T25: <wrapper> pool calls and rows`.

**Closes:** ZAP-0076's wrapper paragraph for seven wrappers. The SDK's generated bindings are L6's (ZAP-0086).

### Task 25b: `ua-dart`: the pool's signing, derivations and delivery in Dart (ZAP-0076's Change of 2026-12-09)

**Files:** Modify `clients/ua-dart/` (its library and tests); no native code is linked

**Required properties:** `ua-dart` implements in Dart, and offers under its pool calls: the builders and both
digests of every pool struct; the signing calls of ZAP-0074 for the kinds `ua-dart` signs today; every derivation
of ZAP-0053 and ZAP-0087 (with the Poseidon `hash2` they need, held to L0's rows); ZAP-0054's payment KEM key of
family 1; the delivery's seal and open and the creator memo (ZAP-0055); the wire forms' length checks. Each is held
to the same rows as `ua-rs` through a reader of its own (it is cryptography in a wrapper, the owner's exception for
this wrapper alone, so nothing is taken on trust from another reader): every row of `derivations.json`,
`delivery.json` and the typed lists, every refusal row with its exact code and nothing produced, each list's count
asserted. A secret-dependent step keeps the constant-time rules the package already states for its signers; where
Dart gives none, the residual is written in the package's README, not hidden. The proving and reading calls are
open point 1.

- [ ] **Step 1: red first.** One reader test per list, written before any implementation and shown failing on the
  missing call (the failing output kept in the task's record): the typed rows; every derivation row; every seal and
  open row; the wire forms' malformed rows; the refusal lists.
- [ ] **Step 2:** implement, one primitive per commit (the hash, the derivations, the KEM, the seal and open, the
  signing calls), each turning its rows green and no other.
- [ ] **Step 3:** green; G-wrap's `ua-dart` commands; G-fmt for Dart.
- [ ] **Step 4: Mutants** (`ZPL3_TASK=25b`, through `scripts/mutant_guard.py`), in the Dart source: one domain tag
  of a derivation changed; the re-draw of `F_s` dropped; the leaf rebuild of the open skipped; the AEAD's
  associated data without the leaf; a length check of one wire form widened by one; one typehash's field order
  swapped; each killed by a named row, and one row's outcome replaced in a scratch copy of a list (the reader red).
- [ ] **Step 5: Commits** `zether-pool L3 T25b: ua-dart <primitive>`.

**Closes:** ZAP-0076's Change of 2026-12-09 for `ua-dart`.

### Task 26: Refusal parity over this layer's lists (S6)

**Files:** Modify `scripts/vector_refusals.py` (its table) when it exists; `runs/` (the record)

**Required properties:** every refusal list and mixed list this plan added (`derivations.json`, `delivery.json`,
`typed.json`'s custody list, `ua/payment_request.json`'s published-request list, `state.json` if it holds one) has
its line: the file, the list's path, its class, its outcome field and vocabulary, and per signer its reader test
(RFP-0008; for a pool list no signer is "no entry point", ZAP-0076's Change of 2026-12-09, but `ua-dart` on the
lists of calls open point 1 leaves it without); every boundary row has its twin (RFP-0006).

- [ ] **Step 1:** list this plan's lists with their readers from the tree (not from this plan's text).
- [ ] **Step 2:** S6 §6's rows for one list of each file, through the mutant runner: one outcome replaced (every
  reader red), one outcome removed (the check and every reader red), one row of an unknown shape appended (every
  reader's count assertion red), one boundary check made a step stricter in `ua-rs` (the twin red).
- [ ] **Step 3:** G-refusals; commit `zether-pool L3 T26: refusal parity of the pool lists`.

**Closes:** RFP-0001 … RFP-0006 and RFP-0009 for this layer's lists; RFP-0008's lines. Retrofitting L0's lists
without an outcome (`proofs.json` `wrongLength`, `pok.json` `negatives`; S6 §5.3) is S6's own round (controller call 8).

### Task 27: Component docs and status tags

**Files:** Modify `docs/clients/ua-libraries.md`, `docs/clients/signers-clientkeys.md` (CLI-SGN-0043 and CLI-UAL-0014:
the `KemHolder` lift for the payment key, with ZAP-0054's seed path), `docs/contracts/accounts.md` only where L2 left
the signer's sentence, the facade table of `ua-libraries.md` (each pool command in its column), the specs README's
row; a `docs/decisions/<ID>.md` entry for each rule that moves from the spec into a component doc
(`scripts/decisions_split.py` keeps the index).

- [ ] **Step 1:** write each built rule at its anchor, BUILT only where code and tests exist, with the commit; the
  L3 spec's status line and the overview's layer table (L3: BUILT, UNAUDITED; review status).
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `zether-pool L3 T27: docs`.

### Task 28: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; G-deps; G-refusals; the whole mutant list once more
  (`ZPL3_TASK=all`), the summary committed; every generator's `--check` or double run (Tasks 5–7, 20).
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/` and JSON included, read the hits, then push by explicit SHA): `gh
  workflow run ci.yml --ref zether-pool-l3 -f full=ci-full` (every `ua-rs` cell and target, `ua-rs-fndsa-wasm`,
  `ua-deps`, `clientkeys`, `zether-prover` and the pool crate with `zether-pool-vectors --check`, every wrapper, the
  forge directories, the node, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: nothing of this layer needs Docker, a localnet or anvil
  beyond CI's own; if Task 20's writer is not in a CI job yet, its forge run here, and the job's line is added.
- [ ] **Step 4:** record `runs/2026-12-09-zether-pool-l3-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the signer layer, a cross-layer area (L2 ↔ L3 ↔ the rows L4 will read), a cryptography area, an adversarial area),
  looped until no P0, P1 or P2 is open; each P0–P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). The derivations, the delivery's sealing, the proving facade
  and the reading calls are audit units of the release's AI audit round; until then **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`. L4 (the SDK) starts once this layer is merged and reviewed clean
  (ZAP-0071).

---

## Execution notes

- **Order.** Nothing starts before L2 is merged and reviewed clean (ruling 1). Then 1 first. Then three lines side by side: Part A (2, 3, 4), Part B (5 → 6 → 7), and, after 5, Part C
  (8 → 9 → 10; 11 after 6 and 7; 12 after 9 and 11; 13 after 7; 14 after 8 and 9). Part D: 15 after 1; 16 after 4, 10,
  11, 15; 17 after 16; 18 after 17 and 3; 19 after 13, 14, 16, 18. Part E: 20 after the L2 tasks it names; 21 after
  10, 14, 20; 22 after 17, 21; 23 after 20. Part F: 24 after 23; 25 and 25b after 24, side by side; 26 after both; 27; 28 last.
- **Gate once on the final tree:** the full matrix runs at Task 28 only; each task runs the gates its Step 4 names,
  its mutants and every pin it moves, in its own commit.
- **No full PQZ gate and no `pqz-gate.yml` run:** nothing under `pqzl`, `pqzh`, `stmt`, `ffi` or the set parameters
  moves. An edit to the pool crate is controller call 5's and runs G-pool.
- **No `proofSystemId` moves:** this layer changes no transcript and no relation. A task that finds it must is
  stopped and reported; that is an L0 change.
- **Counts in existing tests** (`tests/entries.rs`'s pairs, `tests/wallet_typed.rs`'s `(ops, rows)`) move with the
  row that moves them, old → new in the commit, by the layer that adds the row (L2 for an entry's row, this plan for
  `ZetherPoolCustody`).
- **A divergence between `clientkeys` and `ua-rs`** found while reading a row becomes a shared row first (RFP-0007),
  then the fix; a one-language test is a defect.

## What belongs to L4

Named so that no task above grows into it; none of it is built here.

- From the pool's SDK spec: the calls of ZAP-0077 and their own refusals (`KemKeyNotOwn`, `KemVersionDedicated`,
  `KemDedicationsUnconfirmed`, `AnonRequestNone`, `HandoffMismatch`, `GasAboveTxCap`, `RegistryReleaseUnsupported`),
  the dedication list, its confirm call and every dedication refusal, the gap limit's bookkeeping, the sealed store's
  records (ZAP-0078: notes and lines, outgoing deposits, kept role-2 attestations, pending published requests, the
  dedication point), every read (which pages, which block, which nodes; ZAP-0056), the reference string's download,
  the wallet rule of ZAP-0054 (on by default, the per-family switch, the auto-split, the first receive), the
  warnings of ZAP-0052 and ZAP-0059, quotes and events.
- From S3 (the operation lifecycle): everything. OPL-0001 binds the pool's operation classes in the SDK: their
  states, steps and cells are added to that page before L4 builds them. `ua-rs` holds no operation row and no state
  between calls beyond its handles and the kept openings.
- From S4 (before the confirmation): BCF-0002 … BCF-0007 (what may leave, the equal request trace, the layers above,
  the wasm32 watch pause). L3's whole share is BCF-0001's clause that the facade makes no request (Task 24).
- From S6 (refusal parity): the readers above L3 (the SDK, the app cores, forge, the node) where they read a refusal
  row, and the script's own build with its retrofit of today's lists.

## Rulings applied (owner 2026-12-09)

The open points this plan listed, as ruled; each is applied in the tasks named. The numbers are the rulings'.

- **Ruling 1, build order (was open point 1).** No early start: no task of this plan starts before L2 is merged
  and reviewed clean (ZAP-0071 as written). Applied: § Prerequisites, Execution notes.
- **Ruling 2, where the sealed openings rest (was open point 6).** `ua-rs` returns a sealed box, in the way of
  `seal_balance_cache`; the caller stores it; no user profile is needed (ZAP-0074's and ZAP-0078's Changes).
  Applied: Tasks 10, 21.
- **Ruling 3, the wrappers (was open point 4).** `ua-py`, `ua-go`, `ua-cs`, `ua-qt` and `ua-dart` all get the full
  pool calls; `ua-dart` implements signing, derivation and delivery in Dart (ZAP-0076's Change). Applied: Task 25,
  the new Task 25b, Task 26.

Answered by controller calls (grounded in existing rules; the owner may override each): the storage-word rows'
writer (was open point 2; controller call 6), `clientkeys`' Poseidon `hash2` (was 3; call 7), S6's retrofit (was 5;
call 8), the beneficiary's display (was 8; call 9), ZAP-0074's citation (was 7; call 10, fixed in the spec).

## Open points for the owner

1. **`ua-dart` and the proving and reading calls.** Ruling 3 gives every wrapper "the full pool calls" and names,
   for `ua-dart`, signing, derivation and delivery in Dart. The proving calls (PLONK over BLS12-381, the Σ links)
   and the reading calls that need them are not named. Reading A: `ua-dart` proves in Dart too (a second prover
   implementation, held to `entries.json`). Reading B: `ua-dart` offers the three named groups and the scan's
   open, and its line for the proof lists says "no entry point"; an app that proves uses `ua-dart-frb`. Task 25b
   builds the named groups and waits for this on the rest.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0053 derivations | 5, 8 | |
| ZAP-0053 custody attestation | 7, 13 | keeping role-2 attestations: L4 |
| ZAP-0053 issuance check, one seed for both | 12 | `KemKeyNotOwn` is the SDK's name for its refusal |
| ZAP-0053 recovery | 20, 22 | the log-less node and the request record: L4 |
| ZAP-0087 | 5, 14 | the dedication refusals, the confirm call, the late dedication's republish: L4 |
| ZAP-0074 table | 9, 12, 13, 16, 18, 19 | withdraws: no signature |
| ZAP-0074 inside the key worker | 8, 9, 10, 14 | |
| ZAP-0074 proving, proving keys, arkworks majors | 1, 15, 16, 17, 18 | LegoGroth16: refused, PLANNED |
| ZAP-0074 reading calls | 3, 21, 22, 23 | |
| ZAP-0075 | 14, 16, 18, 19 | the withdraw confirmation: L4 |
| ZAP-0076 surface, wire forms, tree calls, tests | 2, 4, 9, 11, 24 | |
| ZAP-0076 wasm32, wrappers | 24, 25, 25b | `ua-dart`'s proving and reading calls: open point 1 |
| ZAP-0054 (signer's side) | 5, 9, 11 | the registry: Part S, in `dev`; the wallet rule: L4 |
| ZAP-0055 (signer's side) | 6, 10, 11 | the contract's checks: L2 Task 15 |
| ZAP-0079 (this layer's rows) | 5, 6, 7, 20 | L0's and L2's rows are read, not regenerated |
| ZAP-0028 G2, G6 at this layer | 14, 18 | |
| CTR-ZTH-0005's Change of 2026-12-08 | 16, 19 | no kind check on the beneficiary |
| S6 RFP-0001 … RFP-0009 | every task's rows; 25, 25b, 26 | the script and the retrofit: S6's round |
| S4 BCF-0001 | 24 | the rest: L4 and above |
| S3 | — | L4 |
