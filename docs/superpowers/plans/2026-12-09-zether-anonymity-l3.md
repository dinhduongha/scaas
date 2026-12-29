# Zether anonymity, L3 (`ua-rs`, the signer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** BUILT through Task 27 on branch `zether-pool-l3-build` (2026-12-16; Task 28, the CI runs and the review, the
owner's next); PLAN of 2026-12-09 (re-baselined 2026-12-14 to the spec on `dev` and to L2 as merged, with
the fixes of the plan review of 2026-12-14: Codex, five areas, 23 issues U-1 … U-23, each P0–P2 verified under
[ARCH-POS-0037](../../decisions/ARCH-POS-0037.md); Codex's re-read of that round, verdict rework, and its fix round
2 of the same day, rows R2-1 … R2-10; its re-reads 2 and 3, verdict rework, and fix
rounds 3 and 4, rows R3-1 … R3-6 and R4-1 … R4-6, round 4 under the owner's ruling of 2026-12-14 that removes the
kept entries' count limit and eviction (ZAP-0078's Change); the plan after round 4 is not read again yet). The spec was SPECIFIED
when this plan was written. Every derivation, sealing,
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
boundary, the [L0 plan](2026-12-02-zether-anonymity-l0.md), the [L2 plan](2026-12-05-zether-anonymity-l2.md) (merged into
`dev`, PR #91), and three cross-layer specs, final and not reviewed again:
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6, RFP-0001 … RFP-0009),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3) and
[before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4). The specs are not reopened here: a task
cites a rule by id and does not restate it. Where a spec is silent or contradicts code the plan lists the point
([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing. The owner's rulings of 2026-12-09
on the first list are applied ([§ Rulings applied](#rulings-applied-owner-2026-12-09)), and so are the rulings
of 2026-12-14 on `ua-dart` (no secret in Dart) and on the web (the pool through `ua-rs` compiled to wasm; the same
section).

**Spec revisions it follows:** the L3 spec, the overview and the contract spec as on `dev` at `854e3f110` (the L3
spec last changed at `84b16ce6c`): the O4 watch-only ruling of 2026-12-02 and the fix rounds through review R7;
LegoGroth16 PLANNED, owner 2026-12-06; the Changes of 2026-12-09 to ZAP-0074 and ZAP-0076; the Codex L3L4 rounds
(the rows the spec cites as "Codex L3L4" and "round-2 review"); the owner's ruling of 2026-12-13 (the request
record's optional `kemPkHash`, ZAP-0054; the registration built unsigned, then signed, ZAP-0076). It was first
written against `specs-l2-l7` at `11fbe1b27`; where a task's text and the spec on `dev` differ, the spec wins and the
task is restated before it starts. S3 revision 5, S4 with the owner rulings of 2026-12-08, S6 revision 4;
`docs/contracts/zether.md` as on `dev` at `854e3f110` (CTR-ZTH-0005's Change of 2026-12-08; L2 as merged, its review
fix E-2 included: the hidden deposit bounds its nested delivery fields, `a9169c2ea`, which moves no signed type and
no storage layout).

**Branch:** `zether-pool-l3`, its own worktree from `dev` at `854e3f110`, which holds L2 (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`; `clients/clientkeys/node_modules` a real directory). Commits local, staged by
explicit path, `git commit --only -- <paths>` after `git diff --cached --name-only`, the session's attribution lines,
no `Signed-off-by`. No push, no merge: the owner says so.

## Prerequisites: what L3 waits for from L2

ZAP-0071's build order (b): this layer is built once L2 is merged and reviewed clean. State on 2026-12-14: L2 is
merged into `dev` (PR #91, merge commit `cff94f389`): its Tasks 1–11 and 13–36 are built, Task 12 (LegoGroth16) is
PLANNED for a round of its own. The table names each L2 output this plan reads and
the tasks here that read it. **No task starts before L2 is merged into `dev` and reviewed clean** (owner
2026-12-09, ruling 1); the last column says what each task reads, for the entry check. **Tasks 7, 11 (its
published-request part), 12, 13 and 19 also wait for the PQZ pool's L2 plan Task 25d** (the table's last row; plan
review U-1); no other task waits for it.

| L2 output | L2 task | State | Read here by | Needs |
|---|---|---|---|---|
| the pool `opTag`s in the transfer verifier and `ZetherLib` | 2 | done | 16 | the L2 commit |
| the type strings and typehashes of §5 / ZAP-0085, `smartcontracts/vectors/zether-pool/typed.json` (10 structs, 9 rows) | 16 | done | 4, 7, 16–19 | the file |
| `delivery.json` (the empty form, lengths, `deliveryHash`), `struct ZetherPoolDelivery` with `sealedNote` | 15 | done | 6, 10 | the file |
| `PURPOSE_ZETHER_POOL` and the `ZetherPoolDepositPublic` rows already in `ua-rs` (`lib.rs` `PURPOSES`, `wallet/eip712.rs` `OPS`, `wallet/entries/zether.rs`, `wallet/policy.rs`), the node's row | 17 | done | 4, 16 | the L2 commit |
| the same rows for every later typed entry (`ZetherPoolDepositHidden`, `ZetherPoolRagequit`, `ZetherPoolAspRoot`) and the node's `typed.rs` / `NOT_ROWS` lines | 18, 20, 23 | done | 4, 16, 18, 19 | the L2 commit |
| the entry-bound proof rows, one file per entry, each with its `*-fixture.json` (the state its rows were proved over), under `smartcontracts/vectors/zether-pool/` (row counts on `dev` at `854e3f110`): `entries.json` (7: the hidden deposits, row 6 the re-laid delivery of E-2) with `entries-transfer.json` (the transfer under the pool `opTag`); `withdraw-entries.json` (8); `ragequit-entries.json` (6); `link-entries.json` (3); `hidden-entries.json` (7); `asp-entries.json` (1); `exclude-entries.json` (2); `exclude-ragequit-entries.json` (1); `integrated-entries.json` (2) | 18–24, 32 | done | 16 (`entries.json`, `entries-transfer.json`), 17 (the withdraw, link, hidden, ASP, exclusion and integrated files), 18 (the two ragequit files) | the files |
| the spend, memo, credit and link records as stored (ZAP-0008, ZAP-0013, ZAP-0064) | 19–22 | done | 20–23 | the L2 commit |
| the ordered pages and the ABI (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings; ZAP-0066) | 24, 26 | done | 20–23 | the L2 commit |
| the storage layout pin of `scaas.zether.pool` (`test/v2/layout/namespaces.json`) | 4 | done | 20–23 | the L2 commit |
| the release key libraries and `POOL_TRANSCRIPT_SHA256` as the deployed constants (the release rows `keys-release.json`, `proofs-release.json` and `srs/eip4844-2p15.json` are L0's and are in the tree) | 31 | done | 15 (the constant compared with the release's) | the L2 commit |
| the inner fee's beneficiary under CTR-ZTH-0051's rule | 35 | done | 16, 19 | the L2 commit |
| component docs with BUILT tags | 33 | done | 27 | the L2 commit |
| L2 merged into `dev` and reviewed clean | 34 | merged (PR #91, `cff94f389`); the review's state is recorded by Task 1 Step 1 | every task (build order (b)) | the entry condition of every task (ruling 1) |
| the registry's `UAPaymentRequestRecord` with its optional `kemPkHash` (ZAP-0054, owner 2026-12-13), `clientkeys`' `src/payment-request.js` and `smartcontracts/vectors/ua/payment_request.json` with it (the request type in `smartcontracts/evm/src/ua/UAKinds.sol` has no such field on `dev` at `854e3f110`) | the PQZ pool's L2 plan (`2026-12-05-pqz-anonymity-l2.md`) Task 25d, branch `request-kem-hash` | **not built** | 7, 11 (its published-request part), 12, 13, 19 | Task 25d merged into `dev`; each of the five is restated from the spec before it starts |

Already in `dev` (Part S of the PQZ pool's L2 plan), read and not rebuilt: the registry's payment KEM record and
published request (`setPaymentKemKey`, `setPaymentRequest`, `paymentKems` at registration), `ua-rs`'s
`payment_kem_record_hash` / `_digest` / `_message`, `check_payment_kem_record` and `UAPaymentKemAttr`
(`src/ua_portable.rs`, which builds `payment_kems` empty today), `clientkeys`' `src/payment-request.js` and
`smartcontracts/vectors/ua/payment_request.json`, the router's `UAZetherPoolExclude` op with its `typed_ops.json` rows.
The request record of Part S is the one before the owner's ruling of 2026-12-13: its `kemPkHash` field is Task 25d's
(the table's last row).

**Entry.** Task 1's first step records L2's merge SHA in `dev` (`cff94f389`, PR #91) and its clean review; without
both, the plan does not start. Tasks 7, 11 (its second commit), 12, 13 and 19 each record Task 25d's merge SHA in
their first step, and do not start without it.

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
  spec fixes them (`poolScan`, `poolRecover`, `poolImport`, `zetherPoolDepositRead`, `zetherPoolLinkRead`, `poolVerifyRagequit`,
  `poolViewKeyExport`, `poolViewKeyImport`, the error codes).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md) (owner 2026-12-09, which
supersedes the per-task part of the round rule of 2026-11-18; plan review U-19): **a task** runs its test red first,
its own tests green, its mutants and the build (the cells of the recipes below that its own files compile in);
**a group of tasks** runs once, at its end, every suite the group's changes reach (every cell of G-ua, G-wasm, G-ck,
G-pool and G-zp where the group touched them, G-deps, G-fmt, G-docs) and every pin the group moved, old → new, in a
commit of its own; the full matrix runs once, at the round's end, on CI (Task 28). **Groups, by membership**
(fix round 2, R2-4: a group named by its last task number let Tasks 15 and 20 cross it, and Task 20 does not wait
for Task 19). A group's end runs once, when the last of its tasks has committed, whichever that is, and before the
first task named after it starts:
- **G1, the rows and the key worker:** Tasks 1–6, 8–10, 11a, 14, 15. Its end comes before Task 16 starts.
- **G2, proving and signing without Task 25d:** Tasks 16–18. Its end comes before Task 20 starts.
- **G3, the reading calls:** Tasks 20–23. Its end comes before Task 24 starts.
- **G4, the tasks Task 25d holds back:** Tasks 7, 11b, 12, 13, 19. Each may run beside G2 and G3 once its own
  "Waits for" holds; the group's end comes after G2's end and before Task 24 starts.
- **G5, the surface and the wrappers:** Tasks 24, 25, 25b (the last source edit). Its end comes before Tasks 26–28.

A red found at a group end is fixed in its own commit and traced to its task. No PQZ gate and no other parameter
set applies: this plan edits nothing under `pqz-core/`.

**CI selection** (U-19): a task that adds a reader of `smartcontracts/vectors/zether-pool/` or of
`smartcontracts/vectors/ua/payment_request.json` adds that reader's job to `.github/ci_changes.py`'s selection for
the path in the same commit, with the script's own test (on `dev` the pool directory selects `contract-evm` and
`zether-prover` only); `ua-dart`'s commands of the header of `.github/workflows/ci.yml` run in a job before Task 28
(Task 25b adds it if none exists).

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
2. **A reading call as a decryption oracle.** the deposit and spend readers and the scan decrypt words a third party wrote:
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
| `clients/ua-rs/Cargo.toml`, `Cargo.lock`, `deny.toml`, `scripts/deps_exceptions.toml`; the `Cargo.lock` and `deny.toml` of every crate over `ua-rs` whose graph enables `zether` | the pool crate under feature `zether`; the `[[test]]` rows of the new tests (`required-features = ["zether"]`) | 1, each task |
| `clients/ua-rs/src/facade/zether_pool/` (new, under feature `zether`) | the pool facade: public tree calls, `poolVerifyRagequit`, wire forms, the handles, proving, the reading calls, the commands and their allow-lists | 2, 3, 11, 14–18, 21–24 |
| `clients/ua-rs/src/wallet/` (a new module beside `kem.rs`, and `kem.rs`) | ZAP-0053's derivations and the payment KEM key in the arena; the delivery's seal and open | 8, 9, 10 |
| `clients/ua-rs/src/wallet/{eip712.rs,policy.rs,entries/zether.rs}`, `src/lib.rs` | the struct rows L2 did not land (`ZetherPoolCustody`, the statement structs), the purpose of each, the display check | 4, 13, 19 |
| `clients/ua-rs/src/ua_portable.rs`, `src/json.rs` | `UAPaymentRequestRecord`'s digest, message and check beside the KEM record's; `registration_args` building `attrs.paymentKems` | 9, 11, 12 |
| `clients/ua-rs/src/facade/zether.rs` | the `COMMANDS` list and the bounded reader, shared with the pool commands | 24 |
| `clients/ua-rs/tests/` (new files), `tests/no_oracle.rs`, `tests/entries.rs`, `tests/wallet_typed.rs`, `tests/fndsa/wasm/` (the harness reused) | the tests; the counts L2's rows move are L2's | every task |
| `clients/zether-prover/pool/src/` | byte-level entries the facade calls, where the crate has only typed ones (no circuit, transcript or relation edit); the ASP and older-ring-root rows of `trees.json` (its generator) | 2, 3, 15–18 |
| `clients/zether-prover/src/` | the pool branch of the transfer recovery (ZAP-0053 (1); no transcript or relation edit); a byte-level entry of the pool transfer builder if it lacks one | 16, 22 |
| `clients/clientkeys/src/` (a Poseidon reader, the pool's derivations, the delivery), `scripts/zether-pool-derive-vectors.mjs` (new), `scripts/zether-pool-delivery-vectors.mjs` and `scripts/zether-pool-typed-vectors.mjs` (L2's, extended), `test/` | the reference and the generators of this layer's rows | 4 (the custody list's first rows), 5, 6, 7 |
| `smartcontracts/vectors/zether-pool/derivations.json` (new; not `derive.json`, which is L0's `H_pool` / `poolId` / label file), `delivery.json` and `typed.json` (new lists appended, L2's lists byte-identical) | ZAP-0079's derivation, delivery and typed rows of this layer | 4, 5, 6, 7 |
| `smartcontracts/vectors/zether-pool/state.json` (new) and its writer under `smartcontracts/evm/test/zether/pool/` | the pool's storage-word rows the reading calls are held to (controller call 6) | 20 |
| `clients/{ua-c,ua-cxx,ua-qt,ua-cs,ua-py,ua-go,ua-dart-frb}/` | ZAP-0076's last paragraph: every pool call and every row | 25 |
| `clients/ua-dart/` | the pool's builders, digests and display check in Dart, their row readers; no secret and no other pool call in Dart (ZAP-0076's Change of 2026-12-14) | 25b |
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
4. **Entry-bound rows are reproduced, not regenerated.** `entries.json` and the per-entry files beside it
   (§ Prerequisites' row) are `zether-pool-vectors`' (the L2 plan's controller calls 6, 18, 22, 23, 25, 26, 27).
   Under feature `vectors` the facade reproduces each row byte for byte from the row's seed and
   fixture (the pattern of `tests/facade_zether_state.rs`); `ua-rs` writes no proof row. Those rows are proved over
   fixed fixture witnesses, not over a wallet seed: a call that derives its witness from a seed is held to Task 20's
   history instead (plan review U-17).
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
    `ua-dart` carries implementations of its own (Task 25b), as the ruling names it alone: since the owner's
    ruling of 2026-12-14 those are the builders, the digests and the display check only.
12. **The kept entries and a page run** (owner 2026-12-14, ZAP-0078's Change of that day; fix round 4, R4-2, R4-3,
    R4-4; plan review U-4, U-13). It replaces this call's count limit of 4,096 entries and its capacity rule (fix
    rounds 2 and 3), which three review rounds did not settle. **No limit, no eviction.** The kept entries rest
    in the caller's store, like the other sealed data. `ua-rs` seals each entry on its own, in ZAP-0074's form
    and under its `boxKey` and AAD, at one fixed length set by the build, and returns it named by public fields:
    the position of its line's root, its own position and its mark. An outgoing entry is named by its label and
    its built leaf, for as long as it is kept (fix round 5, R5-1): the label's record gives the index, and two
    builds of one label, which ZAP-0024 allows while the first has not landed, have one label and, by their
    fresh salts, two leaves, so they are two entries under two names. "The box" in the tasks below is the set of a handle's sealed entries; "the box
    given" to a call is the entries the caller hands it, and "the box returned" the entries the call made or
    changed, beside the names of those it found stale. The store has no count limit and no entry is removed to
    make room: there is no full box, no entry takes another's place, and no result says an entry was not kept.
    **What a call takes:** only the entries of the lines or positions it names, never the set: a proving call the
    entries of its note's line; `poolImport` the entry at the resend's position, if the store holds one; a scan
    or a recovery run the entries at the positions of its pages and the heads of the lines it is to follow. The
    facade trusts no name: it reads an entry's position and mark inside the seal (an outgoing entry's leaf it
    rebuilds from the sealed opening) and rechecks the entry against the canonical leaf (Tasks 10, 21) before
    any use. A command takes at most a stated count of entries, fixed by
    the build so that the largest command (that count beside a page run at its bound) fits the reader's existing
    cap, which is not raised; an entry of another length, or one entry more than the count, is `Argument` before
    any parse. A caller with more lines than one command takes follows them in further commands over the same
    pages: the bound is a command's, never the store's. **What an entry is** (fix round 3, R3-1, R3-2; the marks,
    by what gives the opening again): **reopenable** (a kept `ρ` of a received note: its delivery record opens
    it again); **head** (the live opening of a line past its first spend, a change note's; Task 22; since the spec fix of
    2026-12-22 also the live opening of a line with no spend, at the root of an own deposit and of a followed
    `CREATOR` deposit: ZAP-0074's Change of that day);
    **outgoing** (under `LINEAGE`, the opening of a deposit this handle built for another owner, Task 16; the
    paid request, the seed and the deposit's record give it again, Task 21; under `CREATOR` the creator memo and
    the seed give it and none is kept); **imported** (a replacement opening `poolImport` took: no record opens
    it); **head, value unknown** (Task 22: the continuation of a line whose value the handle does not know; it
    holds no value and no proving call takes it). An own deposit's opening was never kept (economy: the seed and its
    record give it); since the spec fix of 2026-12-22 its live opening is kept as a head, with or without a spend
    (ZAP-0074's Change of that day (1), which says why this reveals nothing new). A line's later head supersedes its earlier one: the caller may drop the earlier, and an earlier one
    handed back is rechecked and followed from again, to the same result. An entry leaves the store only as stale
    (its position holds another leaf, ZAP-0074, or no leaf: it lies at or above the tree's canonical leaf count,
    Task 10's rule; fix round 5, R5-3) or as a superseded head. A line crosses two page runs by the sealed
    entry of its live opening (a head; since the spec fix of 2026-12-22 also a root entry of a line with no spend)
    and by nothing else (Task 22): no command carries a line's past.
13. **What "no route signs a pool struct unchecked" binds** (2026-12-14; fix round 2, R2-5; fix round 3, R3-4;
    fix round 4, R4-1).
    `ua-rs` has signing routes that never see a struct. Task 16 Step 1 takes the inventory from the tree, not
    from this list; the routes named below are the ones on `dev`. The property is set by what a route sees:
    **(a)** a route that takes a struct (the pool's checked calls, `sign_scaas`, `sign_typed` under a checked
    expectation) checks its ZAP-0075 row, building any nested proof hash itself, or refuses the struct. **A route
    handed a typed record is such a route, whatever its purpose** (R4-1): on `dev` the `msig` builders, for one
    slot and for a quorum, take the record a native member signs under a portable record purpose and require
    only its domain and its digest, so under `PURPOSE_PAYMENT_KEM` a native `evm-eoa` member signs a
    `UAPaymentKemRecord` or a published request as supplied, without ZAP-0075's rows for them (the version and
    `kemPkHash`, the group UA's custody terms). Required: a route handed either record, under that purpose or under any other (fix round 5, R5-5: the
    native member's route reads the domain and the digest, not the purpose), checks the
    record's ZAP-0075 row and ZAP-0053's custody terms or refuses the record, whether or not a native slot signs
    in that call; the pool's checked calls (Tasks 9, 12, 13) sign it by a path no caller reaches; **(b)** a
    route that takes a purpose and a digest (the Zether facade's `uaSig`, `ua_sig` with its native `UAAuth`
    route, `sign_ua`, the `msig` builders that take a purpose and their JSON request), and a route that takes an
    explicit purpose with a typed record (a chain-bound app route, which on `dev` refuses every SCaaS purpose;
    fix round 5, R5-4), refuses
    `PURPOSE_ZETHER_POOL`, which only the pool's structs and `ZetherPoolCustody` use, so among the routes told a
    purpose the pool's checked calls alone sign under it; **(b′)** a route whose purpose is fixed inside it and
    is not the pool's (the Zether facade's `ownerAuth`, which takes a curve and a digest and signs under
    `zether-owner`; the two proof-of-possession commands; the portable app routes, whose purpose comes from an app id)
    takes no purpose, so it has nothing to refuse: what it signs is under its own purpose and is no signature
    under `PURPOSE_ZETHER_POOL`; **(c)** a route that takes a purpose other operations share (`PURPOSE_METATX`,
    the exclusion's; `PURPOSE_PAYMENT_KEM`, the KEM record's and the published request's) and no record, or a
    finished `uaMessage` (`sign_member`, `sign_bls_multi`, an external signer's request), cannot tell a pool struct from
    another operation and is left as it is: the signer's existing door for a caller that built and showed the
    digest itself (CLI-UAL-0017), listed in Task 24's table as "sees no struct"; **(d)** a native key's opt-in
    doors sign what `ua-rs` does not interpret: a raw digest and a raw message behind their marker
    (`sign_digest`, `sign_message` and their `…_by` forms, the native transaction signers; CLI-SGN-0040,
    CLI-UAL-0044) and typed data as supplied (`sign_typed` under `Expect::Any`, CLI-UAL-0013). Through them a
    native id can sign the registry-domain `UAAuth` digest of a pool struct, and a native member a
    `ZetherPoolCustody` digest, that its caller built. They are left as they are (each is an owner rule's
    explicit opt-in; a UA key has no such door), listed in Task 24's table as "opt-in, uninterpreted".
    **The claim, in full:** no route that is told it signs a pool struct, is handed a pool's record, or is told
    the pool's purpose, signs without the check; ZAP-0075's check is not claimed for classes (c) and (d), where the route is handed
    a digest or a message the caller built and nothing to check it against.

---

## Part A — the crate link and the calls without a secret

### Task 1: Baseline: the pool crate under feature `zether` (ZAP-0074 "Arkworks majors")

**Files:** Modify `clients/ua-rs/Cargo.toml`, `Cargo.lock`, `deny.toml`, `scripts/deps_exceptions.toml` (a row for
the `ark-*` 0.5 lines under `clients/ua-rs/`, only if `deps_current.py` asks); the `Cargo.lock` and `deny.toml` of
every crate over `ua-rs` whose graph enables `zether` (found from the tree by `cargo tree -e features`, not from
this list; `clients/scaas-sdk` is one: its feature `zether` enables `scaas-ua/zether` and its `deny.toml` denies an
unknown git source), each `deny.toml` gaining exactly the pinned git sources `clients/zether-prover/pool/deny.toml`
allows and no other (plan review U-16); Create `runs/2026-12-09-zether-pool-l3-baseline.txt`

**Required properties:** feature `zether` links `zether-pool` beside `zether-prover`, default features off, no test
feature (`test-hooks`) in a product build; a build without `zether` links neither; both arkworks majors appear in
`cargo tree` under `zether` and no third; every `ua-rs` cell and target of CI's `ua-rs` and `ua-rs-targets` jobs still
builds.

- [ ] **Step 1:** record L2's merge SHA in `dev` and its clean review (ruling 1: without both the plan stops
  here); then, before the change, for the `zether` cell: `cargo tree --locked -e normal` (the `ark-*`
  lines), the release size of a probe built with feature `zether` and the wasm32 `--lib` build's size
  (`runs/fam-sizes.sh`'s `fam_size` is built without `zether` and calls no pool code, so it does not measure this
  link; plan review U-22); the record names the exact feature set of each figure. No pool call of the facade
  exists yet, and the crate's version call is a compile-time constant that keeps none of the crate linked: this
  task's "after" figure is a lower bound and is recorded as one. **The cost is measured in Task 2** (fix round 2,
  R2-10): its commit builds the same probes again, the probe now calling a tree call (a real pool computation),
  and records the sizes old → new in this file; that second figure is ZAP-0077's stated cost.
- [ ] **Step 2: test** `pool_crate_linked_without_test_hooks` (a `tests/` file: under `zether` the pool crate's
  version call answers; `scripts/check_test_features.py` extended by the `zether-pool` `test-hooks` name with its
  positive control). Red: the crate is not a dependency.
- [ ] **Steps 3–4:** add the dependency; G-ua (the three cells, `--lib` only), G-wasm, G-deps. Record the sizes
  after, old → new. An `ark-*` 0.5 line in `ua-rs`'s tree, or in a crate's over it, that `deps_current.py` reports:
  a row of its own per path (the script takes one path prefix per row), same reason, end and review date as the
  pool crate's row, named in the commit. G-deps runs for every crate whose lock or `deny.toml` moved.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=1`): `dep-pool-test-hooks-on` (the dependency with `features =
  ["test-hooks"]`) killed by `check_test_features.py`.
- [ ] **Step 6: Commit** `zether-pool L3 T1: the pool crate under feature zether, baseline sizes`.

**Stop:** a third arkworks major, or a cell of `ua-rs-targets` that no longer builds: the numbers go to the owner.
**Closes:** ZAP-0074's arkworks paragraph (the link). ZAP-0077's stated cost is measured in Task 2.

### Task 2: The public tree calls (ZAP-0076 "The public tree calls", controller call 68)

**Files:** Modify the pool facade, `clients/zether-prover/pool/src/tree.rs` and the `zether-pool-vectors` generator
only by controller call 5; `smartcontracts/vectors/zether-pool/trees.json` (new rows; its existing lists
byte-identical); Test a new `tests/` file reading `trees.json`

**Required properties** (restated from ZAP-0076 "The public tree calls" on `dev`; plan review U-8)**:** from public
bytes only, with no handle: the note tree's root from a run of leaf pages and a leaf's path (ZAP-0007); the
association root from the `poolDeposits` pages and a label's path, which is also an exclusion's `siblings`
(ZAP-0012, ZAP-0025); an ASP list's root and, from that verified list, a label's position and its 32 siblings
(ZAP-0026: the ASP chooses the positions, so deposit order gives no path); a path under an older root of a ring,
from the pages as they stood at that root. An exclusion's `ref` is **no output of a tree call**: it is the issuer's
own non-zero case reference, an input of the exclusion's builder (Tasks 4, 19). Each output equals `trees.json`'s
row; a list is parsed under a bound (the overview's RR-7); a field element `≥ r`, a page of the wrong length and an
ASP list naming one position twice are `Argument`.

**Added (spec fix of 2026-12-14, the Codex full read, C-5; this task is built: a follow-up).** ZAP-0076: the ASP root and path calls are sparse. A record
names any `u32` position, so both are computed from the listed leaves and the empty-subtree hashes for every absent
node, in work and memory bounded by the record count times the depth, never by the highest position. Row (the tree
list): a one-record list at position `0xffffffff`, its root and path. Tests: `asp_root_at_the_last_position` (the
root and path equal to the row, a wrong root refused, run under a fixed memory bound). Mutant: `tree-asp-dense` (the
gaps filled leaf by leaf), killed by the bound.

- [ ] **Step 1: tests:** the empty root and every insert row with a frontier crossing; the path row; the association
  rows (inserts, an exclusion, inserts after it, equal to the tree rebuilt from scratch with the leaf at 0), the
  exclusion's `siblings` equal to the label's path; an ASP list's root; a sparse ASP list in non-deposit order: the
  root, and a label's position and siblings that verify against it, while the path deposit order would give does
  not; a path under an older ring root verifying against that root and not against the current one; a list with a
  duplicate position refused beside the same list without it; `tree_call_has_no_ref_output` (the calls' output
  field set is closed and holds no `ref`); `tree_call_refuses_noncanonical` (a word equal to `r`, beside `r − 1`
  accepted: the RFP-0006 twin).
- [ ] **Steps 2–4:** red (the calls do not exist: compile error), implement over `zether-pool`'s `tree` and
  `poseidon`, green; G-ua, G-pool if the crate moved; Task 1's probes built again with a tree call in them, the
  release and wasm32 sizes recorded old → new in Task 1's baseline file (R2-10).
- [ ] **Step 5: Mutants** (`ZPL3_TASK=2`): `tree-exclusion-not-zeroed` killed by the association row;
  `tree-canonical-check-dropped` killed by `tree_call_refuses_noncanonical`; `tree-list-bound-dropped` killed by the
  bounded-list row; `tree-asp-path-by-deposit-order` (the position taken from the deposit pages) killed by the
  sparse-list row; `tree-asp-duplicate-position-accepted` killed by the duplicate row.
- [ ] **Step 6: Commit** `zether-pool L3 T2: public tree calls`. `trees.json` on `dev` holds the lists
  `association`, `inserts` and `path` and no ASP row: the ASP rows (a root; the sparse list in non-deposit order
  with a position and its siblings; the duplicate-position refusal with its outcome and its accept twin) and the
  older-ring-root path row are added by `zether-pool-vectors` in this commit, existing rows byte-identical,
  G-pool; forge's and `zether-prover`'s readers of the file stay green.

**Closes:** ZAP-0076's public tree calls; ZAP-0079's tree rows read by `ua-rs`.

### Task 3: `poolVerifyRagequit` (ZAP-0074, ZAP-0073's strict entry)

**Files:** Modify the pool facade; Test a new `tests/` file reading `proofs.json`, `forged.json`, `keys.json`

**Required properties:** any handle or none; it reads no secret; it takes a ragequit's statement and proof bytes and
answers accept or one refusal from the pool crate's strict entry of a product build: the key bound to the
`circuitId`, the length, ZAP-0036's canonical and per-element checks, then the reference verifier. The entry the
facade calls takes no switch that turns the canonical checks off and exists without `test-hooks` (the crate's
`test-hooks` entry with such a switch is not it; plan review U-7). Circuits 16 and 17
only; another circuit is refused.

- [ ] **Step 1: tests:** the honest rows of circuits 16 and 17 accepted; each of ZAP-0036's fixtures that applies to a
  ragequit proof (`aliasNullifier`, `aliasPermNext`, the per-element point fixtures, a byte short and a byte long)
  refused; a withdraw circuit's proof refused; a key of another circuit refused (`KeyMismatch`); the rows of
  circuits 16 and 17 of `proofs-release.json` accepted under the release keys in the default cell (no test feature).
- [ ] **Steps 2–4:** red (compile error), implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=3`): `vrq-reference-verifier-direct` (the facade calls the reducing reference
  verifier, skipping the strict checks) killed by the `aliasNullifier` row; `vrq-any-circuit` killed by the withdraw
  row.
- [ ] **Step 6: Commit** `zether-pool L3 T3: poolVerifyRagequit`.

**Closes:** ZAP-0074's `poolVerifyRagequit`. Its caller, ZAP-0077's `…_sign`, is L4's.

### Task 4: Builders and both digests of every pool struct (ZAP-0074, ZAP-0076; §5, ZAP-0085)

**Files:** Modify `src/wallet/eip712.rs`, `src/wallet/policy.rs`, `src/wallet/entries/zether.rs`, the pool facade;
`clients/clientkeys/scripts/zether-pool-typed-vectors.mjs` and `typed.json` (the custody list begun: see below);
Test a new `tests/` file reading `typed.json`, and `tests/wallet_typed.rs`, `tests/entries.rs`

**Reads:** L2 Tasks 16, 18, 20, 23 (merged). This task adds a row only where L2
did not, and never a second copy of one L2 added.

**The custody list is begun here** (plan review U-14: this task's digest test and its mutant
`typ-custody-under-token-domain` read rows the plan had left to Task 7, which runs later and waits for Task 25d):
this task's commit adds to `typed.json`, by `clientkeys`' generator and as a new list (controller call 2),
`ZetherPoolCustody`'s typehash and both digests of one role-1 attestation, for a native member (the typed digest)
and for a UA member (`uaMessage` under `PURPOSE_ZETHER_POOL`); Task 7 appends roles 2 and 3 and the negatives to
that list and leaves these rows byte-identical. G-ck runs here too. **Change (2026-12-14, controller call 298; fix
re-read Z-R7):** the role-1 rows are the one exception: Task 7's follow-up regenerates them (its note below).

**Required properties:** one builder pair per struct
([CLI-SGN-0042](../../clients/signers-clientkeys.md#CLI-SGN-0042)), from named fields, for every struct of §5 (the
ten of `typed.json`), for `UAZetherPoolExclude` (the router's, already in `OPS`) and `ZetherPoolCustody` (the
registry's portable domain); for a statement struct both digests (the statement's, which gives `ctx = digest mod r`,
and the signed one); the nested `ZetherMulti` hashed as the transfer entries hash it; `sigmaHash`,
`auditorLinkHash`, `creditHash` and `deliveryHash` built from the bytes, never taken as a hash from the caller; each
struct's purpose (`PURPOSE_ZETHER_POOL`; the router's for the exclusion).

- [ ] **Step 1: tests:** every `typed.json` struct's typehash and every row's statement digest, `ctx` and signed
  digest; a row with a non-zero unbound `relayer` and `feeRecipient` (the exclusion's relayed digest of
  CTR-GOV-0034's vectors); `no_caller_supplied_hash` (no builder has a hash parameter); `ZetherPoolCustody`'s
  typehash and the role-1 rows of the list begun here: the typed digest under the registry's portable domain and the
  `uaMessage` digest under `PURPOSE_ZETHER_POOL`.
- [ ] **Steps 2–4:** red (`ZetherPoolCustody` and the statement structs' second digest: an unknown struct),
  implement, generate, green; G-ua with the `json` cell and `--test entries --test wallet_typed`; G-ck.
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

**Added (Codex fix re-read 4 of 2026-12-14, Z-12; ZAP-0087's second Change of that day, controller call 297):** the
`knownVersions` rows are generated here, with the other wire rows, and read by Task 14: the shared and the full form
each with `knownVersions` = {1} and no entry (the default wallet), and with more than 255 versions, one above 2^32,
beside entries; the malformed rows (out of order, a duplicate, 2,049 versions, a scope-1 form with the field, a
`check` taken under `-V1`, one version of the list changed, still ascending, under the original `check`), each
`error: "Argument"` beside its accept twin (2,048 ascending among them); `check` under `"SCAAS-ZAP-VIEWKEY-V2"` in
every view-key row.

**Added (plan review U-3, U-18; restated from ZAP-0087 and ZAP-0076 on `dev`):** the wire form's last field `check`
in every view-key row, and the import's rows, each with its named import fields and `kemRecords` pairs beside the
bytes: an export with one byte changed in `seed`, in `key` and in a dedication entry, its KEM branch intact and
`check` left as it was (`Argument`), beside the genuine one imported; an import whose named `ua`, `chainUid`,
`token`, `tier`, `scope` or `version` differs from the bytes', one field per row (`Argument`); one given no
`kemRecords` pair (`Argument`); the two substitutions with `check` recomputed (`seed` and `key` replaced; the same
UA's shared key for another token with this token named), which import, each row carrying the genuine export's
`check` and the differing one the import returns. The integers of the wire forms are pinned big-endian by a row
with version `0x0102030405060708` and a row with a dedication count of 258 (Codex L3L4 A-9, C-6). One seed's rows
carry a genuine family-1 key (a key pair FIPS 203 accepts, unlike `ua/payment_request.json`'s hashing fixture) and
the addresses it is issued with, for the request → payment → delivery → recovery control of Tasks 6, 10, 12 and
20 (Codex L3L4 D-12). `clientkeys` also reads `derive.json`'s three `(Y, UA)` rows (the UA its code gives for
each Zether key equals the row's; CTR-UA-0022) and both rows of `transfer_pool.json`, as ZAP-0079 names it their
reader.

**Added (fix round 3, R3-5): the box's key and AAD as known answers.** ZAP-0074's `boxKey` and AAD for the spend,
the full, the shared incoming and a per-version handle of one seed, then one row per field with that field alone
changed (another UA, chain word, token, tier, scope, version), each carrying both values. A refusal test cannot
show that a field is in the key: the branch secret and the AAD differ as well, so the box is refused without it.

- [ ] **Step 1: tests** (`clientkeys`): the Poseidon reader against the three L0 files; the `(Y, UA)` rows and the
  `transfer_pool.json` rows; the generator's rows against
  independently written expectations for one seed (HKDF by Node's `crypto`, the field reduction by `BigInt`, `check`
  by Node's SHA-256; the box rows' key by the same HKDF and their AAD by concatenation, R3-5).
- [ ] **Steps 2–4:** red (the module does not exist), implement, generate, green; G-ck; the generator run twice,
  byte-equal.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=5`): `drv-expand-32` (a 32-byte expansion) and `drv-no-redraw` killed by the
  `F_s` rows; `drv-rho-without-owner` killed by the two-payee row; `drv-dk-from-ivkseed` (no version branch) killed
  by the two-version row; `drv-version-little-endian` killed by the `0x0102030405060708` row;
  `drv-check-without-dedications` (`check` over the bytes before the list) killed by the changed-dedication row.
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

**Added (plan review U-18):** a request and a resend with `kemVersion` `0x0102030405060708` (the big-endian pin);
the genuine control: a request issued from Task 5's seed-derived family-1 key and address, a delivery sealed to it
and opened by that seed's key, its leaf rebuilt (the rows above use fixed KEM test keys; this one is what a wallet
derives); and an opening pair that isolates the leaf check from the AEAD (fix round 2, R2-7): two deliveries
sealed under one anchor leaf `L` (the key and the AAD both take `L`, so each tag verifies when `L` is given), one
whose sealed `k` and value rebuild `L` (opened), one whose sealed `k` or value rebuild another leaf (`error`, the
note dropped). Giving one delivery another leaf changes its key and AAD and tests the AEAD, not this check.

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
their tests; `typed.json` (the custody list Task 4 began, extended), `smartcontracts/vectors/ua/payment_request.json`

**Waits for:** PQZ L2 Task 25d merged (the request record's digest with `kemPkHash`; the role-3 attestation's
`recordDigest` is that digest), and Task 4 (the custody list's first rows, the generator's custody code). Task 25d
itself moves `clientkeys`' `src/payment-request.js` and the existing rows of `ua/payment_request.json`; this task
adds lists to the file as 25d left it and regenerates none of 25d's rows.

**Added (plan review U-1, U-2; restated from ZAP-0053, ZAP-0054 and ZAP-0076 on `dev`):**
- *The request's own `kemPkHash`* (owner 2026-12-13): the request digest, both forms (the typed digest and the
  `uaMessage` one under `PURPOSE_PAYMENT_KEM`), of a record with the word zero and of one with it set, if 25d's
  rows do not already hold both for family 1; and, as storage words at the pinned layout, a two-seed group UA with
  two genuine family-1 records A and B for one version: a request naming key A read with A's record (built: the
  control, "A/A"), the same request read with B's record (`KemHashMismatch`, nothing built: "A/B"), and a request
  whose word is zero read with A's record and with B's record (built both times: the stated limit of ZAP-0054).
- *The kept role-2 attestation against the landed record* (Codex L3L4 E-3): members A and B each propose a
  `UAPaymentKemRecord` for one version and the cosigner approved A's; with B's record landed, A's role-3
  attestation is refused and the member is "not verified"; with A's landed, it is accepted. Both landing orders
  are rows, each with the registry's `kemPkHash` word for the version.
- *The attesting call over records another seed built* (Codex L3L4 E-2): a prepared deposit (its signed struct, the
  request or none, its delivery), a `UAPaymentKemRecord` and a `UAPaymentRequestRecord`, each built by another
  seed: `Argument`, nothing signed; the own three attested, as the accept twins.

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

**Added (spec fix of 2026-12-14, the Codex full read, C-1, controller call 298; this task is built: a follow-up).** ZAP-0053 "Role 1 binds the
payee": the custody list gains the typed record `ZetherPoolCustodyDeposit` (its type string and typehash as the spec
gives them; rows: a deposit for a payee with the five terms set, a self-deposit with the five terms zero, each term
changed alone giving another hash), and every role-1 custody row takes that record's hash as `recordDigest`.
`ZetherPoolCustody`'s own type string and the role-2 and role-3 rows do not move. Refusal rows for Task 13: the
attestation for payee X checked beside payee Y's request, and beside "self". **The exception to "byte-identical"**
(fix re-read Z-R7): the two role-1 rows Task 4 began (the native member's and the UA member's) are regenerated,
each row's `recordDigest`, typed digest and `uaMessage` digest moving together, and every reader of them (Task 4's
`tests/` file, `tests/wallet_typed.rs`, each wrapper that reads the custody list) moves in the same commit. Nothing
else moves: `git diff` over `typed.json` shows those two rows and the new record's rows only. Test:
`custody_role1_rows_carry_the_deposit_record` (each role-1 row's `recordDigest` equal to the
`ZetherPoolCustodyDeposit` hash rebuilt from the row's named fields). Mutant:
`cus-role1-digest-left-as-the-deposit-digest`, killed by it.

- [ ] **Steps 1–4:** the generators' tests, red, implement, generate, green; G-ck; the existing rows of both files
  byte-identical (the follow-up above: the two role-1 custody rows excepted).
- [ ] **Step 5: Mutants** (`ZPL3_TASK=7`): `cus-role1-digest-left-as-the-deposit-digest` (the follow-up above),
  killed by `custody_role1_rows_carry_the_deposit_record`; no other of its own: the rows' guards are killed in Tasks 11, 12 and 13
  (the A/B row by `pub-request-kemhash-unchecked`, the landing-order rows by `cus-kept-digest-not-landed`, the
  foreign-seed rows by the two `cus-role<n>-foreign-seed-signed`). The record says so.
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

**Added (plan review U-18; ZAP-0079's ABI-calldata row):** the registration calldata with zero, one and two
`UAPaymentKemAttr` entries under the six registration selectors and `UARegistered`'s topic 0, as rows written by
`clientkeys`' `scripts/ua-portable-vectors.mjs` (the rows of `ua/portable.json` and `ua/nested.json` that carry
`args.attrs` hold `paymentKems` empty on `dev`); Step 1 first checks the tree for rows Part S already wrote and
adds only the missing ones, the existing rows byte-identical (`registrationDigest` and `popMessage` unchanged).
Readers: `ua-rs` here, forge and the node where they read the file today, every wrapper in Task 25.

- [ ] **Step 1: tests** (ZAP-0076's list): the registration calldata rows above, each selector and entry count; the
  seed-path rows; a Zether UA's payment KEM key made and a Zether UA's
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

**Waits for:** Task 11's first commit (the request form and its payer's checks: the seal takes a checked request;
plan review U-14), which does not wait for Task 25d.

**Required properties:** the payer's seal takes a checked request (Task 11) and the note's public and secret parts
from inside the worker, encapsulates with fresh randomness (fixed only under `vectors`), and returns the delivery's
three byte fields; the open decapsulates with the handle's own family-1 version, rebuilds the leaf with `a_k` of the
sealed `k` and accepts only when it equals the leaf given; it returns the public outputs ZAP-0074 lists and never
`ρ`; a received note's `ρ` is kept sealed, keyed `(pool, leafIndex)`, or re-opened from the record. **Where it
rests** (ZAP-0074's Change of 2026-12-09): the facade seals each kept entry on its own under a key of the handle,
in the way of `seal_balance_cache`, returns it, and takes back as named inputs the entries a call needs (controller
call 12; ZAP-0078's Change of 2026-12-14); `ua-rs` writes nothing and no entry leaves in clear; a box sealed under another handle, or altered, is
refused before any entry is used, with nothing returned. The creator memo opens only for its leaf; every failure is
one local refusal with nothing returned.

**Restated from the spec (round 2):** ZAP-0074 (round-2 review Z-12, Z-14), for the self-deposit's populated delivery record (ZAP-0074's option, which no task of this plan named before: built here, with the delivery): its `kemCt` and `sealedNote` hold no sentinel, no fixed byte and no value derived from the seed, and nothing marks it a dummy (the scheme byte and, under `CREATOR`, the real creator memo are what every delivery of the mode carries); test: two builds of one leaf's creator memo byte-identical, a mutant that draws a fresh nonce for it killed.

**Added (plan review U-5; restated from ZAP-0074 "The dummy delivery record" on `dev`): how the dummy is built.**
By the delivery's own seal, differing from a payment's record only in whose key it is sealed to: the facade draws a
scheme-1 key pair from the OS generator (as a payment KEM key's, kept nowhere), encapsulates to it as to a payee's
key (`kemCt`, 1,600 B), seals 77 fresh random bytes under that encapsulation's `deliveryKey` with ZAP-0054's AAD
(`sealedNote`, 93 B), and wipes the key pair and both secrets before it returns; under `CREATOR` the `creatorMemo`
is the leaf's real one. **It is never sealed to one of the UA's own payment KEM versions**: that would hand a
self-deposit's opening to the incoming tier (ZAP-0087). No scan opens it; the self-deposit's note is found by
recovery as without it.

**Added (plan review U-4; restated from ZAP-0074 "The box's key and scope" and "An entry is used only against the
canonical leaf" on `dev`): the box.** Its form is `seal_balance_cache`'s (AES-256-GCM, a fresh 12-byte IV from the
OS generator per seal); its key is not that call's: it is the spec's `boxKey`, derived from the handle's own top
secret for the token (the spend handle's `poolSeed`, a full handle's `fvkSeed`, a shared incoming handle's
`ivkSeed`, a per-version one's `ivkSeed_v`) with the tier, scope, chain word, token and version in its `info`, and
the AAD names the UA, chain word, token, tier, scope and version, both exactly as the spec writes them (no second
definition here). So one box serves one UA, pool and handle; the same handle derived again (a restore from the
seed, a second import of the same export) opens it; a box of another UA, pool, tier or scope, a damaged one and a
balance-cache box are `Aead` with nothing used; an entry of another length than controller call 12's, and a command handed
more entries than that call's count, are `Argument` before any parse. There is no overflow rule: the store has no
limit (owner 2026-12-14). Each entry carries, inside the seal, its position and that call's mark (reopenable, head,
outgoing, imported, or head with value unknown; fix round 3, R3-1, R3-2; fix round 4, R4-4: this task builds the
form and the marks, Tasks 16, 21 and 22 the entries of the last four), and the position is read there, never from
the name the caller hands the entry under. **Before a kept `ρ` or a replacement opening is used,
shown or taken as a duplicate**, the facade rebuilds its leaf and requires it equal to `leaves[leafIndex]` of the
pages the caller passes; an entry whose index now holds another leaf is dropped from the box the call returns and
nothing is derived from it (the SDK's part, dropping its note and spend state, is L4's). **A position that no
longer exists** (fix round 5, R5-3; controller call 12): a reorganisation can remove a leaf and put none in its
place, and a page past the tree's end is short or empty (`poolLeaves`), so a missing word does not say which
happened. A call handed an entry takes, with its pages, the tree's leaf count of the same read (the `nextIndex`
word; `poolNextIndex`), and without it is `Argument`. An entry whose position is at or above that count is stale
exactly as one whose position holds another leaf, whatever its mark; an entry whose position is below the count
and whose leaf word the call was not given is not used and is returned as it was.

**Restated from the spec (2026-12-14; the PQZ re-read's class A-4; controller call 296 of the PQZ anonymity spec's §17):** ZAP-0074 "The SDK's own records": beside the kept entries the facade seals and opens the SDK's records in a second
form (the box's outer form; the label `"SCAAS-ZAP-RECORD-V1"` in the key's `info` and the associated data; a
record type and a scope in the associated data, one pool or the UA with `chainUid` and `token` all zero, the UA's
scope on the spend handle only). Required properties: the record call returns the plaintext to its caller and a
kept entry's call never does; the two forms never cross; a record of another UA, tier, type or scope, or one
changed in one byte, is refused with nothing returned. The type encoding is this task's, stated in its commit.
Tests: `record_sealed_and_opened_under_ua_scope`, `record_refused_under_other_ua_type_scope` (three cases, the
matching open as control), `kept_entry_refused_by_record_call`, `record_refused_as_entry_by_a_pool_call`,
`record_one_byte_changed_refused`. Mutants: `record-aad-without-type`, `record-aad-without-scope`,
`record-key-is-the-box-key`; the first is killed by its case. **Added (fix re-read of 2026-12-14, Z-2):** the refusal cases do not kill the last two (with the key equal the
associated data still differs, and without the scope in the associated data the key still does), so the record
key and associated data are known answers, as the box's are (R3-5): `record_key_and_aad_known_answers`, the
UA's scope and a pool's, then one row per field changed alone (the label, the type, the scope), each carrying
both values, which kills them; the fourth refusal, another tier, is Task 14's, where the view handles exist, as
the box's (re-read 3, Z-7).

- [ ] **Step 1: tests:** every seal and open row of `delivery.json`; `open_returns_no_rho`; a note for `a_k`
  delivered under another version dropped (R-6); under `CREATOR` a `passed = 0` delivery reported unpassed
  (controller call 110); `seal_refuses_unchecked_request`; the refusal rows through the reader of RFP-0004; the
  box: `kept_box_round_trips` (an entry kept by one call is used by the next from the returned box alone, with the
  record withheld), `kept_box_holds_no_clear_entry` (no `ρ` of the fixture in the box's bytes), `kept_box_of_another_handle_refused`,
  `kept_box_one_byte_off_refused`, each beside the accepted box. **The box's key and scope** (U-4): a box sealed by
  the spend handle refused (`Aead`) by the spend handle of another token and of another UA (the view handles'
  refusals, tier against tier and scope against scope, are Task 14's: the handles exist there; R2-4); a balance-cache box refused
  `Aead`; an entry one byte over its length, and a command with one entry more than controller call 12's count,
  each refused `Argument` beside the accepted one, the reader untouched by the long one (the refusal precedes the
  parse); the box opened after a restore from the seed; `no_entry_displaced` (R4-2: entries made one call after
  another, more than one command takes: no call names an earlier entry as removed, and each earlier one, handed
  back alone, is still used); `call_uses_named_entries_only` (a call handed another line's entry beside its own
  uses its own and changes nothing of the other); `entry_under_another_name_not_used_there` (an entry handed
  under another position's name: used at its own position or not at all); `box_key_and_aad_known_answers`
  (R3-5; under `vectors` the spend handle reports the key and the AAD it seals with: equal to Task 5's rows, the
  changed-UA, chain-word and token rows among them). **The canonical leaf** (U-4):
  `kept_entry_of_replaced_leaf_dropped` (an entry kept at an index, the pages then given with another leaf at that
  index: the entry is not used, not shown, not counted a duplicate, and is absent from the returned box; the entry
  of the canonical leaf beside it is kept and used); `kept_entry_past_the_tree_end_dropped` (R5-3: the same entry
  with the leaf count at its index and then below it, no word given for the index: stale, absent from the
  returned box, nothing derived; with the count above its index and the word withheld: returned as it was and
  not used; with no count given: `Argument`). **The dummy** (U-5): a self-deposit with the option set gives a
  record of the mode's lengths, under `LINEAGE` and under `CREATOR`; this task's open, tried with every own
  family-1 version, opens nothing for it (that `poolScan` shows nothing for the record, and that scan plus
  recovery show the self-deposit's note exactly once, are Tasks 21 and 22's tests over Task 20's dummy history;
  R2-4); `dummy_keeps_no_drawn_key` (after the call neither key of the drawn pair nor its `kemSecret` is in the
  handle, the arena or the returned box); `dummy_recipient_and_draws` (R2-6; under `vectors` only, the seal
  reports the hash of the key it encapsulated to and takes the test's generator: the hash is no own version's
  `kemPkHash`; two different generator streams give two different key pairs and two different 77-byte
  plaintexts, one stream gives the same ones); the Task 6
  control (a genuine seed-derived request sealed to and opened, the inconsistent-leaf row dropped).
- [ ] **Steps 2–4:** red, implement (AES-256-GCM-SIV is in the lock), green; G-ua, G-oracle, G-wasm.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=10`): `box-unsealed` killed by `kept_box_holds_no_clear_entry`;
  `box-key-not-of-handle` killed by `kept_box_of_another_handle_refused`; `open-skip-leaf-rebuild` killed by the wrong-leaf row;
  `open-returns-rho` killed by `open_returns_no_rho`; `seal-nonce-from-caller` killed by a test that the product seal
  has no randomness input; `memo-aad-without-leaf` killed by the memo row; `dummy-sealed-to-own-version` and
  `dummy-fixed-bytes` (the 77 bytes or the key pair fixed), each killed by `dummy_recipient_and_draws` (R2-6:
  random bytes sealed to an own version rebuild no leaf, so no scan shows it, and a fresh encapsulation hides a
  fixed plaintext, so neither the own-scan nor a two-dummies comparison kills them); `memo-fresh-nonce` killed
  by the two-builds memo test; `box-key-from-account-secret`
  (`seal_balance_cache`'s key used) killed by the balance-cache-box row; `box-key-without-token`,
  `box-key-without-chainuid`, `box-aad-without-ua`, `box-aad-without-chainuid` and `box-aad-without-token`, each
  killed by its changed-field row of `box_key_and_aad_known_answers` (R3-5: the other-token refusal row cannot
  kill them, since the branch secret differs too; the tier, scope and version mutants are Task 14's);
  `box-bound-after-parse` (an entry's length or the entries' count checked after the parse) killed by the
  over-length and one-entry-more rows; `box-entry-position-from-name` (the position taken from the caller's name)
  killed by `entry_under_another_name_not_used_there` (R4-2);
  `box-stale-entry-used` killed by `kept_entry_of_replaced_leaf_dropped`; `box-entry-past-tree-end-kept` (a
  position at or above the leaf count read as a word not given) killed by `kept_entry_past_the_tree_end_dropped`
  (R5-3).
- [ ] **Step 6: Commit** `zether-pool L3 T10: delivery seal and open`.

**Closes:** ZAP-0055's request, KEM and sealing (the signer's side); ZAP-0074 "a received note's `ρ`" with its
Change of 2026-12-09 (the box).

### Task 11: Wire forms, the payer's checks and the published-request check (ZAP-0076, ZAP-0054)

**Files:** Modify the pool facade, `src/ua_portable.rs`; Test new `tests/` files reading `delivery.json`,
`ua/payment_request.json`

**Waits for:** PQZ L2 Task 25d merged, for the published-request part only. The task is built in two commits: the
first holds the wire forms and the request form's payer's checks and waits for nothing but Task 6 (Tasks 10 and 16
wait for this commit only); the second holds the published-request check and its second comparison, and waits for
Task 25d and Task 7.

**Added (plan review U-1; restated from ZAP-0076 "Wire forms" on `dev`, owner 2026-12-13): the request's own
`kemPkHash`.** A published request's record carries an optional `kemPkHash` word. The digest the check rebuilds
takes that word as read. Beside the comparison of `kemPk` with the stored `kemPkHash` of the key record, when the
request record's own word is non-zero `kemPk` is compared with that word too, and a difference is
`KemHashMismatch`, nothing built; a zero word adds no check. So a node cannot serve a group UA's genuine request
naming key A beside another holder's genuine record B of the same version.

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
  paid; every row of Task 7's published-request list with its outcome; the request's own word (U-1): the A/B row
  refused `KemHashMismatch` with nothing built (red before the comparison exists: the request is built), the A/A
  row built, the zero-word request built with either record, and the rebuilt digest of a zero and of a non-zero
  word equal to `payment_request.json`'s.
- [ ] **Steps 2–4:** red, implement (`check_payment_request_record` beside `check_payment_kem_record`, no second
  verifier), green; G-ua with the `pq` and verify-only cells.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=11`): `wire-length-after-parse`; `req-chainword-unchecked`;
  `pub-kemsig-unchecked`; `pub-msig-without-agreement-accepted`; `pub-stored-key-alone-accepted` (MuSig2 with only
  `Q`); `pub-request-kemhash-unchecked` (the second comparison dropped) killed by the A/B row;
  `pub-request-kemhash-zero-refused` (a zero word refused) killed by the zero-word rows;
  `pub-digest-without-kemhash` (the digest rebuilt without the word) killed by the non-zero digest row; each of the
  others killed by its row.
- [ ] **Step 6: Commits** `zether-pool L3 T11: wire forms and the payer's checks`, then (after Task 25d)
  `zether-pool L3 T11: the published-request check`; each with its own Step 5.

**Closes:** ZAP-0076's wire forms and published-request check; ZAP-0055's payer refusal (Codex ALL-8).

### Task 12: The issuance check, a payment request and a published request's signature (ZAP-0053, ZAP-0074)

**Files:** Modify the pool facade, `src/ua_portable.rs`; Test a new `tests/` file

**Required properties:** a request is issued only when the KEM public key rebuilt from this seed for `(ua, 1,
version)` hashes to the registry's `kemPkHash` the caller read, and `a_k` is this seed's for that version and `k`
(ZAP-0053 "One seed for both"); the same check runs before the wallet signs a `UAPaymentRequestRecord`; on a view
handle the KEM seed comes from the export and `a_k` from the handle's `o` and `ivkSeed_v`, the check unchanged. The
dedication refusals and the gap limit's bookkeeping are the SDK's.

**Waits for:** PQZ L2 Task 25d merged; Tasks 9, 11 (both commits) and 14 (the view handle its third property and
test need; plan review U-14).

**Restated from the spec (round 2):** The published request's `kemPkHash` (ZAP-0054, owner 2026-12-13; ZAP-0074): by default the hash of the rebuilt key; the issuing handle signs a zero one only when the caller asks for it and no other value; an `msig` cosigner accepts zero or the hash of the version's registered record (round-2 reread Q2-4). L2 Task 25d is its prerequisite; this task is restated from the spec before it starts.

- [ ] **Step 1: tests:** ZAP-0053's vector: a two-member `msig` with two seeds, member A's version published, member
  B's request for it refused, A's accepted; a `UAPaymentRequestRecord` whose `a_k` comes from another seed refused,
  the own one signed and verified by Task 11's check; three sparse versions published out of order, a request under
  the middle one issued (ALL-9); the record's `kemPkHash` (ZAP-0076's list): the wallet's own request signed with
  its key's hash by default and with zero on request, another hash refused by the issuing handle with nothing
  signed; an `msig` cosigner signing a record whose word is zero or the version's registered hash and refusing any
  other; the same checks on a view handle of Task 14 (the KEM seed from the export); the genuine control of Task 5's
  seed (a request issued, paid by Task 10's seal, opened).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=12`): `iss-kem-hash-unchecked` killed by the two-member vector;
  `iss-ak-from-shared-branch` (`d_k` without the version) killed by the sparse-version test;
  `pubreq-signed-before-check` killed by the other-seed test; `pubreq-kemhash-any-value-signed` killed by the
  other-hash test; `pubreq-cosigner-kemhash-unchecked` killed by the cosigner's other-hash test.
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

**Waits for:** PQZ L2 Task 25d merged (role 3's `recordDigest` is the request record's digest), Task 7 and
Task 12 (role 3's own-seed check is Task 12's; fix round 2, R2-4).

**Restated from the spec (round 2):** ZAP-0053 (round-2 review Z-5): role 1's attesting call takes the prepared deposit: its signed struct, the payee's request it was built on or none for self, and its delivery; it rebuilds `rightPair` from this seed (the `ρ` for the owner the display names, own `a_0` or the given request's `a_k`) and `deliveryHash` from the given delivery, both equal to the struct's, else `Argument`, nothing signed (the struct alone names no payee).

**Added (plan review U-2; restated from ZAP-0053 "Custody attestation" on `dev`, Codex L3L4 E-2, E-3):**
- *The member attests a record it built, never a digest it was handed, in every role.* The attesting call takes the
  record's named fields (role 1 as above; role 2 the `UAPaymentKemRecord`; role 3 the `UAPaymentRequestRecord`),
  rebuilds `recordDigest` itself, returns the decoded record for the display (ZAP-0075's custody row, Task 19) and
  signs only when its own seed built what the record commits to: role 2, the record's `kemPkHash` is the hash of
  the key this seed's root gives for that version; role 3, Task 12's same-seed check (`a_k` and the version's key
  from this seed). Any other record: `Argument`, nothing signed. No attesting call takes a digest.
- *A kept role-2 attestation counts only while it is the landed record's.* For role 3 the cosigner's check takes,
  beside the attestation the caller kept for the version, the `kemPkHash` word the registry holds for that
  version (read by the caller under the decryption-read rule), rebuilds from it the digest of the record now
  registered, and requires the kept attestation's `recordDigest` equal to it; otherwise the kept attestation
  counts as none kept: "the version's member is not verified", nothing approved.

**Added (spec fix of 2026-12-14, the Codex full read, C-1, A-4; controller call 298).** ZAP-0053 "Role 1 binds the payee": the role-1 attesting
call builds `recordDigest` as the hash of `ZetherPoolCustodyDeposit` over the deposit's signed digest and the five
terms of the request it checked `rightPair` against (all zero for self); the cosigner's check takes, beside the
deposit and the attestation, the payee the cosigner is about to show (a request, or self) and rebuilds the record
with it, so a request replaced in the proposal alone is refused; the payee returned for the display is the one the
verified attestation binds. "Under that member's registered key" above reads: a UA member's registered key, a native
member's own address over the typed digest (a native id has no registry record). Tests: `role1_payee_swapped_in_the_proposal_refused`
(X's deposit and attestation beside Y's request, then beside self; X's request approved, the control);
`role1_self_attestation_refused_beside_a_request`; `role1_each_term_changed_alone_refused`;
`native_member_attestation_verified_by_address` (another address refused). Mutants: `cus-role1-payee-unbound` (the
check rebuilds the record from the deposit digest alone), killed by the swap; `cus-native-member-any-signer`, killed
by the other-address row.

- [ ] **Step 1: tests:** every custody row of Task 7 with its outcome; `member_shown_from_attestation` (the proposal
  names C, A attested: A is shown); the three foreign-seed attesting calls refused with the handle's signature
  count unchanged, the own three signed; both landing orders (B's landed: A's role-3 attestation refused, member
  not verified; A's landed: accepted); `attesting_call_takes_no_digest` (the call's field set is closed and holds
  the record's fields only).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=13`): `cus-digest-unbound`; `cus-member-from-proposal`;
  `cus-role3-any-role2-accepted`; `cus-none-kept-approves`; `cus-role1-foreign-seed-signed`,
  `cus-role2-foreign-seed-signed`, `cus-role3-foreign-seed-signed` (the role's own-seed check dropped), each killed
  by its foreign-seed row; `cus-kept-digest-not-landed` (the kept attestation not compared with the registered
  record) killed by the B-landed row; each of the others killed by its row.
- [ ] **Step 6: Commit** `zether-pool L3 T13: custody attestation`.

**Closes:** ZAP-0053's custody attestation; ZAP-0074's custody row. Keeping the approved role-2 attestations is the
SDK's sealed store (ZAP-0078).

### Task 14: View keys: tiers, export, import, handles (ZAP-0087)

**Files:** Modify the pool facade and the worker module; Test new `tests/` files reading `derivations.json`

**Required properties:** three tiers as ZAP-0087's table; `poolViewKeyExport` exists on the spend handle, on a full
handle for either incoming key and on a shared incoming handle for a per-version one, never above the handle's own
tier or scope, and returns bytes only after ZAP-0075's row was shown and confirmed; `poolViewKeyImport` returns a
handle of the bytes' tier only after **its five checks** (ZAP-0087 on `dev`; plan review U-3), each `Argument` with
nothing kept: (1) the length, before any parse; (2) `check`, the wire form's last field, equal to the value
recomputed over every byte before it; (3) the bytes' own `tier`, `scope`, `ua`, `chainUid`, `token` and `version`
equal to the ones the caller names; (4) the key word `< r`; (5) the carried KEM key rebuilt against the registered
`kemPkHash` of the `kemRecords` pairs the caller read (a
per-version key: its version; a shared or full key: at least one listed version, the others reported as outside the
key; no pair given: refused). The recomputed `check` returned beside the handle (below) is for the two devices'
comparison and replaces none of the five. A view handle has, by type, no proving and no signing call; an incoming handle has no `poolRecover` and its
scan returns no nullifier. `ua-rs` carries the dedication entries byte for byte and decides only their count (1,024)
and the list's form; every dedication refusal is the SDK's.

**Restated from the spec (owner 2026-12-14; controller call 297; the PQZ fix re-read 3's P-7):** ZAP-0087's second
Change of 2026-12-14. Required properties: a scope-0 export (shared and full) carries `knownVersions` after
`dedications`, the versions the caller hands it, and a scope-1 export carries none; the list holds at most 2,048
versions, strictly ascending, and one over the cap, out of order or with a duplicate is `Argument` at export and at
import, before anything else is read from it, nothing kept; the length check counts both lists; the import returns
the list beside the entries, byte for byte; `check` is taken under `"SCAAS-ZAP-VIEWKEY-V2"` over every byte before
it, the list included. This layer decides the count and the form only: the refusal (`KemDedicationsUnconfirmed`) is
the SDK's (L4 Tasks 13, 16). Vector rows: Task 5's `knownVersions` rows of `derivations.json` (generated there, read here; fix re-read 4, Z-12), each malformed row refused `Argument` beside its accept twin. Tests:
`known_versions_rows`, `known_versions_refusals`, `import_returns_the_known_versions`,
`scope_1_export_carries_no_known_versions`; mutants `known-versions-order-unchecked`, `known-versions-outside-check`
(the list left out of `check`'s input), each killed by its row: the second by the genuine rows of `known_versions_rows`, which must import and whose export must equal the row's bytes; the changed-version row is a refusal test and does not kill it (fix re-read 5, Z-16).

**Restated from the spec (round 2):** ZAP-0087 (verdict Z-1): `poolViewKeyImport` returns the `check` it recomputed beside the handle; the export returns and shows its bytes' `check` (all 32 bytes, 64 hex digits; ZAP-0075's row); a handle's own export does the same. The confirmation and its refusal `ViewKeyCheckUnconfirmed` are the SDK's (ZAP-0077; L4 Task 16), not this layer's. Tests: an export with `seed` and `key` replaced, and one made from the same UA's shared key for another token with this token named, each with a genuine KEM branch and `check` recomputed over the changed bytes, import, and the returned `check` differs from the genuine export's, the genuine bytes returning the shown value as control. ZAP-0074 (round-2 review Z-14): a box of a shared incoming handle refused by a per-version incoming handle of the same UA and token, and the reverse.

**Restated from the spec (2026-12-14; owner: yes; the PQZ re-read's C-1):** ZAP-0087's Change of 2026-12-14: a per-version view handle issues only when a carried entry dedicates its token to
its version. The refusal (`KemVersionDedicated`) is the SDK's (L4 Task 13); this layer adds no check and no byte.
Required of this task, already among its properties: the import returns the handle's scope and version and the
carried entries byte for byte, so the SDK can decide; the export's shown terms for a per-version key (ZAP-0075's
row, Task 19) say that the importing device issues only when the bytes dedicate the token to it. Test:
`per_version_import_returns_scope_version_and_entries` (an export with T → 2 and one with no entry). Task 19's display
table carries both outcomes of the export's row (fix re-read Z-4): `per_version_export_terms_say_issues_or_watch_only`.
The export's version read and its refusal are the SDK's too (L4 Task 16; the class of the PQZ fix re-read's P-1).

**Added (spec fix of 2026-12-14, the Codex full read, A-5).** ZAP-0087, ZAP-0075's export row: an export made from an imported handle, whose store holds
neither the dedication point nor the earlier versions, shows that they are not known on this device. Test:
`secondary_export_shows_point_and_versions_unknown` (a per-version export from a full handle imported on a fresh
device; the spend wallet's export showing both, the control).

- [ ] **Step 1: tests** (ZAP-0076's list): an export refused unconfirmed; `view_key_fields_by_tier` (the three
  exportable forms' exact fields against `derivations.json`, the spend handle as issuer and control; no field of a
  higher tier or scope, no signing key); a per-version import whose KEM seed is off the registered record refused; a
  shared import whose root rebuilds no listed version refused; ZAP-0053's two-seed `msig` with A's shared key
  imported (A's versions covered, B's shown outside); a key for another token refused for this token's pool; a
  per-version key opens nothing delivered under another version, the shared key opens both; the entries carried
  through an export and an import byte for byte; a scope-1 entry for another version, 1,025 entries, two versions
  for one `(chainUid, token)` and one version for two tokens refused, 1,024 accepted; the type-level refusals as
  compile-fail tests with the spend handle as the positive control; the import rows of Task 5 (U-3): one byte
  changed in `seed`, in `key` and in a dedication entry, the KEM branch intact and `check` as it was, each refused
  beside the genuine export imported; a named `ua`, `chainUid`, `token`, `tier`, `scope` and `version` that differs
  from the bytes', one per case, refused; no `kemRecords` pair refused; in every refusal no handle exists after the
  call; the box of a shared incoming handle refused by a per-version one and the reverse, and a box sealed by
  the spend handle refused (`Aead`) by a full and by an incoming handle of the same UA and token (Task 10's box;
  these rows moved here, where the handles exist: R2-4); Task 10's `box_key_and_aad_known_answers` for the full,
  the shared incoming and a per-version handle, with the changed-tier, scope and version rows (R3-5);
  `record_refused_under_another_tier` (Task 10's record sealed by the spend handle refused, nothing returned, by a
  full and by an incoming handle of the same UA and token, the spend handle's open as the control; re-read 3, Z-7).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=14`): `vk-export-without-confirm`; `vk-export-above-tier`;
  `vk-incoming-carries-fvkseed` (killed by `view_key_fields_by_tier`); `vk-import-kem-unchecked`;
  `vk-count-unbounded`; `vk-scope1-other-version-accepted`; `vk-import-check-unchecked` (the carried `check` not
  compared) killed by the changed-`seed` row; `vk-import-named-field-unchecked` (one named field not compared, one
  mutant per field) killed by that field's row; `vk-import-empty-kemrecords-accepted` killed by the no-pair row;
  `box-key-without-tier`, `box-key-without-scope`, `box-key-without-version` and the three `box-aad-without-…`
  of the same fields, each killed by its changed-field known-answer row (R3-5: the box refusal rows above do not
  kill them, the branch secret and the other of the two values still differ); each of the others killed by its
  test.
- [ ] **Step 6: Commit** `zether-pool L3 T14: view keys`.

**Closes:** ZAP-0087 (the signer's part); ZAP-0028's G2 at this layer.

## Part D — proving and signing

### Task 15: The proving keys (ZAP-0074 "Proving keys")

**Files:** Modify the pool facade; Test a new `tests/` file reading `srs/eip4844-2p15.json`, `keys-release.json`

**Required properties:** the PLONK keys come from the release's final transcript, a byte input the caller supplies;
the facade checks its sha256 against `POOL_TRANSCRIPT_SHA256` before use and refuses otherwise; each key it builds has
the digest `POOL_KEY_DIGESTS[circuitId]` of `keys-release.json`; a request to prove circuit 19 is refused.

**Added (plan review U-13): how the transcript enters.** It is 3,552,323 bytes and the command reader's cap is
1,048,576 (`CMD_MAX`, which stays as it is). The transcript therefore enters by a named byte input of its own,
apart from the command JSON and never parsed by the command reader: refused unless its length is exactly the
pinned 3,552,323, before anything is read from it, then its sha256 compared with `POOL_TRANSCRIPT_SHA256` before
any parse or preprocessing. The input is handed over once per process and what the handle keeps is the keys built
from it; no command carries the transcript or a key.

- [ ] **Step 1: tests:** the transcript accepted and its 19 key digests equal to the release rows; a transcript one
  byte off refused; one a byte short and one a byte long refused by length with no hash computed (a counter under
  `vectors`); the transcript put inside a command refused by the reader's cap; a circuit-19 request refused; the
  test-SRS keys usable only under `vectors`.
- [ ] **Steps 2–4:** red, implement over the pool crate's `setup` and `keys`, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=15`): `pk-transcript-length-unchecked` killed by the byte-long test;
  `pk-transcript-digest-unchecked` killed by the one-byte-off test;
  `pk-circuit-19-proved` killed by its refusal test; `pk-test-srs-in-product` killed by the default-cell test.
- [ ] **Step 6: Commit** `zether-pool L3 T15: proving keys from the pinned transcript`.

**Closes:** ZAP-0074's proving-key paragraph. Downloading and caching the transcript is the SDK's (ZAP-0078).

### Task 16: The deposits (ZAP-0074 rows 1–2, ZAP-0075, ZAP-0015, ZAP-0017)

**Files:** Modify the pool facade, `src/wallet/policy.rs`, the signing routes of class (b) where they live
(`src/wallet/`, `src/facade/zether.rs`); `clients/zether-prover/src/` only if its pool transfer builder lacks a
byte-level entry, and for its `uaSig` command's purpose list (R3-4; G-zp); Test new `tests/` files reading `entries.json` with `entries-fixture.json` and
`entries-transfer.json`, `transfer_pool.json`, `sigma.json`, `pok.json`, and `tests/sign_scaas.rs`

**Reads:** L2 Tasks 17, 18 and 35 (merged). **Waits for:** Tasks 4, 10, 15, Task 11's first commit and G1's end
(§ Gate recipes).

**Added (plan review U-9; restated from ZAP-0053, ZAP-0074's public-deposit row and ZAP-0075 on `dev`):**
- *A native id is a public depositor* (Codex L3L4 A-1): unregistered, signing with its own key. The public deposit
  is signed for a native id through the registry-domain `UAAuth` its handle builds itself, as the existing native
  route of the auditor's consent does (`sign_auditor_consent_native`), never through a route that would need a
  registration; a `UAAuth` under another registry's domain is refused. Its `poolSeed` is keyed by the native id.
- *A group-key UA that deposits* (`0x0110`–`0x0113`, `0x0121`; Codex L3L4 E-5): before a participant contributes a
  partial signature to a public deposit the call requires, as shown terms, ZAP-0053's custody terms (the note's
  secrets are the building participant's seed's; that participant alone withdraws a self-deposit's note; the
  builder the proposal names is not verified), and refuses (`Argument`, no partial signature) without them.

**Added (plan review U-6): no route of `ua-rs` signs a pool struct unchecked.** On `dev` the generic signing route
(`sign_scaas` under an operation expectation) signs the four pool structs for a UA key from caller-given typed
fields, proof hashes included (`tests/sign_scaas.rs` shows it). Required: every route of `ua-rs` that can produce a
signature, or a group partial, over a struct of ZAP-0074's table either takes that row's ZAP-0075 terms and checks
them and, for a struct that nests proof hashes, takes the proofs and builds the hashes itself, or refuses the
struct. This task settles it for the two deposit structs, Task 18 for the ragequit, Task 19 for the rest; the
existing test's expectations move with it, old → new named in the commit.

**Added (fix round 2, R2-5; classes corrected in fix round 3, R3-4): the routes that see no struct.** The property
above binds a route by what it sees (controller call 13). Step 1 first lists, from the tree, every route of `ua-rs`
that returns a signature or a group partial, with what it takes and its class: (a) a struct; (b) a purpose and a
digest; (b′) a digest under a purpose fixed inside the route; (c) a shared purpose or a finished `uaMessage`; (d) a
raw digest, a raw message or typed data as supplied, behind an opt-in. Required here, once for every pool struct:
- each class (b) route refuses `PURPOSE_ZETHER_POOL` with nothing signed, on a UA key and on a native key, and the
  pool's checked calls sign through a path no caller reaches. `uaSig` is refused through `ua-rs`'s facade and
  through `zether-prover`'s own command, whose purpose list holds `zether-pool` on `dev`;
- each class (b′) route is shown to sign under its own purpose only, by a test of the input it really takes (fix
  round 4, R4-6): `ownerAuth` takes a curve and a digest; a proof-of-possession command takes no digest and signs
  its own transcript; a portable app route takes an app id. None has a purpose input to open, so none has a
  refusal to test;
- a chain-bound app route takes an explicit purpose with its typed record, so it is no class (b′) route (fix
  round 5, R5-4; controller call 13 (b)): on `dev` it already refuses every SCaaS purpose, `PURPOSE_ZETHER_POOL`
  among them, which its own refusal row and its own mutant pin;
- each route handed a `UAPaymentKemRecord` or a published request, under `PURPOSE_PAYMENT_KEM` or under any
  other purpose (fix round 4, R4-1; fix round 5, R5-5; controller call 13 (a): on
  `dev` the `msig` builders for one slot and for a quorum), checks the record's ZAP-0075 row and ZAP-0053's custody
  terms, or refuses the record, whether or not a native slot signs in that call: the check goes by the record's
  type, not by the purpose it is handed with; the checked calls of Tasks 9, 12
  and 13 are the only path to a member's signature over a `UAPaymentKemRecord` or a published request. The same
  routes go on signing the records of the other portable record purposes, unchanged;
- a route of class (c) or (d) is not changed and is named in the task's record with the limit of controller call
  13: for class (d), which key kinds reach it and what a caller can have signed through it.

**Added (fix round 3, R3-1; fix round 4, R4-2): the outgoing opening is kept.** Under `LINEAGE` a deposit for
another owner has an opening the seed alone does not give again (its `ρ` takes the payee's address), and ZAP-0078
rests it in the box by position. The deposit's call returns an `outgoing` entry (controller call 12) holding that
opening, named by the deposit's label and its built leaf (fix round 5, R5-1): the leaf index is not known before
the deposit lands and is the one the label's `poolDeposits` record gives, and a label alone does not name one
attempt (ZAP-0024: a build made again at the same nonce has the same label; its fresh salt gives another `ρ` and
another leaf). The leaf in the name is a public input of the deposit; the facade does not trust it and rebuilds
the leaf from the sealed opening. The entry's canonical-leaf recheck (Task 10's rule) runs against the leaf at
that index: an entry whose label has no record in the pages given is kept and used for nothing; one whose label's
record holds another leaf (the attempt did not land and its counter was used again) is stale and dropped. A
self-deposit and a `CREATOR` deposit add no entry. Every such deposit returns its entry: the store has no limit
(owner 2026-12-14) and no result says an opening was not kept. The entry is read by Task 21's resend, which is
also made without it, and by Task 22's attribution; the payee's UA and request beside it are the SDK's record
(ZAP-0078).

**Required properties:** the caller names the entry, the token, the amount or denomination, the payee's checked
request or "self", and the transfer's public fields; the facade derives the witness itself on the spend handle
(`d`, `ρ`, the leaf) and returns the proofs and public outputs, never a secret. Hidden: the transfer to `H_pool`
under the pool `opTag` in ZAP-0073's two steps, the deposit proof (circuit 18), its Σ link and opening PoK with every
nonce drawn inside (ZAP-0068), then, only after the proofs exist, the signature over `ZetherPoolDepositHidden` by the
depositor Zether UA's Schnorr. Public: the signature over `ZetherPoolDepositPublic` by any registered SIGNING UA or
an `msig` member, or by a native id. Each signature is refused when a shown term differs from the struct (ZAP-0075's
two deposit rows, the hidden deposit's resolved `auditor` choice, the mode lines, the `msig` custody line and the
group-key terms included). The transfer's fee beneficiary is built and shown as given: a
native id and a SIGNING UA of another kind pass (CTR-ZTH-0005's Change of 2026-12-08).

**Restated from the spec (2026-12-14; the PQZ re-read's class A-1):** ZAP-0075 "The shown payee names the request's key and index": the payee terms of the hidden and the public deposit
are the request's recipient UA, KEM version, `kemPkHash`, `k` and `a_k`, and the checked call compares all five
with the checked request its seal takes (Task 10, Task 11); one that differs is `Argument`, nothing signed, nothing
sealed. Tests: `deposit_refused_on_replaced_kem_key` (the request's `kemPk` and matching `kemPkHash` replaced after
the terms were given; hidden and public), `deposit_refused_on_replaced_k`, the unchanged request signed as the
control. Mutants: `disp-payee-kemhash-unchecked`, `disp-payee-k-unchecked`, each killed by its case.

- [ ] **Step 1: tests:** under `vectors`, each of the 7 rows of `entries.json` reproduced byte for byte and its
  statement digest equal, the count asserted (row 6, the re-laid delivery of L2's E-2, among them: it changes no
  builder, the struct's bytes are as signed); the product path's outputs accepted by the pool crate's verifiers and
  `zether-prover`'s; a native id's public deposit signed and its signature accepted by the registry-domain check, the
  same `UAAuth` under another registry's domain refused; a group-key partial refused without the custody terms and
  given with them; a hidden deposit whose `t.beneficiaryUA` is a non-zero native id, beside the derived and the zero
  case (Codex L3L4 A-12); the generic route (U-6): a hidden and a public deposit struct handed to it with typed
  fields and proof hashes and no shown terms: refused, nothing signed, beside the checked call's signature over the
  same fields; the digest routes (R2-5, R3-4): each class (b) route of the inventory (`uaSig` through both doors,
  `ua_sig` on a UA key and on a native key, `sign_ua`, each purpose-taking `msig` builder and the JSON request)
  handed `PURPOSE_ZETHER_POOL` and the signed digest of a valid deposit struct: refused, the handle's signature
  count unchanged, beside the same route signing another purpose's digest (the control) and the checked call's
  signature over that struct; an existing test that signs under the pool's purpose through such a route moves to
  the checked call, old → new named in the commit; each class (b′) route by its own input (R4-6): `ownerAuth` handed that digest: what it
  returns verifies under `zether-owner` and does not verify as a signature under `PURPOSE_ZETHER_POOL`; each
  proof-of-possession command run over its own transcript (it takes no digest): its output verifies as that proof
  and as no signature under the pool's purpose; a chain-bound app route handed `PURPOSE_ZETHER_POOL` as its
  purpose: refused, as every SCaaS purpose is, beside an app's own purpose signed; the record routes (R4-1): each
  `msig` route of the inventory that takes a record, for one slot and for a quorum, handed a genuine
  `UAPaymentKemRecord` and a genuine published request under `PURPOSE_PAYMENT_KEM` with no shown terms, on a
  structure with a native `evm-eoa` member and on one with derived members only: refused, the handle's signature
  count unchanged (red on `dev`: the native member signs the record), beside the same
  route signing a record of another portable record purpose (the control); each of the two records handed to
  the same routes under that other portable record purpose (R5-5): refused the same way, beside the genuine
  record of that purpose signed; the positive rows that need a checked call (its signature over the same record
  with its terms, one shown term changed refused) are Task 19's, where those calls exist (R5-6: the published
  request's is Task 12's, which waits for Task 25d); the
  outgoing entry (R3-1): `outgoing_entry_kept` (a `LINEAGE` deposit on a checked request returns one outgoing
  entry with no opening in clear in its bytes; a self-deposit and a `CREATOR` deposit return none);
  `outgoing_entry_always_returned` (R4-2: such deposits in a row, more than one command takes entries, made by
  public deposits, which need no proof: each returns its entry, none names an earlier entry as removed, and each
  build is byte-equal under `vectors` to the one made alone); `outgoing_attempts_named_apart` (R5-1: a second build of one label after the first did not land: the two
  entries carry one label, two leaves and two names; stored under their names in either order both are held, and
  each handed back alone opens to its own leaf; red while the name is the label: the second takes the first's
  place; the stale one is dropped in Task 21's test, over landed pages);
  `no_nonce_from_caller` (the product call has no randomness input; two proofs of one statement share no nonce,
  R2-1); `signed_after_proving` (no signing without the proof hashes); a shown amount, payee and fee each changed by
  one: refused, the equal terms signed; `beneficiary_any_ua` (a native id, a SIGNING UA of another kind and a Zether
  UA all built; no kind check in this layer); a receiver key other than the token's `H_pool` refused before anything
  is encrypted (ZAP-0073).
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-zp or G-pool where touched.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=16`): `dep-sign-before-proof`; `dep-shown-amount-unchecked`;
  `dep-shown-payee-unchecked`; `dep-beneficiary-zether-only` (a Zether-kind check added) killed by
  `beneficiary_any_ua`; `dep-sink-key-unchecked`; `dep-nonce-param`; `dep-native-registry-domain-unchecked` killed
  by the other-domain test; `dep-groupkey-terms-unrequired` killed by the partial's refusal;
  `dep-generic-route-signs` (the generic route left signing the deposit structs) killed by the generic-route
  negatives; one `digest-route-signs-pool-purpose-<route>` per class (b) route of the inventory, each killed by
  that route's refusal test; one `fixed-route-under-pool-purpose-<route>` per class (b′) route (its fixed tag
  replaced by the pool's) killed by that route's own-purpose test (R3-4); the chain-bound app route, which has
  no fixed tag, has `app-route-accepts-pool-purpose` instead, killed by its refusal row (R4-6, R5-4);
  one `record-route-signs-payment-kem-<route>` per `msig` route that takes a record (its check removed) killed by
  that route's refusal row, the single-slot and the quorum route each (R4-1); one
  `record-route-checks-by-purpose-<route>` per such route (the check made only under `PURPOSE_PAYMENT_KEM`)
  killed by that route's other-purpose row (R5-5); `dep-outgoing-entry-dropped` (the
  entry not written) killed by `outgoing_entry_kept` (R3-1); `dep-outgoing-entry-named-by-label` killed by
  `outgoing_attempts_named_apart` (R5-1); each of the others killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T16: deposits, proving and signing`.

**Closes:** ZAP-0074's deposit rows and the deposit's proving; ZAP-0075's deposit rows.

### Task 17: The withdraws (ZAP-0074 "Proving", ZAP-0020, ZAP-0062)

**Files:** Modify the pool facade; Test new `tests/` files reading `withdraw-entries.json`, `link-entries.json`,
`hidden-entries.json`, `asp-entries.json`, `exclude-entries.json` and `integrated-entries.json`, each with its
`*-fixture.json`, and `proofs.json`, `sigma.json` (`entries.json` holds hidden deposits only; plan review U-17)

**Reads:** L2 Tasks 19, 21–24 and 32 (merged).

**Required properties:** approved, not signed (ruling 5): the facade proves on the spend handle only; the caller
names the note by its public position, the payout, the relayer and fee, the variant's public fields and the pages
that give the path; the facade derives `ask`, `nk`, `d`, `ρ`, `ρ′` and the change leaf itself and returns the proof,
the public inputs and, for a hidden-amount withdraw, the credit, its Σ link and `wMemo`; under `CREATOR` an in-pool
transfer's delivery is sealed by Task 10. Every one of the 16 variants is served by one path. The note's opening
is never a caller's input (fix round 2, R2-2; fix round 3, R3-2): for a note at its line's root it is rebuilt
from the seed and its deposit record, opened again from its delivery record, or the box's imported entry, so a
received note is spendable with or without its kept `ρ`; for a change note it is its line's head entry, which
`poolRecover` returned (Task 22) and the caller hands with the call, rechecked against the canonical leaf before
it is used. Every line followed has its head, since no entry is refused or displaced (controller call 12; fix
round 4, R4-3): the change of a partly spent imported root is spendable as any other change. A change note with
no head entry handed is `Argument`, no proof: a run of `poolRecover` comes first. **A head of unknown value
proves nothing** (owner 2026-12-14; fix round 4, R4-4): a call handed a `head, value unknown` entry for its note
is `Argument`, no proof.

**Restated from the spec (Codex fix re-read of 2026-12-14, Z-1):** ZAP-0075 "A withdraw's in-pool payee is compared too". Required properties: under `CREATOR` the proving call of the public and of the hidden-amount
withdraw takes the shown payee (recipient UA, KEM version, `kemPkHash`, `k`, `a_k`; at the first proof, made
before the review, the terms proposed for it; at a proof made again the approved terms kept with the operation; re-read 3, Z-5) and the amount it receives under that build's fee (a build at another fee: the amount that fee leaves; fix re-read 4, Z-13; with the payer's chosen change, `q` on every build, ZAP-0059; re-review 4, Z-16)
as named fields and compares them with the request its delivery is sealed to (Task 10) and the change it builds;
one that differs is `Argument`, no proof, nothing sealed. Tests, each for both withdraws:
`withdraw_refused_on_replaced_kem_key` (the request's `kemPk` and matching `kemPkHash` replaced, the confirmed
terms unchanged), `withdraw_refused_on_replaced_k`, `withdraw_refused_on_another_payee_amount`,
`withdraw_proved_again_with_the_confirmed_request` (the control). Mutants: `wd-payee-kemhash-unchecked`,
`wd-payee-k-unchecked`, `wd-hidden-payee-uncompared`, each killed by its case.

- [ ] **Step 1: tests:** under `vectors`, each row of the six files above reproduced byte for byte, each file's
  count asserted against the count on `dev` (8, 3, 7, 1, 2, 2; a loop over an empty list is a failure), a row made
  with a forgery (`forge`) giving the refusal the row carries; a product
  proof per variant bit accepted by the pool crate's verifier; two hidden withdraws of one note with different `w`
  at one fixed fee give different masks (R-1); the equal-change retry as its control (a note of 100, `w = 91` at fee 2
  and `w = 88` at fee 5, change 7 both, the same payee): equal change leaves and equal masks, `wMemo₁ − wMemo₂ = fee₂ − fee₁`
  (3 here), the public fee difference, as ZAP-0064 allows (re-review 5, Z-18; re-review 6, Opus Z-22); the auditor link built exactly when the token has one, and the hidden withdraw's copy
  following the caller's `auditorCopy` under `OPTIONAL`; a withdraw asked of a view handle does not compile; the
  nonces of the credit's and the auditor link's Σ proofs (plan review U-23; ZAP-0068): two proofs of one statement
  share no nonce in any coordinate, checked by the core's draw log as for the deposit's; a received note whose
  `ρ` is in no box withdrawn from its delivery record, and a change note asked with no box refused (`Argument`,
  no proof); the change note spent from its head entry, and the refusal of a `head, value unknown` entry, are
  Task 22's tests, where the heads are made (R3-2, R4-4).
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=17`): `wd-change-rho-reused` (`ρ′` taken from the note's `ρ` under
  `LINEAGE`); `wd-wmemo-mask-constant`; `wd-copy-always`; `wd-credit-nonce-coordinate-reused` and
  `wd-link-nonce-coordinate-reused` (one coordinate of a nonce fixed), each killed by the draw-log test; each of
  the others killed by its test. `wd-takes-unknown-value-head` is in Task 22's list, with the test that kills it
  (fix round 5, R5-6: G2 ends before Task 22 starts).
- [ ] **Step 6: Commit** `zether-pool L3 T17: withdraw proving`.

**Closes:** ZAP-0074's withdraw proving. The confirmation that shows the leg, recipient, amount, relayer and fee is
the SDK's (CLI-SDK-0009).

### Task 18: The ragequit and the cooperative exit's owner proof (ZAP-0022, ZAP-0074, ZAP-0075)

**Files:** Modify the pool facade; Test new `tests/` files reading `ragequit-entries.json` and
`exclude-ragequit-entries.json` with their `*-fixture.json`, `proofs.json`, and `tests/sign_scaas.rs`

**Reads:** L2 Tasks 20 and 24 (merged).

**Required properties:** the ragequit's proof (circuits 16, 17) is made on the spend handle; `ZetherPoolRagequit` is
signed by the label's recorded depositor after ZAP-0075's row was checked: a native id's by Task 16's
registry-domain route (plan review U-9), a group-key UA's partial as its kind signs; no other route signs it
(Task 16's property, U-6). The cooperative exit's owner proof is
approved, not signed: the call takes the two shown terms as named fields (the label's depositor as payee of the
whole note, the note's value) and refuses (`Argument`, no proof) when they differ from the depositor of the label's
record and the value it rebuilds.

- [ ] **Step 1: tests:** each row of `ragequit-entries.json` (6) and `exclude-ragequit-entries.json` (1)
  reproduced under `vectors`, the counts asserted; a native id's ragequit of its own public deposit signed and
  accepted, under another registry's domain refused; the generic route handed a `ZetherPoolRagequit` with a proof
  hash and no shown terms: refused, nothing signed; the owner proof refused for
  a shown depositor and for a shown value other than the record's, made for the equal terms; a `CREATOR` ragequit
  proof from an opening an incoming key recovered is computable by the core's prover and is not signable from a view
  handle (ZAP-0028's G6: the authorization is the contract's); a change-note ragequit from the live note's index.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=18`): `rq-shown-depositor-unchecked`; `rq-shown-value-unchecked`;
  `rq-sign-by-owner-not-depositor`; `rq-generic-route-signs` killed by the generic-route negative; each of the
  others killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T18: ragequit and the cooperative owner proof`.

**Closes:** ZAP-0074's ragequit row; ZAP-0075's ragequit row and cooperative paragraph. The handoff between two
wallets and `…_sign`'s `HandoffMismatch` are L4's (ZAP-0077).

### Task 19: The remaining signatures and the display check as one table (ZAP-0074, ZAP-0075)

**Files:** Modify `src/wallet/policy.rs`, the pool facade; Test a new `tests/` file

**Reads:** L2 Tasks 23, 24, 35 (merged). **Waits for:** PQZ L2 Task 25d merged (the published request's row shows
the record's `kemPkHash`, and the role-3 custody row decodes that record), and Tasks 12, 13, 14, 16, 18.

**Added (plan review U-6):** Task 16's property holds for every remaining row of ZAP-0074's table: the ASP root,
the exclusion, the payment KEM version, the published request and the custody attestation are signed only by the
call that checked the row's terms; the generic route refuses each or takes the same terms. The exclusion's `ref`
is its builder's input, non-zero (Task 2).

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
  KEM record refused without the custody terms; the published request's row (owner 2026-12-13): a group UA's request
  with `kemPkHash` zero must be shown with ZAP-0054's stated limit and is refused without it, the same request with
  the word set must be shown with the key's hash instead (the control); an exclusion with `ref` zero refused; per
  struct of the table, the generic route handed its typed fields with no shown terms: refused, nothing signed
  (U-6); the record routes' positive rows (R4-1; moved here by fix round 5, R5-6): beside Task 16's refusals, the
  checked call's signature over the same `UAPaymentKemRecord` and over the same published request with their
  terms, and each with one shown term changed refused by the checked call.
- [ ] **Steps 2–4:** red, implement, green; G-ua.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=19`): one `disp-<row>-unchecked` per row of the table, each killed by that
  row's negative; `excl-purpose-zether-pool` (the router op signed under the pool's purpose) killed by the vector;
  `disp-pubreq-zero-kemhash-limit-unrequired` killed by the zero-word row; one `generic-route-signs-<struct>` per
  remaining struct, each killed by its generic-route negative.
- [ ] **Step 6: Commit** `zether-pool L3 T19: ASP root, exclusion and the display table`.

**Closes:** ZAP-0074's table; ZAP-0075.

## Part E — the reading calls

### Task 20: The pool's storage-word rows (CLI-UAL-0021; controller call 6)

**Files:** Create a test-only writer under `smartcontracts/evm/test/zether/pool/` (as
`test/zether/ZetherStateVectors.t.sol` writes `smartcontracts/vectors/zether/state.json`) and
`smartcontracts/vectors/zether-pool/state.json`

**Reads:** L2 Tasks 19–22, 24, 26 (merged). No file under `src/` is edited. **Waits for:** the
[L2 Task 18 follow-up](2026-12-05-zether-anonymity-l2.md) for ZAP-0010, Task 5 (the wallets'
seeds), Tasks 16–18 and G2's end (plan review U-14; R2-4): the history's notes are the seeds' own, so its deposits, withdraws and
ragequits are proved by those tasks' calls under `vectors` and landed by the writer, in the fixture passes L2's
entry rows use (forge writes the state a proof is made over, the prover proves, forge lands it).

**Added (plan review U-10, U-11, U-12, U-20): histories the reading calls' outcomes need,** beside the list below,
each on a token configured for it: a two-seed `msig` (member B's deposit on member A's request; each member's own
self-deposit; a genuine outgoing payment of B); a group-key UA's public deposit; a native id's public deposit and
its ragequit; under `CREATOR` an unpassed delivery built by one seed and spent by another, with that spend's change;
under `LINEAGE` an unspent hidden self-deposit with a dummy delivery beside a hidden deposit for another owner, and
the first one's later spend; a kind-3 spend with a credit copy and no link on an audited token whose `auditorLink`
is off, at a non-zero auditor epoch; on a COMPACT token a hidden deposit by commit-reveal (the pool sink's memo
marker); an amount at the device's bound of CTR-ZTH-0019 and one above it (a full-record deposit's `v` and a
received credit); a leaf index whose leaf differs between two page sets (the replaced leaf of Task 10's recheck).

**Added (fix round 3, R3-1, R3-2, R3-3):** the `LINEAGE` deposit for another owner is paid on a request issued
from Task 5's genuine family-1 key, so its resend can be sealed and imported, and one label of that depositor is
built twice with one build landed; a received note followed by three zero-value withdraws (ZAP-0021), a line
that crosses several runs of one spend record; a note whose opening was imported, spent twice; a second page set
in which the last spend of each of those two lines is absent (the discarded checkpoint); the amount above the
bound is, among its cases, a single-seed UA's hidden full-record self-deposit under `LINEAGE`, unspent in one
page set and spent in the next.

**Added (fix round 4, R4-2, R4-4, R4-5):** a hidden `LINEAGE` deposit for another owner beside the public one
(the resend's rebuild takes each value from its own source); that above-bound self-deposit spent twice, by two
spend records in separate page runs; a third page set in which both spends of the imported line are absent,
beside the second, where only the last is (with the last spend alone removed, the first spend's nullifier and
its change stay canonical).

**Added (fix round 5, R5-2, R5-3):** under `CREATOR`, three lines of an amount above the bound, each spent three
times by three spend records in separate page runs: an unpassed own line (a hidden full-record self-deposit and
its own changes), a passed line (a deposit for another owner, spent by the payee, read by its creator), and an
own line whose second spend is an in-pool transfer (its third spend the payee's); and the above-bound unpassed delivery built by one seed and
spent by another. Each page set carries the tree's `nextIndex` word, and a discarded last spend comes in two
forms: its change position holds another leaf (the replaced leaf), and the tree ends at that position (the
shortened tree: `nextIndex` equals it and the leaf pages stop below it).

**Added (fix round 6, R6-1):** each page set carries the delivery pages and the delivery count of the same read.
The transfer line's second change has its delivery record, with the creator memo, in those pages; the same
history is given once more with the delivery pages stopping below that record (the memo withheld), and the
unpassed own line's changes have no delivery record, with records before and after their positions. A line of a
value under the bound whose second spend is an in-pool transfer stands beside the above-bound one.

**Added (fix round 7, R7-1 .. R7-3):** a page set's delivery pages come with the ordinal of their first record.
Three more histories: a pool whose delivery count is 0 (an above-bound self-deposit with no dummy and its own
partial withdraw, nothing else); a pool whose first delivery record lies above an own change's position; and an
in-pool transfer whose delivery record has valid lengths and a creator memo that does not open under the
spender's creator memo key, on the above-bound line and on the line under the bound. The pages of a continuation
run name the leaf word at the head's position and the leaf word at the change's position apart, by their indices.

**Auditor rows for Task 23.** On BUNDLE and COMPACT tokens include a hidden deposit at sender counter
zero and another after unrelated sender transfers. Include the ordered deposit words, transfer and
`entryAuditorEpoch` words and epoch keys across a key replacement. Cover a valid optional omission and copies
of zero, the device's maximum recoverable amount and that amount plus one.

**Required properties of the rows:** from one fixed history on a BUNDLE and on a COMPACT token (ZAP-0053's recovery
list: a hidden and a public self-deposit, two partial withdraws, one hidden-amount, a ragequit, a received note, a
`CREATOR` deposit for another owner with the payee's withdraw and the creator's ragequit of the change, a `LINEAGE`
deposit for another owner, a hidden credit from an unrelated note, a hidden credit before a roll-over, an auditor key
replacement between two spends), the raw storage words at the pinned layout of every page and record the reading
calls take: leaves, deliveries (SSTORE2 code), `poolDeposits`, `poolSpends` with memos, credits and links and their
`keyEpoch`, the depositor's transfer records `R`, the auditor key words per epoch. The wallets of the history are
`derivations.json`'s seeds, so `ua-rs` rebuilds every note. The file names its writer. **Its regeneration is
compared in CI by a step this task adds** (U-20; fix round 2, R2-9): no step regenerates `zether/state.json` on
`dev` (its writer writes only under `STATE_VECTORS` and no workflow sets it), so there is none to extend. This
task's commit adds to the `contract-evm` job a step that runs the pool writer with its switch and then
`git diff --exit-code` over `zether-pool/state.json`, as the `wallet_state.json` step does for its generator; a
writer that needs the provers' fixture pass runs that pass in the step.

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
dropped, nothing returned that depends on the opening. **The canonical leaf, on every use** (plan review U-4; Task
10's rule): the scan and the import each rebuild the leaf of every kept entry they use, show or compare for a
duplicate against `leaves[leafIndex]` of the pages given in that call; an entry whose index now holds another leaf
is dropped from the returned box, is no duplicate of a new opening at that index, and nothing is returned from it.
**No capacity rule** (owner 2026-12-14; controller call 12; fix round 4, R4-2; it replaces fix round 2's R2-1
and fix round 3's displacement): the import takes the entry at the resend's position when the caller holds one
and returns the imported entry; no import is refused for room and no entry takes another's place.

**Added (fix round 3, R3-1; fix round 4, R4-2): the payer's resend** (ZAP-0054; ZAP-0078's outgoing deposit;
ARCH-POS-0031: a delivery record the recipient cannot open is the payer's to resend). For a deposit this handle
built for another owner, the resend is made by Task 10's seal from the payee's checked request, which the caller
kept, and the deposit's opening. Under `LINEAGE` the opening has two sources, so the resend does not hang on one
surviving entry: the outgoing entry (Task 16), or, with none handed, the rebuild: `a_k` from the paid request,
checked again as at payment (Task 11's checks); the value (a public deposit's denomination; a hidden deposit's
`v` as recovery finds it, Task 22); `ρ` from the handle's own branch over the canonical deposit inputs (the
label's source and nonce, the build's salt as `R` or the deposit's record holds it: ZAP-0053 "A deposit's `ρ`").
From either source the leaf is rebuilt and required equal to the leaf at the index the label's `poolDeposits`
record gives in the pages of the call, before anything is sealed. Under `CREATOR` the opening is rebuilt from the
seed and the creator memo. It returns ZAP-0076's resend form and no secret. No request, or a leaf that does not
rebuild (a stale entry, a request whose `a_k` is not the opening's owner, another value, a hidden value the
handle does not have): `Argument`, nothing sealed. The payee's repair is `poolImport` above; a resend made from
the rebuild and one made from the entry carry the same opening.

**Restated from the spec (2026-12-14; the PQZ re-read's class A-3):** ZAP-0074: `poolImport` returns what `poolScan` returns for an accepted note, its position, `v`, `label`, `passed`,
`k` and, on a handle that returns it, its nullifier (none on an incoming handle), in place of "its position and
`v`" above. Tests: `import_returns_label_passed_k` (the spend, the full and an incoming handle),
`import_returns_nullifier_on_spend_and_full_only`, `import_returns_no_rho`. Mutants: `imp-returns-position-and-v-only`
killed by the first; `imp-nullifier-on-incoming` killed by the second.

**Added (spec fix of 2026-12-14, the Codex full read, B-26, A-1 / B-25 / C-3; controller call 299).** (1) ZAP-0074: `poolScan` returns, per accepted
note, the payment KEM version of the key that opened its delivery, beside `k`; `poolImport` returns the resend's
`kemVersion` the same way. Tests: `scan_returns_the_opening_version` (two own versions, a delivery under the second,
both orders of the version list). Mutant: `scan-version-of-first-tried`, killed by the reversed order. (2) ZAP-0076
"What the payer resends": the payer's resend above also covers, under `CREATOR`, the change leaf of a withdraw of
either form with an in-pool transfer: the request the payer kept for that operation, the opening as Task 22 rebuilds
a change's (the owner the request's `a_k`, `v′` by the landed record's `fee`, `ρ′` by its rule), the leaf required
equal to the leaf at the landed spend record's `changeIndex` in the pages of the call before anything is sealed; an
attempt that did not land gives `Argument`, nothing sealed. Tests: `resend_of_an_in_pool_change_imports` (a
public-amount and a hidden-amount withdraw, after a restart); `resend_of_a_losing_attempt_refused` (fees 2 and 5
at one payout, so the changes differ, the second landed: the fee-5 opening resent, the fee-2 one `Argument`);
`resend_after_an_equal_change_retry` (re-review 5, Z-18: `w = 91` at fee 2 and `w = 88` at fee 5, change 7 both, the
second landed: the two attempts' openings are one opening, which the landed leaf accepts and the payee imports; which
attempt landed is read from the landed spend record compared with each attempt's kept build in ZAP-0077's fields,
its `fee`, on the public form its `amount`, on the hidden form its credit record and `wMemo`, and the change's delivery
record, never a `relayer` (no spend record holds one) and never the change leaf alone, the change leaf still required
equal; the fixture serves no logs, re-review 6, Z-20); the deposit's resend as the control. Mutant:
`resend-change-leaf-unchecked`, killed by the fee-2 case.

- [ ] **Step 1: tests:** the received notes of `state.json` found; a record for another UA skipped with no output;
  an incoming handle's scan with no nullifier; a valid, a wrong (amount; position), a spent and a duplicate
  replacement opening (R2-4); the scan and an import of one note merged to one by `(pool, leafIndex)` as far as this
  layer answers (the same position returned); three sparse versions, a payment to the middle one found; an import
  whose box is then handed to a proving call that needs the entry, with the record withheld (the entry is found),
  and a refused import returning the box unchanged; the replaced leaf (`state.json`'s two page sets): an entry
  imported under the first set, then a scan and an import under the second, where the index holds another leaf: the
  old entry is absent from the returned box and from the output, the new leaf's valid opening at that index is
  accepted and not called a duplicate, and under the first set again the control (the entry used); a stale entry at the import's position (R2-1's recheck): reported stale, the import accepted, not called a
  duplicate, nothing else changed; `import_never_displaces` (R4-2: imports one after another, more than one
  command takes entries, beside reopenable and outgoing entries: every import accepted, no call names an earlier
  entry as removed, each earlier entry handed back alone still used, the first outgoing deposit still resent); `state.json`'s dummy history: the scan shows nothing for the dummy's record
  (R2-4); the outgoing entry and the resend (R3-1): the `LINEAGE` deposit for another owner resent from the
  depositor's box and the kept request, and that resend imported by the payee's handle (accepted, its position
  and `v` the deposit's); the same with no entry handed, after the depositor's handle is derived again from the seed (R4-2):
  the resend rebuilt from the kept request, the value and the label's record, byte-equal under `vectors` to the
  one made from the entry and imported by the payee, for the public and for the hidden deposit (red while the
  resend needs the entry: nothing to seal from); the rebuild refused with the request of another address, with a
  request changed in one byte (Task 11's checks fail), with another value and over the page set where the label's record holds another leaf, nothing sealed; the resend
  from an entry refused with the request of another address; for the label built twice (R5-1), both entries handed, in either order: the entry of the build
  that did not land is reported stale by its own name and the landed one, not named, resends; the landed one
  handed alone: nothing reported stale (red while the name is the label: the report cannot say which); under `CREATOR` the resend made with no
  entry.
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=21`): `scan-nullifier-on-incoming`; `scan-accept-without-leaf-equality`;
  `imp-leaf-unchecked`; `imp-other-pool-accepted`; `scan-kept-entry-not-rechecked` and
  `imp-duplicate-before-recheck` (the duplicate test made before the leaf comparison), each killed by the
  replaced-leaf test; `resend-needs-the-entry` (no rebuild) killed by the no-entry row; `resend-rebuild-leaf-unchecked` killed
  by the rebuild's other-value row; `resend-rebuild-request-unchecked` (the paid request not checked again) killed
  by a rebuild from a request with one byte changed (R4-2);
  `resend-entry-leaf-unchecked` killed by the built-twice row; `resend-stale-named-by-label` (the stale entry
  reported by its label alone) killed by the same row's two orders (R5-1); `resend-owner-unchecked` killed by the
  other-address row (R3-1); each of the others killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T21: poolScan and poolImport`.

**Closes:** ZAP-0074's `poolScan`, `poolImport`; the resend's seal (ZAP-0054, the signer's side). Which pages are read, at which block, the merge with the sealed
store and what is shown are L4's (ZAP-0056, ZAP-0078).

### Task 22: `poolRecover` (ZAP-0053 "Recovery from the seed and state alone")

**Files:** Modify the pool facade and `clients/zether-prover/src/` (the pool branch of the transfer recovery; no
transcript or relation edit); Test a new `tests/` file reading `state.json`, and `zether-prover`'s own tests

**Added (plan review U-10; restated from ZAP-0053 "Recovery from the seed and state alone" on `dev`, Codex L3L4
A-2, A-3, D-5): three outcomes that are results, not faults.** Each is a value of the call's closed result set,
distinct from `outgoing`, `own`, `unknown` and a read fault:
- **`unattributed`**: a deposit of a group UA (an `msig` or a group-key UA, whose counters every member's or
  participant's seed shares) that this seed cannot rebuild, of which the box holds no record (an outgoing entry,
  Task 16; fix round 3, R3-1) and, under `CREATOR`,
  whose creator memo does not open under this seed's key. Returned by its public identity only (label, value, leaf
  index); never `outgoing`, never in a balance.
- **`own or outgoing, undetermined`**: on a full handle under `LINEAGE`, a hidden deposit of its UA (the handle
  lacks `v`, so the rebuild decides nothing, and a dummy delivery decides nothing either), until its nullifier
  under the handle's `nk` at the record's leaf index is in the spend pages given (then own, and followed) or the
  box holds its record.
- **successor `not followed`**: under `CREATOR`, past a spend whose change took another seed's `ρ′_free`, the line
  is followed to its last known opening, the verified history kept, that spend returned by its record's public
  values and its successor marked `not followed`. The traversal goes on only where `ρ′` derives (a chained one, or
  a `ρ′_free` of this seed's own `fvkSeed`) or its opening is held.
**On a group UA only** (fix round 2, R2-3; its counters are shared), a deposit is `outgoing` only where this seed
rebuilds it for another owner, the box holds its record, or (under `CREATOR`) its creator memo opens: member B's
deposit on member A's request is outgoing for B on those grounds and `unattributed` from B's seed alone under
`LINEAGE`. A single-seed UA's counters are its seed's alone, so no attribution is needed: under `LINEAGE` its
deposit whose leaf does not rebuild with `a_0` is `outgoing`, restored by its public identity (label, value, leaf
index) with the payee `unknown`, with no box and no payee given, and never `unattributed` (ZAP-0053 "An outgoing
deposit"; the full handle's undetermined hidden deposit above and the rule below are the exceptions).

**Added (fix round 3, R3-3): no outcome is inferred from a rebuild that could not run.** "Does not rebuild"
means a rebuild that was completed, with `v` known (the memo's, a discrete log within the bound, a public
deposit's denomination), and gave another leaf. A full-record hidden deposit whose `v` is `above bound` gives no
leaf to compare. Under `LINEAGE` it is returned `own or outgoing, undetermined` with the amount `above bound`,
on the spend handle too, and on a group UA in place of `unattributed`, until its nullifier under the handle's
`nk` at the record's leaf index is in the spend pages given (then own) or the box holds its outgoing entry,
whose opening carries `v` and rebuilds the leaf (then outgoing). Under `CREATOR` the creator memo names the
owner as before and the amount stays `above bound`.

**Added (fix round 3, R3-2; it replaces fix round 2's trail, R2-2): how a line crosses two page runs.** A trail
naming every spend followed grows with the line, a line has no bound on its spends (a zero-value withdraw is
valid, ZAP-0021), and a bound on the trail would leave a longer line unrestorable and unspendable. So no run
replays a line's past. A line's head opening is a secret and no output: it crosses two runs **in the box, as a
head entry** (controller call 12; ZAP-0078's Change of 2026-12-09 (a) rests a note's opening there), sealed and
authenticated under the handle's key and of one fixed length whatever the line's length.
- A run follows each line as far as the pages given reach and returns the box with the head it reached, and
  that head's position as a public output. The next run takes the box, its new pages and the leaf words at
  those positions, rechecks each head against `leaves[leafIndex]` (Task 10's rule) and goes on from it. A run
  needs of a line its head and the spend records of the pages given, never its earlier spends: a line takes any
  number of runs, and each run has the page run's bound (Task 24). Under `CREATOR` the change of an unpassed
  note's spend also takes the leaf word at the change's position and the delivery pages (fix round 6, R6-1;
  fix round 7, below).
- A line starts at its root: the seed and its deposit record, its delivery record, or an imported entry. The
  head that follows a spend supersedes its line's earlier head; a root entry (reopenable, imported) is never
  replaced and stays beside its line's head (controller call 12: nothing is displaced).
- A head whose index now holds another leaf (a checkpoint discarded between the runs) is dropped with nothing
  derived from it; its line starts again at its root over the pages now given, run by run. So is a head whose
  index is at or above the tree's leaf count of the run's read (fix round 5, R5-3; Task 10's rule: the spend
  that made the change was removed and no leaf took its place). Only a head below that count whose leaf word
  the call was not given is not advanced and is returned as it was.
- A run given no box is a first run: it answers for the pages given; `ua-rs` holds nothing between calls.
- **Added (spec fix 2026-12-22; ZAP-0074's Change of that day; found by the L4 build).** The bullets above are
  read with it; Task 10's two sentences it changes (what crosses two runs; an own deposit's opening) and the head
  mark's meaning are edited in place, with the date. Required properties: (1) every line the run follows that ends
  live or waiting returns the sealed entry of its live opening, with or without a spend (a received note's
  reopenable entry, as `poolScan`'s; a head at the root of an own deposit and of a followed `CREATOR` deposit; a
  head of unknown value for an undetermined deposit), and the live note's nullifier (secret-derived, of
  `poolScan`'s class: the caller keeps it sealed, never logged or sent; no public output); (2) the
  command takes leaf words named by index, beside or without its contiguous page, at most one per entry and one
  per spend record handed, the count checked before any word; a word `≥ r`, an index named twice, one the page
  also covers and one at or above the leaf count are `Argument` before any key; (3) a handed live-opening entry
  continues its line with no root input (no deposit record, nonce window, transfer words or delivery record), the
  result named by the line's label and the handed entry's position; no root position is returned for a value
  entry, never the entry's own position in its place, and a head of unknown value returns the one it holds (the
  entry's 118 B form unchanged); a head no root reached is advanced, not returned as
  handed; (4) the stale, `Aead` and `Argument` cases of ZAP-0074 (3); (5) any partition into runs equals the whole
  run. Tests: `recover_continues_from_entry_alone` (a received note, then an own deposit: the second run's page
  holds neither the root's leaf nor its record), `recover_change_two_pages_up_not_waiting`,
  `recover_undetermined_settled_by_later_run`, `recover_live_nullifier_is_the_later_spend`,
  `recover_named_words_bounds` (each refusal alone, the whole input as control), the partition property over
  `state.json`; `recover_continuation_names_line_by_label` (a continuation handed no deposit record: the label
  returned, no root position for a value entry, the kept one for a head of unknown value; the same line started
  at its root in one run returning its root position, the control); `recover_entry_without_spend_rechecked` (an
  entry of a line with no spend whose position holds another word: stale, nothing derived; the genuine word:
  followed, the control); `recover_entry_of_another_scope_is_aead` (another UA, pool, tier and scope, and one byte
  changed, each alone: `Aead`, nothing of any entry used); `recover_stale_entry_restarts_at_its_root` (a position
  at the leaf count; a later run handed the root's inputs follows the line);
  `recover_returns_no_secret`'s closed field list gains the live nullifier, marked secret-derived. Mutants:
  `rec-entry-recheck-skipped` (killed by `recover_entry_without_spend_rechecked`),
  `rec-page-word-for-double-index`, `rec-no-entry-without-spend`, `rec-word-count-after-words`,
  `rec-continuation-root-from-own-position` (killed by `recover_continuation_names_line_by_label`). The record type encoding gains two kinds, appended: a line's public outputs and an
  owed step (ZAP-0078).
- Every line followed gets its head (owner 2026-12-14; fix round 4, R4-3): there is no limit to reach, and the
  result set has no `head not kept`. A run follows the lines whose heads or roots it is handed, at most
  controller call 12's count; a caller with more lines gives the same pages to further runs.

**Added (owner 2026-12-14; fix round 4, R4-4): a line of unknown value is continued, and never proved from.** A
matched nullifier shows a note is the handle's own without giving its value: a full handle is not given an own
hidden deposit's `v` (ZAP-0087), and no handle finds a `v` above the device's bound. Past such a note's first
spend the change leaf cannot be rebuilt (`v′` takes `v`), so the head above cannot be made. The line is
continued by a **head, value unknown** entry (controller call 12), sealed and authenticated as every entry. It
holds no value: it holds the position of the line's root, the change leaf's position, the leaf word read there
when the spend was followed and, under `CREATOR`, the line's `ρ′` (under `LINEAGE` the handle's `nk` and the
position give the next nullifier). **Under `CREATOR` it also holds what the change after next takes** (fix
round 5, R5-2): the change note's `passed` flag and its owner address. `ρ′` alone matches the next nullifier
and no more: the secret of the change that spend makes is `hash2(RHO, ρ′, 0)` for a passed note and a
`ρ′_free` over the nullifier and `owner2` for an unpassed one (ZAP-0033, ZAP-0053), and a spend record carries
neither the flag nor an owner, so without them the line would end at its second spend. Neither is a value. The
owner address is no output; `passed` stays the public output `poolRecover` returns for a note (ZAP-0074; fix
round 6, R6-3), and the sealed entry is never given in clear. After an in-pool transfer the entry holds the
owner and the flag its change leaf's creator memo gives (ZAP-0053 (2)), read as R6-1 below says. The run goes on only where ZAP-0053's continuation rule lets a known-value
line go on: past a spend whose change took another seed's `ρ′_free` the successor is `not followed`, no entry
is written for it and nothing is a fault. It is bound to canonical data where a head is bound by its rebuilt
leaf: a later run uses it only when the leaf word at its position in the pages given equals the word it holds;
else, and when its position is at or above the tree's leaf count (R5-3), it is stale, nothing is derived from
it, and the line starts again at its root; below the count with the word not given it is returned as it was. From it the run goes on as from a
head: the next nullifier matched in the spend pages, each spend by its record's public values, a `wMemo` amount
`unverified`, every value that takes `v` returned `unknown` or `above bound` (ZAP-0078's display states). It is
barred from proving: Task 17's call refuses it.

**Added (fix round 6, R6-1; restated by fix round 7, R7-1, R7-2): under `CREATOR` the delivery pages settle a
change's owner.** The spend of an unpassed note may be an in-pool transfer (ZAP-0033: `x·passed = 0`): its change
is then the payee's, at `a_k` and passed, and its `ρ′_free` takes that address (ZAP-0053). No spend record says
which it was and the head holds the old owner. The new owner and flag are in the creator memo, a field of the
change leaf's delivery record (ZAP-0055; ZAP-0053 (2): "the owner first"), which the whole run reads in the
delivery pages. A continuation reads them too. An owner is taken only from evidence that establishes it: the
change leaf, a memo that opens, or the canonical absence of a record; a memo that does not open establishes
nothing (R7-2: the contract checks a delivery's lengths only and the withdraw circuit does not bind the memo).
Required:
- **Which spends.** The spend of an unpassed note at an address of this seed. A passed note's spend reads no
  delivery record: it cannot transfer and its `ρ′` is chained. An unpassed note of another owner (a `passed = 0`
  deposit built for it) is spent by its holder under that holder's `ρ′_free`: its successor is `not followed`
  as above, whatever its value, and no delivery record is read for it.
- **The input.** With its other pages the run is handed the leaf word at the change's position and one input of
  three parts: the delivery records of whole ordered pages as one run of the list, the ordinal of that run's
  first record, and the delivery count of the same read. Handed without the ordinal or without the count, the
  records settle nothing.
- **Settled.** The change's position is settled by that input alone, in one of two ways. *Present:* a record of
  the run names it. *Absent:* the contract keeps at most one delivery record per leaf, in rising leaf order, and
  none for an empty delivery (`ZetherPoolLib._storeDelivery`), so the position has no record exactly when no
  record of the run names it and the run is closed on both sides of it: below by a record under the position or
  by starting at the list's first record, above by a record over the position or by ending at the count. A count
  of 0 is closed on both sides (R7-1).
- **An ordinary head** (the value known). The change leaf rebuilt as own change (owner and flag kept, this
  seed's `ρ′_free`) equal to the leaf word is own change, with or without a delivery input: the leaf binds its
  owner. Otherwise the record at the position decides: its memo opened under the creator memo key of that leaf
  word, and the leaf rebuilt with the owner and the flag the memo gives equal to the leaf word, is the
  transfer. A settled position that gives neither (no record, a memo that does not open, a rebuilt leaf that
  differs) is a change this seed cannot derive: successor `not followed`, no entry (ZAP-0053).
- **A `head, value unknown` entry.** No leaf can be rebuilt, so the record alone decides. A record at the
  position whose memo opens under the creator memo key of the leaf word gives the owner and the flag: the key
  is this seed's and takes the leaf, so a record made for another leaf word does not open; the same transfer
  landed again with the same leaf after a reorganisation opens, and rightly: neither the key nor the
  associated data names a checkpoint, whose invalidation is L4's (fix round 8, R8-1). Absent, the change is
  own (ZAP-0055: an own change carries no record). A record at the position whose memo does not open is never
  own change: the spend is returned by its record's public values, its successor is `not followed`, and no
  entry is written.
- A position not settled where the rule above needs it (no delivery input, a part of it missing, a run not
  closed on a side, or the change's leaf word not given) is **deferred**: the run does not follow that spend,
  returns the head as it was, derives nothing, writes no entry, and names the position in its result as
  waiting for its delivery pages, an outcome apart from `not followed` and from a fault. A later run handed
  the evidence goes on from the same head. The run never takes a missing record for an own change: that would
  seal an entry with the old owner, and the line would end at its next spend with nothing reported.
- A settled run's result equals the whole run's over the same pages.

**Added (plan review U-11; restated from ZAP-0053 (1) and (3) on `dev`, Codex L3L4 D-4, D-10):**
- *The pool branch of the transfer recovery.* `zether-prover`'s recovery of a commit-reveal transfer compares the
  receiver key's UA with the memo's `toUA` (`src/api.rs`); the pool sink's memo has `toUA_1 = 0`, so that
  comparison fails every hidden deposit on a COMPACT token. Required: a branch for a transfer to the pool, taken
  only when the one receiver key equals the token's `H_pool` and the memo's `toUA_1` is zero, in place of that
  comparison; the record rebuilt from the opened values must equal the stored `R`. The ordinary branch is
  unchanged (its tests stay green); G-zp.
- *`above bound`.* Every pool amount found by a discrete log (a full-record deposit's `v`, a received credit, and
  in Task 23 an auditor copy's `w`) is held to the device's bound of CTR-ZTH-0019: above it the call returns the
  record with the amount `above bound` (the prover's `DecryptBound`), a value apart from `absent`, `unknown` and
  0, and the record is kept in the output.

**Required properties:** on the spend and full handles only; from the seed and the words of whole ordered pages and
the wallet's own UA: own deposits (on a full handle an own hidden deposit's value excepted), each note's line
followed only with its owner's nullifier material, `wMemo`'s inverse, the creator memo's open checked against the
leaf, received hidden credits with their amounts as ZAP-0053 (3) says, outgoing deposits by their public identity. It
returns positions, values, labels, `passed`, `k`, the nullifiers the traversal matches and a recovered `w`; never
`ρ`, `ρ′`, `nsec`, an owner `a` or a pad.

**Added (spec fix of 2026-12-14, the Codex full read, A-2, B-26).** ZAP-0053 (2): a line is followed until a ragequit or a note whose nullifier is not in
the spend pages; a zero change is a note like any other and the traversal goes through it. Tests:
`line_goes_through_a_zero_change` (a full withdraw, then a zero-value withdraw of its zero change: both spends in the
line, the second change the live note of value 0); `unspent_zero_change_is_the_live_note`. Mutant:
`rec-stops-at-zero-change`, killed by the first. ZAP-0074: a note `poolRecover` finds by a delivery carries the
opening `kemVersion` as `poolScan`'s does (Task 21).

- [ ] **Step 1: tests:** ZAP-0053's recovery list over `state.json`, on a BUNDLE and a COMPACT token, row by row; the
  full handle's trace equal to the spend handle's except the values the spec withholds (the hidden self-deposit's
  value `unknown`, a `wMemo` amount on that line `unverified`, a public withdraw on that line with its record's
  amount); a hidden credit from an unrelated note recovered by the spend handle and `unknown` on the full handle;
  member B's deposit on member A's request: received and followed for A; for B outgoing with B's box given (and
  under `CREATOR` by the creator memo), `unattributed` from B's seed alone under `LINEAGE`; each member's own
  self-deposit `unattributed` in the other's restore and never outgoing, a genuine outgoing payment of B with its
  record kept shown outgoing beside them; a group-key UA's deposit, the same; the `CREATOR` line built by one seed
  and spent by another: the builder's restore stops at that spend, successor `not followed`, no fault, while the
  spender's follows its change; on a full handle under `LINEAGE` the hidden self-deposit with a dummy and the
  hidden deposit for another owner both undetermined, the first own once its nullifier is in the spend pages; a
  native id's public deposit, its restore and its ragequit by the same wallet; the pool branch on the COMPACT
  token: the commit-reveal deposit's `v` recovered (red before the branch: the ordinary comparison refuses it),
  refused with a non-zero marker and with one ciphertext word changed, and an ordinary transfer still recovered by
  the ordinary branch; an amount at the bound recovered and one above it returned `above bound` with its record;
  an outgoing `LINEAGE`
  deposit of a single-seed UA restored from the seed alone, with no box and no payee: `outgoing`, payee
  `unknown`, no fault, never `unattributed` (R2-3); `recover_returns_no_secret` (the output's field set is
  closed and listed, the outcome values above among them; `head not kept` and `opening not kept` are no values
  of it, R4-3); a recovery over the pages
  in runs of one page equal to the recovery over one whole run (Task 24's bound; no state in `ua-rs` between the
  calls); the runs (R2-2, R3-2): the line of three zero-value withdraws followed in runs of one spend record
  each, every run given the returned box, its one record and the leaf words at the positions returned, and none
  of the line's earlier records: equal to the whole run, each run returning one head of the fixed length (red while a
  run needs the line's past: the second run fails); a received note found in one run with no entry handed for its `ρ`, its
  spend and its change in later runs: equal to the whole run, the root opened again from its delivery record; the imported note's line across runs: followed, the imported
  entry still in the box beside the head; `state.json`'s second page set given to the run after the last spend
  was followed (the discarded checkpoint), for both lines: the head of the absent spend stale, nothing derived
  from it, the result equal to a whole run over the pages now given; on the imported line the first spend's
  nullifier and change are still canonical, so the imported root stays spent and the first change is spendable
  again by Task 17's call (R4-5); the third page set, where both spends of the imported line are absent: the
  imported note spendable again from its entry, which no run replaced;
  one leaf word at a head's position changed: that head dropped; a later run given no box: the answer of a first
  run over its pages; the partly spent imported root (R4-3): imported openings taken one after another, more
  than one command takes entries, one of them spent in part: the run returns its change's head and names no
  entry as removed, that change is spent by Task 17's call, and every imported entry is still used when handed
  back (red under a count limit: no head, the change unspendable); more lines than one command takes heads,
  followed by two runs over the same pages: together equal to the whole run; the line of unknown value (R4-4):
  the above-bound self-deposit spent twice, each spend in its own run, on the spend handle and on a full handle:
  the first run answers `own`, the spend by its record's public values and returns a `head, value unknown`
  entry; the second run, given that entry, its one record and the leaf word, finds the second spend: equal to
  the whole run (red while the continuation needs an opening: the second run ends at the first spend); the same
  entry with the leaf word at its position changed, and over the second page set (the discarded checkpoint):
  stale, nothing derived, the line again from its root; that entry handed to Task 17's call: `Argument`, no
  proof, beside the ordinary head's proof; under `vectors` the entry's fields listed: none is a value; the `CREATOR` lines of unknown value (R5-2),
  each of three spends followed in three runs of one spend record, the first run given the root's inputs of
  its history (a line starts at its root: the deposit record, whose salt and nonce give the root's `ρ` under
  the handle's seed; no entry precedes it; fix round 8, R8-2), the second and the third given only the entry the run
  before returned, and every run its one spend record, the leaf word at that entry's position and the leaf word at the
  change's position (two indices), the tree's leaf count, and the delivery records, their first ordinal and
  the delivery count of the same read (R6-1; fix round 7, R7-3): the unpassed own line, the passed line read by its
  creator and the line whose second spend is an in-pool transfer each equal to the whole run, the third spend
  found (red while the entry holds `ρ′` alone: the second run cannot write the next entry and the third finds
  nothing); the delivery pages (R6-1): the transfer line's second run handed the change's delivery record
  writes an entry for the payee's passed note and the third run finds the payee's spend (red while a run takes
  only the entry, the record and the leaf word: no entry, or one with the old owner); on the line of unknown
  value each input of a continuation withheld by itself (R7-3): the leaf word at the entry's position: the
  entry returned as it was; the leaf count: `Argument`; the leaf word at the change's position, the delivery
  records, their first ordinal, the delivery count, and records that stop below the change's position short of
  the count: each time the head returned as it was, not advanced, no entry written, the position named as
  waiting, no fault; that head handed again with the whole input: equal to the whole run; canonical absence
  (R7-1), the unpassed own line of unknown value advanced as own change over each form: a record below and one
  above the change, a run that ends at the count with its last record below it, the pool whose delivery count
  is 0, and a run from the list's first record whose first leaf is above the change (red while absence needs a
  record below the position: the last two never settle); the control: that last run handed with a first ordinal
  above 0: waiting, not own change; the memo that does not open (R7-2), a genuine in-pool transfer on the line
  of unknown value: the spend by its record's public values, successor `not followed`, no entry returned, the
  head not advanced as own change, no fault (red while a memo that does not open reads as own change: an entry
  with the old owner); a delivery record of the discarded checkpoint at the change's position, the canonical
  leaf there another word: the same; its control, the same transfer landed again with the same leaf and memo:
  the memo opens and the transfer is followed (R8-1); from an
  ordinary head on the line under the bound: the own change advanced with the delivery input withheld (the
  leaf decides), the transfer advanced with its record and waiting without it, and the transfer whose memo does
  not open `not followed`; the unpassed delivery spent by another seed: its builder's runs end at that spend, successor `not
  followed`, no entry returned for it, no fault; the shortened tree (R5-3), apart from the replaced leaf: the
  page set whose tree ends at the removed change's position given to the run after that spend was followed,
  for an ordinary head and for a `head, value unknown` entry: each stale, nothing derived, the result equal to
  a whole run over the pages now given; on the ordinary line the note before it is spendable again by Task
  17's call; on the line of unknown value (fix round 6, R6-2) the head before it is canonical again, still of
  unknown value, followed from by the next run, and Task 17's call handed it is `Argument`, no proof (red while a missing word reads
  as "not given": the head is returned and the line never restarts); the control, a head below the leaf count
  with its leaf word withheld: returned as it was, not advanced; a change note spent by Task 17's call from the head entry a run left (R3-2); the above-bound hidden
  self-deposit (R3-3): `own or outgoing, undetermined` with the amount `above bound` and never `outgoing` (red
  while an unrun rebuild counts as a mismatch), own once its nullifier is in the spend pages, beside the genuine
  outgoing deposit, whose rebuild ran and gave another leaf: `outgoing`; the outgoing entry (R3-1): the
  single-seed UA's outgoing deposit with its entry in the box restored `outgoing` as without it, and the
  depositor's handle derived again from the seed gives the same restore;
  `state.json`'s dummy history: scan plus recovery show the self-deposit's note exactly once (R2-4).
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle, G-zp.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=22`): `rec-change-index-from-deposit-record`; `rec-lineage-follows-payee-note`
  (an outgoing deposit traversed without the payee's `nk`); `rec-full-handle-opens-own-hidden-value`;
  `rec-output-includes-rho`; `rec-group-unrebuilt-as-outgoing` killed by the other member's self-deposit row;
  `rec-full-handle-hidden-as-own` killed by the undetermined row; `rec-creator-foreign-successor-fault` (a fault,
  or a guessed successor, past the other seed's spend) killed by the `not followed` row;
  `rec-pool-branch-marker-unchecked` killed by the non-zero-marker row; `rec-pool-branch-record-unchecked` killed
  by the changed-ciphertext row; `rec-pool-branch-for-any-receiver` (the branch taken without the `H_pool` test)
  killed by the ordinary-transfer control; `rec-above-bound-as-unknown` killed by the above-bound row;
  `rec-single-seed-unrebuilt-as-unattributed` killed by the single-seed outgoing row; `rec-head-not-written`
  (the head left out of what the run returns) killed by the one-record runs test; `rec-head-leaf-unchecked` killed by the
  changed-leaf-word test; `rec-head-replaces-imported` (the imported entry named as superseded by its line's head) killed by the
  third-page-set row of the imported line; `rec-reorg-restores-spent-root` (the root taken as unspent when only the last spend is gone) killed by the
  second-page-set row (R4-5); `rec-unknown-value-line-ends` (no continuation past the first spend) killed by the
  two-runs row of the unknown-value line; `rec-unknown-head-leaf-unchecked` killed by its changed-leaf-word row;
  `rec-unknown-head-holds-value` (a value written into the entry) killed by the listed-fields row (R4-4);
  `wd-takes-unknown-value-head` (in Task 17's call: the entry's mark not read) killed by this task's refusal
  row (R4-4; listed here by R5-6); `rec-unknown-head-always-chained` (the `passed` flag not kept: every
  `CREATOR` continuation takes `hash2(RHO, ρ′, 0)`) killed by the unpassed own line's three runs, and
  `rec-unknown-head-always-free` (the reverse) killed by the passed line's (R5-2);
  `rec-transfer-keeps-old-owner` (the memo's owner and flag not taken into the next head) killed by the
  transfer line's three runs, on both kinds of head, and `rec-delivery-unsettled-as-own` (a change with no
  delivery evidence advanced as own) killed by the withheld-pages rows (R6-1); `rec-delivery-open-run-as-absent`
  (a run not closed below the position read as absence) killed by the first-ordinal control,
  `rec-delivery-absence-needs-record-below` (a count of 0, or a first record above the position, never
  settled) killed by the absence rows (R7-1), and `rec-unopened-memo-as-own` killed by the row of the memo that
  does not open (R7-2); `rec-missing-change-word-as-not-followed` (the change's leaf word not given answered
  `not followed` instead of waiting) killed by the withheld change-word row and its retry (R7-3; fix round 8,
  R8-3); `rec-head-past-tree-end-kept`
  (a head at or above the leaf count returned as it was) killed by the shortened-tree row, on both kinds of
  head (R5-3); `rec-above-bound-unrebuilt-as-outgoing` killed by the above-bound self-deposit row (R3-3); each
  of the others killed by its row.
- [ ] **Step 6: Commit** `zether-pool L3 T22: poolRecover`.

**Closes:** ZAP-0053's recovery (the computation); ZAP-0074's `poolRecover`. The log-less node, its request record
and ZAP-0056's privacy check are L4's test.

### Task 23: `zetherPoolDepositRead` and `zetherPoolLinkRead` (ZAP-0074; ZAP-0013, ZAP-0040, ZAP-0065)

**Files:** Modify the pool facade and the validated state reader in `clients/zether-prover/src/`.
Test `tests/no_oracle.rs` and a new `tests/` file reading `state.json`.

**Hidden deposits.** Consume Task 20's rows through [ZAP-0074's deposit reader](../specs/2026-11-30-zether-anonymity-ua-rs.md#deposit-auditor-read).
Reuse the transfer layout and role checks. Preserve the typed search result inside the validated reader.
Never infer it from a string or retry `openDisclosure`. Use `secret_mul` as for the spend reader.

**Spend records.** On the auditor's handle `zetherPoolLinkRead` takes a spend record's location, its raw words and SSTORE2
bytes (the link with its `keyEpoch`, for a hidden-amount withdraw the credit record with its `keyEpoch`) and the
labels of the `poolDeposits` pages the caller holds. **The link and the credit are present independently** (plan
review U-12; ZAP-0074 on `dev`, Codex L3L4 A-4, C-4: the contract keeps the link only when the token's
`auditorLink` is on, so an audited token can carry a credit copy and no link): presence is decided per record
first; an all-zero link record is returned as link `absent`, with no epoch check and no key use, and the credit
is then read under its own `keyEpoch`. Each **present** record's `keyEpoch` must name the handle's own auditor key,
read in the same words and equal to the handle's, else one refusal (`Argument`) before the key is used. It returns
the label whose `[label]G` equals `cA − x_a·dA`, or none; for a credit it checks the copy's presence first: absent,
an explicit `absent` and nothing decoded; present, `w`, or `above bound` with the record kept when `w` exceeds the
device's bound (Task 22's rule). Never `x_a` or a pad. The products of `x_a` with the points read from the words
go through the prover's existing constant-time multiplication for a secret scalar (`zether-prover`'s
`secret_mul`), as do the secret products of Tasks 21 and 22 (plan review U-23).

- [ ] **Step 1: tests** (in `no_oracle.rs`'s form): check Task 20's deposit rows for `absent` (no key use),
  zero, the maximum and `above bound`. Starting from a valid copy, change the counter, label, reference,
  sink, epoch or key separately. Also try a half copy and an omission under `FULL`. Each gives `Argument`
  with no key use. The ordinary disclosure call still refuses omission and bound exhaustion as `Argument`.
  For spends, a link and a credit of another `keyEpoch` refused with the key
  unused (the arena's use counter), the landed records read as the positive control; a non-zero payout without the
  copy returned `absent`, a genuine zero payout with it returned as 0 (Codex T-9); a bare ciphertext with no location
  refused; the refusal rows through RFP-0009's reader (one code, the key unused); `state.json`'s kind-3 spend with
  a credit copy and no link at a non-zero auditor epoch: link `absent`, `w` returned (red while one epoch rule
  covers both: the zero link's epoch refuses the call); the same spend with the credit's `keyEpoch` of another
  epoch refused with the key unused; an all-zero link beside a present link of another epoch (refused): absence is
  read from the record, not from a failed epoch; a `w` above the bound returned `above bound`.
- [ ] **Steps 2–4:** red, implement, green; G-ua, G-oracle, G-zp.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=23`): omit the deposit reference comparison, skip the deposit epoch
  check, or map bound exhaustion to absence. Kill each with its corresponding row. Spend mutants include
  `link-epoch-unchecked`; `link-epoch-checked-after-key`;
  `link-absent-as-zero`; `link-second-refusal-code`; `link-absent-link-epoch-checked` (the epoch rule applied to
  an absent link) killed by the credit-without-link row; `link-credit-epoch-from-link` (the credit read under the
  link's epoch) killed by the other-epoch credit row; `link-above-bound-as-absent` killed by the above-bound row;
  each of the others killed by its test.
- [ ] **Step 6: Commit** `zether-pool L3 T23: auditor reads`.

**Closes:** ZAP-0074's `zetherPoolDepositRead` and `zetherPoolLinkRead`.

## Part F — the surface, the wrappers, the round

### Task 24: The commands, the closed surface and the wasm32 run (ZAP-0076; S4's BCF-0001)

**Files:** Modify `src/facade/zether.rs` (`COMMANDS`), the pool facade, `tests/fndsa/wasm/` (the harness reused);
Test new `tests/` files, `tests/json.rs`

**Waits for:** Tasks 19, 22 and 23 and the ends of G3 and G4 (plan review U-14; R2-4: the surface is closed over
every call of Parts A–E).

**Added (plan review U-13): what a command carries.** The reader's cap stays (`CMD_MAX`, 1,048,576 bytes). The
transcript is not a command field (Task 15's own input). A command's run of pages and the count of entries it takes are bounded
(controller call 12) so that the largest command fits the cap; each bound is a count in the command's
allow-list, measured in Step 1 and recorded. The store's size is no input of any command. A call over more pages than one run takes them as
successive runs: what one call returns that the next needs is a named public output (a frontier, the positions
reached) or a sealed entry, `ua-rs` keeps no state between the calls, and the result of the runs equals the result of
one whole run. An opening crosses two runs in the box only, sealed, never in clear
(Task 22's head entries; fix round 3, R3-2, replacing R2-2's trail). No command carries a line's past, so no
bound of a command limits how long a line may be.

**Added (plan review U-6): the signing surface is closed too.** The surface test covers every route of `ua-rs`
that signs, the generic one (`sign_scaas`) included, not the pool module alone: a table in the test lists, per
struct of ZAP-0074's table, the routes that sign it, and a route outside the table that accepts the struct fails
the test. The table also lists every route that sees no struct, with its class of controller call 13 (fix round
2, R2-5): the test takes the signing items from the library, as `pool_surface_is_closed` takes the pool
module's, so a signing route absent from the table fails it; a class (b) route must refuse
`PURPOSE_ZETHER_POOL`, the chain-bound app route, listed there as taking an explicit purpose, among them (fix
round 5, R5-4); a class (b′) route names its fixed purpose, which is not the pool's; a class (c) route
carries the words "sees no struct" and takes no record (a route handed a record under `PURPOSE_PAYMENT_KEM` is
listed under class (a) with its check; fix round 4, R4-1), and a class (d) route "opt-in, uninterpreted" with its marker (fix round 3,
R3-4). The table's last line is controller call 13's claim in full, so the test's text does not say more than
the routes do.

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
  `derivations.json` and `delivery.json`; the largest command (controller call 12's count of entries, a page run at its bound) read
  under the cap, and one page more and one entry more each refused before any parse; a command naming a transcript field refused (unknown
  field); `pool_signing_routes_are_closed` (U-6).
- [ ] **Steps 2–4:** red, implement, green; G-ua with the `json` cell, G-wasm.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=24`): `cmd-allowlist-dropped` for one command; `surface-extra-secret-getter`
  (a public accessor added) killed by `pool_surface_is_closed`; `cmd-page-run-unbounded` killed by the
  one-page-more test; `cmd-entry-count-unbounded` killed by the one-entry-more test (R4-2); `surface-generic-route-reopened` (a pool struct accepted again by the generic route) killed
  by `pool_signing_routes_are_closed`; `surface-signing-route-unlisted` (a new public purpose-and-digest
  signing call added outside the table) killed by the same test.
- [ ] **Step 6: Commit** `zether-pool L3 T24: pool commands and the closed surface`.

**Closes:** ZAP-0076's first paragraph and its wasm32 sentence; S4 at this layer (nothing else of S4 is L3's).

### Task 25: The signer wrappers (ZAP-0076's last paragraph and its Change of 2026-12-09)

**Files:** Modify `clients/{ua-c,ua-cxx,ua-qt,ua-cs,ua-py,ua-go,ua-dart-frb}/`, each beside its Zether calls

**Required properties:** every one of the seven wrappers offers **every pool call** of ZAP-0076 (the builders and
digests, the signing calls, the derivations, the delivery's seal and open, the proving calls, the reading calls, the
view-key calls), with custody and the ABI only and no cryptography of its own
([CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006)); `ua-py`, `ua-go`, `ua-cs` and `ua-qt` reach them
through `ua-c` (controller call 11). Each of these seven wrappers reads ZAP-0079's
typed, derivation and delivery rows and every pool refusal list in its own test, by RFP-0004 and RFP-0005 (every
row, the count, the exact code through the language's one code table, nothing produced); a secret never crosses a
binding's codec (the existing rule of `ua-dart-frb`'s own Rust tests); a binding refuses to load a library built
with `vectors`.

**Added (plan review U-13, U-18, U-21):**
- *The transcript through every ABI.* Each wrapper offers Task 15's transcript input as a byte input of its own
  ABI, not as a command field; its test hands the release file (`srs/eip4844-2p15.json`'s extracted bytes) through
  the wrapper and proves once under the release keys, and hands it one byte changed and one byte long: refused.
- *Which build reads which row.* A binding refuses a library built with `vectors`, and the entry rows are proved
  under the test string, which is usable only under `vectors`. So each wrapper's rows are read in one of two ways
  and no row is skipped: through the product ABI, every row whose expected value is a public output (typehashes
  and digests, the wire forms and their refusals, a delivery's public outputs, the tree calls, a proof of
  `proofs-release.json` verified, the proving call above); in a test-only build of the library kept apart from the
  product one, every row that needs fixed randomness, the test string or a secret's value (the derivation rows'
  secrets, the seal rows, the entry rows). The wrapper's record lists each list under its way; the product
  binding's refusal to load a `vectors` library keeps its own test.
- *The registration rows.* The wrapper's registration call is held to Task 9's calldata rows (zero, one and two
  payment KEM entries under the six registration selectors, `UARegistered`'s topic 0).
- *The purpose-and-digest door* (fix round 3, R3-4). Where a wrapper exports a class (b) route of controller
  call 13, its test hands that export `PURPOSE_ZETHER_POOL`: refused as `ua-rs` refuses it, nothing signed. Where
  it exports an `msig` route that takes a record, its test hands it a `UAPaymentKemRecord` under
  `PURPOSE_PAYMENT_KEM` with no shown terms: refused the same way (fix round 4, R4-1).

- [ ] **Step 1: tests,** per wrapper: the typed rows' digests; every derivation row and every delivery row through
  the wrapper's call; one proving call end to end under the release keys and, in the test-only build, against a
  row of each per-entry file; one reading call end to end against `state.json`; every refusal
  list; `surface_is_full` (the wrapper's pool commands equal the facade's command list, read from Task 24's list,
  not written by hand).
- [ ] **Steps 2–4:** red per wrapper (the row reader fails on the missing call), implement, green; G-wrap, one
  wrapper per commit; after the `dotnet` run, `dotnet build-server shutdown`.
- [ ] **Step 5: Mutants** (`ZPL3_TASK=25`), per wrapper: one row's outcome replaced by another valid code in a
  scratch copy of the list (S6 §6): the wrapper's reader must go red; one pool command dropped from the wrapper:
  `surface_is_full` red.
- [ ] **Step 6: Commits** `zether-pool L3 T25: <wrapper> pool calls and rows`. A wrapper's commit also adds to
  `.github/workflows/mutants.yml` the toolchain its mutant shard needs, as the wrapper's own CI job provisions
  it (on `dev` that workflow sets up Foundry, Rust, Python and Node only; fix round 2, R2-8): a shard without
  its toolchain is red, never skipped.

**Closes:** ZAP-0076's wrapper paragraph for seven wrappers. The SDK's generated bindings are L6's (ZAP-0086).

### Task 25b: `ua-dart`: the pool's builders, digests and display check in Dart; no secret in Dart (ZAP-0076's Change of 2026-12-14)

**Files:** Modify `clients/ua-dart/` (its library and tests); no native code is linked; `clients/ua-dart-frb/` (the
test of the paths below only); `.github/workflows/ci.yml` (a `ua-dart` job, if none runs the header's commands)

**No secret in Dart** (owner 2026-12-14, ZAP-0076's Change of that date, which replaces the Dart implementations
the Change of 2026-12-09 named; plan review U-15). `ua-dart` builds the pool structs, both digests of each and
the display check, and nothing else of the pool. No seed, no value derived from it, no KEM secret and no signing
key lives on the Dart heap: the derivations, the payment KEM key, the delivery's seal and open, the creator memo,
the wire forms' checks, every signature, every proof and every reading call are `ua-dart-frb`'s (Rust, Task 25),
where a secret stays Rust-owned and never crosses the bridge's codec.

**Required properties:** `ua-dart` implements in Dart, and offers under its pool calls: the builders and both
digests of every pool struct, of `UAZetherPoolExclude` and of `ZetherPoolCustody`, from named fields, byte-equal to
`clientkeys`' rows (the typehash, the statement digest and `ctx`, the signed digest, the `uaMessage` digest, an
unbound `relayer` and `feeRecipient` zeroed, the nested hashes built from the bytes and never taken from the
caller); the display check of ZAP-0075 for every row of its table (each shown term against the struct's decoded
named field, the nested transfer included; a differing term refused with no digest returned). Each is held to the
same rows as `ua-rs` through a reader of its own, nothing taken on trust from another reader: every row of the
typed lists, every refusal row of them with its exact code and nothing produced, each list's count asserted. The
package has **no** call that takes, returns or derives a secret (a seed, a derived key, a KEM secret, a signing
key) and none that signs, derives, seals, opens, proves or decrypts; it gains no Poseidon, KEM or AEAD code. **The
path through `ua-dart-frb`:** for every signing row, the digest `ua-dart` builds from the row's named fields is the
digest `ua-dart-frb`'s signing call signs for the same fields (the signature that call returns verifies under the
row's key over `ua-dart`'s digest). Task 26 records the readers for both packages under RFP-0008.

**Added (spec fix of 2026-12-14, the Codex full read, A-3).** ZAP-0076's Change of 2026-12-14: the Dart builders and both digests also cover the two
payment records ZAP-0074's table signs, `UAPaymentKemRecord` and `UAPaymentRequestRecord` (public records; rows
`smartcontracts/vectors/ua/payment_request.json`, the zero and the non-zero `kemPkHash` among them), and
`ZetherPoolCustodyDeposit` (Task 7's rows); "for every signing row" above includes the three payment-record rows.
Tests: `payment_record_digests_built_in_dart` (byte-equal to the rows; the signature `ua-dart-frb` returns verifies
over them). Mutant: one on the request record's `kemPkHash` word, killed by the non-zero row.

- [ ] **Step 1: red first.** One reader test per list, written before any implementation and shown failing on the
  missing call (the failing output kept in the task's record): the typed rows (every struct's typehash and every
  row's digests, the non-zero unbound `relayer` row among them, each list's count asserted); the display rows
  (per row of ZAP-0075's table the equal terms giving the digest and one differing term refused, no digest
  returned); `dart_holds_no_secret` (the package's exported names, listed by the test from the library, hold no
  signing, derivation, KEM, seal, open, proving or reading call and no call with a seed, key or secret parameter;
  its dependency list holds no KEM, AEAD or signature package; a scratch export of one such call is the positive
  control); in `ua-dart-frb`'s test, the signing path: per signing row, the frb signature verified over the digest
  `ua-dart` built, and a field changed on the Dart side only giving a digest the signature does not verify over.
- [ ] **Step 2:** implement, one part per commit (the builders, the digests, the display check), each turning its
  rows green and no other.
- [ ] **Step 3:** green; G-wrap's `ua-dart` and `ua-dart-frb` commands; G-fmt for Dart. The signing-path test in
  `ua-dart-frb` is written and run only after Task 25's `ua-dart-frb` commit (its signing calls); the Dart-only
  parts run beside Task 25 (fix round 2, R2-4). The Dart toolchain is added to `mutants.yml` for this task's
  shard (R2-8).
- [ ] **Step 4: Mutants** (`ZPL3_TASK=25b`, through `scripts/mutant_guard.py`), in the Dart source: one typehash's
  field order swapped; an unbound `relayer` kept (the canonicalisation dropped); `ctx` left unreduced; a nested
  hash taken from the caller in place of the bytes; the custody digest under the token's domain; the `uaMessage`
  digest under another purpose; the display check: one `disp-<row>-unchecked` per row of ZAP-0075's table and one
  that returns the digest beside the refusal; a signing call exported from the package (`dart_holds_no_secret`
  red); each killed by a named row or test, and one row's outcome replaced in a scratch copy of a list (the reader
  red).
- [ ] **Step 5: Commits** `zether-pool L3 T25b: ua-dart <part>`.

**Closes:** ZAP-0076's Change of 2026-12-14 for `ua-dart`.

### Task 26: Refusal parity over this layer's lists (S6)

**Files:** Modify `scripts/vector_refusals.py` (its table) when it exists; `runs/` (the record)

**Required properties:** record every refusal list and mixed list this plan added, including Task 2's ASP list
in `trees.json`, `derivations.json`, `delivery.json`, `typed.json`'s custody list, `ua/payment_request.json`'s
published-request list and any such list in `state.json`. Each line gives the file, list path, class, outcome
field and vocabulary, and each signer's reader test (RFP-0004, RFP-0008). Every boundary row has its twin
(RFP-0006).

Only `ua-dart` has a narrower surface under [ZAP-0076's Change of 2026-12-14](../specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076).
For each public struct builder, digest and display check, name Task 25b's own Dart reader. For every other pool
operation record `no entry point` for `ua-dart` and name Task 25's `ua-dart-frb` reader. This includes the ASP
tree calculation with its duplicate-position refusal and acceptance twin.

- [ ] **Step 1:** identify the lists and their readers in the tree. For the ASP list, check that the
  `ua-dart-frb` reader runs both the duplicate-position refusal and its acceptance twin. Keep the
  `ua-dart` display checks as a control with their own reader.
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

- [ ] **Step 1:** on the final tree: G-fmt over every language; G-deps; G-refusals; every generator's `--check` or
  double run (Tasks 4–7, 20, and `zether-pool-vectors --check` for Task 2's rows). The whole mutant list once more
  runs on CI, not here (ARCH-POS-0032; plan review U-19): after the push of Step 2, by its own manual dispatch of
  `.github/workflows/mutants.yml` on the branch, sharded by task (`gh workflow run mutants.yml --ref
  zether-pool-l3 -f runner=runs/2026-12-09-zether-pool-l3-mutants.py -f selector=ZPL3_TASK -f tasks=all`: the
  workflow takes the runner's whole path and refuses a bare name; fix round 3, R3-6), its summary committed with
  Step 4's.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/` and JSON included, read the hits, then push by explicit SHA): `gh
  workflow run ci.yml --ref zether-pool-l3 -f full=ci-full` (every `ua-rs` cell and target, `ua-rs-fndsa-wasm`,
  `ua-deps`, `clientkeys`, `zether-prover` and the pool crate with `zether-pool-vectors --check`, every wrapper, the
  forge directories, the node, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: nothing of this layer needs Docker, a localnet or anvil
  beyond CI's own; if Task 20's writer is not in a CI job yet, its forge run here, and the job's line is added.
- [ ] **Step 4:** record `runs/2026-12-09-zether-pool-l3-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL) and the mutant sweep's summary, in commits that hold only those `runs/` summary files. Any other edit
  restarts Step 2.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the signer layer, a cross-layer area (L2 ↔ L3 ↔ the rows L4 will read), a cryptography area, an adversarial area),
  looped until no P0, P1 or P2 is open; each P0–P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). The derivations, the delivery's sealing, the proving facade
  and the reading calls are audit units of the release's AI audit round; until then **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows, for the
  full matrix's run and for the mutant sweep's run both,
  `conclusion = success` and one `headSha`, the branch's last commit before Step 4's summary commits:
  `git diff --name-only <headSha> HEAD` lists Step 4's summary files and nothing else (a summary commit moves
  `HEAD` and must not ask for another run; fix round 2, R2-8); otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`. L4 (the SDK) starts once this layer is merged and reviewed clean
  (ZAP-0071).

---

## Execution notes

- **Order** (edges added by plan review U-14; "11a" and "11b" are Task 11's first and second commit, "25d" the
  PQZ pool's L2 plan Task 25d merged into `dev`). Nothing starts before L2 is merged and reviewed clean (ruling 1).
  Then 1 first. Part A: 2, 3 and 4 side by side. Part B: 5 → 6; 7 after 4, 6 and 25d. Part C, after 5: 8 → 9; 11a
  after 6; 10 after 9 and 11a; 14 after 8, 9 and 10; 11b after 11a, 7 and 25d; 12 after 9, 11b, 14 and 25d; 13 after
  7 and 12 (so after 25d). Part D: 15 after 1; 16 after 4, 10, 11a, 15 and G1's end (so after 14); 17 after 16; 18
  after 17 and 3; 19 after 12, 13, 14, 16, 18 and 25d. Part E: 20 after 5, 16, 17, 18 and G2's end; 21 after 10,
  14, 20; 22 after 17, 21; 23 after 20 and 22. Part F: 24 after 19, 22, 23 and the ends of G3 and G4; 25 and 25b
  after 24, side by side, 25b's signing-path test after Task 25's `ua-dart-frb` commit; 26 after both and G5's
  end; 27; 28 last. A test that needs a later task's call is that later task's test (fix round 2, R2-4: Task 10's
  view-handle, scan and recovery rows went to Tasks 14, 21 and 22). **What Task 25d holds back:**
  7, 11b, 12, 13 and 19 (G4), and through 19 the tasks from 24 on; Parts A, the rest of B and C, 15–18 and 20–23 do
  not wait for it.
- **Gates** (ARCH-POS-0043): each task runs red first, its own tests, its mutants and the build, in its own commit;
  each group G1 … G5 (§ Gate recipes) runs, once at its end, every suite the group reaches and every pin it moved;
  the full matrix and the whole mutant sweep run once, on CI, at Task 28.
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
  dedication point), the sealed store's record that turns a deposit `poolRecover` returns `unattributed` or
  `undetermined` into an outgoing or an own one (Task 22 returns the outcome; attributing it from the store and
  showing it are the SDK's; plan review U-10), the registry read of a version's `kemPkHash` that Task 13's
  kept-attestation check takes as words, dropping the note and spend state derived from a kept entry Task 10 or 21
  dropped, storing each sealed entry under the name it was returned with and handing a call the entries of the
  lines or positions it names, with no limit on their number and none removed for room (ZAP-0078's Change of
  2026-12-14), dropping a superseded head, the payee's UA and paid request kept beside an outgoing deposit and
  the choice to resend, what is shown for a line of unknown value, passing each run the leaf words at the
  positions the run before returned and the tree's leaf count of the same read, and under `CREATOR` the
  leaf word at each change's position, the delivery pages, the ordinal of their first record and the delivery
  count of that read, a run that answered waiting given again with them (fix round
  3, R3-1, R3-2; fix round 4, R4-2, R4-4; fix round 5, R5-3; fix round 6, R6-1; fix round 7, R7-1, R7-3), the view-key `check`'s confirmation (`ViewKeyCheckUnconfirmed`), every read (which pages, which block,
  which nodes; ZAP-0056), the reference string's download,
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

- **Ruling of 2026-12-14, `ua-dart` (plan review U-15; it replaces ruling 3's clause on `ua-dart`).** Ruling 3
  named no key kinds and `ua-dart` has no signer (identity only). Of the three options put to the owner ((a) every
  kind ZAP-0074's table lets sign a pool struct, implemented in Dart; (b) a named subset in Dart, the other kinds'
  signing lists answering "no entry point"; (c) builders, digests and the display check in Dart, the signature by
  `ua-dart-frb`), the owner chose **(c)**, with its scope stated the same day: **no secret at all in Dart**.
  `ua-dart` builds the pool structs, their digests and the display check; no seed, KEM secret or signing key lives
  on the Dart heap; the derivations, the delivery and every signature go through `ua-dart-frb` (Rust). The same
  rule holds for the PQZ pool (PQP-0115). Recorded as ZAP-0076's Change of 2026-12-14. Applied: Task 25b, Task 26.
  It settles the former open point 1 as well (below).
- **Rulings of 2026-12-14, stated by the owner directly** (recorded in ZAP-0076's and PQP-0115's Change of that
  date and in `docs/clients/ua-libraries.md`):
  - **`ua-dart` neither proves nor reads the pool.** This is the owner's ruling, no longer this plan's inference
    from "no secret in Dart": open point 1 is settled by it.
  - **The web.** On the web, for a JS client and for Dart compiled to the web alike, the pool runs through
    `ua-rs` compiled to wasm: the wasm-bindgen browser binding of `ua-rs`, PLANNED, which Dart reaches through
    `dart:js_interop`. There is no pure-Dart cryptography and no pure-Dart prover.
  - **Web secrets.** A secret stays in the wasm linear memory behind an opaque handle; only public data crosses
    the JS or Dart boundary, in line with `ua-dart-frb`'s Rust-owned `SecretBytes` rule of 2026-11-06
    ([CLI-UAL-0005](../../clients/ua-libraries.md#CLI-UAL-0005)).

  Applied: Task 25b (no proving or reading call in `ua-dart`). The browser binding is PLANNED and no task of this
  plan builds it; Task 24's wasm32 run of the derivation and delivery rows is the harness's, not that binding.

Answered by controller calls (grounded in existing rules; the owner may override each): the storage-word rows'
writer (was open point 2; controller call 6), `clientkeys`' Poseidon `hash2` (was 3; call 7), S6's retrofit (was 5;
call 8), the beneficiary's display (was 8; call 9), ZAP-0074's citation (was 7; call 10, fixed in the spec).

## Open points for the owner

None open.

1. **`ua-dart` and the proving and reading calls** — settled by the owner (2026-12-14, stated directly): `ua-dart`
   neither proves nor reads the pool. The point asked whether `ua-dart` proves in Dart too (reading A) or leaves
   the proof lists to `ua-dart-frb` (reading B): reading B, and the scan's open is `ua-dart-frb`'s too; on the
   web the pool runs through `ua-rs` compiled to wasm (§ Rulings applied). Task 25b builds accordingly.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0053 derivations | 5, 8 | |
| ZAP-0053 custody attestation | 4, 7, 13 | keeping role-2 attestations and reading the registered `kemPkHash`: L4 |
| ZAP-0053 issuance check, one seed for both | 12 | `KemKeyNotOwn` is the SDK's name for its refusal |
| ZAP-0053 recovery | 20, 22 | the pool branch of the transfer recovery is in `zether-prover` (Task 22); the log-less node and the request record: L4 |
| ZAP-0087 | 5, 14 | the dedication refusals, the confirm call, the late dedication's republish: L4 |
| ZAP-0074 table | 9, 12, 13, 16, 18, 19 | withdraws: no signature |
| ZAP-0074 inside the key worker | 8, 9, 10, 14 | |
| ZAP-0074 proving, proving keys, arkworks majors | 1, 15, 16, 17, 18 | LegoGroth16: refused, PLANNED |
| ZAP-0074 reading calls | 3, 21, 22, 23 | |
| ZAP-0075 | 14, 16, 18, 19 | the withdraw confirmation: L4 |
| ZAP-0076 surface, wire forms, tree calls, tests | 2, 4, 9, 11, 24 | |
| ZAP-0076 wasm32, wrappers | 24, 25, 25b | `ua-dart`: builders, digests and display check only, no secret in Dart (owner 2026-12-14); everything else is `ua-dart-frb`'s |
| ZAP-0054 (signer's side) | 5, 9, 11 | the registry: Part S, in `dev`; the wallet rule: L4 |
| ZAP-0054's request `kemPkHash` (owner 2026-12-13) | 7, 11, 12, 13, 19 | the registry's field: the PQZ pool's L2 plan Task 25d, not built |
| ZAP-0074 the box's key and scope, an entry's length (ZAP-0078's Change of 2026-12-14: no count limit); the canonical leaf; the dummy delivery | 5, 10, 14, 16, 21, 22 | controller call 12; the view handles' box refusals in Task 14, the outgoing entry in Tasks 16 and 21, the head entries across page runs in Task 22 |
| ZAP-0055 (signer's side) | 6, 10, 11 | the contract's checks: L2 Task 15 |
| ZAP-0079 (this layer's rows) | 2, 4, 5, 6, 7, 9, 20 | L0's and L2's rows are read, not regenerated; Task 2 adds the ASP and older-root rows to `trees.json` by its generator; `transcripts.json` is read by the Σ tests of Tasks 16 and 17 |
| ZAP-0028 G2, G6 at this layer | 14, 18 | |
| CTR-ZTH-0005's Change of 2026-12-08 | 16, 19 | no kind check on the beneficiary |
| S6 RFP-0001 … RFP-0009 | every task's rows; 25, 25b, 26 | the script and the retrofit: S6's round |
| S4 BCF-0001 | 24 | the rest: L4 and above |
| S3 | — | L4 |
