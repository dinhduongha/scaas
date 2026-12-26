# PQZ taxed confidential payment: from the confidential balance (part 1) and from the pool (part 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the taxed confidential payment from a PQZ balance on kinds 12 and 13: the shared rule block, the
relation `R_TX_TAX` with its two proof ids, the token entry `mtxConfidentialPayWithTax` and its configuration, and
every layer above it up to the SDK and the node, with the layers that wait named and given their reason; and
the taxed payout from the PQZ anonymous pool: the relation `R_NOTE_OUT_TAX` with its pool ids and op 17, the token
entry `mtxPoolPayWithTax`, and its upper layers, each built when the pool's own round below it exists.

**Architecture:** bottom-up by layer, each layer clean before the next. The core (`pqz-core`) gains eight forms of one
relation and everything the pqz gate reads, then the gate runs once on that tree. The contract takes the configuration
as linked libraries shared with the later Zether kinds, and the entry as one more PQZ debit behind declared
forwarders. `ua-rs` stays the one signer: a new facade command builds, a checked call signs. The SDK owns every chain
read; the node relays on public words. The pieces the pool route and the two Zether routes reuse are their own early
tasks, marked **generic**. **One plan, two parts, one pqz gate:** part 2's core work (Tasks PA1 to PA7) sits in
Part A beside part 1's and the gate is asked for once, after Task PC6, when the pool's scripted entries are
final; from the contract upward part 1 is complete without part
2, whose tasks are Part P and take the shared pieces from part 1's tasks by name.

**Tech Stack:** Rust 1.100.1, C (the oracle), Python 3 stdlib and Sage (the parameter records), Foundry 1.9.0 with
solc 0.8.38, Node (`clientkeys`), .NET (the Nethermind plugin), anvil and the local PQZ Nethermind copy.

**Spec:** [PQZ taxed confidential payment, part 1](../specs/2026-12-22-pqz-taxed-payment.md) (rules PTX-0001 to
PTX-0044), with [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md), [CTR-AS-0032](../../decisions/CTR-AS-0032.md),
[CTR-GOV-0035](../../decisions/CTR-GOV-0035.md), [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md),
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md), and the Changes it makes in the
[verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md#VS-0003) and the
[QR spec](../specs/2026-11-28-qr-payloads.md#taxed-request). The spec is not reopened here: a task cites a rule by
its id and restates only the values a test asserts. The spec is final; its last commit corrects file names and who
makes the build read, the answers of "Questions for the spec" below. **Part 2's spec:**
[the taxed payment from the PQZ pool](../specs/2026-12-22-pqz-pool-taxed-payment.md) (rules PPX-0001 to PPX-0063),
with [CTR-PQZ-0057](../../decisions/CTR-PQZ-0057.md); it names a shared rule by its PTX id and so do its tasks.

**Status:** PLAN, not started (2026-12-22). Part 1 was reviewed the same day by a fresh agent: 62 tasks became 55.
Part 2 was added after that review and reviewed the same way: 23 tasks (PA1 to PA7 in Part A; PC1 to PC6, PD0 to
PD3, PE1 to PE3, PF1, PF2 and PV1 in Part P; PH1 is in H1, H4, PE2 and PE3), of which 9 wait for a round that is
not built. Task ids are
stable: a merged task's id is not reused (B3 is in B2, B4 in C16, C5 in C4, D10, G1 and G2 in "What waits" and H4,
H3 in H5); H6, Part 1's merge checkpoint, was added by the Codex review of the plan. Nothing of the spec is built
and nothing is measured. Every relation,
derivation, seal and contract path this plan builds is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ only: the Zether routes have their own plans.

**Branch:** `pqz-tax` (and `pqz-pool-tax` from it for Tasks PC1 to PC6, Part P), its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`, then
`check`). Commits local, staged by explicit path, `git commit --only -- <paths>` (`rtk proxy git …` where the hook
rewrites), `git diff --cached --name-only` read before each commit, the session's attribution lines, no
`Signed-off-by`. No push and no merge: the owner says so.

**What it builds, and what waits.**

| Layer | Built by this plan | Waits (PLANNED), and why |
|---|---|---|
| L0 core | Part A: the rule block and its known answers, the ids and parameter records, `pqz-stmt`, the relation in Rust, C and wasm32, `pqz-ffi`, the vectors, the gate scripts | PQZH has no form of `R_TX_TAX` (the spec's §2) |
| L1 verification | Part B: op 16 in the library (Task A11), the Nethermind plugin, `scaas-pqz-verifier` on its built route | the authenticated request, the mailbox row and role 3 of a disclosure: the lean service is not built (`scaas-pqz-verifier/src/http.rs` serves `/v1/pqz-verdict` only); they land with [its plan](2026-12-09-pqz-verifier-service.md) (controller call 8) |
| L2 contract | Part C: bits 33 and 34, the configuration, the entry, the readers, the gas pins | other families: none has PQZ value tokens (the spec's §2) |
| L3 signers | Part D: `ua-rs`; `clientkeys` rows with the task that needs them | the wrappers `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`: they follow `ua-rs`'s API, which this round fixes (the spec's §6.4) |
| L4 SDK | Part E | none |
| Node | Part F | none |
| QR, CLI, app cores | the invoice's rules, in the SDK (Task E3) | the taxed `pay-request` waits for the crate `scaas-qr`, which is not built (the QR spec's status line); the CLI, the bindings and the apps are the spec's §6.6 |
| Operations, docs | Part H: deploy, catalogue, local chains, the calibration list, the docs | the calibration itself: the owner's word and a quiet machine (Task H5) |

**Part 2, by layer** (read in the code on 2026-12-22).

| Layer | Built by this plan | Waits (PLANNED), and for what |
|---|---|---|
| L0 core, L1 library | Tasks PA1 to PA7: ids and tags, `pqz-stmt`, the relation in `pqzh`, its cached circuit, `pqz-ffi`, `pqz-offchain`, the vectors | none |
| L1 plugin | Task B1, with part 1's op 16: op 17's rows, the two ids, the complete pool row set | none |
| L1 verifier service | `pqz-offchain`'s dispatch (Task PA6) | Task PV1: the lean service's pool entries. The built service's request map holds no pool entry, no request class and no `requestSig` |
| L2 contract | Tasks PC1 to PC6; the pool's contracts are in `dev` | other families (the spec's §2) |
| L3 `ua-rs`, `clientkeys` | Task PD0 (the built holder check); `clientkeys`' vector rows in Task PA7 | Tasks PD1 to PD3: the PQZ pool's L3 round. `clients/ua-rs/src/facade/` holds no pool module of the PQZ facade in `dev`. The wrappers as in part 1 |
| L4 SDK | — | Tasks PE1 to PE3: the PQZ pool's L4 round. The SDK has no PQZ pool operation, pending record or scan |
| Node | the allow-list row, with Task PC3 | Tasks PF1, PF2: the PQZ pool's node round. The node has the pool entries' rows and no unsigned pool job, claim or dependent job; PF2 also the lean verifier service |
| Operations | the catalogue rows in Task H1, the release order in Task H4; the calibration list in Task H5 | the release of the entry on a chain waits for the readers (Tasks PD3, PE3), PPX-0062 |

## Prerequisites and merge order

**The base.** `dev` at the commit that holds the spec with its last commit (Task 0 records both SHAs). Nothing of
this plan is in `dev` today: `ConfidentialPayWithTax`, `taxClass`, `RELAY_FEE_MIN`, `TAX_ACCOUNT` and `NONE_FEE`
occur in no source file.

**Two branches are being built beside this plan** and are not in `dev`: `pqz-pool-l3-build` (PQZ L3) and
`zether-pool-l4-build` (Zether L4). Read at their tips of 2026-12-22, from their merge-bases with this branch:

| File | `pqz-pool-l3-build` | `zether-pool-l4-build` | This plan |
|---|---|---|---|
| `clients/ua-rs/src/wallet/eip712.rs` | changed | — | Tasks C7, C9, C10, D6 |
| `clients/ua-rs/src/wallet/policy.rs`, `sign.rs`, `uasig.rs`, `clients/ua-rs/src/lib.rs` | changed | — | Tasks D6, D7; Task C2 (one comment line of `lib.rs`) |
| `clients/ua-rs/tests/no_oracle.rs`, `clients/ua-rs/Cargo.toml` | changed | — | Tasks D2, D8 (rows of the table); Part D (a test target, if one is declared) |
| `clients/ua-rs/src/wallet/entries/mod.rs` | changed | — | Task C10 (a nested struct row) |
| `clients/ua-rs/src/wallet/mod.rs`, `wallet/kem.rs` | changed | changed | Tasks D4, D5 |
| `clients/ua-rs/src/facade/mod.rs` | changed | — | Task D2 |
| `clients/scaas-sdk/src/error.rs`, `lib.rs`, `confidential/mod.rs`, `bindings/*/generated/` | — | changed | Tasks E1 to E7 (each new `SdkError` name regenerates the bindings) |
| `clients/scaas-rpc/src/evm.rs`, `clients/scaas-sdk/tests/common/fake_chain.rs` | — | changed | Task E1 (it calls the agreed reads and extends the fake nodes) |
| `smartcontracts/vectors/README.md` | changed | — | Task H4 |
| `.github/ci_changes.py`, `.github/workflows/ci.yml` | changed | changed | Task A13 |
| `scaas-node/`, `smartcontracts/evm/src`, `smartcontracts/vectors/typed`, `pqz-core/`, `clients/scaas-sdk/src/confidential/pqz.rs` | — | — | Parts A, B, C, F |

**The order assumed.** (1) The spec branch into `dev`. (2) Parts A and B and Tasks C1 to C6 do not wait for
either build branch ("The order of work" says when each starts): they
touch no file either build branch changed, but for Task A13's two CI files, where every edit is an added line, and
one comment line of `clients/ua-rs/src/lib.rs` in Task C2.
(3) `pqz-pool-l3-build` into `dev` before Task C7, the first task that adds rows to `wallet/eip712.rs`; if it is not
merged then, Tasks C7, C9 and C10 add their rows at the end of each table and the branch that merges second resolves
an added-lines conflict. (4) `zether-pool-l4-build` into `dev` before Part D starts; Part D and Part E start from a
`dev` that holds both, merged into `pqz-tax` by a merge commit. Part D reuses, and does not rebuild, what PQZ L3
adds for the pool's purposes: the refusal of a purpose that is in no generic list and the list of structs refused
by primary type (the spec's PTX-0042 names both).

**Part 2 beside the build branches.** Tasks PA1 to PA7 and PC1 to PC6 touch no file of `zether-pool-l4-build`.
Against `pqz-pool-l3-build` they share `clients/clientkeys/src/pqz-pool.js` and the pool's vector directory: that
branch adds stage files (`seeds.json`, `viewkeys.json`, `requests.json`, `delivery.json`, `typed-signer.json`)
whose `inputs` pin the sha256 of `derive.json`, `typed.json` and the files after them, and Task PA7 moves those
sha256 by adding rows. Whichever of the two merges second regenerates the other's `inputs` words, rows unchanged,
in the merge commit; Task PA7 records the words it moved so that the merge can be checked.

**What the Zether plan needs of the generic tasks** (its review, 2026-12-22): their code in `ua-rs`, the SDK and
the node compiles and runs without the `pqz` feature, as Task D1 says of itself (a build with `zether` alone
reaches Tasks D4, D5, D7, E1, E3, E5 and F2); `tax/envelope.json` holds rows at family 1 as at family 2, each
row's seed an input (Task A10); `test_masks_unchanged_otherKinds` pins the masks per kind, so that the Zether round
moves the rows of kinds 10 and 11 alone (Task C2); the configuration library enters a link list the Zether kinds
can take (Task C3). The envelope's Rust seal exists twice by design, here under the seal guard and in
`zether-prover`; the vector file once.

**What later plans wait for here.** Part P and the two Zether plans take the **generic** tasks as built:
A1 (the rule block and its known answers), A10 (the envelope), C1 (`proofStore` value 2), C2 (bits 33 and 34),
C3, C4 and C6 (the tax classes, `minAmt` and the fee floors under `RELAY_FEE_MIN`, the tax account and its mapping),
D1 (the
rule and the class mapping in `ua-rs`), D4 (the envelope in `ua-rs`), D5 (the key evidence and the key cache), D7
(the checked member call of CLI-SGN-0088), E1 (PTX-0043's build read), E3 (the invoice), F2 (the node's fee
decision).

## Global Constraints

- Sets by name: `n2048-kmax1024`, `n2304-kmax4096` (the default build), `n2560-kmax16384`, `n2816-kmax65536`. The
  numbers of the spec's §8 are for `n2304-kmax4096`; no form is refused by set (PTX-0041).
- **Values the tests assert, copied from the spec:** `MAX_TAX_CLASSES = 16`; rates in ppm, `10^6` = 100 %; bit 33
  `RELAY_FEE_MIN`, bit 34 `TAX_ACCOUNT`; the purpose `scaas.ua.purpose.pqz-tax-auth.v1`; the id labels
  `scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/tax-v1` and `…/tax-split-v1`; `opTag =
  keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-V1")` =
  `0x76cbd0339975c91d83daf2dc941d5f1a8ece1636f1c98c04c9c71e323745141c`; precompile op 16; the labels
  `SCAAS-PQZ-ENC-TAXGRP-V1`, `SCAAS-PQZ-OPEN-TAX-COINS-V1`, `SCAAS-PQZ-OPEN-TAX-KEK-V1`,
  `SCAAS-PQZ-SEAL-GUARD-TAX-V1`, `SCAAS-PQZ-TAX-PAYREF-V1`, `scaas/pay-envelope/v1`, `SCAAS-PAY-ENV-COINS-V1`; an
  envelope 1,680 B, a sealed reference 80 B, an opening 1,648 B; header 640 B, rule block 384 B; `proofStore` 2
  `NONE_FEE`; `SEALER_CAP` 4,096.
- **Part 2's values, copied from its spec:** precompile op 17 `OP_POOL_NOTE_OUT_TAX`; the id label
  `scaas/pqz/pqzh-pool-tax/ligero-fq<log2q>-n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1`; the tag preimages
  `SCAAS-PQZ-OP-POOL-<NOTE-OUT-TAX|NOTE-OUT-TAX-FEE|NOTE-OUT-TAX-FEE2>-A0C0L0U<0|1>-V1` with the six hashes of
  PPX-0011's table (five at `n2048-kmax1024`); the seed label `SCAAS-PQZ-POOL-TAX-OUT-V1`; the pool header 192 B;
  the statement length `688 + 8n·(2 + F + A + G) + 128·(2 + F)·(1 + A)`; `terms` 44 B; spend log event 6; the
  entry reference label `SCAAS-PQZ-POOL-ENTRY-V1`; `MAX_PROOF_PQZH` 327,680 B; pool sets `n2048-kmax1024`,
  `n2304-kmax4096`, `n2560-kmax16384`, none at `n2816-kmax65536`.
- **Interfaces are stated as properties and their tests** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)). No
  task fixes a function signature or a struct layout. The names a task uses are the spec's (entries, views, errors,
  events, typed structs, vector files, test names) and the files it edits.
- **Measuring comes after the code** (owner 2026-12-22). No task waits for a measurement. The precompile's price for
  op 16 is provisional and is marked so in every file that holds it; Task H5 lists the calibration, which needs the
  owner's word and a quiet machine and comes before any testnet use. Contract sizes are read at each build; a
  crossed size line stops the task, and the split is asked of the owner then, with the sizes (controller call 9).
- **Gate once, on the final core tree, for both parts.** Every edit of
  `pqz-core/{pqzl,pqzh/ligero/src,stmt,ffi/src,params}`, of the gate scripts
  and of a file a gate step reads (harnesses, vectors, `negative.json`, the relation counts) is in Part A. A task
  of a later part that finds it needs such an edit stops and reports; the edit goes back to Part A's branch state
  and the gate restarts. The one exception is named: the taxed rows of the pool's `entries.json` need the
  contract and are written by Task PC6, so **the one gate request is made after Task PC6** (controller,
  2026-12-22), on a tree that holds `pqz-pool-l3-build` (its merge moves `inputs` words of gate-read files). Until
  then each task runs the gate steps its change affects. The full gate is CI's `pqz-gate.yml`, a post-check:
  nothing waits for it.
- **Local runs** (AGENTS.md "Verify", [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md),
  [ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)): a task runs its red, its own tests at the default set, its
  mutants, the build and, for a contract task, the size gate. The other three sets, the sweeps and the full matrix
  run on CI. Nothing is run locally that CI runs. Task A3 writes generated parameter files for the four sets: that
  is generation, which CI does not do, and is no test run.
- Heavy commands (`cargo`, `forge`, `anvil`, `npm`, `dotnet`, `gate.sh`, `make.sh`) through `scripts/capped`,
  foreground, never inside `timeout`; no `sleep` or `until` loop; after a capped `dotnet`,
  `dotnet build-server shutdown`. Docker is capped by `--memory`.
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); **never lose ciphertext**
  (PTX-0034); **explicit parameters** (PTX-0031); every state-changing entry relayable at fee 0 (PTX-0030); every
  RPC consumer takes a list of nodes ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); no `fallback()` routing
  ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)); no consumer name in contracts, node code or docs.
- **Vectors are generated, then checked, and every reader moves in one commit.** A task that adds or changes a row
  lands its generator, the regenerated file and every reader of it that exists in the repository in the same
  commit. No vector file is edited by hand. A task's file list names the readers this plan found; before its commit
  the task searches `clients/`, `scaas-node/`, `pqz-core/` and `smartcontracts/` for the file's name and moves every
  reader that pins a table, a row count or an upper bit. A `ua-*` wrapper so gains a row of a shared file with the
  task; it gains the taxed entry later ("What waits").
- **Allow-lists stay equal in both directions.** A contract task that adds a selector adds, in its commit, the row
  of `smartcontracts/evm/test/vectors/selector_audit/`, the node's row (`scaas-node/src/typed.rs`, the counts of
  `guard.rs`'s equality tests) and the copy in `clients/ua-rs/src/wallet/entries/`. Only the row: the node's own
  rules for it are Part F.
- Negative tests can fail: the positive control first, one change per negative, the state hash unchanged on every
  on-chain refusal.
- **Mutants:** one runner, `runs/2026-12-22-pqz-tax-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in `runs/mutants/pqz-tax/<task>.py`
  selected by `TAX_TASK=<id>`, record `runs/2026-12-22-pqz-tax-<task>-mutants.txt`. Each mutant names the test that
  must kill it and that test's failure text. The task's code commit comes first, the mutants run against that SHA,
  and the task's last commit holds the mutant record only.
- **Pins move only with old → new figures in the commit** (gas, size, layout, typehash, vector digests). A new pin
  is written `— → new`. A task that names no pin moves none: if its build moves one, the task names it old → new
  in its commit, and a pin it cannot explain stops it.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files carry their
  "generated, do not edit" header. No machine or temp path in a committed file; full output in git-ignored `.log`,
  committed summaries `step | commit | rc | counts`.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Gate recipes

`<set>` is `n2304-kmax4096` unless a task says otherwise.

- **R-gen:** `python3 -I pqz-core/params/sets/gen_set.py --all --check`; `python3 -I
  pqz-core/params/sets/test_gen_set.py`; `sh pqz-core/gate-controls.sh`.
- **A filter** in the recipes below is one test-name word, or `--test <file>` once per integration-test file (a
  bare file name selects no test, and cargo takes one positional word). A run that executes no test is a red.
- **R-stmt:** `CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml --release
  --offline -j2 --features set-<set> <filter>`.
- **R-pqzl:** from `pqz-core/pqzl/rust`, the cargo command of `gate.sh`'s step `rust` (its `CF` flags at
  `PQZ_SET=<set>`: `-j2 --release --offline --features c-oracle,test-hooks,bench` and the set's feature) with
  `--test <the task's file>`, through `scripts/capped`; then `python3 -I pqz-core/pqzl/params/to_rust.py --check`.
- **R-c:** the step scripts the task's files feed, each through `scripts/capped` with `PQZ_SET=<set>`:
  `pqz-core/pqzl/check_tbox_fixes.sh`, `pqz-core/pqzl/sv/check_sv_fixes.sh`, `pqz-core/pqzl/sv/diff.sh`,
  `pqz-core/pqzl/test/ub_test.sh`, and the bench comparison of step `fnv`.
- **R-pqzh:** `CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml
  --release --offline -j2 --features set-<set>,test-hooks <filter>`.
- **R-ffi:** `CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/ffi/Cargo.toml --release
  --offline -j2 --no-default-features --features pqzl-rust,set-<set>,prove,test-hooks <filter>`; for
  `pqz-offchain`, `--manifest-path pqz-core/ffi/offchain/Cargo.toml --no-default-features --features
  pqz-ffi/pqzl-rust,pqz-ffi/set-<set>` (the crate has no set feature of its own; `PC/ffi/vectors/run.sh`'s step
  `offchain-test`).
- **R-vec:** `PQZ_SET=<set> scripts/capped pqz-core/ffi/vectors/run.sh tax` (`pqz-vectors --check`,
  `pqz_kat.py --check`, tamper, the wasm32 replay); with `write` only in the task that regenerates.
- **R-ck:** `cd clients/clientkeys && node scripts/tax-vectors.mjs --check`, then `../../scripts/capped npm test`
  restricted to the task's test files by the package's runner (`node --test 'test/<file>.test.js'`).
- **R-forge:** from `smartcontracts/evm`, `script/pqz/at-set.sh n2304-kmax4096 test --match-path '<the task's test
  files>'`; with it `python3 script/modules/gen_faces.py --check`.
- **R-size:** `cd smartcontracts/evm && T=$(mktemp -d) && ../../scripts/capped script/release.sh forge build src
  --sizes --json > "$T"/sizes.json && FOUNDRY_OUT=out/release python3 ../../scripts/size_gate.py "$T"/sizes.json
  size-baseline`.
- **R-node-eq:** `cd scaas-node && ../scripts/capped cargo test -j 2 --lib -- guard::tests typed::tests`.
  **R-node:** the same with the task's test filter.
- **R-ua:** from `clients/ua-rs`, `../../scripts/capped cargo test --locked --test <the task's test files>` and the
  same with `--features vectors`. **R-sdk:** from `clients/scaas-sdk`, `../../scripts/capped cargo test --locked
  --features vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin` with the task's test files.
- **R-vs:** `cd scaas-pqz-verifier && ../scripts/capped cargo test --offline --locked -j2 <filter>`; the anvil
  tests with `--test anvil -- --ignored`.
- **R-fmt:** `scripts/format.sh --check` over every language touched. **R-docs:** `python3 scripts/docs_check.py
  check`, `python3 scripts/docs_check.py paths`. **R-feat:** `python3 scripts/check_test_features.py`.

### Group ends ([ARCH-POS-0043](../../decisions/ARCH-POS-0043.md))

| Group | Tasks | Its end runs once, before the next group depends on it |
|---|---|---|
| GA, the core tree | A1 to A12, PA1 to PA7, A13 | Task A14 (the gate request is Task PC6's last step) |
| GB, verification | B1, B2 | the suites of `pqz-core/nethermind` and `scaas-pqz-verifier`; the anvil run is Task C16's Step 4 |
| GC, the bytecode | C1 to C15 | Task C16 |
| GP, part 2's bytecode | PC1 to PC6 | the group end in Task PC6 |
| GD, the signer | D1 to D9 | every `ua-rs` test file of this plan present on the branch, both ways, `cargo clippy --locked --all-targets -- -D warnings`, R-ck in full, R-feat |
| GE, the SDK and the node | E1 to E7, F1 to F3 | the SDK's and the node's suites (the node suite alone on the machine), both Clippy passes |
| Part 1 | Parts A to F, H1, H2, H4 | Task H6: the review, the full CI run (`ci-full`) on the branch; the branch offered for merge |
| The round | all | Task H5: the full CI run (`ci-full`) on the branch, the local chains CI does not run, the review |

A red found at a group end is fixed in its own commit and traced to its task.

## Review Focus

Input classes the spec implies and none of its named tests exercise; each line's test is added to the task named.

1. **The relayer is both the public fee's beneficiary and the hidden fee's payee** (`beneficiaryUA = feePayee`): the
   common relayer. The parties' distinctness covers the sender, the payee, the tax account and the fee payee only,
   so the payment lands, the seat is read once per name and both fees reach that UA. Task C12:
   `test_feePayee_isBeneficiary_lands`.
2. **A top-up and a payment in one call** (`shieldIn ≠ 0`), on kind 12 and on kind 13, whose `shieldIn` is drawn
   from the underlying: the payment lands, `totalShielded` moves by `shieldIn − fee` only and the statement holds
   `Trivial(shieldIn)`. Task C10: `test_shieldIn_paysFromTopUp_bothKinds`; every landing control of Part C runs on
   both kinds.
3. **A rebuild after a changed read, across a restart of the wallet.** The seal guard is in memory and a restart
   forgets it (PTX-0022). A payment rebuilt from the kept record after `TaxAccountMismatch` encrypts to other
   parties: it draws a fresh salt and so a fresh `seed_enc`, also when the process restarted between the two
   builds; the first build's ciphertexts and the second's share no `r`. Tasks D2 and E2:
   `tax_rebuild_after_change_fresh_salt`.
4. **Two payments in flight from one sender.** The second was built against the same `sendCounter` and `p`: once
   the first lands the second is refused by the debit's own checks, the SDK names that refusal, keeps the build
   read and builds anew only on the caller's word. Task E2: `tax_second_in_flight_refused_then_rebuilt`.
5. **A notice period of 0** (a test chain): a tightening of a class, a retirement and a raise of `minAmt` or of a
   floor are in force for the next call, the views show them in force and no pending value stays. Tasks C3 and C4:
   `test_noticeZero_inForceAtOnce`, one case per setter.

Part 2:

6. **Both kinds and both hash matrices.** Every landing control of Tasks PC3 to PC6 runs on kind 12 and on kind
   13, with the Cauchy and with the Poseidon2 matrix: the statement's id, the verdict's id and the cached circuit
   differ per matrix, and kind 13's payout draws on a wrapped balance.
7. **A tax of zero.** A T1 payment with `N` below `10^6/ρ` carries `T = 0`: the tax account's leg exists, takes
   its seat and a pending slot, and the payment lands. Task PC3: `test_zeroTax_lands_slotTaken`.
8. **A restart between step A and step B.** With the kept record on disk the continuation asks no node about a
   party; an unbuilt step B is built with a fresh salt; a step B built and not sent is sent as the same bytes,
   with no new build. Task PE1: `pool_tax_restart_between_steps`.

## File Structure

`E` = `smartcontracts/evm`, `V` = `smartcontracts/vectors`, `CK` = `clients/clientkeys`, `UR` = `clients/ua-rs`,
`SDK` = `clients/scaas-sdk`, `PC` = `pqz-core`. A path marked *new* is created by the task named; where the spec
gives no file name the name below is this plan's and is not an interface.

| Path | Responsibility | Task |
|---|---|---|
| `CK/src/tax.js` *new*, `CK/scripts/tax-vectors.mjs` *new*, `CK/test/tax.rule.test.js` *new*, `CK/test/tax.envelope.test.js` *new* | the rule's evaluation, the envelope and the sealed reference in JS; the generator of `V/tax/` with `--check` | A1, A10 |
| `V/tax/rule.json` *new*, `V/tax/envelope.json` *new* | PTX-0013's table; PTX-0011 and PTX-0016's rows | A1, A10 |
| `PC/params/sets/gen_set.py`, `test_gen_set.py`, `make.sh`, `e_s0_set.py`, `id-digests.json`, `<set>/set.toml` | the two tax ids, the eight specs, the lengths, the wiring; the relation counts | A2, A3, A13 |
| `PC/params/sets/<set>/` (the tax `*_params.sage`, `pqz_*_params.h`, `rust/*.rs`, `e-s1.txt`, `e-s0.txt`, `codegen.txt`, `PqzSet.sol`, `pqz_set.h`, `set.json`) | generated, never edited | A2, A3 |
| `PC/stmt/src/lib.rs`, `PC/stmt/src/tax.rs` *new*, `PC/stmt/src/tests.rs`, `PC/stmt/src/sets.rs` (generated) | the forms, the block decoder, the lengths, the ids | A4 |
| `PC/pqzl/rust/src/rel.rs`, `sv.rs`, `lib.rs`, `bench.rs`, `PC/pqzl/rust/tests/tax.rs` *new*, `tests/common/` | the relation, its witness check, the specialised verifier | A5, A6 |
| `PC/pqzl/src/pqz_rel.c`, `pqz_sv.c`, `pqz_int.h`, `pqz.h`, `PC/pqzl/test/pqz_sv_diff.c`, `pqz_bench.c`, `PC/pqzl/rust/wasm/` | the C oracle, the comparison harnesses, wasm32 | A6, A7 |
| `PC/ffi/src/tax.rs` *new*, `PC/ffi/src/opening.rs`, `memo.rs`, `lib.rs`, `PC/ffi/offchain/src/lib.rs`, `PC/ffi/tests/tax_groups.rs` *new*, `tax_guard.rs` *new*, `tax_envelope.rs` *new*, `PC/fuzz/` | the taxed encryption, the openings, the payment guard, the envelope and the sealed reference, op 16 | A8 to A11 |
| `PC/ffi/src/bin/pqz-vectors.rs`, `V/pqz/pqz_kat.py`, `V/pqz/[<set>/]proof_pqzl_tax.json` *new*, `negative.json`, `opening.json` | the proof vectors and their checker (`n2048-kmax1024`'s files sit at `V/pqz/`) | A12 |
| `PC/gate.sh`, `.github/workflows/pqz-gate.yml`, `ci.yml`, `.github/ci_changes.py` | the counts and the job selection | A13 |
| `PC/nethermind/Nethermind.Pqz/` (`SelfTest.cs` among them), `Nethermind.Pqz.Test/`, `chain/engine-pqz-provisional-*.json`, `chain/provisional-rows.py` | op 16's rows, provisional; the reviewed library's hash | B1 |
| `scaas-pqz-verifier/src/lib.rs`, `abi.rs`, `tests/service.rs`, `tests/anvil.rs` | the entry's admission, the key list, the leg owner by record | B2, C16 |
| `E/src/pqz/PqzStateLib.sol`, `E/test/pqz/PqzProofStore.t.sol`, `E/test/governance/GovProofBit.t.sol`; `UR/src/facade/pqz_path.rs`, `UR/src/bin/pqz-read.rs`; `SDK/src/confidential/pqz.rs`; `scaas-node/src/submit.rs` (the test) | `proofStore` value 2 in every built reader | C1 |
| `E/src/governance/GovernanceBits.sol`, `GovernanceLib.sol`, `E/src/regulated/NormalPqzRegulatedTokenCore.sol`, `WrappedPqzRegulatedTokenCore.sol`, `E/test/governance/GovBitsVector.t.sol`, `GovLeg.t.sol`, `V/governance/governance_bits.json`, `CK/src/evm.js` (`GOVERNANCE_BITS`), `SDK/src/admin/delay.rs`; the file's other readers: `UR/tests/vectors.rs` (`governance_bits_rows`, 33 rows today) with the comment of `UR/src/lib.rs`, and the bit tables and vector tests of `ua-c`, `ua-cxx`, `ua-qt`, `ua-py`, `ua-go`, `ua-cs`, `ua-dart`, `ua-dart-frb` | bits 33 and 34, `MSIG_HOLDER_BITS`, the masks | C2 |
| `E/src/regulated/RegulatedLib.sol` (`RegulatedStorage`, appended), `E/src/regulated/ConfTaxLib.sol` *new*, `IRegulatedToken.sol`, `RegulatedBase.sol`, `E/script/PqzClosure.sol`, `E/test/helpers/Catalogue.sol`, `E/test/v2/LinkClosure.t.sol`, `E/test/v2/layout/namespaces.json`, `E/test/as/confidential/PqzTaxConfig.t.sol` *new* | the classes, `minAmt`, the floors, the tax account and its mapping | C3, C4, C6 |
| `E/src/governance/GovernanceRouter.sol`, `GovernanceRouterBase.sol`, `E/test/governance/GovRouterTypehash.t.sol`, `E/test/metatx/TypedOps.t.sol`, `CK/scripts/typed-ops-vectors.mjs`, `CK/src/evm.js`, `V/typed/typed_ops.json`, `UR/src/wallet/eip712.rs`, `UR/src/wallet/entries/router.rs`, `scaas-node/src/typed.rs` | the six router ops and their rows | C7 |
| `E/src/pqz/PqzSet.sol` (generated), `PqzCore.sol` (`PqzStorage`, appended), `E/src/pqz/PqzTaxLib.sol` *new*, `PqzViewLib.sol`, `IPqzToken.sol`, `PqzLayer.sol`, `E/script/modules/entries.json`, `gen_faces.py` and what it generates, `E/script/PqzClosure.sol`, `E/test/helpers/Catalogue.sol`, `E/test/v2/LinkClosure.t.sol` | the statement, the typed structs, the entry, its effects and readers | C8 to C14 |
| `E/test/pqz/PqzTax.t.sol`, `PqzTaxKeys.t.sol`, `PqzTaxInvariants.t.sol`, `PqzTaxGas.t.sol`, all *new*; `E/test/vectors/selector_audit/`, `E/size-baseline/` | the entry's tests and pins | C8 to C15 |
| `UR/src/tax/` *new* (`rule.rs`, `classes.rs`, `read.rs`, `cache.rs`), `UR/src/facade/pqz_tax.rs` *new*, `UR/src/facade/pqz.rs`, `pqz_path.rs`, `pqz/proven.rs`, `UR/src/pqz3k.rs`, `UR/src/wallet/{eip712,policy,sign,uasig,kem}.rs`, `UR/src/ua_portable.rs`, `UR/tests/tax_*.rs` *new*, `UR/tests/no_oracle.rs` | the builder, the checked calls, the reads' checks, the readers | D1 to D9 |
| `SDK/src/confidential/tax*.rs` *new*, `SDK/src/op/{state,prepared,quote,submit}.rs`, `SDK/src/admin.rs`, `SDK/src/account/msig.rs`, `SDK/src/{error,surface,binding_list}.rs`, `SDK/bindings/*/generated/` (regenerated), `SDK/tests/confidential_tax*.rs` *new*, `SDK/gas/` | the build read, the payment, the invoice, the seller's read, the fit, the setters | E1 to E7 |
| `scaas-node/src/{typed,guard,pqz,submit,config}.rs`, `node.fee.example.toml`, `tests/e2e.rs`, `docs/node/job-api.md` | the row's job, the fee decision, the fit and the refusals | F1 to F3 |
| `E/script/DeployBase.sol`, `smartcontracts/scripts/deploy.sh`, `SDK/gas/inputs.json`, `E/test/vectors/sdk_gas/` | the catalogue's new versions, gas rows | H1, H2 |
| `docs/contracts/`, `docs/node/`, `docs/clients/`, `docs/decisions/`, `V/README.md` | the built rules, tagged BUILT, **UNAUDITED** | H4 |
| **Part 2.** `PC/params/sets/gen_set.py`, `test_gen_set.py`, `id-digests.json`, the generated `PqzSet.sol`, `PC/stmt/src/sets.rs`, `PqzSetIds.cs` | the tax pool ids, the six tags and their layouts, the hint budget | PA1 |
| `PC/stmt/src/pool.rs`, `PC/stmt/tests/pool_decode.rs`; `PC/ffi/src/lib.rs` (`pool_rows_bytes`) | op 17's names, lengths, builder and decoder; the exported pool length table | PA2; PA7 (the table) |
| `PC/pqzh/ligero/src/pool/{rel,cs,gadgets,hooks,fixture,mod}.rs`, `PC/pqzh/ligero/tests/pool_tax.rs` *new*; `PC/research/pool-spike/` (read, not edited) | the relation, its witness check and hook prover | PA3 |
| `PC/pqzh/ligero/src/pool/circuit_cache.rs`, `src/bin/pool_circuit_file.rs`, `tests/pool_tax_cache.rs` *new*, `tests/pool_circuit_file.rs`, `PC/ffi/tests/pool_circuit_cache.rs`, the cache files | op 17 through the cached circuit | PA4 |
| `PC/ffi/src/pool.rs`, `PC/ffi/src/tax.rs`, `opening.rs`, `PC/ffi/tests/pool_tax_groups.rs` *new*, `pool_tax_guard.rs` *new*, `pool.rs`, `pool_precompile.rs`, `PC/ffi/offchain/`, `PC/ffi/wasm/`, `PC/fuzz/` | the pool payout's groups and guard; op 17 in the dispatch | PA5, PA6 |
| `PC/ffi/src/bin/pqz-pool-vectors.rs`, `CK/scripts/pqz-pool-vectors.mjs`, `CK/src/pqz-pool.js`, `CK/scripts/tax-vectors.mjs`, `V/pqz-pool/<set>/`, `V/tax/`, `V/pqz/pqz_kat.py` and the readers Task PA7 lists | the vector rows | PA7, PC6 |
| `E/src/pqz/pool/PqzPoolInitLib.sol`, `PqzPoolViewLib.sol`, `PqzPoolStmtLib.sol`, `PqzPoolTypes.sol`, `IPqzPool.sol`, `PqzPoolLayer.sol`, `E/src/pqz/pool/PqzPoolTaxLib.sol` *new*, `E/src/pqz/PqzLayer.sol` (`_isPoolEntry`), `PqzCore.sol` (the readers' branch), `E/script/modules/entries.json`, `E/test/pqz/pool/PqzPoolTax.t.sol`, `PqzPoolTaxGas.t.sol`, `invariant/PqzPoolTaxInvariants.t.sol`, all *new*, `PqzPoolInit.t.sol`, `PqzPoolEntriesFixture.t.sol`, `E/test/vectors/pqz-pool-gas/`, `selector_audit/`; `scaas-node/src/typed.rs` (the row) | the form rule, the entry, its readers and pins | PC1 to PC6 |
| `UR/src/pqz3k/handle.rs`, `UR/tests/pqz3k.rs` | the built holder check's two guards | PD0 |
| the pool module of the PQZ facade (the L3 round's), `UR/tests/pqz_pool_tax_*.rs` *new*; `SDK/src/confidential/` (the L4 round's pool module), `SDK/tests/confidential_pool_tax*.rs` *new*; `scaas-node/src/` (the node round's pool job); `scaas-pqz-verifier/src/lib.rs` (the lean service's map) | part 2's upper layers | PD1 to PD3, PE1 to PE3, PF1, PF2, PV1 |

## Controller calls (the owner may override each)

1. **Who writes `V/tax/`.** `clientkeys` (`CK/scripts/tax-vectors.mjs`, with `--check` and the generator's
   self-test of PTX-0013), because the spec gives `clientkeys` the vectors' generator side and both files are read
   by every later route. `pqz-ffi` reproduces `envelope.json` in a test, so two implementations agree before the
   gate. The proof vectors stay `pqz-vectors`'.
2. **The configuration is a linked library of the regulated layer**, `E/src/regulated/ConfTaxLib.sol`, over
   `RegulatedStorage`, so the Zether kinds 10 and 11 link the same code later. The check "a valid tax account"
   reads the token's own key class through a hook of the kind, since a PQZ key and a Zether key are read
   differently (PTX-0008).
3. **The entry's body is a linked external library**, `E/src/pqz/PqzTaxLib.sol`, reached by declared forwarders
   generated from `E/script/modules/entries.json` (ARCH-POS-0029's first lever). A size line crossed all the same
   stops the task with the sizes; the owner rules the split.
4. **Where the build read's serving rule is enforced.** `ua-rs` has no network code (its `Cargo.toml` names no RPC
   crate; its facades take raw words). The read is made by the SDK over `clients/scaas-rpc`
   (`read_at_block`, `read_at_block_agreed`, `read_at_block_agreed_named`), and `ua-rs` takes the read as a value
   with how it was served, refuses one that is not complete or not served by the rule, and runs every check of the
   bytes itself. The tests the spec heads "`ua-rs`" that need a lying node are written in the SDK's test tree and
   named as the spec names them. The spec's §6.4 says so.
5. **The invoice before the QR crate.** The rules of PTX-0015 that need no wire form (the mapping, the price, the
   scale, the expiry on a fixed clock, the seller's comparison, the warning) are built over the decoded request's
   named fields and a result of the signature check handed in by the layer that will own the QR bytes (Tasks D1,
   E3, E4). The wire form, the digest's new fields, the signature and `pay_request.json` wait for `scaas-qr`
   ("What waits"). The slice stays PLANNED for the QR round (controller, 2026-12-22).
6. **The provisional price of op 16** is produced by the rule `PC/nethermind/chain/provisional-rows.py` applies to
   the built ops, with no timing run, and carries the word `provisional` in the row's file and in every figure
   derived from it (Task B1). It is used on local chains only.
7. **The op tag and the forms' codes are generated, as the spec says and as the pool's tags are**
   (`gen_set.py`'s `pool_layouts` writes each preimage with its keccak256 into the generated `PC/stmt/src/sets.rs`;
   the tags of ops 1 to 7 are older and stay literals). Task A2 computes the tag from its label and assigns a code
   per form, distinct from every built code; both exist once, in the generator's output, and `pqz-stmt`, `rel.rs`
   and the C core read the generated constants. A test lists all codes: pairwise distinct, equal in Rust and C.
8. **The lean verifier service is not waited for.** The five tests that need it, and the node's `pqzAuth` field of
   the verifier request, wait for it ("What waits"); everything else of §6.2 is built on the built route.
9. **A contract split is asked only when a size line is crossed**, by the task that crosses it, with the sizes.
   Today's figures: `GovernanceRouter` 32,525 B against 35,286 B before six ops; module O of kind 12 34,429 B and
   module Q of kind 13 33,533 B against 35,570 B.

10. **One gate request, after Task PC6** (controller, 2026-12-22). The rows of `V/pqz-pool/<set>/entries.json`
    for the taxed payout are made from live tokens (`PqzPoolEntriesFixture.t.sol`, then `pqz-pool-vectors
    entries`), so they need the contract, and `pqz-pool-vectors --check` reads the file in the gate's step
    `vectors`. The gate is asked for once, when that file is final; Task A14 ends the core group without a
    request, and from Part A to Task PC6 a task runs the affected steps of its change.
11. **Op 17 verifies through the circuit cache, with the rate words' terms.** The spec leaves the choice between
    a circuit rebuilt per statement and a cached combination that adds the three rate words' terms. The built
    verifier has one interface for every pool op and a priced precompile never builds a circuit per call, so Task
    PA4 builds the cached form and tests it equal to the rebuilt one. The measurement of the spec's §10 item 7 may
    bring it back with numbers.
12. **The pool vector files keep their rows and move their `inputs`.** The spec puts part 2's rows in the pool's
    existing files. Each stage pins the sha256 of the files it read, so the chain of `inputs` objects moves twice:
    in Task A2, whose labels change `set.toml`'s sha256 (no row moves there), and in Task PA7 with its rows. The pool's L3 round chose new files to leave L0's gate-read files alone; here
    the files are regenerated before the gate is asked for, so the spec's files are used.
13. **The spike is a reference, not a source.** `pqz-core/research/pool-spike/src/tax.rs` stays research code;
    Task PA3 says what its tests take from it and what is written from the spec.
14. **PTX-0015 as merged governs the invoice on both routes.** PPX-0031 and its tests still name a `tax_class`
    field of the invoice and the refusal `TAX_CLASS_NOT_REQUESTED`; PPX-0001 and PPX-0046 say PTX-0015 is taken
    unchanged, and PTX-0015 (R30) has the invoice state a rate or an amount, mapped to a live class, with
    `TAX_NO_MATCHING_CLASS`. Task PD1 builds on Task D1's mapping; `pool_tax_class_from_invoice` asserts PTX-0015's
    names (question 11).

## Part 0 — entry

### Task 0: The entry record

**Produces** `runs/2026-12-22-pqz-tax-entry.txt`. **Closes** nothing; it stops the plan when a line fails.

- [ ] **Step 1:** the base: `dev`'s SHA, the spec's last commit in it, whether
  `pqz-pool-l3-build` and `zether-pool-l4-build` are merged, and the table of "Prerequisites" recomputed (`git diff
  --name-only <merge-base>..<branch>`).
- [ ] **Step 2: inventory, no decision.** One line each, with `file:line`: the built symbols this plan extends
  (`PC/stmt/src/lib.rs` `Form`, `FORMS`, `SPLIT_FORMS`; `PC/pqzl/rust/src/rel.rs` `RELS`, `NREL`, the codes;
  `PC/pqzl/src/pqz_int.h`; `PC/ffi/src/opening.rs` `Sealer`, `SEALER_CAP`, `credit_fingerprint`;
  `PC/ffi/src/pqzl.rs` `enc_multi`; `E/src/pqz/PqzCore.sol` `PqzStorage`'s last field, `_distinct`, `_usable`,
  `rOf`, `_legOf`, `requireVerdict`; `E/src/regulated/RegulatedLib.sol` `RegulatedStorage`'s last field;
  `E/src/regulated/RegulatedBase.sol` `_feeRecipient`; `E/src/governance/GovernanceLib.sol`'s `msig` clause;
  `UR/src/wallet/sign.rs` `check_told_purpose`; `UR/src/wallet/policy.rs` `pool_struct`;
  `scaas-node/src/guard.rs` `relay_fee_covers`, `TX_EXCEEDS_CHAIN_LIMIT`); every place a relation count is
  written (`PC/gate.sh`, `PC/params/sets/make.sh`, `e_s0_set.py`, `rel.rs`, `pqz_sv.c`, `bench.rs`,
  `pqz_bench.c`, the wasm runners); whether a gate step reads `PC/nethermind/`. For part 2: `PC/stmt/src/pool.rs`
  `decode_pool` and the exported length table; `PC/pqzh/ligero/src/pool/circuit_cache.rs` and its variant count;
  `PC/ffi/src/pool.rs` `verify`, `prove`, `prove_with_host_randomness`, `max_proof_len`;
  `E/src/pqz/pool/PqzPoolInitLib.sol`'s form rule, `PqzPoolLayer.sol` `_deferred`, `E/src/pqz/PqzLayer.sol`
  `_isPoolEntry`; `UR/src/pqz3k/handle.rs`'s check; which tokens of `entries-fixture.json` carry feature 23;
  and whether the pool's L3, L4 and node rounds and the lean verifier service are merged.
- [ ] **Step 3:** the sizes of today's release build beside their lines (R-size): the faces and modules of kinds 12
  and 13, `GovernanceRouter`, `GovernanceLib`, `PqzStateLib`, `PqzTransferLib`, `PqzViewLib`.
- [ ] **Step 4: Commit** `pqz-tax T0: the entry record`.

## Part A — L0: the core and everything the gate reads

### Task A1: The rule block and its known answers (**generic**)

**Produces** the rule's evaluation in JS and `V/tax/rule.json`. **Closes** PTX-0001, PTX-0002, PTX-0003, PTX-0004
(the words), PTX-0010 (the `metaPayId` rows), PTX-0012 (the rows of the builder's names), PTX-0013.

**Required properties.**
- `rule.json` holds: the layout row (twelve words, pairwise different values, their 384 bytes); the known answers
  `{N, T, F, fee, block words} → accept | name`, with the public floor `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋` per
  row; the section `width`; the section `classes`; the `metaPayId` rows with `save = false`. Every row of the
  spec's tables of PTX-0013 is present with its figures.
- The generator asserts, for every negative row, that all four amounts are below `2^64` and that exactly one of
  (L), (U), (M), (F), (R) fails, and refuses to write a row that fails two; a `width` row placed among the
  negatives is refused. `--check` regenerates and compares.
- The evaluation answers a row from the row alone, checks the width before any rule and (R) before a balance, and
  uses the names of PTX-0012.

**Tests.** `CK/test/tax.rule.test.js`: `blockOrder`; every row; the generator's two self-test controls; one
changed cell turns the reader red.

- [ ] **Red:** the test file against an absent module; expected `ERR_MODULE_NOT_FOUND`.
- [ ] **Green:** generator, file, evaluation. R-ck, R-fmt.
- [ ] **Mutants** (`TAX_TASK=A1`): ceiling in place of floor in (L); (R) left out; the width checked after the
  rules; two words swapped in the layout; the single-condition assertion removed (its control).
- [ ] **Commit** `pqz-tax A1: the rule block, its evaluation in clientkeys and rule.json`. Pins: `— → new`.

### Task A2: `gen_set.py`: the two tax ids, the eight specs, the lengths, the wiring

**Closes** PTX-0021 (the ids' generation), the generator's part of the spec's §6.1.

**Required properties.**
- Each set's `set.toml` gains the two labels; `ids()` hashes them; both ids reach every generated header,
  `PqzSet.sol`, `PC/stmt/src/sets.rs` and the feature lists. `PqzSetIds.cs` gains `PQZL_TAX_ID` and never the split
  id, as it holds no `PQZL_SPLIT_ID` today.
- The eight forms `(S, F, A)` are eight specs per set, written as the built `txs` and `txm` specs are, with the
  witness of PTX-0023 (the leg digits, the bound rows' digits and carries at their exact ranges).
- The eight statement lengths per set are generated from the spec's formula and equal its table (at
  `n2304-kmax4096`: 93,696, 112,128, 112,384, 130,688, 130,816, 149,120, 149,504, 167,936 B).
- **The existing ids' rows of `id-digests.json` and the built relations' specs, headers and Rust tables are
  byte-identical** before and after. `pqz_set.h`, `rust/set.rs`, `set.json`, `sets.rs` and `PqzSetIds.cs` gain lines and
  change none. `set.toml` gains the labels, so its sha256 moves in the `inputs` line of the pool's `hash-mds.json` and
  `hash-p2.json` (`gen_pool_hash.py`), rows unchanged. The files that pin those are refreshed by their generators at the end of this
  task, `inputs` words only, and `--check` is green again.
  `PqzSet.sol` gains constants, so its `SET_DIGEST`, which hashes every constant of the file, moves old → new per
  set; it moves once more in Task PA1. Its readers name the constant and pin no value.
- The four ids of a set are pairwise distinct; an unknown or a retired label is refused as today.
- The op tag is computed from its label and equals the spec's value; each form has a code, distinct from every
  built code; both are written once, into the generated files `pqz-stmt`, the Rust core and the C core read
  (controller call 7).
- `id-digests.json`'s rule for the tax labels: one row per label, both with one digest, as the two built PQZL
  labels share one: it hashes the set constants the built digest hashes, the eight tax headers, the tag and the
  codes. The built digest's list of headers is not extended, so no existing row moves. The two rows hash headers
  that Task A3 generates, so they are written and pinned there.
- The generation counts move here, 16 → 24, so that Task A3 can run: `make.sh`'s relation list and its result
  count, and `e_s0_set.py`'s count. The gate's own counts are Task A13's.

**Tests.** `test_gen_set.py`: new controls `tax: the two labels of a set`, `tax: an existing id's digest row moved:
refused`, `tax: the op tag and the eight codes`; a `PqzSet` test of the four ids.

- [ ] **Red:** the controls; expected `BAD` on each.
- [ ] **Green:** the generator: the `tax:` controls of `test_gen_set.py`, 8 of 8, and R-fmt. The complete R-gen
  is Task A3's: until the 32 tax headers and their record lines exist, `gen_set.py --all --check` and the
  controls that run it on a whole set are red, on those files and on nothing else.
- [ ] **Mutants** (`TAX_TASK=A2`): the split label hashed for the unsplit id; a tax header folded into the built
  ids' digest; the split id written into `PqzSetIds.cs`; `F` or `A` dropped from the length formula; two forms given
  one code.
- [ ] **Commit** `pqz-tax A2: gen_set.py generates the tax ids, the eight specs and the taxed lengths`. Pins:
  every existing row of `id-digests.json` unchanged; `SET_DIGEST` old → new per set.

### Task A3: The parameter files and the two records, at the four sets

**Closes** the spec's §6.1 "Parameter records", and item 0 of its §8.

**Required properties.** For each of the 32 form-and-set pairs `make.sh` writes the spec, the header, the Rust
table, `codegen.txt`'s line and the two records; `e-s1.txt` states MSIS β and hiding MLWE (uSVP and dual_hybrid)
at 450 or above; `e-s0.txt` states the set budget, the exactness of every binary and ℓ2 norm proof of the relation
and the Fiat–Shamir soundness per round, each met. No generated file is edited. **A form that misses a target at a
set stops the task**: the record's numbers go to the owner (a parameter ruling); the other forms and sets go on.

- [ ] **Red:** the control `tax_records_present` in `test_gen_set.py` (a missing or a failing record of a form and
  set fails it); expected `BAD`, no record exists.
- [ ] **Step 1:** per set, `pqz-core/params/sets/make.sh` through `scripts/capped` with `PQZ_SET=<set>`, its steps
  `specs`, `e_s1`, `codegen`, `rust` and `e_s0` (run as the script's header says), one set at a time, the progress
  lines read; the four sets are generation, not test runs.
- [ ] **Step 2:** the two tax rows of `id-digests.json` per set, over the headers just generated (Task A2's
  rule). The complete R-gen, green here for the first time since Task A2 (`--all --check`, every control of
  `test_gen_set.py`, `tax_records_present` among them, `gate-controls.sh`); `to_rust.py --check`.
- [ ] **Step 3:** record `runs/2026-12-22-pqz-tax-params.txt`: per form and set the proof size `codegen.txt`
  gives beside `MAX_PROOF` 98,304 B and the spec's §8 estimate, and each target's figure. A form over
  `MAX_PROOF` is one line here and no refusal (PTX-0041, R12).
- [ ] **Step 4: Commit** `pqz-tax A3: the taxed forms' parameter files and records at four sets`. Pins: the tax
  rows of `id-digests.json` `— → new`; every existing row unchanged.

### Task A4: `pqz-stmt`: the forms, the block decoder, the lengths, the ids

**Closes** PTX-0020, PTX-0021 (the decoder), the spec's §4.3, PTX-0001's encoder test.

**Required properties.**
- Under a tax id `pqz-stmt` accepts `R_TX_TAX` only; every existing id refuses it; each existing form under a tax
  id is refused, all as `ProofSystemId`.
- The decoder's order is the spec's: op tag, id, header present, `auditorOn`, `F` from `feePayee ≠ 0`, `S` from the
  id, the length for `(S, F, A)`, the range of each block word with `feeRateLo = feeFloor = 0` when `feePayee = 0`,
  `fee`, `amount`, salt, coefficients. The form is decided before the length is compared.
- The encoder writes the block as twelve 32-byte words in PTX-0001's order; header words 6, 9 and 10 are 0.
- No existing form's bytes, length or refusal moves.

**Tests** (`PC/stmt/src/tests.rs`): `tax_block_order`, `tax_len` (four sets, eight forms), `tax_id_serves_only_tax`,
`tax_every_rule_rejects` (one negative per decoder rule, each one change from a valid statement).

- [ ] **Red:** the four tests; expected `cannot find` errors.
- [ ] **Green:** R-stmt `tax_`; the crate's Clippy pass; R-fmt.
- [ ] **Mutants** (`TAX_TASK=A4`): two block words swapped in the encoder; the range check of one rate word
  dropped; `S` taken from a header word; the fee words allowed non-zero without a fee leg; a tax form accepted
  under `PQZL_ID`.
- [ ] **Commit** `pqz-tax A4: R_TX_TAX's forms, decoder and lengths in pqz-stmt`.

### Task A5: The relation in the Rust prover and the generic verifier

**Closes** PTX-0023, PTX-0002 (the witness check), the spec's §7.4.

**Required properties.**
- The eight forms are relations of `rel.rs` with their own codes (controller call 7), built from Task A3's tables.
- Rows 1 to 7 are `R_TXM`'s with the fixed legs (and `R_TXS`'s rows over `(r_f, e1_f)` when `S = 1`); rows L, U, M
  and F are the spec's, with 22 positions for L, U and F and 16 for M, the ranges exact, both end carries
  constrained to 0, and `d_N`, `d_T`, `d_F` above index 15 constants 0 and no witness.
- The bound rows use the same committed digit coefficients as rows 3, 5 and 7, not copies.
- The public coefficients (`ρ_lo`, `ρ_hi`, `p_lo`, the digits of the floors, of `minAmt` and of `10^6 − 1`) come
  from the decoded, range-checked block words on both sides.
- The honest prover checks the witness against the rule first and refuses by PTX-0012's names, (R) before the
  balance; `BALANCE_BELOW_TOTAL` needs the balance.
- A statement with one block word changed after proving is rejected.

**Tests** (`PC/pqzl/rust/tests/tax.rs`): a valid proof per form at the default set; every row of `rule.json`
through the witness check; per row one witness that violates only that row, refused by the honest prover and,
through a `test-hooks` prover that skips the witness check, rejected by the verifier; a hook prover that sets an
end carry to 1, or a digit above index 15, is rejected.

- [ ] **Red:** the file; expected: the relation is not found.
- [ ] **Green:** R-pqzl `--test tax` at the default set; `--test vectors` and `--test split` unchanged.
- [ ] **Mutants** (`TAX_TASK=A5`): `10^6` changed by one in each of rows L, U, F; `κ` dropped; each end-carry
  constraint dropped; each range widened by one bit; a digit above index 15 made witness; the rate word taken
  from the witness.
- [ ] **Commit** `pqz-tax A5: R_TX_TAX in the Rust prover and generic verifier`.

### Task A6: The specialised verifier in Rust, and wasm32

**Closes** the spec's §6.1 for `sv.rs` and wasm32; PTX-0023's "both verifiers".

**Required properties.** `verify_sv` accepts and rejects exactly what the generic verifier does on every proof and
negative of Task A5; its setup shapes and size bounds cover the eight forms; the wasm32 build runs the same rows
(`PC/pqzl/rust/wasm/`, the relation names of its runner).

**Tests.** `PC/pqzl/rust/tests/sv_diff.rs`: the tax forms in `sv_eq_generic`; the per-row negatives of Task A5
through `verify_sv`.

- [ ] **Red:** the tax rows in `sv_diff.rs`; expected: an unknown relation.
- [ ] **Green:** R-pqzl `--test sv_diff --test tax`; the wasm runner at the default set.
- [ ] **Mutants** (`TAX_TASK=A6`): each mutant of Task A5 applied to `sv.rs` alone; a bound row left out of the
  specialised fold.
- [ ] **Commit** `pqz-tax A6: the specialised verifier and wasm32 for R_TX_TAX`.

### Task A7: The C oracle and the comparison harnesses

**Closes** the spec's §6.1 for the C core; "a bug fixed in one implementation is checked in all".

**Required properties.** `pqz_rel.c` and `pqz_sv.c` hold the eight forms with the same codes, statement and witness
bytes as Rust; `rel_by_code` and the statement-length lookup know them; C proves and verifies every vector of
Task A5 with equal proof hashes in C, Rust and wasm32 at the fixed bench randomness; the generic and the
specialised C verifier agree with each other and with Rust on every negative.

**Tests.** `PC/pqzl/rust/tests/oracle_*.rs` (the tax rows), `sv_diff.rs` `sv_eq_c_sv`, `PC/pqzl/test/pqz_sv_diff.c`,
`pqz_bench.c` and the Rust bench (the `fnv` comparison), `ub_test.sh`.

- [ ] **Red:** the oracle rows; expected: the C side has no such relation.
- [ ] **Green:** R-pqzl `--test oracle_prove --test oracle_verify --test sv_diff`; R-c.
- [ ] **Mutants** (`TAX_TASK=A7`): each mutant of Task A5 applied to `pqz_rel.c` and to `pqz_sv.c`; one code
  different in C.
- [ ] **Commit** `pqz-tax A7: R_TX_TAX in the C oracle; C = Rust = wasm32 on the tax forms`.

### Task A8: `pqz-ffi`: the taxed encryption, its groups and the memo

**Closes** PTX-0022 (groups, derivation, windows), PTX-0012 `EQUAL_KEYS` in the encryption, PTX-0033's `pqz-ffi`
tests, PTX-0034's memo.

**Required properties.**
- The group seeds, the draws and the pairwise comparison take their parent seed and their legs as inputs, so that
  Task PA5 calls them with the pool's `seed_pay` and builds nothing twice.
- One function builds every form. `S = 0`: the payment group from `seed_enc`, the fee group from `seed_enc_1`
  (CTR-PQZ-0019's op 7 rule). `S = 1`: the sender's group from `seed_enc`, `seed_grp(g)` by the spec's derivation
  for `g = 1, 2`; no group seed is an input of another.
- Draw order per group: `r`, `e1`, each leg's `e2` in leg order, then each auditor copy's. Auditor windows: the
  payee's copy 0, the tax account's 1, the fee payee's 0.
- The five keys are compared pairwise before any draw; an equal pair, in one group or two, returns nothing.
- The memo is CTR-PQZ-0023's at `M = 2` and `M = 3` (98 B, 138 B).
- The existing `enc_multi`, `enc_split` and `opening.json` rows do not move.

**Tests** (`PC/ffi/tests/tax_groups.rs`): `payment_seed_does_not_open_fee`, `fee_seed_does_not_open_payment`, a salt
reused with another payee gives another `seed_grp(1)`, `tax_enc_equal_keys_refused` (ten pairs),
`tax_auditor_windows`, `tax_related_key_leaks` (under `test-hooks`), the memo's two lengths.

- [ ] **Red:** the file; expected: no taxed encryption.
- [ ] **Green:** R-ffi `--test tax_groups`; `--test ffi --test opening` unchanged.
- [ ] **Mutants** (`TAX_TASK=A8`): the fee group derived from `seed_grp(1)`; the comparison left to `Enc`'s window
  rule; both auditor copies at window 0; the leg's UA left out of the group seed.
- [ ] **Commit** `pqz-tax A8: the taxed encryption, its randomness groups and the memo in pqz-ffi`.

### Task A9: `pqz-ffi`: the openings with the leg index, and the payment guard

**Closes** PTX-0022 (openings, both differences; the guard and its reach).

**Required properties.**
- An opening of a taxed payment is CTR-PQZ-0040's with `seed_grp(g)` and the leg index after the role in the coins
  and in the `kek`, under the two tax labels; two UAs with equal opening KEM key bytes get two `kek`.
- **One `seed_enc` seals one payment.** The sealer computes the fingerprint itself, from the fields PTX-0022
  lists, and derives the group seeds itself; a caller hands in neither. An equal fingerprint passes for every item
  and for a rebuild; another is `SeedReused`; a group seed that does not give its `u` is `Refused` and the seed is
  not recorded; the 4,097th seed is `Full` and the recorded ones still re-seal.
- The guard runs once per build, in every form, before anything is returned, also when nothing is sealed.
- The table is the single transfer's: a seed used there is refused here and the reverse. No release build returns
  anything of this route outside the guard.

**Tests** (`PC/ffi/tests/tax_guard.rs`): `guard_seals_whole_payment` (the openings; Task A10 adds the reference and
the envelopes), `guard_runs_with_zero_seals`, `guard_refuses_reused_seed` (one case per field),
`guard_fingerprint_is_the_sealers`, `guard_full_refuses`, `guard_shared_with_single_transfer`; `opening.json` rows
for both groups and the equal-KEM-key row (written by Task A12; asserted here on the function's output).

- [ ] **Red:** the file; expected: `SeedReused` on the tax account's opening of the control (the built guard).
- [ ] **Green:** R-ffi `--test tax_guard`; `--test opening` unchanged (`sealer_refuses_a_repeated_seed_enc`).
- [ ] **Mutants** (`TAX_TASK=A9`): the guard keyed per credit; the fingerprint comparison dropped; the guard called
  only where something is sealed; the leg index left out of the `kek`; and one mutant per field of the
  fingerprint, the runner failing on a field without its case.
- [ ] **Commit** `pqz-tax A9: the taxed openings and the per-payment seal guard`.

### Task A10: The payment envelope and the group's sealed reference (**generic**: the envelope)

**Closes** PTX-0011 and PTX-0016 (the cryptography and the vectors), PTX-0022's guard over them.

**Required properties.**
- The envelope: scheme 1 of the payment KEM record, the key by HKDF-SHA256 under `scaas/pay-envelope/v1` with the
  family and the role, AES-256-GCM at nonce 0 with the spec's `aad`, the coins from `SCAAS-PAY-ENV-COINS-V1`,
  1,680 B; the family is an input (1 `zether-pool`, 2 `pqz-pool`); no release build takes caller-supplied coins.
- The sealed reference: the key by HKDF-SHA256 from `seed_grp(1)` under `SCAAS-PQZ-TAX-PAYREF-V1` and the context,
  80 B, `aad` the context.
- `envHash` in both forms as the spec writes it; 0 with nothing present.
- Opening recomputes the commitment with `save = false`, `schema = 0`, an empty body and accepts `payNo` only when
  it equals `payId`; every failure is one answer, "none".
- Both are sealed through Task A9's guard; the reference's plaintext hash and each envelope's inputs are in the
  fingerprint.
- `envelope.json` (both roles, at family 1 and at family 2, the seed an input of each row; section `groupRef`) is
  written by `CK/scripts/tax-vectors.mjs` and reproduced by `pqz-ffi` byte for byte. The Zether plan reads the
  rows of family 1 in `zether-prover`.

**Tests.** `CK/test/tax.envelope.test.js` and `PC/ffi/tests/tax_envelope.rs`: seal, open, the recomputed `payId`;
the negatives of PTX-0011 and PTX-0016, one change each; a pool-delivery key from the same `ss` does not open;
`fee_seed_does_not_open_sealedref`, `sealedref_key_per_payId`, `sealedref_key_apart_from_seed_streams`,
`sealedref_same_seed_same_reference_same_bytes`, `sealedref_key_per_context`;
`guard_sealedref_samePayId_otherPlaintext_refused` and its `…_otherContext_refused`; `guard_seals_whole_payment`
completed.

- [ ] **Red:** both readers against a missing file.
- [ ] **Green:** R-ck; R-ffi `--test tax_envelope --test tax_guard`.
- [ ] **Mutants** (`TAX_TASK=A10`): the commitment comparison skipped (each form); the key taken from `Enc`'s
  stream; the key from the fee group's seed; the role left out of the envelope's `info`; `payId` left out of the
  reference's key.
- [ ] **Commit** `pqz-tax A10: the payment envelope and the sealed reference; envelope.json`.

### Task A11: Op 16 in the library: prove, `verify_input`, `pqz-offchain`, the fuzz target

**Closes** the spec's §6.2 "Precompile" (the library side) and `pqz-offchain`.

**Required properties.** `verify_input` serves op 16 under `PQZL_TAX_ID` only and answers 0 for the split id, as it
does for `PQZL_SPLIT_ID`; a proof over `MAX_PROOF` is the answer 0; `verify_offchain` dispatches both tax ids and
refuses every cross of an id and a form; the transcript binds the id, the op tag and the form's code, so an
`R_TXM` proof at `M = 2` over the same legs is not a taxed payment and the reverse; `prove` draws its randomness as
the built ops do.

**Tests.** `PC/ffi/tests/ffi.rs`: op 16 rows in `every_rejection` (valid, each decoder negative, the split id on the
precompile path); `PC/ffi/offchain/tests/offchain.rs`: rows for both ids, the cross-id binding; a fuzz target
`tax_op16` (Task A12 adds its seed corpus from the vector rows).

- [ ] **Red:** the rows; expected: op 16 answers 0 for the valid row.
- [ ] **Green:** R-ffi `--test ffi`, and for `pqz-offchain` `--test offchain`; the fuzz build
  (`PC/fuzz/build.sh`) and a 60 s smoke of the new target.
- [ ] **Mutants** (`TAX_TASK=A11`): the split id served on the precompile path; the form's code left out of the
  transcript; `MAX_PROOF` not applied to op 16.
- [ ] **Commit** `pqz-tax A11: op 16 in pqz-ffi and pqz-offchain`.

### Task A11b: Reading back what a release build sealed

**Closes** the library side of PTX-0016 ("Reading"), PTX-0011 ("Reading" and the sender's re-open) and PTX-0022 (the holder
check on the reader's own leg). Added on 2026-12-23 after the review of A9 to A11 (OW-1): the core's release build could
seal and not read, so Task D8 would have written the derivations a second time in `ua-rs`, or changed the core after its gate.

**Required properties.** `pqz-ffi` exports, under `prove` alone, the holder check of a taxed credit for a recipient and for
the auditor of a group, from public bytes and the reader's opening KEM seed, never the PQZ secret: one undivided answer for
every failure (ARCH-POS-0013), a fault of the process kept apart and no outcome (PQH-1). The recipient's check is
CLI-SGN-0051's on its own leg: `u_g`, its `v`, its opening and, with the auditor, that leg's copy and the auditor's opening
of the group; another leg's bytes do not decide it. The auditor's requires its opening (it opens, its seed gives `u_g`, it is the seed's); it then reads per leg: a copy
without digits loses that leg alone, and it reports per leg whether the recipient's part is good. The sealed reference opens for a reader only with a seed that such a check returned, in
a type nothing else makes. The sender reads its reference and its envelopes from `seed_enc`.

**Tests** (`PC/ffi/tests/tax_read.rs`): each reader of every form with `S = 1`; one change per input of each check, beside its
control; a ciphertext under a resealed opening that the seed does not give; the sender's reads;
`PC/ffi/tests/tax_fault.rs`: no worker is a fault, never a skip, and nothing freed holds a secret.

- [ ] **Red / Green:** R-ffi `--test tax_read --test tax_fault`.
- [ ] **Mutants** (`TAX_TASK=A11b`): each comparison of the two checks left out; the fault folded into the skip.
- [ ] **Commit** `pqz-tax A11b: the taxed holder check and the sender's read in pqz-ffi`.

### Task A12: The proof vectors and their checker

**Closes** the spec's §6.8 for `proof_pqzl_tax.json`, `negative.json`, `opening.json`.

**Required properties.** `pqz-vectors` writes, per set, one row per form (statement, witness, proof), a negative
per decoder rule and per row, and the `opening.json` rows of PTX-0022 (both groups; equal opening KEM keys);
`pqz_kat.py --check` rebuilds every taxed statement independently; `--check` fails on a missing or an extra file;
the existing files are byte-identical, `worstcase_noise.json` among them, and the bench hashes of the built
relations do not move. The rows seed the corpus of the fuzz target `tax_op16`. **`opening.json`'s other readers
replay the new rows in this commit:** `CK/test/pqz-three-keys.test.js`, `CK/test/pqz-wallet-wasm.test.js` (with
`PC/ffi/wallet-wasm/cases.rs`) and `UR/tests/pqz3k.rs`; a reader that passes over a section it does not know is
moved to read it.

- [ ] **Red:** `pqz_kat.py --check` on a hand-made directory without its checker entry: it fails "no checker".
- [ ] **Green:** `PQZ_SET=<set> scripts/capped pqz-core/ffi/vectors/run.sh tax write` at each of the four sets
  (generation), then R-vec at the default set; `git diff --stat` shows only new files and added rows.
- [ ] **Mutants** (`TAX_TASK=A12`): one statement byte changed in a row (the checker); a negative row that the
  verifier accepts (the Rust reader `negative_rows_reject`).
- [ ] **Commit** `pqz-tax A12: proof vectors, negatives and opening rows of R_TX_TAX at four sets`. Pins: existing
  files unchanged; the new files `— → new`.

### Task PA1: `gen_set.py`: the tax pool ids, the six tags, the hint budget (part 2)

**Closes** PPX-0011 (ids, tags, "what does not move"), PPX-0012's hint budget. **Needs** Task A3: the same file as Task A2,
and `gen_set.py` writes a new digest row only for a set whose records bind, which they do once Task A3 has
generated the tax headers and records; before it this task can neither pin its rows nor pass R-gen.

**Required properties.**
- Per set with a pool and per `hashMatrix` one id from the spec's label, written as `PQZH_POOL_TAX_ID_MDS` and
  `PQZH_POOL_TAX_ID_P2` into every generated header, `PqzSet.sol`, `PC/stmt/src/sets.rs` and `PqzSetIds.cs` (the
  plugin's start-up id check reads it); both zero at `n2816-kmax65536`.
- The tags are generated by the code that generates the built 31 (`pool_tags`, `pool_layouts`), from the three
  names and `U`; their layouts hold the 192-byte header, `π`, `cw`, the twelve 32-byte block words and the body of
  PPX-0014. The six hashes equal the spec's table; the built tag `…-NOTE-OUT-A0C0L0U1-V1`, recomputed by the same
  code, is the positive control.
- A tag whose group passes the hint budget (`32·S_AUD` with the auditor, 64 without) fails the generator; so
  `n2048-kmax1024` has five tags and no `…-TAX-FEE-A0C0L0U1-V1`.
- `id-digests.json` gains one row per tax pool label, over the inputs of the pool row and the ordered layout of
  the tags. **The pool's label, digest row, 31 tags and statement lengths are byte-identical.**
- `SET_DIGEST` moves again here, old → new per set, as in Task A2: it hashes every constant of `PqzSet.sol`. Its
  readers name the constant and pin no value (`E/src/pqz/PqzLayer.sol`, `pool/PqzPoolStore.sol`, the four PQZ
  faces, `E/script/modules/gen_faces.py`, `E/test/modules/Modules.t.sol`).

**Tests.** `test_gen_set.py`: `pool_tax_hint_budget`, `pool tax: the six tags and their hashes`, `pool tax: a pool
row of id-digests.json moved: refused`; a `PqzSet` test that the pool ids and the tax pool ids of a set are
pairwise distinct.

- [ ] **Red:** the controls; expected `BAD`.
- [ ] **Green:** R-gen, R-fmt.
- [ ] **Mutants** (`TAX_TASK=PA1`): the Poseidon2 label hashed for the Cauchy id; the budget check removed (the
  sixth tag appears at `n2048-kmax1024`); a tax tag folded into the pool's digest row; `U` left out of a preimage.
- [ ] **Commit** `pqz-tax PA1: gen_set.py generates the tax pool ids and tags`. Pins: `SET_DIGEST` old → new per
  set; the new rows of `id-digests.json` `— → new`.

### Task PA2: `pqz-stmt`: op 17, its names, lengths, builder and decoder (part 2)

**Closes** PPX-0014 (the statement), PPX-0011 (the decoder's refusals), PPX-0001's encoder test, PPX-0010 (the
three shapes). **Needs** Tasks A4 (the block's decoder, used unchanged) and PA1.

**Required properties.**
- `PC/stmt/src/pool.rs` knows op 17 `OP_POOL_NOTE_OUT_TAX` and the three names; a tax pool id serves op 17 only
  and no other id serves it; the pool decoder answers `Reject::Id` for each cross, the generic decoder keeps
  `ProofSystemId`.
- The decoder's order is the spec's: op 17, the tag (which gives `(F, G, A)`), the id, the length, the `token`
  word's zero bytes, `π` and `cw` below `q`, each block word in its range with `feePayee ≠ 0` exactly when the tag
  has the fee leg and both fee words 0 without it, every coefficient below `q`.
- The lengths equal `688 + 8n·(2 + F + A + G) + 128·(2 + F)·(1 + A)` and the spec's table. **They are not yet in
  the exported pool length table** (`pool_rows_bytes`, the C ABI's `pqz_pool_rows`): that table equals the keys of
  `stmts.json` row for row (`PC/ffi/tests/pool_vectors.rs` `exported_rows_are_the_vector_keys`), so op 17 enters
  it in Task PA7, with its rows.
- No built pool statement's bytes, length or refusal moves.

**Tests** (`PC/stmt/src/pool.rs`, `PC/stmt/tests/pool_decode.rs`): `pool_tax_block_order`,
`pool_tax_id_serves_only_tax`, `pool_tax_tags`, `pool_tax_len` (three sets, every generated tag, both matrices),
one decoder negative per rule.

- [ ] **Red:** the four; expected unresolved names.
- [ ] **Green:** R-stmt `pool_tax` at the default set; the crate's Clippy pass.
- [ ] **Mutants** (`TAX_TASK=PA2`): a rate word and a party word swapped in the encoder; the fee words allowed
  non-zero under a two-leg tag; op 17 accepted under `poolPsid`; `G` dropped from the length.
- [ ] **Commit** `pqz-tax PA2: op 17 in pqz-stmt`.

### Task PA3: `R_NOTE_OUT_TAX` in `pqzh`, from the pool's builder and gadgets (part 2)

**Closes** PPX-0010, PPX-0012 (groups and windows in the circuit), PPX-0015 (rows and bounds), PPX-0016, the
prover's witness check of the spec's §9.1. **Needs** Tasks A1 (`rule.json`) and PA2.

**What is carried over from the spike, and what is written anew.** `PC/research/pool-spike/src/tax.rs` is research
code and stays where it is, with its tests; the production crate does not depend on it. *Carried over, as the
reference a test compares with:* how each bound row is built from the pool's own gadgets (its `lower`, `upper`,
`nonneg`, `bits` and `less`: 22 positions and a carry of `[−2^21, 2^21)` for L, U and F, the one-bit borrow of
M); the three lies of its fixture (`Lie::Leg(j)`, `Copy(j)`, `U(g)`); the statement's field order; and its
measured counts at `n2304-kmax4096` with the auditor and the Cauchy matrix (63, 64 and 121 rows; 7,549, 7,655 and
14,571 constraint weights; statements of 74,928, 93,616 and 112,048 B), which this task's test asserts of the
production circuit. *Written anew, from the spec:* the relation in `PC/pqzh/ligero/src/pool/` beside the built
ones, its circuit built from the decoded statement alone; op 17 and the generated tags in place of the spike's op
byte `0x74`; the group rule per set and the window of a copy by its index in its group; the forms without the
auditor and with the Poseidon2 matrix, as proofs and not counts; the three pool sets; the witness check with
PPX-0046's names; the `test-hooks` prover in place of a lying fixture.

**Required properties.**
- Rows E1 per group, E2 per leg, E3 per copy, S, C and L, U, M, F as PPX-0015 states them; one set of digit
  wires in E2, E3, S and the bound rows; the digits above index 15 constants 0; both end carries fixed to 0; row
  S's carry in `[0, m)` exactly; the public coefficients from the decoded block words on both sides.
- The honest prover refuses before proving, by name, and checks every field word below `q`; a candidate is
  checked line by line before any search (`POOL_TAX_SUM`; `AMOUNT_RANGE` on a wider integer).
- The transcript's domain for this relation is op 17, the tag and the tax pool id: an op 11 proof under
  `poolPsid` is no proof here and the reverse.

**Tests** (`PC/pqzh/ligero/tests/pool_tax.rs`): `groups_per_form`; `auditor_windows`; a valid proof per generated
tag at the default set and both matrices, for T1, T2 with and without the upper bound, T3 and fee modes (c) and
(d); per row one witness that violates only that row, refused by the honest prover and, through the hook prover,
rejected by the verifier; for every shape another amount in each leg `j` (leg 0 included), in each copy `j`, and
each group's `u` under another `r`; row S's carry range on the gadget alone; the spike's counts.

- [ ] **Red:** the file; expected: no such relation.
- [ ] **Green:** R-pqzh `--test pool_tax`; the built `pool_*` tests unchanged.
- [ ] **Mutants** (`TAX_TASK=PA3`): one per constant and range (`10^6`, `κ`, each width, each copy's window, row
  S's carry range); one per E-row removed, killed by its `U(g)`, `Leg(j)` or `Copy(j)` case; a digit at positions
  16 to 21 freed and the end carry freed, each killed by the hook witness that uses the freed wire.
- [ ] **Commit** `pqz-tax PA3: R_NOTE_OUT_TAX in pqzh`. The commit body records the rows per shape, set and
  matrix.

### Task PA4: The verifier's cached circuit for op 17 (part 2)

**Closes** PPX-0015 "A cached verifier circuit depends on every public word that scales a form". **Needs** Task
PA3.

**Required properties** (controller call 11). Op 17's shapes join the one cache interface every pool op verifies
through; the cached combination adds, per statement, the terms of each rate word the shape carries (`ρ_lo` and
`ρ_hi` on every shape, `p_lo` on the two with the fee leg) times its decoded value, as it adds the salt's terms
for the built variants; the floors, `minAmt` and the cap enter constants only. **The combination and the verdict
equal the rebuilt circuit's for every statement**, on the preload, the file and the on-demand provider, native
and wasm32. The count of cached variants moves from the built 62; the cache files are regenerated and pinned.

**Tests.** `PC/pqzh/ligero/tests/pool_tax_cache.rs` `pool_tax_cache_equals_rebuild`; the tax rows in
`PC/ffi/tests/pool_circuit_cache.rs` and `PC/pqzh/ligero/tests/pool_circuit_file.rs`.

- [ ] **Red:** the comparison on a statement with non-zero rates; expected: the built rule's combination differs.
- [ ] **Green:** R-pqzh `--test pool_tax_cache --test pool_circuit_file`; R-ffi `--test pool_circuit_cache`.
- [ ] **Mutants** (`TAX_TASK=PA4`): one per rate word, a cache without that word's terms, each red on the
  statements that vary its word with the other words' terms present.
- [ ] **Commit** `pqz-tax PA4: op 17 through the pool circuit cache`. Pins: the variant count 62 → new; the cache
  files' digests old → new.

### Task PA5: `pqz-ffi`: the taxed pool payout's encryption, openings and guard (part 2)

**Closes** PPX-0012 (groups per key class), PPX-0013 (the group seeds, the openings, the guard, the reference),
PPX-0046 `EQUAL_KEYS` in the encryption. **Needs** Tasks A8, A9 and A10, whose functions it calls and does not
copy.

**Required properties.**
- The encryption of Task A8, the openings and the guard of Task A9 and the two seals of Task A10 take a parent
  seed; here the parent is `seed_pay`, and the group seeds follow PTX-0022's function on **both** key classes.
- The groups are PPX-0012's: the fee leg in the payment group on a registry-key token where the set's bound holds
  three legs, its copy at window 2; its own group on an opening token and at `n2048-kmax1024` with the auditor.
- The four keys are compared pairwise before any draw.
- The guard's fingerprint is PTX-0022's with the sender's objects empty and `nf` and `salt` after the form; every
  build goes through it, the one that seals nothing included; it shares the single transfer's table.
- A taxed and an untaxed attempt on one record share no seed; two builds with two salts share no `r`.

**Tests.** `PC/ffi/tests/pool_tax_groups.rs`: `payment_seed_does_not_open_fee` and its reverse,
`rebuild_other_split_fresh_randomness`, `taxed_and_untaxed_seeds_apart`, `pool_tax_related_key_leaks` (under
`test-hooks`). `PC/ffi/tests/pool_tax_guard.rs`: `guard_registryKey_noEnvelope_stillGuarded` and PTX-0022's
table-driven cases with a fixed parent seed and `nf` and `salt` as fields.

- [ ] **Red:** the two files.
- [ ] **Green:** R-ffi `--test pool_tax_groups --test pool_tax_guard`; Part 1's `tax_groups`, `tax_guard` and
  `tax_envelope` unchanged.
- [ ] **Mutants** (`TAX_TASK=PA5`): the fee group's seed derived from `seed_grp(1)`; two copies at one window in
  the shared group; the guard called only where something is sealed; `salt` left out of the fingerprint.
- [ ] **Commit** `pqz-tax PA5: the taxed pool payout's groups, openings and guard in pqz-ffi`.

### Task PA6: Op 17 in the one pool dispatch: verify, prove, `pqz-offchain`, wasm32, the fuzz target (part 2)

**Closes** the spec's §9.1 (`pqz-ffi`) and §9.2 "Precompile" (the library side). **Needs** Tasks PA3 and PA4.

**Required properties.** `pqz_ffi::pool`'s `verify`, native `prove` and `prove_with_host_randomness` serve op 17
(a reported failure of the host's source and an all-zero buffer each give no proof); `max_proof_len` answers per
shape, set and matrix and equals the relation's exact bound; the precompile path pre-checks op 17 as ops 8 to 12
and 14 (the tag belongs to the op, the id is a tax pool id, the length is one of that tag's, every field word
below `q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH`); `verify_offchain` dispatches op 17 under the tax pool ids only;
op 15's input and digest do not change.

**Tests.** Op 17 rows in `PC/ffi/tests/pool.rs`, `pool_precompile.rs` (valid, each decoder negative, each foreign
id) and `PC/ffi/offchain/tests/pool.rs`; the wasm32 run of one proof per shape (`PC/ffi/vectors/replay_wasm.mjs`,
`replay_wasm_cached.mjs`); the fuzz target `pool_op17`.

- [ ] **Red:** the rows; expected: op 17 is no pool op.
- [ ] **Green:** R-ffi `--test pool --test pool_precompile`, and for `pqz-offchain` `--test pool`; the fuzz build
  and a 60 s smoke of `pool_op17`.
- [ ] **Mutants** (`TAX_TASK=PA6`): op 17 served under `poolPsid`; an all-zero host buffer accepted; the length
  pre-check dropped.
- [ ] **Commit** `pqz-tax PA6: op 17 in the pool dispatch of pqz-ffi and pqz-offchain`.

### Task PA7: The pool's vector rows for the taxed payout (part 2)

**Closes** the spec's §9.9 but the scripted entries (Task PC6). **Needs** Tasks A1, A10, A12 (it wrote
`opening.json`'s part 1 rows with the same generator; this task adds rows after them), PA5 and PA6.

**Required properties.**
- `V/tax/rule.json` gains the section `pool` with the three kinds of row and every known answer of the spec's
  table; the generator refuses a negative candidate that breaks two lines, a sum-range row with a `w` and a
  split-search row with a candidate. The pool reader skips a shared row with `fee ≠ 0`, and its test asserts
  which rows it skipped. The readers of `rule.json` that exist by then (Task A1's, Task A5's) read the sections
  they name and are run here; each later reader (Tasks D1, F2, the Zether plan's) names its sections too, so a new
  section turns none red.
- Per pool set: `derive.json` gains `seed_pay` and one row per group seed; `typed.json` the type string, the
  typehash and one `ctx` per form of `PqzPoolPayWithTax`, with the domain-wrapped digest as the refused `ctx` and
  the struct with a `uint256` rate as the negative row; `stmts.json`, `proofs/`, `negatives.json`, `cheat.json`
  and `max-proof-len.json` rows per generated tag and matrix; `opening.json` and `V/tax/envelope.json` rows over
  a pool `seed_grp` and with family 2.
- **Op 17 enters the exported pool length table here** (`PC/ffi/src/lib.rs` `pool_rows_bytes`, the C ABI's
  `pqz_pool_rows`), in the commit that gives `stmts.json` its rows; the table and the file's keys stay equal row
  for row. From this commit a schedule that holds a pool row and lacks op 17's rows is incomplete: Task B1 adds
  the rows and names the table's readers.
- Task A12's three other readers of `opening.json` replay the pool rows here, as they replay part 1's.
- **Every existing row of every file is byte-identical. What moves is each file's `inputs` object** (controller
  call 12): a stage pins the sha256 of the files it read, so a row added to `derive.json` moves the `inputs` of
  `notes.json`, then of `typed.json`, then of every file that read those. The stages are regenerated once, in
  their order, at the three pool sets, in this one commit.
- **Readers moved in this commit where they pin a row count, a table or a tag list:**
  `PC/ffi/tests/pool_vectors.rs`, `pool_entries.rs`, `pool_common/mod.rs`, `pool_circuit_cache.rs`,
  `pool_precompile.rs`, `ffi.rs`; `PC/ffi/offchain/tests/pool.rs`, `pool_start.rs`;
  `PC/ffi/vectors/replay_wasm.mjs`, `replay_wasm_cached.mjs`; `PC/fuzz/seeds.py`, `PC/fuzz/src/lib.rs`;
  `PC/nethermind/corpus.py`, `pool_ceilings.py`, `test_pool_ceilings.py`; `CK/scripts/pqz-pool-vectors.mjs`,
  `CK/test/pqz-pool.test.js`, `pqz-pool-typed.test.js`, `typed-ops.test.js`; `V/pqz/pqz_kat.py`;
  `E/script/pqz/pool_e2e.py`, `E/test/pqz/pool/PqzPoolLink.t.sol`, `PqzPoolDepositHidden.t.sol`,
  `PqzPoolHashLib.t.sol`, `PqzPoolGas.t.sol` (`max-proof-len.json`), `PqzPoolPins.sol`; the pool tests of `ua-c`,
  `ua-cxx`, `ua-cs`, `ua-py`, `ua-go` and `ua-dart-frb`, which read `typed.json` and `entries.json`. The task
  searches for each file's name again before its commit (Global Constraints).

- [ ] **Red:** `node scripts/pqz-pool-vectors.mjs --check` and `pqz-pool-vectors --check` with the new rows
  expected; `CK/test/tax.rule.test.js` on the section `pool`.
- [ ] **Green:** the stages written at the three pool sets (generation), then R-vec and R-ck at the default set;
  `git diff` shows added rows and moved `inputs` words only.
- [ ] **Mutants** (`TAX_TASK=PA7`): one changed cell per consumer's reader; a stale `inputs` word left in one
  file (`STALE_INPUT`); op 17's rows left out of the exported table.
- [ ] **Commit** `pqz-tax PA7: the taxed pool payout's vector rows at three sets`. Pins: each moved `inputs` word
  old → new; rows `— → new`.

### Task A13: The gate scripts, the relation counts, CI

**Closes** "every file the gate reads" (AGENTS.md "Gate once"). **Needs** Tasks A12 and, for what it names of part
2 (the `cth` shapes, the fuzz target `pool_op17`, the pool counts), PA1 to PA4 and PA6.

**Required properties.** Every written relation count and mask moves from the built 16 to the count with the eight
forms, in one commit, in each place Task 0 listed but the two generation counts Task A2 moved (`make.sh`,
`e_s0_set.py`); the `ct` step's prover list holds the tax forms and the `cth`
step's the three shapes of `R_NOTE_OUT_TAX`; `fuzz` runs `tax_op16` and `pool_op17`; a count of pool relations,
tags or cached variants a gate script writes moves with Tasks PA1 to PA4; `pqz-gate.yml` and CI's `pqz` job run the new tests; `.github/ci_changes.py` selects, for
`smartcontracts/vectors/tax/`, the jobs of every reader this plan gives the files (`pqz`, `clientkeys`, the
contract, `ua-rs`, SDK and node jobs), all in this one edit, with the script's own test: both build branches
change this file, and a job selected before its reader exists costs nothing.

- [ ] **Red:** `sh pqz-core/gate-controls.sh` with the new counts expected; the selection read from
  `.github/ci_changes.py` for a diff that touches only `smartcontracts/vectors/tax/` (the jobs it prints, by the
  check Task 0 finds for that script).
- [ ] **Green:** both; R-fmt.
- [ ] **Commit** `pqz-tax A13: the gate's relation counts and CI's selection with the tax forms`.

### Task A14: GA's end

Runs after Tasks A13 and PA7.

- [ ] **Step 1:** at the default set, once: R-gen, R-stmt, R-pqzl (the whole step), R-c, R-pqzh (every `pool_*`
  test), R-ffi, R-vec, R-ck; record
  `runs/2026-12-22-pqz-tax-group-a.txt` (`step | commit | rc | counts`).
- [ ] **Step 2:** no edit of the core paths or of a file a gate step reads is left in Parts B to H and P but Task
  PC6's rows of `entries.json`: walk their "Files" lines; any other found is pulled into Part A now.
- [ ] **Step 3:** no gate request here. The one request is Task PC6's last step; Parts B, C and P do not wait for
  the gate, which is a post-check.

## Part B — L1: verification

### Task B1: The Nethermind plugin: op 16 and op 17, provisional prices

**Closes** the spec's §6.2 "Precompile" (the plugin), PTX-0021's "never on the precompile path" for the split id;
part 2's §9.2 (the plugin, the schedule check, P12).
**Needs** Tasks A11 (the library's op 16, which the plugin calls) and A12 (the rows); for op 17 Tasks PA6 and
PA7 (the exported length table and the rows). One image carries both ops.

**Required properties.** The schedule files gain op 16's rows under `PQZL_TAX_ID`, one per statement length of the
four `S = 0` forms per set, each marked provisional (controller call 6); no row exists for the split id, so it
answers zero as a row absent from the schedule does; the plugin's answer for every op 16 row of Task A12 equals
the library's; the start-up checks accept the schedule. **Op 17:** one row per `(17, id, stmtLen)` of the
library's pool length table, each provisional by the same rule; the two tax pool ids are in the start-up id
check; the rows belong to the one complete pool row set, so a schedule that mentions a pool row and lacks an op
17 row refuses to start (`PQZ-REFUSE`) and there is no tax set of its own; `selftest.json` and op 15 do not move.
The table's other readers move here: `chain/engine-pqz.json` and the four `engine-pqz-provisional-*.json`,
`chain/provisional-rows.py`, `chain/check-provisional-ids.py`, `chain/add-schedule.py`, `pool_ceilings.py` with
its test, `corpus.py`. **The library changed, so its reviewed hash moves:** per set, `SelfTest.cs`'s
`ExpectedLibrarySha256` old → new, read by `PC/nethermind/ffi-hashes.sh` on the commit that holds Part A's last
change of the library (Task PA7) and reviewed as a library change is; `build-image.sh` builds no image, Task H2's
among them, on another hash. A later change of the library (a gate finding) repeats the step.

**Tests** (`PC/nethermind/Nethermind.Pqz.Test/`): op 16 rows in `PqzPrecompileTests.cs` and `ScheduleRulesTests.cs`;
op 17's rows equal the library's; `SpecTests.cs` `Pool_schedule_complete_with_op17_starts` and
`Pool_schedule_missing_an_op17_row_refused`.

- [ ] **Red / Green:** the plugin's test project through `scripts/capped dotnet test`, then `dotnet build-server
  shutdown`; after the hash moved, the suite once per set against that library with `PQZ_EXPECT_PINNED=1`
  (`scripts/capped pqz-core/nethermind/run-tests.sh`).
- [ ] **Mutants** (`TAX_TASK=B1`): a row for the split id; a row keyed without the statement length; op 17's
  lengths left out of the table the schedule check reads (the incomplete schedule starts).
- [ ] **Commit** `pqz-tax B1: ops 16 and 17 in the Nethermind plugin, prices provisional`. Pins: the schedule rows
  `— → provisional figure`; `ExpectedLibrarySha256` old → new per set.

### Task B2: The verifier service on its built route: the entry's admission, and a leg's owner by the blob record

**Closes** the spec's §6.2 "Verifier service" for the built route and "A disclosure of a leg"; VS-0003's Change (the
row, the lengths, the ids, the keys); PTX-0033's related-key exclusion on `OFFCHAIN` tokens; PTX-0034 (3) for the
service.

**Required properties.** `Plan::of` knows `mtxConfidentialPayWithTax` with op byte 16; the statement's length is one
of the eight of a served set, checked before the id; word 1 is a tax id (`STATEMENT_PROOF_SYSTEM`) and equals the
token's tax id of its opening flag, read from the tax-id view (`PROOF_SYSTEM`); the verdict is signed with that
id; the statement equals the token's taxed statement view on `op.args` and `op.binding` (0 for a direct call, else
the envelope's binding, as for the built entries) at the pinned block; the key list is every
key the statement names, in its order (five with a fee leg and the auditor), each through the built key check;
`op.args` decodes strictly; `MAX_DEPTH` and `body_limit` do not move; the request is the built one and gains no
field. **A disclosure:** for `verifyTransferAmount` the service reads `taxedEntry(entryRef)`; `part = 0` is the
built path unchanged; with `part = 1` leg 0 is the payee, leg 1 the tax account, leg 2 the fee payee only when the
record has `feeLeg`, read from the fee blob's code at the pinned block; the built length-based lookup is never
given a taxed blob; the lookup's own refusal for a leg the record does not have is `UNKNOWN_ENTRY`. **The key of
kind 2** on a taxed entry (`part = 1`) is the record's `auditorUA`, and only when the record has `auditorOn`;
`auditorUAOf(entryRef)` is not read for it, since alone it answers epoch 0's auditor for an entry that opted out.
A record without `auditorOn` gives kind 2 no key owner: the lookup refuses as for a leg the record lacks.

**Tests** (`scaas-pqz-verifier/tests/service.rs`, over the node trait's fake; on anvil in Task C16): `tax_verdict_id`,
`tax_keys_all_checked`, `tax_request_shape_http`, `tax_disclose_owner_by_record`, `tax_leg_owner_lookup_refuses`
(with the lookup's kind 2 cases: a record with `auditorOn` returns its `auditorUA`, one without returns none
although `auditorUAOf` answers a UA).

- [ ] **Red:** the five; expected `UNKNOWN_ENTRY` for the first three, and for the two of the disclosure the built
  lookup's answer for a taxed blob.
- [ ] **Green:** R-vs.
- [ ] **Mutants** (`TAX_TASK=B2`): the key list of op 1; the verdict signed with `proofSystemId()`; `MAX_DEPTH`
  raised; the id checked before the length; the taxed blob handed to the built lookup; leg 2 looked for in the
  main blob; leg 2 mapped to `other` without reading `feeLeg`; kind 2's key taken from `auditorUAOf`; the view
  called with binding 0 for a relayed request.
- [ ] **Commit** `pqz-tax B2: scaas-pqz-verifier admits the taxed entry and finds a leg's owner by its record`.

**Waits with the lean service** ([its plan](2026-12-09-pqz-verifier-service.md), a task added there):
`tax_request_admission`, `tax_request_auth_both_transports`, `tax_request_largest`, `tax_row_lands`,
`tax_disclose_auditor_by_record` (the subject of role 3 and its `SUBJECT_MISMATCH`; the key of kind 2 is built
above), and the buyer's `pqzAuth` as a field of the node's request (Task F1). Reason: they
need the authenticated request, the mailbox row and the subject roles, none of which the built service has.

## Part C — L2: the contract

Every landing control of this part runs on kind 12 and on kind 13 (Review focus 2). Every task runs R-forge on its
files, `gen_faces.py --check` and R-size; a contract with no baseline row and one over its line both stop the task.

### Task C1: `proofStore` value 2 in every built reader (**generic**)

**Closes** PTX-0034 "Every built reader and setter of the value" (R28's range), CTR-PQZ-0035's Change.

**Required properties.** `init` and `setProofStore` admit 2 and refuse 3 (`ProofStoreInvalid`); on every built
debit 2 behaves as `NONE` (no log, no word); the kinds without PQZ still refuse a non-zero `proofStore`; the typed
op `UASetProofStore`, `state.json` and `create_config.json` do not move; `ua-rs`'s debit-record decoder and
`pqz-read`'s release check admit 2 and refuse 3; the SDK's token check admits 2 and answers `TokenUncatalogued`
for 3; the node takes the `NONE` branch for 2.

**Tests.** `PqzProofStore.t.sol` and `GovProofBit.t.sol` (the range pins 2 → 3; an op 1 and an op 7 debit under 2
with no `PqzDebitProof`); `ua-rs` `pqz_path` and `pqz_read`; SDK `confidential_pqz`; node
`proof_store_over_lane_cap_refused` with its third case.

- [ ] **Red:** each test with 2 expected to pass; expected the built refusals.
- [ ] **Green:** R-forge, R-ua, R-sdk, R-node.
- [ ] **Mutants** (`TAX_TASK=C1`): the built bound kept at `init`; in the setter; in `pqz_path`; in the SDK check.
- [ ] **Commit** `pqz-tax C1: proofStore value 2 admitted by every built reader`. Pins: `ProofStoreInvalid(2)` →
  `ProofStoreInvalid(3)` in the two forge files and the `ua-rs` unit pin.

### Task C2: Bits 33 and 34, `MSIG_HOLDER_BITS`, the masks (**generic**)

**Closes** CTR-GOV-0035 and CTR-GOV-0036 (the bits), PTX-0008 "Bit 34 and its grant words", PTX-0014 "not
enableable".

**Required properties.** `GovernanceBits` declares 33 and 34. Kinds 12 and 13 add both to `_validBits()` and
`_roleBits()` and 34 to `_contractOnlyBits()`; neither is in `ISSUER_BITS`, `_scalarBits()`, the scope mask or
`_delayedRelaxBits()`. `REGULATED_ROLES` and the three masks of every other kind keep their built values; the
`msig` clause of the grant check reads `MSIG_HOLDER_BITS`. `test_masks_unchanged_otherKinds` pins each kind's
masks in a row of its own: the Zether round moves the rows of kinds 10 and 11. A grant of 34 takes `validUntil`, `maxUses` and
`delegable` and refuses the other words. Neither bit is enableable after creation; a wrap accepts an underlying
token with bit 34. `governance_bits.json` gains the two rows and the sentence of bit 23 on kinds 12 and 13; bit
21's rows do not move. Every reader of the file moves in this commit (File Structure): `ua-rs`'s row count, and
the bit table and vector test of each `ua-*` wrapper.

**Tests.** `PqzTaxConfig.t.sol`: `test_bit34_msigGrant` (the grant cases; the mapping case in Task C6),
`test_masks_unchanged_otherKinds`, `test_bit34_kinds`, `test_bit21_unchanged`, `test_taxAccount_grantWords_refused`,
`test_features_notEnableable`; `GovLeg.t.sol` `test_wrap_underlyingWithBit34_accepted`; `GovBitsVector.t.sol`
(regenerated with `WRITE_BITS=true`, then read); `CK/test/governance-bits.test.js`; `UR/tests/vectors.rs`
`governance_bits_rows`; each wrapper's vector test of the bits, by its own runner.

- [ ] **Red:** the tests; expected `NoSuchRole(34)` and `FeatureInvalidForKind`.
- [ ] **Green:** R-forge, R-ck (the governance test), R-ua `--test vectors`, R-sdk `--test governance_delay`, the
  wrappers' vector tests, R-size.
- [ ] **Mutants** (`TAX_TASK=C2`): the `msig` clause reads `REGULATED_ROLES`; bit 34 added to `REGULATED_ROLES`;
  bit 34 left out of the contract-only mask; bit 33 added to it.
- [ ] **Commit** `pqz-tax C2: bits 33 RELAY_FEE_MIN and 34 TAX_ACCOUNT, MSIG_HOLDER_BITS`. Pins: the runtime size
  and the gas pins of every kind that links `GovernanceLib`, old → new, each named; `governance_bits_rows` 33 →
  35; behaviour unchanged.

### Task C3: The tax classes (**generic**)

**Closes** PTX-0006, PTX-0003 (the mode table on chain), PTX-0014's `init` rule.

**Required properties.** `RegulatedStorage` is appended after `listFlags` in the spec's order (the classes and the
bitmap of used ids here; the later tasks' fields reserved in that order); nothing existing moves and the layout
pin names each new slot. `setConfTaxClass` and `retireConfTaxClass`, direct for a holder of bit 23 with the chain
word, derive the four words by PTX-0003's table and refuse every parameter its mode does not use; an id is 1 to
16; adding applies at once and needs a default tax account (Task C6 completes that case); a relaxation applies at
once and clears the pending; every other change and a retirement wait the factory's `noticePeriod()`; a matured
pending folds in first; a retired id is never reused. The three views return what the spec lists. Each setter
emits one event with old and new values and the `eta`. `init`'s rule on `taxRecipient` is unchanged on every kind. The
new library enters the link closure of kinds 12 and
13 in the one list the deploy and the tests share (`E/script/PqzClosure.sol`, `E/test/helpers/Catalogue.sol`).

**Tests** (`PqzTaxConfig.t.sol`): the thirteen `test_class_*` tests of PTX-0006, `test_init_taxRecipientRuleUnchanged`,
`test_noticeZero_inForceAtOnce` (the class cases).

- [ ] **Red:** the file; expected: no such function.
- [ ] **Green:** R-forge (with `test/v2/Layout.t.sol`), R-size.
- [ ] **Mutants** (`TAX_TASK=C3`): a tightening applied at once; a relaxation that keeps the pending; a retired id
  accepted again; the seventeenth id accepted; an unused parameter ignored; the matured pending not folded.
- [ ] **Commit** `pqz-tax C3: the tax classes under bit 23`. Pins: `namespaces.json` `regulated`, last label
  `listFlags` → the new last label; the linked-library pins of `LinkClosure.t.sol` with the new library.

### Task C4: `minAmt` under bit 23 and the fee floors under `RELAY_FEE_MIN`; features 23 and 33 off (**generic**)

**Closes** PTX-0005 (state, setter, view), PTX-0007, PTX-0014 (the rows of features 23 and 33 for the setters and the
pending changes), CTR-GOV-0035 (the power).

**Required properties.** `setConfMinAmt` and `confMinAmt()` as PTX-0005 states them; `minAmt ≤ maxShielded`; a value
not above the one in force applies at once and clears the pending, a raise waits; `ConfidentialConfig`'s encoding
is the built one. With feature 23 off every setter of Tasks C3 and C4 that bit 23 holds is `FeatureNotSet(23)` (the
default account's setter joins in Task C6), the stored terms stay readable, and a change announced before the
disable matures at its `eta` in the views. **The fee floors:** one setter for a holder of bit 33 and one view;
`feeRatePpm ≤ 10^6`, `feeFloor ≤ maxShielded`, not both non-zero (`FeeFloorInvalid`); a raise of either waits, a
change that raises neither applies at once and clears the pending; a holder of bit 23 cannot set them; with
feature 33 off the setter is refused and a pending raise still matures.

**Tests.** The `test_minAmt_*` setter tests of PTX-0005, `test_configUnchanged`,
`test_feature23_off_settersRefused` (the default account's case in Task C6), `test_feature23_off_pendingMatures`,
`test_minAmt_feature23_off_frozen`; the five `test_feeFloor_*` tests of PTX-0007; the setter part of
`test_feature33_off_floorsFrozen_feeLegChecked` (the fee-leg part in Task C12); `test_noticeZero_inForceAtOnce`
(`minAmt` and the floors). The payment cases of `test_minAmt_raise_waits` are completed in Task C11.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C4`): the views stop folding a matured pending once the feature is off; a raise of
  `minAmt` applied at once; a value above `maxShielded` accepted; a holder of bit 33 accepted for `minAmt`; both
  floors non-zero accepted; a raise of a floor applied at once; a holder of bit 23 accepted for the floors.
- [ ] **Commit** `pqz-tax C4: minAmt under bit 23 and the hidden-fee floors under bit 33`.

### Task C6: The tax account: the default and the mapping per seller (**generic**)

**Closes** PTX-0008, PTX-0014 (feature 34's row; "the two tax addresses"), CTR-GOV-0036 (the power).

**Required properties.** `taxAccountOf(seller)` is the seller's entry when set, else the default. The default is set
by a holder of bit 23, at once; it may be 0 only while no class exists, and no class is added while it is 0. A
seller's entry is set by a holder of bit 34 through `use(34, holder, 0)`, at once; 0 returns the seller to the
default. Both setters check a valid account at set time by the kind's hook (a current PQZ key of the token's class
and scope; not the auditor, a pool, the sink, the token; not that seller; eligible and not frozen) and re-validate
nothing later. With feature 34 off the per-seller setter is refused and entries stay in force.

**Tests.** `test_taxAccount_defaultWhenUnset`, `test_taxAccount_entryWins`, `test_taxAccount_zeroReturnsToDefault`,
`test_taxAccount_invalid`, `test_taxAccount_bit34Only`, `test_bit34_msigGrant` (the mapping case),
`test_taxAccount_bit34CannotSetClassOrDefault`, `test_taxAccount_limitedGrant_maxUses`,
`test_taxAccount_limitedGrant_validUntil`, `test_class_withoutDefaultAccount_refused`,
`test_defaultAccount_zeroWhileClassExists_refused`; the default account's case of
`test_feature23_off_settersRefused`; the setter part of `test_feature34_off_mappingFrozen_taxStillPaid` (the payment
in Task C11).

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C6`): a holder of bit 23 maps; an EOA holder of bit 34 maps; the auditor accepted as
  an account; the seller accepted as its own account; the default set to 0 while a class exists.
- [ ] **Commit** `pqz-tax C6: the default tax account and the per-seller mapping under bit 34`.

### Task C7: The six GovernanceRouter ops and their rows in every reader

**Closes** the spec's §6.3 "six setters with six GovernanceRouter typed ops", its §6.8 (the router rows).

**Required properties.** One typed op per setter (a class, a retirement, `minAmt`, the default account, a seller's
entry, the fee floors), each with the chain word, relayable at fee 0, its typehash pinned and its type string's
field types those of PTX-0032's table. The rows land in one commit in `typed_ops.json` (the generator's table in
`CK/src/evm.js`), `UR/src/wallet/eip712.rs` with `wallet/entries/router.rs`, the node's `typed.rs`, and the
`selector_audit` files of the router and of kinds 12 and 13; a wrapper, the SDK or `scaas-cli` that pins the op
count or an op list of `typed_ops.json` moves with them (Global Constraints). One such reader is named:
`clients/zether-prover/tests/typed_ops.rs` lists every row without a `zether` domain (`NOT_ZETHER`, 89 → 95
here); it moves again with each later task that adds such a row (Tasks C9, C10, D7).

**Tests.** `GovRouterTypehash.t.sol` (six pins), `TypedOps.t.sol` (six rows), `SelectorAudit.t.sol`;
`CK/test/typed-ops.test.js`; `UR/tests/entries.rs` `table_both_ways("gov_router")`; the node's
`typed_ops_kat_every_entry` and `allow_lists_equal_the_selector_audit_both_directions`; `zether-prover`'s
`--test typed_ops`.

- [ ] **Red:** the pins against absent constants.
- [ ] **Green:** R-forge, R-ck, R-ua (`--test entries --test wallet_typed`), R-node-eq, R-size; from
  `clients/zether-prover`, `../../scripts/capped cargo test --locked --test typed_ops`.
- [ ] **Mutants** (`TAX_TASK=C7`): the chain word left out of one op's struct; a `uint64` rate in one type string;
  a router twin that charges a fee.
- [ ] **Commit** `pqz-tax C7: six router ops for the confidential tax configuration, and their rows`. Pins: the
  router's runtime size old → new (32,525 B in the baseline; controller call 9); the node's `ROWED`, `EXEMPT` and
  `GOVERNED` counts old → new; `typed_ops.json`'s op count 122 → 128; `NOT_ZETHER` 89 → 95.

### Task C8: The tax ids in the contract, the storage, the statement and its view

**Closes** PTX-0021 (the token's tax-id view), PTX-0033 step 6's statement and "a statement view", the storage of
PTX-0034.

**Required properties.** `E/src/pqz/PqzSet.sol` is the generated file of Task A2, installed, never edited; the
tax-id view returns the id of the token's opening flag. `PqzStorage` is appended after `entryAuditorEpoch` with
the blob record's mapping and the fee-of-landing mapping; nothing existing moves. The statement is built by the
token from state and the arguments: the debit header with the tax op tag, the tax id, words 6, 9 and 10 zero and
the public fee in word 8; the twelve block words, the token's state writing the nine it owns; the body in the
spec's order; `Σ` from state. The view takes the arguments and the binding, folded as CTR-PQZ-0025 folds it for
every debit (the direct binding binds the verifier fee in force on an `OFFCHAIN` token); it returns exactly the
bytes the entry verifies, and equals `pqz-stmt`'s encoder on the rows of `proof_pqzl_tax.json`.

**Tests** (`PqzTax.t.sol`): `test_statementView_equalsVerified` (completed when the entry lands, Task C10); the
view against every row of `proof_pqzl_tax.json` at the default set; the layout pin.

- [ ] **Red / Green:** R-forge (with `test/v2/Layout.t.sol`), R-size.
- [ ] **Mutants** (`TAX_TASK=C8`): the token's `proofSystemId()` in word 1; `taxAccount` taken from the call; two
  block words swapped; `v_T` and `v_N` swapped in the body.
- [ ] **Commit** `pqz-tax C8: the taxed statement, its view and the tax-id view`. Pins: `namespaces.json` `pqz`,
  last label `entryAuditorEpoch` → the new last label; the per-set statement lengths in `PqzSet.sol` `— → new`.

### Task C9: `PqzTaxAuth` and `UAPqzPayWithTax`: the typed structs and their rows

**Closes** PTX-0032 (the struct, its purpose, its types), PTX-0030 (the outer struct), the spec's §6.8 (the typed
rows).

**Required properties.** `PqzTaxAuth`'s type string is `PqzAuth`'s fields from `op` to `memoHash`, letter for
letter, then the twelve block words under PTX-0001's names, then `taxClass`, `bodyHash` (the statement after byte
1,024) and `proofHash`; the types are PTX-0032's table. Its purpose is declared where no generic purpose list
takes it up (not in `UAKinds.sol`'s list, as the pool's purpose is not). `UAPqzPayWithTax` is `UAPqzTransferSingle`
with the argument struct replaced; forge pins both typehashes here. `typed_ops.json` gains here the row of
`PqzTaxAuth` signed by a single PQ key, reproduced by `clientkeys`, `ua-rs`, forge and the node, whose row for it
has no entry, as `PqzAuth`'s (the node resolves every op of the file through a row of its own). **The outer
struct's rows of `typed_ops.json` land in Task C10, with the selector:** a node row that names an entry must
equal `selector_audit` in both directions. (The `msig` rows are Task D7's.)

**Tests.** `test_PqzTaxAuthTypehashIsPinned`, `test_UAPqzPayWithTaxTypehashIsPinned`, `test_types_oneTable`; the
readers of `typed_ops.json` in `CK` and `UR/tests/wallet_typed.rs`; the node's `typed_ops_kat_every_entry`.

- [ ] **Red / Green:** R-forge, R-ck, R-ua, R-node-eq.
- [ ] **Mutants** (`TAX_TASK=C9`): `uint256 taxFloor`; `uint64 taxRateLo`; `taxClass` left out; `bodyHash` from
  byte 640.
- [ ] **Commit** `pqz-tax C9: PqzTaxAuth and UAPqzPayWithTax, pinned; PqzTaxAuth's typed_ops row`.

### Task C10: The entry lands: both declared forms, the payment group, the events

**Closes** PTX-0030, PTX-0031 (the struct), PTX-0015 (on chain), PTX-0021 (the verdict's id), PTX-0034 (the sender,
the credits, the main blob without the opening), PTX-0035 (the events), PTX-0010 (no `PayMeta`).

**Required properties.**
- Kinds 12 and 13 declare `mtxConfidentialPayWithTax` in both forms through `entries.json` and the generated
  forwarders; the body is in `PqzTaxLib`, which enters the shared link closure as Task C3's library did. It is on
  `mtxSelectors()` and `_uaAllowed`, refused in the batches, and
  the enveloped form's inner data is byte-identical to the direct calldata, at an outer fee of 0 too.
- `typed_ops.json` gains the outer struct's rows in this commit (Task C9 pinned its typehash): one with the
  enveloped calldata, and a relayed one with a non-zero unbound `relayer` and `feeRecipient` whose digest equals
  the zeroed form's. `clientkeys`, `ua-rs`, forge and the node reproduce each digest.
- The entry takes the argument struct of PTX-0031, the proof, the buyer's authorization, the beneficiary,
  `accHint` and last the `PqzSignedVerdict`; no request, no second signature, no `PayMeta`, no string.
- A valid payment of form `(0, 0, A)` lands on a `PRECOMPILE` token by `PQZ(16, statement ‖ proof)` and on an
  `OFFCHAIN` token by a verdict whose `proofSystemId` is the tax id (`requireVerdict`'s `psid`), in the class its
  buyer signed.
- Effects: the debit of the sender as every debit; one pending slot per leg in leg order; the main blob in the
  built own-debit layout with `payId` ending `R`, the tail last; the record `taxedBlob`; `entryPtr`;
  `entryAuditorEpoch` at an epoch other than 0; `totalShielded` moved by `shieldIn − fee`.
- Events: `Debited`, one `Credited` per leg, `ConfidentialPaymentTaxed` with the fields PTX-0035 lists and no
  amount but the public fee.

**Tests** (`PqzTax.t.sol`): `test_class_buyerNames_lands`, `test_entry_takesNoRequest`,
`test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`, `test_batch_refused`, `test_outerStruct_bound`,
`test_payId_bound`, `test_verdict_taxId`, `test_verdict_opBound`, `test_statementView_equalsVerified`,
`test_events_noAmount`, `test_event_feeOfLanding`, `test_credits_oneSlotPerLeg`, `test_supply_unchanged`,
`test_senderRecoversFromState`, `test_shieldIn_paysFromTopUp_bothKinds`; `selector_audit`, `Groups.t.sol` and the
node's equality tests; the readers of the outer rows (`TypedOps.t.sol`, `CK/test/typed-ops.test.js`,
`UR/tests/wallet_typed.rs`, the node's `typed_ops_kat_every_entry`).

- [ ] **Red:** the landing control; expected: no such selector.
- [ ] **Green:** R-forge (with `test/modules/*` and `SelectorAudit.t.sol`), R-ck, R-node-eq, R-ua `--test entries
  --test wallet_typed`, R-size.
- [ ] **Mutants** (`TAX_TASK=C10`): the token's own id passed to `requireVerdict`; `PqzTaxAuth` without `taxClass`;
  the entry batchable; `verifierFee` alone emitted as `fee`; the tax account's credit written before the payee's;
  a parameter of a request struct kept; a reproducer that does not zero an unbound `relayer`.
- [ ] **Commit** `pqz-tax C10: mtxConfidentialPayWithTax lands, form (0,0,A)`. Pins: sizes of the faces and modules
  touched old → new; the node's `PQZ_PROOF_OPS` counts for kinds 12 and 13, old → new, as Task 0 read them.

### Task C11: The checks in order, and every refusal before the proof

**Closes** PTX-0009, PTX-0014 (the entry's row), PTX-0033 (steps 1 to 5 without the fee payee), PTX-0005 (at a
payment), PTX-0012 (the token's names), PTX-0008 ("each payment checks the account it pays").

**Required properties.** The order is PTX-0033's, cheap first, and every refusal moves nothing: feature 23, a live
class, the block bound, the regulated hooks of a confidential transfer unchanged, the tax account at the fee-leg
seat (`_feeRecipient`'s three refusals; the payee is not read); then the class, the account and the terms by
equality with the values in force (no grace window, a restored value lands again); then the parties pairwise
distinct, each registered with a usable key, the sender's `keyVersion` the current one, the auditor no party, and
the statement's keys pairwise distinct by `_distinct`; then the shapes (every field of its form present and of its
length, no `u` all zero, coefficients below `q`, the sender's checks of a debit: `p`, the inline window,
`shieldIn`, `unitsOf ≤ K_MAX`, the beneficiary); then the public fee word, `txFee + verifierFee`, with no decoy
fee and `AmountOutOfRange` at `2^64`.

**Tests.** One negative per check of PTX-0033 with the state hash unchanged, each beside the landing control,
those of steps 4 and 5 named `test_shape_<field>_refused` and `test_feeWord_outOfRange_refused`.
`PqzTaxConfig.t.sol`: `test_feature23_off_entryRefused`, `test_noClass_paymentRefused`,
`test_feature34_off_mappingFrozen_taxStillPaid`, `test_class_retire_waitsNotice` and `test_minAmt_raise_waits`
(their payment cases), `test_taxAccount_auditorNamedLater_paymentRefused`,
`test_taxAccount_keyRotated_oldProofRefused`. `PqzTax.t.sol`: `test_mappingChanged_refused_nothingMoved`,
`test_classChanged_refused`, `test_classRetired_refused`, `test_classUnknown_refused`,
`test_wordsOfAnotherClass_refused`, `test_pendingMatures_oldProofRefused`,
`test_minAmtChanged_refused_nothingMoved`, `test_minAmt_raise_inFlightAboveNew_refused`,
`test_minAmt_restored_inFlightLands`, `test_class_relayerCannotChange`, `test_boundRelayer_onlyItLands`,
`test_auth_eachBlockWordBound`, `test_auth_wrongPurpose`, `test_equalParties_refused`,
`test_staleSenderVersion_refused`, `test_creditSeats` (the tax account's three cases and the payee's),
`test_keyReused_eachPair` (the pairs without the fee payee, `S = 0`). `PqzTaxKeys.t.sol`:
`test_keyReused_precompileToken`, `test_unprovenKey_precompileToken_refused`. The class rows of `rule.json`.
**The zero party** (added by this plan; PTX-0033 check 3): `pqz-stmt`'s decoder admits a zero `payee` and a zero
`taxAccount` on purpose, as the built op 1 decoder admits a zero `toUA`, so the token is the only guard.
`test_zeroPayee_refused` and `test_zeroTaxAccount_refused`: each is `AccountNotRegistered` with the state hash
unchanged, beside the landing control. The second reaches check 3 only with the account's slot zeroed by the
test's own storage write (no setter leaves it 0 while a class exists; check 2 refuses a call that differs from
state first, and that refusal is asserted too).

- [ ] **Red:** each negative beside the landing control of Task C10; expected: the call lands.
- [ ] **Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C11`): the feature check removed; only the class's words compared (not `minAmt`); a
  carried `minAmt` below the value in force accepted; a payment marked stale on any change since signing; the
  mode bit of the envelope ignored; `_distinct` left out; the version comparison left out; the seat left off the
  tax account; the tax account's key read without `_usable`; each block word left out of the digest in turn; the registration
  check skipped for a zero UA (one mutant per party).
- [ ] **Commit** `pqz-tax C11: the taxed entry's checks in order`.

### Task C12: The fee leg: its seat, its floors, its blob

**Closes** PTX-0004 (on chain), PTX-0033 (the fee payee's seat and keys), PTX-0034 (the fee blob), PTX-0009
(`FeeFloorMismatch`).

**Required properties.** Without a fee leg the three fee words are 0 and nothing of a fee group is stored. With
one: the fee payee takes the fee-leg seat whatever the hidden amount, is a party of the distinctness and key
rules, and the fee words equal the floors in force; the fee group is a second blob in the spec's layout with its
own record (`part = 2`), `other` written in both directions; the fee payee's pending slot points into it; no
`entryPtr` names it. A token whose floors are both 0 still admits a fee leg.

**Tests.** `test_noFeeLeg_wordsZero`, `test_feeFloorChanged_refused_onlyWithFeeLeg`,
`test_feature33_off_floorsFrozen_feeLegChecked` (the payment part), `test_creditSeats` (the fee payee's three
cases), `test_keyReused_eachPair` (the pairs with the fee payee), `test_blob_feeGroupSeparate`,
`test_feePayee_isBeneficiary_lands`.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C12`): the seat left off the fee payee; a fee word accepted non-zero without a leg;
  `other` left unwritten; the fee blob's address stored in `entryPtr`.
- [ ] **Commit** `pqz-tax C12: the hidden fee leg and its blob`.

### Task C13: The opening token, the envelopes and the sealed reference

**Closes** PTX-0011 and PTX-0016 (the token's checks, "in state"), PTX-0031 ("a field its form does not use"),
PTX-0034 (the layout on every form, the ceiling), PTX-0020's `S = 1` forms on chain.

**Required properties.** With `S = 1` the sender's own `u`, one opening per reader and the tail are stored in the
spec's order and `memoHash` covers every opening. Each envelope is empty or exactly 1,680 B, needs `payId ≠ 0` and
a KEM version the registry holds; `sealedRef` is empty or 80 B and needs `payId ≠ 0`; an envelope on an opening
token, a `sealedRef` on a token without the opening and any field its form does not use are `BadPayload`;
`envHash` is the token's own computation. Every object sits at the offset the spec's table gives from the
record's flags; the record is one storage word. A test holds each blob under both ceilings at every set.

**Tests.** `test_envelope_noKemVersion`, `test_envelope_withoutPayId`, `test_envelope_length`,
`test_envelope_inBlob`, `test_envelope_onOpeningToken_refused`, `test_sealedRef_length`,
`test_sealedRef_withoutPayId`, `test_sealedRef_onRegistryKeyToken_refused`, `test_sealedRef_inBlob`,
`test_sealedRef_strippedByRelayer`, `test_unusedField_refused`, `test_blob_layout`,
`test_blob_equalLength_formsTold`, `test_blobSize_underCeiling`,
`test_tail_onEveryForm`, `test_keyReused_eachPair` (`S = 1`).

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C13`): the two envelope flags swapped in the record; the envelopes written after the
  tail; the tail left off with `S = 0`; `n = 2 + F + A` in the main blob's tail; the length check of the
  reference dropped.
- [ ] **Commit** `pqz-tax C13: the taxed entry on an opening token; envelopes and the sealed reference in state`.

### Task C14: The readers: the record's views, the built readers, disclosure, the proof log, the fee of the landing

**Closes** PTX-0034 (the record, the built readers, the proof log, the rebuild's inputs, the fee of the landing,
disclosure), PTX-0035 (the reads), R28.

**Required properties.** `taxedBlob(blob)` and `taxedEntry(entryRef)` return the named fields and the auditor of
the landing, from state, after any replacement; `part = 0` for every other blob and entry.
`transferCiphertextHash` and `transferEntry` are right unchanged on a taxed entry; disclosure branches on the
record before it reads a leg, with the auditor copy's window the leg's index in its group. Under `LOG` the debit's
logged header is the statement's first 1,024 B. With `proofStore` 2 the entry writes the fee and the verifier fee
of the landing by `entryRef`, read once at landing; with 0 and 1 it writes no such word; `taxedFeeOf` returns
`stored`, `fee`, `verifierFee`. No reader needs an event for a balance, a credit, a ciphertext or a reference.

**Tests.** `test_taxedBlob_record`, `test_builtReaders_onTaxedEntry`, `test_entryPtr_isMainBlob`,
`test_disclosure_taxedEntry_byRecord`, `test_disclosure_eachLeg`, `test_taxedBlob_auditorOfLanding`,
`test_proofLog_taxedHeader`, `test_feeOfLanding_option`, `test_reads_recoverWithoutEvents`;
`PqzTaxInvariants.t.sol` (the three invariants of PTX-0034).

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C14`): the view returns the current auditor; the epoch left unwritten on the fee
  blob; `entryAuditorEpoch` not written; a taxed entry sent through the op 7 shape finder; 640 B logged; a fee
  word written under 0; none under 2; the fee read from the value in force after the call; `taxClass` left
  unwritten.
- [ ] **Commit** `pqz-tax C14: the taxed entry's readers, disclosure, proof log and fee of the landing`.

### Task C15: The gas pins per form, and no gas condition in the entry

**Closes** PTX-0041 (the token's part), the spec's §8 "Test of this section", its §6.9 "Gas rows" (the forge pins).

**Required properties.** `PqzTaxGas.t.sol` pins, per form class `(S, F, A)` and key class at the default set,
regular and state gas apart (`isolate = true`, the repository's `gas_limit`), and asserts each against its own
limit: a form over either is a red row with its figure, never a skipped one. The entry's code holds no length,
gas or set branch of its own; a proof of 98,305 B is `ProofRejected`. The figures are forge's on the provisional
precompile price and are marked so; they are not the calibration.

**Tests.** `test_twoLimits_perForm`, `test_noGasCondition_inEntry`.

- [ ] **Green:** R-forge; the summary `runs/2026-12-22-pqz-tax-gas.txt` sets each figure beside the spec's §8
  estimate.
- [ ] **Commit** `pqz-tax C15: gas pins of the taxed entry per form`. Pins: `— → new`, each named; the
  `debit_min_gas` family is checked against the cheapest and the dearest taxed form and, if one passes a bound,
  the figure goes to the owner (a set parameter is the owner's).

### Task C16: GC's end

- [ ] **Step 1:** every forge directory at the default set, once: `script/pqz/at-set.sh n2304-kmax4096 test`;
  `gen_faces.py --check`; R-size; R-fmt.
- [ ] **Step 2:** every pin the group moved, old → new, in one commit; the per-set pins are CI's (the other three
  sets run there as a PQZ change: every forge directory).
- [ ] **Step 3:** R-node-eq, R-ck in full, `UR/tests/entries.rs`. Record `runs/2026-12-22-pqz-tax-group-c.txt`.
- [ ] **Step 4: the deploy, and the verifier against the built contract** (opt-in anvil; the link closure changed in
  Tasks C3 and C10, so the deploy runs before anything of Parts D to F deploys): the node's e2e deploy on anvil
  (`scaas-node`, `../scripts/capped cargo test --test e2e -- --ignored`, the deploy cases); then the tests of Task B2
  again in `scaas-pqz-verifier/tests/anvil.rs` against a deployed kind 12 token of class `OFFCHAIN`, with and
  without the opening: a verdict the token accepts, `test_verdict_taxId`'s service side, a disclosure of each leg
  (R-vs with `--test anvil -- --ignored`). Commit `pqz-tax C16: the deploy with the two libraries; the taxed entry
  through the verifier on anvil`.

**As built (2026-12-24), Tasks C8 to C16.** C8 to C15 are one commit, C16 a second one. The tests are
`E/test/as/confidential/PqzTax{.t,Gas.t,Invariants.t,Fixture}.sol`, on the kinds 12 and 13, not `E/test/pqz/`. One mutant
list of five for the group, `TAX_TASK=C16`. The node fills a taxed payment's verdict with `proofSystemIdTax()` already
here, since the row is allow-listed here (the rest of Task F1 stays there). Not run in this group: Step 4's verifier part,
which needs Task B2. The vector test on `proof_pqzl_tax.json` runs at every set. The six router ops of
Task C7 have their SDK gas rows (`pqz_reg`). The other sets' runs: `n2816-kmax65536` complete and green; at `n2048-kmax1024`
and `n2560-kmax16384` `test/pqz` was killed before a result, so their pool gas pins are not re-measured and are `ci-full`'s.

**The two limits, re-measured (review, 2026-12-24):** with op 16 at its own row of the node's schedule in place of a
price interpolated from op 1's, form `(0,1)` with the auditor and two envelopes measures 58,287,684 gas (9,523,524 regular
+ 48,764,160 state; it was 60,831,654) and fits a 60 M block. Forms `(1,1)` do not, as the spec's §8 says; every form fits
100 M. The entry refuses no form for it (PTX-0041; `runs/2026-12-22-pqz-tax-gas.txt`).

## Part D — L3: `ua-rs` (after both build branches are in `dev`)

In the written order: D1, D5, D2, D3, D4, D6, D7, D8, D9. No task of this part edits
a file under `pqz-core/`. Every decrypting or recovering command has
`UR/tests/no_oracle.rs`'s form: the key-use counter at 0 on every refusal, the landed input as the control.

### Task D1: The rule and the class mapping in `ua-rs` (**generic**)

**Closes** PTX-0013 (the reader), PTX-0012 (the builder's names of the rule), PTX-0015 (the mapping and the order
of its three names).

**Required properties.** The evaluation answers every row of `rule.json`, `width` and `classes` included, by the
row alone. The mapping takes the live classes' words in force and a stated rate, a stated pair `(N, T)` or
neither: a rate matches classes whose words are exactly that rate; an amount matches every class whose rule
admits the pair, a T1 class only at its exact tax; it returns all matches and never chooses. With a class named:
not live is `TAX_CLASS_NOT_LIVE`, checked first; live and no match `TAX_NO_MATCHING_CLASS`; a choice still open
`TAX_CLASS_REQUIRED`. The module is under no PQZ feature: the Zether routes read it.

**Tests** (`UR/tests/tax_rule.rs`): every row; one changed cell turns it red; the mapping cases of
`tax_invoice_class_match` that need no build (the rate, the amount inside a T2 range, two matches, T1 at its exact
tax, the order of the three names).

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`TAX_TASK=D1`): the first match taken; the lowest rate taken; a rate matched against a T2
  range; a T1 class accepted for an inexact amount; the match made before the live check.
- [ ] **Commit** `pqz-tax D1: the tax rule and the class mapping in ua-rs`.

### Task D5: The build read's value, the registration evidence, the key cache (**generic**)

**Closes** PTX-0033 "The builder checks the registration proofs itself", PTX-0043 (the builder's side of the build
read; the key cache), PTX-0012 (`TAX_READ_UNVERIFIED`, `KEY_REGISTRATION_UNVERIFIED`).

**Required properties.** The builder takes the read as one value: the assignments, the terms, and per party the
version, the key pointer, `pqzPopHash`, `proven`, the key bytes and, on an opening token, the opening KEM key, with
how it was served (controller call 4). A read not served by the rule, or with an item the payment uses missing,
is `TAX_READ_UNVERIFIED` with nothing encrypted; "none" is an answer and keeps its own name. For each key it
encrypts to: `proven`, else on an `OFFCHAIN` token the stored proof bytes hashed to the record's and verified as
`R_REG` in software over that record path's message; a build without the verifier accepts `proven` alone. The
cache holds public keys and the result of their check, scoped as PTX-0043 states (the registration message, the
proof-system id, the key hash, the proof hash; one chain, one registry), is used only on equal evidence, rehashes
the cached bytes at every use, is written only after the full check with the key hash computed from the fetched
bytes, never caches an assignment, a "latest", an `msig` structure or a negative, drops its entries on a refusal
that names a key or its proof, and holds no secret.

**Tests** (`UR/tests/tax_read.rs`): `tax_registration_checked_before_encrypt`; `tax_key_cache` (every case a
read's value decides; the reorg and node cases in Task E1).

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`TAX_TASK=D5`): the check run after the encryption; an entry keyed by `(ua, scope, version, key
  hash)` alone; an entry used by UA alone; an entry written before the check; cached bytes used without the
  rehash; a hit that encrypts to the read's bytes unchecked; entries kept after `POP_NOT_STORED`; a KEM key taken
  from the cache; a proof verified over a key hash not computed from the fetched bytes.
- [ ] **Commit** `pqz-tax D5: the build read's checks and the key cache in ua-rs`.

### Task D2: The taxed builder, forms without the opening

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** the spec's §6.4 (`ua-rs`: the witness check, the proof, the memo, the digest), PTX-0012
(`BALANCE_BELOW_TOTAL`, `EQUAL_KEYS`, `AMOUNT_RANGE`), PTX-0022 (every build through the guard).

**Required properties.** One facade command builds a taxed payment from named fields and a build read (Task D5's
value): it checks the witness against the rule, (R), then the balance; names an equal pair of the five keys
before proving; encrypts through Task A8's function inside the guard; proves through `pqz-ffi`; returns the
statement, the proof, the arguments of PTX-0031, the memo and what the wallet shows (`N`, `T`, `F` from its own
build; the parties, the class, the terms, the fee floor and `payId` from the typed data). It sends no fee leg for
a fee of 0. A rebuild from another read draws a fresh salt. The answer holds no seed and no witness.

**Tests** (`UR/tests/tax_build.rs`): a payment per form `(0, F, A)` whose statement and proof verify and equal the
contract's view on the vector rows; `tax_balance_below_total`; `tax_equal_keys`;
`tax_rebuild_after_change_fresh_salt`; the command in `no_oracle.rs`'s table.

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`TAX_TASK=D2`): the balance checked before (R); the encryption called outside the guard; a fee
  leg sent for a fee of 0; the salt kept across a rebuild from a changed read.
- [ ] **Commit** `pqz-tax D2: the taxed payment's builder in the PQZ facade`.

### Task D3: The builder on an opening token: openings and the sealed reference

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0020 (`S = 1`) in the signer, PTX-0016 (the builder), PTX-0012 (`EQUAL_OPENING_KEYS`,
`PAY_ENVELOPE_OPENING_TOKEN`, `PAY_ENVELOPE_META`).

**Required properties.** With the opening the builder seals one opening per reader of each group and, when a
`payNo` is given, the reference; it refuses a fee payee whose opening KEM key has the bytes of the payee's, the
tax account's or the auditor's, and accepts an equal pair inside the payment group; asked for an envelope or a
second copy it refuses and offers the reference; a `PayMeta` with a `schema` or a body is refused. Before signing
it says that the tax account's holder and the auditor will read a `payNo`.

**Tests** (`UR/tests/tax_build_opening.rs`): a payment per form `(1, F, A)`, with and without the reference;
`tax_equal_opening_keys`; the two builder refusals.

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`TAX_TASK=D3`): the opening-key comparison dropped; an envelope sealed on an opening token.
- [ ] **Commit** `pqz-tax D3: taxed payments on opening tokens in ua-rs`.

### Task D4: The envelope in `ua-rs`, and the payment KEM record's check (**generic**)

**Closes** PTX-0011 (the builder and the reader), PTX-0043 "The payment KEM key of an envelope", PTX-0012
(`PAY_ENVELOPE_NO_KEY`, `PAY_ENVELOPE_KEY_UNVERIFIED`).

**Required properties.** The builder seals to the version the read's `paymentKemLatest` names and to no other, and
has no option that names one. Before sealing it runs the built check of a stored payment KEM record
(`check_payment_kem_record_current`) for the recipient UA, the family, the version and the key bytes it seals to;
a failed or undecidable check seals nothing and signs nothing. For an `msig` recipient, or one whose quorum has an
`msig` member, the read must say it was agreed by at least three nodes, else `PAY_ENVELOPE_KEY_UNVERIFIED`. A
recipient with no version is `PAY_ENVELOPE_NO_KEY`. Both roles; role 1 off unless asked. Every row of
`envelope.json` is reproduced. On this route the seal is Task A10's, inside the payment guard, reached through
Task D2's command: `ua-rs` adds the choice of the key, the record's check and the reader, and no seal of its own.

**Tests** (`UR/tests/tax_envelope.rs`): the vector rows; `tax_envelope_kem_record_checked`; the cases of
`tax_envelope_version_latest` and `tax_envelope_msig_record_majority` that a read's value decides (the node cases
in Task E1).

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`TAX_TASK=D4`): the check skipped; the highest version number taken; whichever verified record
  was served sealed to; one node accepted for an `msig` recipient; an envelope sealed outside the guard.
- [ ] **Commit** `pqz-tax D4: the payment envelope and its key check in ua-rs`.

### Task D6: `PqzTaxAuth` is signed by a checked call only

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0032 (the signer), PTX-0042 (the digest routes, the typed routes, the checked call).

**Required properties.** The payment's own signing call takes what Task D2 or D3 built, hashes the statement body
and the proof itself, checks the typed data against what it shows and signs under the tax purpose; it takes no
caller's digest. Every route that is told a purpose refuses the tax purpose in the function that refuses the
pool's; every typed route refuses `PqzTaxAuth` by its primary type in the list that refuses the pools' structs; a
refused call signs nothing. `PqzAuth` and its purpose stay on every route they have today.

**Tests** (`UR/tests/tax_sign.rs`): `tax_purposes_refused_on_generic_routes` (table-driven, a counter of
signatures); the `typed_ops.json` rows of Task C9 signed and verified.

- [ ] **Red / Green:** R-ua (with `--test sign_scaas --test wallet_typed`).
- [ ] **Mutants** (`TAX_TASK=D6`): the purpose left out of the digest routes' refusal; the struct left out of the
  typed routes' list; `bodyHash` taken from the caller.
- [ ] **Commit** `pqz-tax D6: the taxed payment's checked signing call; the purpose refused elsewhere`.

### Task D7: The checked member call (**generic**, CLI-SGN-0088)

**Closes** PTX-0044, PTX-0042 (the member path), CLI-SGN-0088's work (1).

**Required properties.** A member call that takes typed data and its `Expect`, and the slot's structure path, and
no digest, structure message or member digest; it checks the struct against the `Expect`, rebuilds the typed
digest, the structure message under the struct's purpose and each level's member message, shows what the
single-key call shows and only then signs; a struct that differs from its `Expect` is refused and the key signs
nothing. For `PqzTaxAuth` it computes `bodyHash` and `proofHash` from the bytes it is handed and tells a cosigner
without the payment's seed that the amounts cannot be opened. The opaque member call is unchanged: no marker, no
API or ABI change. `typed_ops.json` gains the `msig` rows (a member that is an `msig`, each level's member
message).

**Tests** (`UR/tests/tax_member.rs`): `tax_member_checked_call` (on anvil against the registry's
`requireAuthorized`, and as a row forge reproduces).

- [ ] **Red / Green:** R-ua; R-forge `test/metatx/TypedOps.t.sol`; R-ck.
- [ ] **Mutants** (`TAX_TASK=D7`): the member message built for the sibling slot's path; `taxClass` left out of the
  rebuilt struct, each while the true fields are shown.
- [ ] **Commit** `pqz-tax D7: the checked member call beside sign_member`.

### Task D8: Reading: the credit, the reference, the envelope, the sender's recovery

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0016 ("Reading", "a failure to open changes nothing"), PTX-0011 ("Reading"), PTX-0022 (the holder
check on the reader's own leg), PTX-0034 (the reader table; the tail reader), the spec's §7.2.

**Required properties.** A taxed credit is checked by the holder check on its own leg with the leg index; the
reference is read only after the reader's own check of its seed passed and its outcome is recorded, with the
auditor taken from the blob record; a failure of the reference changes neither the outcome, a skip mark nor any
field of the rollover the holder signs but `entriesHash`. The tail reader takes a taxed blob only with `part = 1`
and refuses a fee blob by name, in `ua-rs` and in `clientkeys`. A wallet restored from its mnemonic and state
alone finds each taxed debit, also after a key rotation, and each reference after auditor replacements; a
reference whose envelope's key was replaced is reported unavailable while the amounts are recovered.

**Tests** (`UR/tests/tax_reading.rs`, `CK/test/pqz-proofpath.test.js`): `tail_reader_refuses_fee_blob`,
`tax_sealedref_failure_keeps_holder_check`, `tax_sealedref_failure_same_decisions`,
`tax_restore_after_key_rotation`, `tax_reference_after_auditor_replaced`, `tax_envelope_reopen_key_replaced`; the
reading commands in `no_oracle.rs`.

- [ ] **Red / Green:** R-ua, R-ck.
- [ ] **Mutants** (`TAX_TASK=D8`): the reference read before the outcome is recorded, skipping on failure; the
  token's current auditor taken; `part` ignored by the tail reader; the tail taken from a fixed offset; the whole
  recovery failed when the envelope does not reopen.
- [ ] **Commit** `pqz-tax D8: reading taxed credits, the reference and the envelope; recovery from state`.

### Task D9: Rebuilding a past taxed statement

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0034 "Rebuilding a past taxed statement: the complete inputs", PTX-0035 (the two things not always
in state), R28 (the reader names its source).

**Required properties.** The proven path rebuilds a taxed statement from the six inputs the spec lists and nothing
else, tells the two header lengths by the op tag, takes the mode from the debit record and never from the token's
mode in force, and returns the source of the fee (`log`, `state`, `event`). Under 0 without the receipt it says so
and rebuilds nothing.

**Tests** (`UR/tests/tax_rebuild.rs`): `tax_statement_from_log_after_terms_changed`, `tax_statement_rebuild_chain`,
`tax_statement_rebuild_none_after_fee_change`, `tax_rebuild_fee_source`.

- [ ] **Red / Green:** R-ua (with `--test facade_pqz_proof`).
- [ ] **Mutants** (`TAX_TASK=D9`): the words taken from the state in force; `verifierFee = fee` with a beneficiary;
  the mode taken from the token; each of the five wrong inputs of `tax_statement_rebuild_chain`.
- [ ] **Commit** `pqz-tax D9: the rebuild of a past taxed statement`.

## Part E — L4: the SDK

A task that adds an `SdkError` name regenerates `SDK/bindings/*/generated/` in its commit, for each language of
`SDK/bindings/langs` (CI's job `scaas-sdk-bindings` builds them; `SDK/tests/binding.rs` holds the list).

### Task E1: The build read (**generic**)

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0043 (the serving rule, once per payment, direct reads, the batch, the incomplete read), R24, R31,
the node cases of PTX-0011's version rule.

**Required properties.** One read at one block gives the assignments, the terms and every key item of Task D5's
value, served by a named or a default node alone, or by discovered nodes only in agreement of at least three; one
answer for all of it, never assembled from two nodes or two blocks. An `msig` recipient's payment KEM record and
everything its check reads come from the agreed form only. The read is taken at the first build and kept with the
pending operation (`SDK/src/op/state.rs`); a retry or a rebuild of the same payment reads nothing; it reads again
only after a refusal that names a changed value, when the landed state shows one, or when the record is lost, and
the caller confirms what changed before anything is encrypted anew; a retry through a relayer with another
hidden-fee UA reads that UA's items alone. A missing item or a failed sub-call refuses the whole read. A read may
ask about several accounts in one batch; no item of an account that is no party enters the payment or the cache.
The block is the RPC layer's built default depth.

**Tests** (`SDK/tests/confidential_tax_read.rs`, fake nodes): `tax_key_reads_discovered_node`,
`tax_assignment_false_genuine_keys`, `tax_envelope_msig_record_majority`, `tax_envelope_version_latest`,
`tax_read_once_per_payment`, `tax_read_incomplete`, `tax_read_batch`, the reorg and second-chain cases of
`tax_key_cache`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E1`): one discovered node accepted; the assignment taken from the first node that
  answers; a read at every rebuild; a rebuild from the kept record after a mismatch; an encryption before the
  confirmation; the first payment's record reused for the second; a failed item asked of another node; the missing
  opening KEM key filled from the cache.
- [ ] **Commit** `pqz-tax E1: the one-block build read under the trusted-node or majority rule`.

### Task E2: The payment call

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** the spec's §6.5 (the first call), PTX-0015 ("before it signs"), PTX-0004 (no leg for 0), PTX-0010 (the
default for `payId`).

**Required properties.** One call reads (Task E1), builds (Tasks D2 to D5), shows the review (price, tax, fee,
class with mode and bounds, whether an invoice is signed), signs after the confirmation (Task D6) and submits or
relays. Its token check admits a token with the opening, and an `OFFCHAIN` token of the shared scope, for this entry
alone: the spec's §6.5 pays on opening tokens through the SDK. The refusal of the built ops there
(`PqzOpeningUnsupported`) is unchanged.
On `TaxAccountMismatch`, `TaxTermsMismatch` or `FeeFloorMismatch` it reads again and asks for the signature again,
never silently; on `ConfTaxClassRetired` it maps again. `payId` is on by default with a fresh salt; the envelope,
the second envelope and the sealed reference are off unless asked. The call is listed in `surface.rs`,
`binding_list.rs` and `op/prepared.rs` as their tests require.

**Tests** (`SDK/tests/confidential_tax.rs`, anvil with the verifier fake): the landing per token class; the three
mismatches and the re-sign prompt; no fee leg at 0; `tax_rebuild_after_change_fresh_salt`;
`tax_second_in_flight_refused_then_rebuilt`.

- [ ] **Red / Green:** R-sdk; the anvil tests through `scripts/capped` with `--test e2e -- --ignored` for the
  cases that need a chain.
- [ ] **Mutants** (`TAX_TASK=E2`): a silent re-sign after a mismatch; a fee leg of 0 sent; the envelope on by
  default; the built ops admitted on an opening token.
- [ ] **Commit** `pqz-tax E2: the SDK's taxed payment`.

### Task E3: The invoice's rules, over the decoded request (**generic**)

**Closes** PTX-0015 (the price, the scale, the expiry, the three names through the SDK, the warning, "nothing on
chain"), R30.

**Required properties.** From a decoded request's named fields and the result of its signature check (controller
call 5): a failed signature builds nothing and is never shown as unsigned; an unsigned request builds only after
the caller confirms; the price is the payer's confirmed choice (the suggestion editable beside a rate or no tax
field, required from the caller when absent, fixed beside `tax_amount`: another price is `QrAmountNotAllowed`); an
unscaled suggestion stays editable while an unscaled fixed value is `QrAmountNotScaled`; `now > valid_until` is
`QrExpired` on a fixed clock; a tax field or `meta` on a token with no live class is `QrFieldUnknown` and nothing is built; `payId =
metaPayId(meta)`; a request with neither field offers the live classes and the untaxed payment and chooses
neither. Before paying a `payId` its own record holds as paid the call warns and waits. The calldata, the job and
the verifier request hold nothing of the request but the payee, the token, `payId` and the mapped class.

**Tests** (`SDK/tests/confidential_tax_invoice.rs`): `tax_invoice` (every case that needs no wire bytes; the
others wait, "What waits"), `tax_invoice_class_match`, `tax_invoice_price`, `tax_invoice_nothing_onchain`,
`tax_warns_paid_payId`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E3`): built from a failed signature; a failed signature shown as unsigned; `T` kept
  after an edited price; the amount invoice built at another price; the unscaled suggestion refused at import; the
  amount invoice's values rounded down; a present zero expiry read as none; the refusal at `now ≥ valid_until`;
  the only live class taken unasked; the untaxed payment taken unasked; a pending or cached rate matched; a
  request with `meta` alone built on a token with no live class.
- [ ] **Commit** `pqz-tax E3: the taxed invoice's rules in the SDK`.

### Task E4: The seller's read

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0015 ("The seller"), the spec's §6.5 (the third call), PTX-0035 (the tax words of the landing).

**Required properties.** The call reads the seller's incoming taxed credits and compares each with an invoice: the
reference, the amount opened, `taxClass` from the blob record with the tax words of the landing read from the
landed call (its calldata or the logged header), whether that class matches under those words, and what is known
of the tax paid (`exact`, `opened`, or `bound` with the two bounds), each beside the invoice's value. Without the
landed call it reports `terms not read` and matches nothing.

**Tests.** `tax_seller_match`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E4`): a class id taken from the invoice; the words in force at the read; a bound
  reported as the exact tax; `bound` given on a registry-key token only.
- [ ] **Commit** `pqz-tax E4: the seller compares a landed payment with its invoice`.

### Task E5: Whether a payment fits, from the chain's own limits

**Closes** PTX-0041 (the SDK), R14.

**Required properties.** Before the proof is made the SDK takes, for the payment and not the form alone (its
envelopes or reference, the buyer's signer kind, the proof-store mode, the auditor's epoch), the regular and the
state gas of that chain profile's rows, and requires regular ≤ the per-transaction cap and regular + state ≤ the
block gas limit, both read through the list of nodes, never literals. It refuses `TX_EXCEEDS_CHAIN_LIMIT` with the
two figures and the two limits, makes no proof and names what fits; it never changes the payment. No gas figure
is in code: the rows come from `SDK/gas/`; until Task H2 writes measured rows the tests use rows of their own and
the entry stays listed as unmeasured by the SDK's built rule.

**Tests.** `tax_fit_twoLimits`, `tax_fit_capRead`, `tax_fit_signerAtTheBoundary`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E5`): a literal 60 M; a decision on regular gas alone; a decision on the form alone.
- [ ] **Commit** `pqz-tax E5: TX_EXCEEDS_CHAIN_LIMIT before the proof, from the chain's limits`.

### Task E6: The six setters, and the warning of a collapsed interval

**Closes** the spec's §6.5 (the setter calls), PTX-0005 (the SDK's warning).

**Required properties.** One admin call per setter, direct and through the router, as the built `admin_ua_set_*`
calls are; `SDK/src/admin/delay.rs` holds the sentences of bits 33 and 34. The `minAmt` call warns before signing
when the value leaves an outsider one possible amount against `maxShielded` and the classes in force.

**Tests.** `tax_minAmt_collapse_warns`; one prepared op per setter against its `typed_ops.json` row.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E6`): the warning after the signature; no warning at `minAmt = 1,000`.
- [ ] **Commit** `pqz-tax E6: the confidential tax setters in the SDK`.

### Task E7: The `msig` path signs through the checked member call

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0044 (the SDK), CLI-SGN-0088's work (2) for the SDK.

**Required properties.** An `msig` buyer's taxed payment, and the SDK's `msig` flow for its prepared operations,
sign each slot through Task D7's call; the opaque interfaces are called 0 times.

**Tests.** `tax_msig_uses_checked_call` (a counting signer); CLI-SGN-0088's count over the SDK's `msig` suite.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E7`): a slot signed from a caller's digest.
- [ ] **Commit** `pqz-tax E7: the SDK's msig flow uses the checked member call`.

## Part F — the node

### Task F1: The row's job: named fields, bounds, the verdict under the tax id

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** PTX-0040 ("Row"), PTX-0031 (node JSON), PTX-0021 (the node takes the id from the tax-id view).

**Required properties.** The `ua_metatx` row of Task C10 builds its arguments from the named fields of PTX-0031 in
Solidity's spelling (`taxClass`, `sealedRef`; PTX-0031, controller call 2026-12-26), `pqzAuth`, `proof`, `pqz_verdict`, `pqz_fee`; every decode is bounded by
length and depth; a hex or packed form is `HEX_ARGS_REFUSED`; an unknown field (a `tax_request`, a
`tax_request_sig`) is refused; no new job kind; never on the mesh. The node asks for and attaches the verdict
under the token's tax id, and a renewed verdict takes the same id. To the service it sends the built request
(`token`, `chainId`, `op` with the entry, its args and its `binding`, the statement, the proof, the epoch) and no
other field:
the built service refuses an unknown field (`VerdictRequest`, `deny_unknown_fields`), so the buyer's `pqzAuth` as
the request's own field is sent from the lean service's round on ("What waits").

**Tests** (`scaas-node`): `tax_relay`, `tax_job_fields`, `tax_hex_args_refused`, `tax_verdict_taxId`.

- [ ] **Red / Green:** R-node, R-node-eq.
- [ ] **Mutants** (`TAX_TASK=F1`): `proofSystemId()` read for the verdict; an unknown field ignored; the depth
  bound raised; a field added to the verifier request (the request's bytes are compared with the built shape).
- [ ] **Commit** `pqz-tax F1: the taxed entry's job in the node`.

### Task F2: The fee decision (**generic**)

**Closes** PTX-0040 ("Fee decision"), R10.

**Required properties.** New code of this row on the built rate lookup, comparison and quote. **A job without a
fee leg takes no decision:** it is relayed as the built `ua_metatx` rows are, a fee of 0 included, whatever the
rule and the quote. With a fee leg, and only when the token's fee rule sets `convert = true`, the node requires
the sum below to cover the quote. Only what reaches the operator is counted, as one sum in token base units, converted once and exactly on the sum: the envelope's fee
as the rule states it, `txFee` scaled once when the beneficiary is the operator's UA, the hidden floor
`feeFloor + ⌊feeRateLo·minAmt / 10^6⌋` scaled once when `feePayee` is the operator's UA; never the verifier's fee.
The fee file gains the key `hidden_fee_ua` with its loader, as ZPX-0015 defines the key once for the three
routes: a token's table, `default` or a function's entry; `0x` and 64 hex digits; resolved by NODE-JOB-0037's
order, a function's entry without it taking its token's value; any other shape, and 32 zero bytes, are
`RELAY_FEE_CONFIG` at load. A converting rule that names none counts neither part; a job whose
`feePayee` is another UA is `RELAY_FEE_REFUSED` under a rule that names one. Without a policy the node relays with
no check. `minAmt` and the floors are the values in force at send time, never cached. Of `rule.json` the node
reads the public-floor column only.

**Tests.** `tax_fee_floor_below_quote_refused`, `tax_fee_floor_scale`, `tax_fee_pub_reaches_operator`,
`tax_fee_floor_reads_current_minAmt`, `tax_fee_payee_not_operator_refused`; added by this plan:
`tax_no_fee_leg_relayed_under_converting_rule` (a fee of 0, no fee leg, `convert = true` and a positive quote:
relayed; the control with a fee leg and a floor below the quote is refused) and `tax_hidden_fee_ua_config` (the
key loads in a token's table; a function's entry overrides it and one without the key inherits it; 63 hex
digits, no `0x` and 32 zero bytes are each `RELAY_FEE_CONFIG` at load; the control is today's loader, which
refuses the key).

- [ ] **Red / Green:** R-node; `node.fee.example.toml` holds the key's name and no secret.
- [ ] **Mutants** (`TAX_TASK=F2`): each mutant the spec's tests name (the floor without the scale, without the
  rate, each part decided alone, each part converted alone, the statement's fee word counted, `txFee` for any
  beneficiary, every envelope fee counted, a cached `minAmt`, the floor for an unnamed payee); the quote asked of a job without a fee leg; the token's
  `hidden_fee_ua` read past a function's override.
- [ ] **Commit** `pqz-tax F2: the node counts what a taxed job pays its operator, once`.

### Task F3: Fit, simulation, terminal refusals, never an oracle; the operators' note

**Closes** PTX-0040 ("Never an oracle", "Fit", "Simulation", "Operators' note"), PTX-0041 (the node).

**Required properties.** The node refuses `TX_EXCEEDS_CHAIN_LIMIT` from its own read of the chain; the refusals of
PTX-0009 are terminal for the job and named in its status; the job is never `dead` while a sent transaction may
still land; no code path of the relay decision takes a PQZ or a KEM secret, and two jobs equal in every public
word get the same decision whatever their fee opening holds. `docs/node/job-api.md` and `docs/node/ops.md` carry
the operators' note.

**Tests.** `tax_exceeds_chain_limit_twoLimits`, `tax_terms_mismatch_terminal`, `tax_relay_ignores_opening`; the
e2e on anvil with the verifier fake (`tests/e2e.rs`, `--ignored`).

- [ ] **Red / Green:** R-node; `../scripts/capped cargo test --test e2e -- --ignored <the taxed test>`.
- [ ] **Mutants** (`TAX_TASK=F3`): the terminal refusal requeued; a literal limit.
- [ ] **Commit** `pqz-tax F3: the taxed job's fit, simulation and refusals; the operators' note`.

## Part P — part 2 of the spec: the taxed payout from the pool

Spec: [part 2](../specs/2026-12-22-pqz-pool-taxed-payment.md) (PPX rules), with
[CTR-PQZ-0057](../../decisions/CTR-PQZ-0057.md). Its core work is Tasks PA1 to PA7 in Part A, before the gate
request; its plugin rows are Task B1's. This part holds the rest. **No task of Parts C to F waits for a task
here.** **Tasks PC1 to PC6 are committed on a branch of their own, `pqz-pool-tax`,** made from `pqz-tax`'s head
and kept level with it by merge commits from `pqz-tax`; it merges into `pqz-tax` only with the six tasks
committed and green as a group, and is reviewed on the combined tree before that tree reaches `dev` (Task H6,
else Task H5), so that nothing has to be taken out of a tree that merges. The
gate request, Task PC6's last step, is made from it. What Tasks H1, H2 and H4 say of part 2's entry is done on
the tree that holds the group. A task marked **Waits** is PLANNED: it names the round it waits for and is not started before that round
is merged into `dev`. Every landing control of the contract tasks runs on kind 12 and on kind 13 and with both
hash matrices (Review focus 6).

### Task PC1: The form rule, and `poolTaxPsid()`

**Closes** PPX-0002, PPX-0011 (the token's view). **Needs** Task PA1; no task of Part C.

**Required properties.** The merged form is chosen only when, besides PQP-0003's conditions, feature 23 is not set
at creation (`E/src/pqz/pool/PqzPoolInitLib.sol`); a later disable leaves the form two-step. `poolTaxPsid()`
returns the tax pool id of the token's `hashMatrix`, derived from the stored word as `poolPsid()` is, and adds no
storage. **The scripted fixture does not move:** if a token of `V/pqz-pool/<set>/entries-fixture.json` has
feature 23 and the merged form today, the task stops and reports it, since its rows would change.

**Tests.** `E/test/pqz/pool/PqzPoolInit.t.sol`: `test_form_taxFeature_twoStep`,
`test_form_taxDisabledLater_staysTwoStep`; `PqzPoolEntriesFixture.t.sol` unchanged.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=PC1`): the condition left out; `poolPsid` returned by the new view.
- [ ] **Commit** `pqz-tax PC1: a pool token with the tax feature is two-step; poolTaxPsid()`.

### Task PC2: `PqzPoolPayWithTax`, the output object, the statement and its view

**Closes** PPX-0041 (the struct, the output, the types), PPX-0030 (`ctx` as a bare `hashStruct`), PPX-0014 (the
token's sources of every word). **Needs** Tasks PA7 (the rows of `typed.json` and `stmts.json`), C3, C4, C6 (the
terms and the account in state) and C8 (the blob record's storage).

**Required properties.** The struct's fields, order and Solidity types are PPX-0041's table, the same type for a
word as in Part 1's structs (PTX-0032's table); its type string is generated and its typehash pinned; `ctx` is the
typehash and the encoded fields hashed once, with no domain separator and no `0x1901`. The statement is built by
the token and never taken from calldata: `π` from state, `cw` and `payee` from the step-A record, the term words
from state (the fee words 0 without a fee leg, whatever the floors in force), `envHash` computed, each key from
the registry at the version the struct names, `pk_a` the current key of the auditor of the record's epoch.
`poolPayWithTaxStatement(b, out)` returns the bytes the entry verifies and repeats no authorization or state
check.

**Tests** (`E/test/pqz/pool/PqzPoolTax.t.sol` *new*): `test_PqzPoolPayWithTaxTypehashIsPinned`,
`test_statementView_equalsBuilder` (against `stmts.json` per form), `test_packed_noUnusedBit` (the new fields);
the readers of the `typed.json` rows in forge.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=PC2`): the digest wrapped with the domain; a `uint256` rate; `payee` taken from the
  call; the floors in force written without a fee leg; the auditor's key of step A's block.
- [ ] **Commit** `pqz-tax PC2: PqzPoolPayWithTax, its ctx and the taxed pool statement`.

### Task PC3: `mtxPoolPayWithTax` lands: the two-leg forms, the blob, the record's two flags, event 6

**Closes** PPX-0040, PPX-0020, PPX-0042 (steps 1 to 3 and 8), PPX-0043 (credits, pool records, the main blob,
`terms`, no sender object), PPX-0044 (the record's flags), PPX-0045 (the event), PPX-0031 (on chain). **Needs**
Tasks PC1, PC2, C10 (the shared effects of a taxed blob) and C13 (the envelope's and the reference's checks).

**Required properties.**
- Kinds 12 and 13 declare the entry through `E/script/modules/entries.json` and the generated forwarders; its body
  is in a linked external library (`E/src/pqz/pool/PqzPoolTaxLib.sol`, with a `LinkClosure` pin; it enters the
  shared link closure, `E/script/PqzClosure.sol` and `E/test/helpers/Catalogue.sol`, as Task C3's library did). It is a direct
  call by anyone, by `relayer` alone when one is bound, at a fee of 0 too; not on `mtxSelectors()` or
  `_uaAllowed`; excluded by `_batchable`; open under `PAUSE`; it reads no feature.
- The commit adds the `selector_audit` rows of both kinds, the node's `PLAIN` row and its equality counts, and the
  copy in `UR/src/wallet/entries/` (Global Constraints); the node's own rules are Task PF1's. The node's test
  `a_shared_pool_entry_names_its_contract` pins the pool entries both families name: it gains `mtxPoolPayWithTax`
  in the commit that gives the entry its second family, here or in the Zether plan.
- Steps 1 to 3 and 8 of PPX-0042: the pool's common checks, a live class, the record known and unconsumed, the
  link landed, the relayer, `feeB`'s rules; on a `PRECOMPILE` token `PQZ(17, statement ‖ proof)`, on an `OFFCHAIN`
  token a verdict whose id is `poolTaxPsid()`.
- Effects: one pending slot per leg with the built `Credited`; the record consumed; the nullifier record's
  `outBlob` and epoch; spend log event 6; `totalShielded −= feeB` and `feeB` to its recipient; the main blob in
  PPX-0043's layout with `terms` and a zero `ownTag`, no sender object on either key class; `taxedBlob` with
  `pool` set; `PoolPaidWithTax` with no amount but `feeB`.
- Step A's statement, typehash and `ctx` of a payment that ends taxed equal the built vector's.

**Tests** (`PqzPoolTax.t.sol`): `test_stepA_thenTaxedStepB`, `test_taxedThenUntaxed_consumed`,
`test_untaxedThenTaxed_consumed`, `test_stepA_unchanged`, `test_direct_anyone`, `test_relayerBound`,
`test_feeModeA_lands`, `test_batch_refused`, `test_openUnderPause`, `test_verdict_idBound`,
`test_class_named_lands`, `test_entry_takesNoRequest`, `test_sellerWithoutPqzKey_refused`,
`test_observer_cannotFinish`, `test_events_noAmount`, `test_spendLog_event6`, `test_supply_feeBOnly`,
`test_credits_oneSlotPerLeg`, `test_blob_noSenderObject`, `test_terms_readAfterChange`,
`test_noFeeLeg_floorsInForce_wordsZero`, `test_sameStateBothRoutes`, `test_zeroTax_lands_slotTaken`.

- [ ] **Red:** the landing control; expected: no such selector.
- [ ] **Green:** R-forge (with `test/modules/*`, `SelectorAudit.t.sol`, the built `test/pqz/pool/*` unchanged),
  R-node-eq, R-ua `--test entries`, R-size.
- [ ] **Mutants** (`TAX_TASK=PC3`): `poolPsid` passed to the verdict check; the selector left out of
  `_batchable`; the entry behind `requireFeature(23)`; `terms` left out; the zero `P(v_f)` written; `pool`
  written false; event 5 written for 6.
- [ ] **Commit** `pqz-tax PC3: mtxPoolPayWithTax lands, two legs`. Pins: sizes of the faces and modules touched
  old → new; the node's counts old → new.

### Task PC4: The class, the parties, the seats and the payee's read; what can change between the steps

**Closes** PPX-0042 (steps 4 to 6), PPX-0021, PPX-0031 (bound by `ctx`), PPX-0012 (the token's key rule),
PPX-0046 (the token's names), PPX-0001 (the configuration serves both entries). **Needs** Tasks PC3 and C11 (the
comparisons with state, used unchanged).

**Required properties.** Every refusal leaves the record unconsumed. The class, the account and the terms are
compared with state by PTX-0009's checks, with `payee` the record's recipient. The parties are pairwise distinct,
none a reserved id, each a registered PQZ holder at the version the struct names, none the auditor of the record's
epoch; the four keys are pairwise distinct by `_distinct` and, on a `PRECOMPILE` token, each read through
`_usable`. The tax account and a non-zero fee payee take the fee-leg seat by `_feeRecipient` at every payment,
never through `_regFeeTo`; the payee and `feeB`'s recipient go through the untaxed step B's one call
(`_deferred`), so both forms refuse and redirect alike. No tax configuration action adds a hold to the untaxed
step B.

**Tests** (`PqzPoolTax.t.sol`): `test_class_unknownOrRetired_refused`, `test_wordsOfAnotherClass_refused`,
`test_class_boundByCtx`, `test_ctx_eachFieldBound`, `test_relayer_cannotSwap`, `test_equalParties_refused`,
`test_keyReused_eachPair`, `test_unprovenKey_precompileToken_refused`, `test_creditSeats_pool`,
`test_payee_readAsUntaxed`, `test_refusalOrder`, and the seventeen `test_between_*` tests of PPX-0021
(`…classTightened_oldProofRefused_newSplitLands`, `…accountChanged`, `…minAmtRaised`,
`…featureDisabled_taxedStillLands`, `…lastClassRetired_thenDisabled_untaxedLands`,
`…announcedMaturesAfterDisable`, `…featureDisabled_otherSettersOpen`, `…allClassIdsUsed_taxedClosed`,
`…noHolderNoAdmin_taxedClosed`, `…verifierRevoked_bothFormsHeld`, `…secondClassAdded`, `…classRetired`,
`…payeeDenied_bothForms`, `…taxAccountIsEpochAuditor`, `…keyRotated`, `…linkPending`); the backstops no entry
sequence reaches, with the record written by the test's own storage write; among them, named,
`test_zeroPayee_refused` (a record whose recipient is 0) and `test_zeroTaxAccount_refused` (the account's slot
zeroed), each `AccountNotRegistered` with the record unconsumed beside the landing control: the decoder of op 17
admits both zero words, so the token is the only guard.

- [ ] **Red:** each negative beside the landing control of Task PC3.
- [ ] **Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=PC4`): each field of `PqzPoolPayWithTax` dropped from the type string in turn, one
  mutant per field, killed by its case of `test_ctx_eachFieldBound` (where a state check refuses first, the
  record names that refusal); `_distinct` left out; the fee
  payee's seat through `_regFeeTo(feePayee, feeB)`; the seat left off the tax account; the payee's read left out;
  the payee read only when a fee is redirected; the untaxed step B behind a live class; the words of the disable
  kept after an `eta`; a retired id set again; the taxed entry without the verdict check.
- [ ] **Commit** `pqz-tax PC4: the taxed pool payout's checks, and every change between the steps`.

### Task PC5: The fee leg in both group forms, the opening token, the references, the blob on every form

**Closes** PPX-0012 (the forms on chain), PPX-0041 (the output's optional fields), PPX-0042 (steps 3 and 7),
PPX-0043 (offsets, sizes, the fee blob, the ceiling). **Needs** Tasks PC4, C12 (the fee blob) and C13.

**Required properties.** With a fee leg the record's `feeB` is 0, else `PoolFieldForMode()`. On a registry-key
token the fee leg is in the main blob where the set's bound holds three legs (`feeShared`, `n = 2 + f + A`), else
in the fee blob of PTX-0034; on an opening token always in the fee blob, with the openings and `openingsHash`.
An opening or `openingsHash` on the wrong token class is `PoolFieldForMode()`; a field its form does not use is
`BadPayload`. Every object sits at the offset PPX-0043's table gives from the record's flags; the build assert of
Task C13 covers these blobs at every set with a pool.

**Tests** (`PqzPoolTax.t.sol`): `test_feeLeg_withFeeB_refused`, `test_unusedField_refused`,
`test_openingsHash_bound`, `test_blob_layout`, `test_tail_onEveryForm`, `test_blobSize_underCeiling`,
`test_noGasCondition_inEntry`; `test_keyReused_eachPair` and `test_creditSeats_pool` completed for the shared
group and for two groups.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=PC5`): `feeShared` written for a fee blob; `n` without `f`; the openings left out of
  `openingsHash`; a fee leg admitted beside `feeB ≠ 0`.
- [ ] **Commit** `pqz-tax PC5: the taxed pool payout's fee leg, openings and references`.

### Task PC6: The built readers on a taxed pool blob, disclosure, the scripted entries, the gas pins

**Closes** PPX-0044 (the three built paths, disclosure, the reader table on chain), PPX-0045 (the reads), the
spec's §9.9 (`entries.json`), its §9.10 "Gas rows" (forge) and the test of its §10. **Needs** Tasks PC5 and C14
(the readers' branch on the record, extended here).

**Required properties.** `transferCiphertextHash`, `transferEntry` and disclosure read the record before `rOf`;
with `pool` set `R` is the blob's first `Z` bytes from the record's flags, and a blob with `part = 0` goes to
`rOf` unchanged. Disclosure finds leg 2 in the main blob when `feeShared`, else in `other`; a copy's window is
the leg's index in its group; on a registry-key token kinds 0, 1 and 2 as PPX-0044 states, on an opening token
kind 0 only. **The scripted entries:** `PqzPoolEntriesFixture.t.sol` and `pqz-pool-vectors entries` write, per
form, step A then the taxed step B with the blobs and the record, and on an `OFFCHAIN` fixture the verdict under
each tax pool id beside the refused one under `poolPsid`; the existing rows are byte-identical. **The gas pins:**
`PqzPoolTaxGas.t.sol` per form `(S, F, G, A)` at the default set, regular and state apart, each against its own
limit, a form over either a red row with its figure; `E/test/vectors/pqz-pool-gas/<set>.json` rows.

**Tests.** `test_builtReaders_onTaxedPoolEntry`, `test_taxedBlob_record_pool`,
`test_disclosure_taxedPoolEntry_byRecord`, `test_reads_recoverWithoutEvents`, `test_feeBlob_readByAddress`,
`test_seller_checksTaxed`, `test_twoLimits_perForm`; `PqzPoolTaxInvariants.t.sol`; `PC/ffi/tests/pool_entries.rs`
on the new rows; the wrappers' readers of `entries.json` where they pin a count.

- [ ] **Red / Green:** R-forge, R-size; `pqz-pool-vectors entries` at the three pool sets (generation), then
  R-vec at the default set. With these rows the files the gate reads are final (controller call 10).
- [ ] **Mutants** (`TAX_TASK=PC6`): a taxed pool blob sent to `rOf`; the window fixed at 0; the window taken as
  the leg index; leg 2 looked for in `other` when `feeShared`; the fee blob's record left unwritten.
- [ ] **Commit** `pqz-tax PC6: readers, disclosure, scripted entries and gas pins of the taxed pool payout`.
  Pins: gas `— → new`; `entries.json`'s `inputs` words old → new.
- [ ] **Group end** (GP): every forge directory at the default set once, `gen_faces.py --check`, R-size,
  R-node-eq; every pin moved, old → new; the other sets on CI as a PQZ change; the node's e2e deploy on anvil
  (the link closure changed in Task PC3).
- [ ] **The one gate request:** when Tasks A1 to A14, PA1 to PA7, Part C and PC1 to PC6 are committed and
  `pqz-pool-l3-build` is merged in, ask the owner for the push of the commit to `pqz-gate/pqz-tax` (the secret
  scan first, as its own step). Its table and URL go to `runs/<date>-pqz-gate-<sets>-summary.txt`; a red is a
  finding, fixed after, and restarts the gate.

**As built (2026-12-24), Tasks PC1 to PC6.** One commit on the branch `pqz-tax-contract`, not `pqz-pool-tax`. The entries are in
module `O` over the linked library `PqzPoolTaxLib`, which also holds the canonical check, the live class, the record, the
terms and the parties: with them in the module it was over the module size line. The record's two flags are in `part`
(`PART_POOL`, `PART_FEE_SHARED`), no new slot. Tests: `PqzPoolTax{.t,Gas.t,Fixture}.sol` on the kinds 12 and 13,
`PqzPoolInit.t.sol` (the form rule), `PqzPoolTyped.t.sol` (the `ctx` rows); the node's plain row `mtxPoolPayWithTax`, its
job kind is Part P's. The gas rows are pinned in `PqzPoolTaxGas.t.sol`, not in `pqz-pool-gas/<set>.json`
(`runs/2026-12-22-pqz-pool-tax-group.txt`). One mutant list of five, `TAX_TASK=PC6`.

**Built after it (2026-12-24):** the scripted entries at `n2304-kmax4096` (six taxed tokens in `entries-fixture.json`, the stage
`pqz-pool-vectors entries`, `pool_entries.rs`, landed by `PqzPoolTaxRows.t.sol`); `PqzPoolTaxInvariants.t.sol`; the four
`test_between_*` cases left (the revoked verifier, all class ids used, no holder and no administrator, the open setters);
`deploy.sh` and the kind 13 release on anvil with `PqzPoolTaxLib`. A second mutant list of five, `TAX_TASK=PC6b`.

**After the pre-merge review (2026-12-24):** `PoolPaidWithTax` in both faces' ABI; the pools' ids refused by name as a hidden fee
payee; key versions other than 0, the auditor's epoch on both blobs, every disclosure kind and the registry's outage tested. A
third mutant list of six, `TAX_TASK=PC6c`.

**Not done of PC1 to PC6:** the scripted taxed tokens and the pool gas pins at the other sets (`ci-full`); a taxed proof through
the verifier service on anvil (Task B2); the gate request (the owner's push).

### Task PD0: The built holder check never turns a credit it cannot parse into a skip

**Closes** PPX-0062 requirement 2. **Needs** nothing of this plan for its two guard cases; Task PC5 for the
end-to-end controls.

**Required properties.** The built check of an op 1 credit (`UR/src/pqz3k/handle.rs`, over
`pqz_ffi::opening::check_recipient`) answers "not checked", an input error, for a slot whose offsets are not op
1's and for a blob that is not op 1's exact length with its `n` of 1 or 2, also for a blob shorter than the
layout, before any slice is taken; only a check that ran and failed is a skip. If the built check lacks either
guard the task adds it, in `ua-rs` alone.

**Tests** (`UR/tests/pqz3k.rs`): `pool_tax_unknown_blob_never_skips`: each guard on an op 1 fixture valid but for
that guard (the offsets moved; one opening's length appended), told from its mutant by `Accepted` against the
input refusal; the short blob; the bad-opening skip as the separate control; a length test over every set and
form that no taxed blob has an op 1 blob's length. The taxed credits of each opening form are added as controls
once Task PC5's fixtures exist.

- [ ] **Red / Green:** R-ua `--test pqz3k`.
- [ ] **Mutants** (`TAX_TASK=PD0`): the offset check removed; the length comparison removed.
- [ ] **Commit** `pqz-tax PD0: the op 1 holder check refuses what it cannot parse, never skips it`.

### Task PD1: `ua-rs`: the checked build of the taxed step B — **Waits**

**Waits for** the PQZ pool's L3 round ([plan](2026-12-09-pqz-anonymity-l3.md)) merged into `dev`: the pool module
of the PQZ facade, its handles and tiers and its proving commands do not exist in `dev`
(`clients/ua-rs/src/facade/` holds no `pqz_pool`). **Needs** Tasks D1, D4, D5, PA5 to PA7 and PC6.

**Closes** PPX-0013 (`seed_pay`, the salt, the checks on the read's answer), PPX-0030 ("one path proves op 17"),
PPX-0046 (the builder's names), PPX-0031 (the class from the invoice), the spec's §9.4.

**Required properties.** One named-field command on the spend handle builds the statement, `ctx` and the witness
itself and proves op 17; no other export reaches the op 17 prover with a `ρ_w` the handle derived, and no route
signs `PqzPoolPayWithTax`. `seed_pay` by the spec's derivation; the salt fresh per build from the prover's own
source, a failed or all-zero host source refused; no release build takes a caller's salt. The read's value is
Task D5's with this route's assignments; the registration check, the envelope's record check (Task D4, family 2)
and `EQUAL_OPENING_KEYS` run before anything is encrypted; a seller's bundle that differs from the read is not
used. The class is the one Task D1's mapping gives for the invoice (PTX-0015 as merged governs; question 11). A
split is searched only after a candidate passed line by line; `POOL_TAX_SUM` names the ways out. A fee leg asked
for on a step A with `feeB ≠ 0`, and `feeB ≠ 0` asked for with a fee leg, are each `POOL_TAX_FEE_MODE` before
anything is encrypted or proven, on a new step A and on one already landed.

**Tests** (`UR/tests/pqz_pool_tax_build.rs`): `pool_tax_key_registration_checked`, `pool_tax_salt_source`,
`pool_tax_envelope_kem_record_checked`, `pool_tax_key_cache`, `pool_tax_equal_opening_keys`,
`pool_tax_equal_keys`, `pool_tax_fee_mode` (both directions and the landed step A, each beside its control: a
fee leg with `feeB = 0`, `feeB ≠ 0` without one), `pool_tax_no_split_refused`, `pool_tax_view_handle_refused`,
`pool_tax_only_checked_build_proves`, `pool_tax_no_generic_signing`, `pool_tax_bundle_not_evidence`,
`pool_tax_class_from_invoice`; the `derive.json`, `typed.json` and `rule.json` (`pool`) rows.

- [ ] **Red / Green:** R-ua. **Mutants** (`TAX_TASK=PD1`): step A's salt taken; a constant salt when the source
  fails; the check left to the verifier service; op 17 admitted on the generic prove; the seller's key from the
  bundle alone; the fee-mode refusal left to the token. **Commit** `pqz-tax PD1: the checked build of the taxed pool payout`.

### Task PD2: `ua-rs`: the values of the one confirmation — **Waits**

**Waits for** the PQZ pool's L3 round, as Task PD1. **Needs** Task PD1.

**Closes** PPX-0030 (the confirmation, the auditor's line, the fee warning), PPX-0031 (the paid-`payId` warning),
PPX-0050 (the count's rule and wordings, from the pages the caller hands in).

**Required properties.** The builder prepares both steps and the link, returns every value to show and proves and
encrypts nothing before the caller's confirmation carries them back unchanged (`PolicyRefused` on a difference).
The returned values cover every field of the three structs but `openingsHash` and `linkHash`, the pinned list of
fields derived afterwards; no caller supplies either. It warns when `F` is above the quote or, without one, above
the public floor, and before a `payId` its own record holds. The feasible-set count follows PPX-0050 (rules 1 and
2 as the public; one taken away per foreign ragequit entry; the two wordings of a count of one; unknown without
the snapshot).

**Tests** (`UR/tests/pqz_pool_tax_confirm.rs`): `pool_tax_shown_values_complete`, `pool_tax_warns_paid_payId`.

- [ ] **Red / Green:** R-ua. **Mutants** (`TAX_TASK=PD2`): `feePayee` left out of the shown values; either hash
  computed for the confirmation. **Commit** `pqz-tax PD2: the values of the taxed pool payment's confirmation`.

### Task PD3: `ua-rs` and `clientkeys`: reading a taxed pool credit and the payer's own payment — **Waits**

**Waits for** the PQZ pool's L3 round, as Task PD1 (its reading calls and scan inputs). **Needs** Tasks D8, PD0
and PC6.

**Closes** PPX-0044 (the readers off chain, by the record), PPX-0013 (the payer reads by re-encryption; what the
reference recovers), PPX-0051, PPX-0062 (the reader this round adds).

**Required properties.** A reader keyed by its own UA reads `taxedBlob` of the slot's blob before it parses, takes
the opening of its role and the auditor of the landing from the record, and passes the holder check; a failure of
the reference changes neither the outcome, a skip mark nor the rollover's intent. The payer and a full view
handle read their own payment after their re-encryption under `seed_pay` equals the stored bytes, never on the
zero `ownTag`, and use no recipient's KEM secret; a view handle refuses to prove. `clientkeys` reads a blob by
its record.

**Tests** (`UR/tests/pqz_pool_tax_read.rs`): `pool_tax_recover_from_state`,
`pool_tax_payer_reads_by_reencryption`, `pool_tax_restore_after_auditor_replaced`,
`pool_tax_reader_checks_record`, `pool_tax_sealedref_failure_keeps_holder_check`,
`pool_tax_sealedref_failure_same_rollover`; the taxed controls of `pool_tax_unknown_blob_never_skips`.

- [ ] **Red / Green:** R-ua, R-ck. **Mutants** (`TAX_TASK=PD3`): a foreign blob accepted on the zero `ownTag`; a
  taxed blob parsed in op 1's layout; the current auditor used; the epoch left out of the fee blob's record.
  **Commit** `pqz-tax PD3: readers of the taxed pool payout`.

### Task PE1: SDK: the read before step A, kept; the continuation — **Waits**

**Waits for** the PQZ pool's L4 round ([plan](2026-12-09-pqz-anonymity-l4.md)) merged into `dev`: the pool's
operation, its sealed pending record and its scan are not built (`clients/scaas-sdk/src/confidential/` holds no
PQZ pool module). **Needs** Tasks E1, PD1 and PD2.

**Closes** PPX-0013 (the build read with this route's assignments, kept and reused), PPX-0030 (the auditor fixed
at landing), PPX-0060 ("then", "between the steps").

**Required properties.** Task E1's read is taken once, before step A, with the seller as the party the
assignment is asked for, and kept with the pending operation beside what the pool keeps for re-proving; the link,
step B, a retry and a rebuild make no call that names a party and none keyed by the payer's `nf`, a blob or
`cw`. A new read, direct and at one block no older than the latest scan that shows the pending record, only when
the record cannot serve; the person confirms what changed. Between step A's landing and step B the landed
record's auditor epoch, from the spend log page, is compared with the kept read's.

**Tests** (`SDK/tests/confidential_pool_tax_read.rs`): `pool_tax_envelope_msig_record_majority`,
`pool_tax_envelope_version_latest`, `pool_tax_key_reads_discovered_node`,
`pool_tax_assignment_false_genuine_keys`, `pool_tax_read_once_kept`, `pool_tax_read_partial_refused`,
`pool_tax_envelope_quorum_at_read`, `pool_tax_auditor_replaced_before_landing`,
`pool_tax_restart_between_steps`.

- [ ] **Red / Green:** R-sdk. **Mutants** (`TAX_TASK=PE1`): the seller's keys read again at step B;
  `poolStepA(nf)` called before a rebuild; a silent rebuild after a refusal; the record's auditor used without
  the comparison. **Commit** `pqz-tax PE1: the taxed pool payment's kept read and continuation`.

### Task PE2: SDK: the operation: the fit of every transaction, the one confirmation, the defaults — **Waits**

**Waits for** the PQZ pool's L4 round, as Task PE1. **Needs** Tasks E3, E5 and PE1.

**Closes** PPX-0060, PPX-0030 (the SDK's side), PPX-0046 (`TX_EXCEEDS_CHAIN_LIMIT`), PTX-0041 on this route.

**Required properties.** Before step A, in the spec's order: the read, the class, the split, the fit of step A,
the link and the taxed step B and of the untaxed step B, the count, the one confirmation. Nothing is sent or
proven before it, step A included. A transaction that does not fit refuses with step A unsent and names what
fits; the confirmation says when only the taxed form fits and when the token's administrator can revoke its
verifier. The SDK never sends the untaxed step B on its own. Step A of a taxed and of an untaxed withdraw differ
in no field but the commitments and the proof.

**Tests** (`SDK/tests/confidential_pool_tax.rs`): `pool_tax_one_confirmation`, `pool_tax_fit_before_stepA`,
`pool_tax_fit_capRead`, `pool_tax_fit_link`, `pool_tax_fit_envelopeCounts`, `pool_tax_warns_untaxed_unfit`,
`pool_tax_warns_verifier_revocable`, `pool_tax_resplit_prompt`, `pool_tax_never_untaxed_silently`,
`pool_tax_invoice_nothing_onchain`, `pool_tax_defaults`, `pool_tax_stepA_same_as_untaxed`. On the pool a `consumed`
row spent nothing (OPL-0010, 2c), so the spent operations that `PayIdPaid` names (`spent` in `pqz_tax.rs`) must ask for
a balance row too, with a consumed pool attempt beside a landed one as the test. The SDK's gas rows per
chain profile for the entry (`SDK/gas/inputs.json`), provisional where they rest on the provisional price.

- [ ] **Red / Green:** R-sdk; the anvil cases with `--test e2e -- --ignored`. **Mutants** (`TAX_TASK=PE2`): the
  fit after step A; two transactions priced on a link token; the untaxed fit not computed; a decision by form
  alone; a default of its own in step A. **Commit** `pqz-tax PE2: the taxed pool payment as one operation`.

### Task PE3: SDK: the scan with event 6, the read set, the feasible-set warning — **Waits**

**Waits for** the PQZ pool's L4 round, as Task PE1 (the spend-log scan of PQP-0117). **Needs** Tasks PD2, PD3.

**Closes** PPX-0044 (the read set and the keys' schedule), PPX-0050 (the warning, the snapshot), PPX-0062
requirement 1, PPX-0045 (the seller's check through the SDK).

**Required properties.** For every event-6 entry of every page, matched or not: the nullifier record, the main
blob, its record, the fee blob where `other ≠ 0`, the keys of the tails and the envelopes' KEM records; a payer
and a non-payer make the same calls. An event value the scan does not know stops the page with a named error.
The warning is counted before step A from the pages held, its snapshot kept per live attempt, a rebuild counted
from the snapshot of the landed attempt, unknown after a restore without it.

**Tests** (`SDK/tests/confidential_pool_tax_scan.rs`): `pool_tax_read_trace_payer_equals_nonpayer`,
`pool_scan_unknown_spend_event_refused` (with its release check on the SDK release that precedes this round),
`pool_tax_feasible_set_warning`, `pool_tax_ragequit_change_warns`.

- [ ] **Red / Green:** R-sdk. **Mutants** (`TAX_TASK=PE3`): only the matched entries' blobs fetched; a tail's key
  fetched for matched entries only; every admitted deposit counted without rule 2; the present tree counted; one
  wording for both singletons. **Commit** `pqz-tax PE3: the scan and the warnings of the taxed pool payment`.

### Task PF1: Node: the row's job, admission by kind, the fee default, never an oracle — **Waits**

**Waits for** the PQZ pool's node round ([plan](2026-12-09-pqz-anonymity-node.md)) merged into `dev`: the unsigned
pool job class, its intake and its claims are not built (`scaas-node/src` holds no `poolNoteOut` and no
`step_b` claim; only the allow-list rows of the pool's entries). **Needs** Tasks F2 and PC3.

**Closes** PPX-0061 ("Row", "When it sends", "Never an oracle", "Fit", "Simulation", the operators' note).

**Required properties.** The row of Task PC3 builds its arguments from PPX-0041's named fields in Solidity's spelling (PTX-0031),
every decode bounded; an unsigned job of class `poolNoteOut`, never on the mesh; admitted only for a token of
kind 12 or 13 whose catalogue version declares the entry. In modes (c) and (d) the floor check of Task F2 is the
default: `feePayee` the operator's hidden-fee UA and the public floor at or above the quote, `pub` being `feeB`
where its recipient is the operator's, else `RELAY_FEE_REFUSED`; a per-token setting of the fee file, off by
default, accepts less. The relay decision takes no secret; the refusals of PTX-0009 and PTX-0015 are terminal.

**Tests** (`scaas-node`): `pool_tax_relay`, `pool_tax_admission_by_kind`,
`pool_tax_unsigned_floor_zero_refused_by_default`, `pool_tax_fee_floor_below_quote_refused`,
`pool_tax_fee_payee_not_operator_refused`, `pool_tax_relay_ignores_opening`, `pool_tax_hex_args_refused`,
`pool_tax_exceeds_chain_limit_twoLimits`, `pool_tax_terms_mismatch_terminal`.

- [ ] **Red / Green:** R-node, R-node-eq. **Mutants** (`TAX_TASK=PF1`): the quote comparison skipped despite a
  converting rule; a kind 4 token admitted. **Commit** `pqz-tax PF1: the taxed pool payout's job in the node`.

### Task PF2: Node: whose verdict, the renewal by lane binding, the shared claim, the dependent job — **Waits**

**Waits for** the PQZ pool's node round, as Task PF1, and for the lean verifier service (a lane-signed
`poolNoteOut` request). **Needs** Task PF1.

**Closes** PPX-0061 ("Whose verdict", "One claim", "Dependent job", "The id is chosen by the entry").

**Required properties.** For this entry the intake check, the verdict request, every renewal and the attached
verdict take op 17 and the token's `poolTaxPsid()`. On an `OFFCHAIN` token a job without a verdict is admitted only with
`relayer` the selected lane; a renewal is made only for a job bound to the lane, whoever supplied the first
verdict, and no request is sent otherwise (`PQZ_VERDICT_EXPIRED`). A job on a `PRECOMPILE` token carries no
verdict and is under neither rule. The taxed and the untaxed step B of a record take the pool's
one `step_b` claim. A child submitted with its parent takes no proof check, verdict request or simulation at
intake.

**Tests.** `pool_tax_verdict_id`, `pool_tax_verdict_needs_bound_lane`, `pool_tax_seller_verdict_not_renewed`,
`pool_tax_stepB_claim_shared`, `pool_tax_child_waits_for_stepA`; the e2e on anvil with the verifier fake.

- [ ] **Red / Green:** R-node. **Mutants** (`TAX_TASK=PF2`): `poolPsid()` taken; an unbound job renewed by the
  lane key; a claim class of its own for the taxed entry; the child checked at intake. **Commit** `pqz-tax PF2:
  verdicts, claims and dependent jobs of the taxed pool payout`.

### Task PV1: The verifier service: one more row of the request map — **Waits**

**Waits for** the lean verifier service ([plan](2026-12-09-pqz-verifier-service.md), its pool entries): the built
service has no pool entry in its request map, no request class and no `requestSig`; its wire is
`{token, chainId, op, statement, proof, pqzVerifierEpoch}` on `/v1/pqz-verdict`. **Needs** Tasks PA6, PC6 and B2.

**Closes** PPX-0063, PPX-0051 (the service).

**Required properties.** Entry `mtxPoolPayWithTax`, op byte 17, class `poolNoteOut`, subject the struct's
`relayer` or the recipient of `poolStepA(nf)` at the pinned block; statement view `poolPayWithTaxStatement`; the
id `poolTaxPsid()`, signed into the verdict; the key list every key the statement names, each checked whatever
the registry holds, `pk_a` the current key of the auditor of the record's epoch. A disclosure of a leg of an
entry whose record has `pool`: the subject is the owner of the selected leg, found by the record (leg 2 in the
main blob when `feeShared`, else in `other`), or the auditor where the entry has copies; role 1 never. The
service's path for op 17 takes no PQZ or KEM secret.

**Tests** (`scaas-pqz-verifier`): the entry's rows for both ids, each verdict landing on its token;
`pool_tax_keys_all_checked`, `pool_tax_disclose_owner_by_record`, `pool_tax_no_decrypt`.

- [ ] **Red / Green:** R-vs. **Mutants** (`TAX_TASK=PV1`): the key list of step B; the payout rule left at "leg-0
  receiver"; leg 2 looked for in `other` under `feeShared`; a KEM secret handed to the service. **Commit**
  `pqz-tax PV1: the verifier service admits the taxed pool payout`.

## What waits (PLANNED)

No task: each line is recorded in its component doc by Task H4, with its reason.

- **The taxed `pay-request`** (PTX-0015's wire form and signature, CLI-QR-0002's Change, the QR spec's §3.2) waits
  for the crate `scaas-qr`, which does not exist, as its vector directory and `pay_request.json` do not (the QR
  spec's status is "nothing built"; controller, 2026-12-22: the slice stays in the QR round). That round adds the
  two tax fields, `meta` and `valid_until` on the amount-hidden path, the digest's four new fields, the rows of
  `pay_request.json` the QR spec lists, `ua-rs`'s checked call for the seller's signature, and the cases of
  `tax_invoice` that need the wire bytes (`QrSignatureInvalid` with the parts framed anew, `QrDigestMismatch`,
  `QrMalformed` for a zero salt and both fields, the salt mutants). Until then Task E3's rules run over the decoded
  fields. Recorded in `docs/clients/scaas-sdk.md`.
- **The CLI, the bindings' screens and the apps** (the spec's §6.6): they depend on the SDK call and on no rule of
  the spec. Task E2 enters the call in `SDK/src/surface.rs` as planned for them; no command is added to
  `clients/scaas-cli`.
- **The `ua-*` wrappers' taxed entry** (the spec's §6.4): each gains it with its own round and reads the same vector
  rows; they follow `ua-rs`'s API, which this round fixes. `ua-c`'s status table and ABI do not move. Recorded in
  `docs/clients/ua-libraries.md`. A wrapper's reader of a shared vector file still moves with the row (Global
  Constraints).
- **The lean verifier service's part** (Part B's list, and the `pqzAuth` field of Task F1).
- **Part 2's upper layers** are tasks of Part P, each with the round it waits for: Tasks PD1 to PD3 the PQZ pool's
  L3 round, PE1 to PE3 its L4 round, PF1 and PF2 its node round (PF2 also the lean verifier service), PV1 the lean
  verifier service. The wrappers' commands, the CLI and the apps for part 2 wait as part 1's do (its §9.4, §9.6).
  The taxed `pay-request` is the same QR slice.

## Part H — operations, measuring, docs, the round's end

### Task H1: Releases, the catalogue, the deploy on a local chain

**Closes** the spec's §6.9 "Releases" and "Catalogue".

**Required properties.** Kinds 12 and 13 with the entry and the setters, and the GovernanceRouter with six ops,
enter the factory's catalogue as new versions through the deploy scripts (the two libraries are in the link
closure since Tasks C3 and C10, and the deploy ran in Task C16); the catalogue rows of kinds 12 and 13 state the taxed
entry, the tax proof ids per set and the `minAmt` setter; a
token's terms hash document names the tax mode at creation where the issuer discloses it. For part 2 (the spec's
§9.10) the same rows state `mtxPoolPayWithTax` and the tax pool ids per set and matrix. A new router address is
a reset of each chain (CTR-GOV-0034's Change): recorded, done by the owner, who also has every deployed contract
verified on the chain's explorer after a deploy. Nothing deployed is upgraded.

- [ ] **Step 1:** the deploy change; the node's e2e deploy on anvil before any merge (`scaas-node` `--test e2e
  -- --ignored`), and `smartcontracts/scripts/deploy.sh evm` on anvil as CI runs it.
- [ ] **Step 2:** any pin the deploy change moves, old → new. R-forge, R-size.
- [ ] **Step 3: Commit** `pqz-tax H1: releases and catalogue rows for the taxed payment`.

### Task H2: The local chains CI does not run, and the gas rows

**Closes** the spec's §6.9 "Gas rows" (the SDK's rows), ARCH-POS-0032's local part.

- [ ] **Step 1:** the local PQZ Nethermind copy with op 16 (the plugin of Task B1, price provisional): a taxed
  payment of each `S = 0` form lands on a `PRECOMPILE` token through the SDK and through the node; EIP-7825's cap
  is enforced there, as forge does not. And once on an `OFFCHAIN` token through the node and the built
  `scaas-pqz-verifier` itself, not the fake: the node's request is one the service accepts.
- [ ] **Step 2:** the per-chain-profile rows of the entry in `SDK/gas/inputs.json` (generated into
  `SDK/gas/reference/`) and `E/test/vectors/sdk_gas/`, with the per-option rows of PTX-0041 (`LOG`, `proofStore`
  2, an auditor epoch other than 0), each marked provisional where it rests on the provisional price; the entry
  leaves the SDK's unmeasured list only for the profiles that have rows.
- [ ] **Step 3: Commit** `pqz-tax H2: local-chain runs and provisional gas rows of the taxed entry`. Record
  `runs/2026-12-22-pqz-tax-local-chains.txt`.
- [ ] **Part 2, once Task PC6 is committed:** on the same copy, with op 17's provisional rows, a taxed pool payout
  of each form that fits lands on a `PRECOMPILE` token of kind 12 and of kind 13 by direct calls of the entries
  (step A, the link where on, the taxed step B), with the proofs of `entries.json`; the SDK's and the node's runs
  follow Tasks PE2 and PF2.

### Task H4: Docs and the register

- [ ] The built rules move to their component docs with the tag BUILT and **UNAUDITED**: `docs/contracts/
  pq-zero-knowledge.md` (CTR-PQZ-0056), `docs/contracts/asset-suite.md` §2.12 (CTR-AS-0032), the component doc that holds the
  governance bits' table (bits 33, 34), `docs/node/job-api.md`, `docs/clients/` (the signer, the SDK), `smartcontracts/vectors/README.md`
  (the `tax/` rows); each decision entry's status; the amended entries of the spec's §10 checked against the built
  code; the PLANNED lines of "What waits"; part 2's built rules (CTR-PQZ-0057; the Change notes of PQP-0028 and
  VS-0003 checked against the built code); **part 2's release order** (PPX-0062), in
  `docs/contracts/pq-zero-knowledge.md` and the operators' note: the reader of Task PD3 and the scan of Task PE3
  are released before any chain's catalogue offers the entry, a tax account or a hidden-fee UA is named only for a
  holder whose wallet has them, the image with op 17 and the chainspec with the complete pool row set go onto a
  chain together, and until Tasks PD3 and PE3 are built the entry is offered on no chain but a local one; and the status of each task of Part P that still waits; `COMPLETED.md`. R-docs, `python3 scripts/decisions_split.py --check`,
  `python3 scripts/features_table.py --check`, `python3 scripts/test_docs_check.py`. Commit `pqz-tax H4: docs of
  the taxed confidential payment`.

### Task H6: Part 1's merge checkpoint

Runs once, before Task H5, when Parts A to F, Tasks H1 and H2 (its Steps 1 to 3) and Task H4 for what is built
are committed and both build branches are in `dev`. It does not wait for Part P. **Part P's contract group merges
with it only whole:** when Tasks PC1 to PC6 are all committed and their group end is green, the branch `pqz-pool-tax` is merged
in first and this task's review covers them on the combined tree; otherwise none of its commits is on the tree that
merges, and the group follows by Task H5. An entry without its checks (Task PC3 without PC4) so never reaches
`dev`. The tasks that wait are PLANNED with their reason (Task H4), and the taxed pool entry is offered on no
chain but a local one until its readers exist (PPX-0062).

- [ ] **Step 1:** Task H5's Step 1 on that tree and its Step 2: part 1's areas, **and every change of part 2
  that the tree holds**, whatever its part: the pool core of Tasks PA1 to PA7 (with part 2's cryptography area),
  Task B1's op 17 rows, Task PD0, and Tasks PC1 to PC6 when merged in.
- [ ] **Step 2:** Task H5's Step 3 without the gate: the full CI run on the branch after the owner's push word.
  **No gate request here.** The one request stays Task PC6's last step, on the final core tree; it is a
  post-check and blocks no merge. If Task PC6 is not committed yet, the request follows on the branch that
  holds it.
- [ ] **Step 3:** the calibration list of Task H5's Step 4 is written for part 1's items (1) to (7); the branch is
  offered for merge at that commit. No merge and no testnet use by an agent.

### Task H5: The review and the round's end

After Task H6 this task covers what Task H6 did not review: Part P's tasks merged since, and whatever changed
after it. `pqz-pool-tax` is merged into `pqz-tax` before Step 1, with Tasks PC1 to PC6 complete.

- [ ] **Step 1:** the review by the skill `scaas-review` ([docs/review.md](../../review.md), ARCH-POS-0022): the
  layer coverage first; one area per layer (core, verification, contract, `ua-rs` with `clientkeys`, SDK, node),
  a cross-layer area, a cryptography area read vertically (the bound rows through Rust, C, wasm32, both
  verifiers; the guard; the two seals; for part 2 its §4 with PPX-0012's hint margin and the cached circuit
  against the rebuilt one), an adversarial area (for part 2 its §5, §6 and §8); a fresh Fable agent, then Codex for the
  cryptography when the owner asks. Each P0 to P2 is verified by a fresh agent before its fix (ARCH-POS-0037).
- [ ] **Step 2:** the whole mutant list once on the final tree; `scripts/format.sh --check` over every language.
- [ ] **Step 3:** the full CI run, dispatched by hand on the branch after the owner's push word (`gh workflow run
  ci.yml --ref pqz-tax -f full=ci-full`), and the pqz gate's record on the final core tree.
- [ ] **Step 4: the calibration list.** No agent starts a timing or gas calibration run. Write
  `runs/2026-12-22-pqz-tax-calibration-list.txt`: (1) per form and set, PQZL proof size, prover time and verify
  time against `MAX_PROOF` 98,304 B and the 60 ms verify criterion, with which the choice of one general pair of
  bound rows is confirmed or brought back with numbers; (2) op 16's precompile price by
  `PC/nethermind/calibrate.sh` on the corpus, replacing every provisional row; (3) the full transaction of each
  form class and key class with no envelope, one, two, or the reference: regular gas against the chain's cap and
  regular + state against the block limit, side by side, and the minimum block gas limit per set and form
  (recorded as CTR-PQZ-0037's Change records it); (4) the verdict path's cost on `OFFCHAIN` tokens; (5) runtime
  and init sizes of kinds 12 and 13 and the router against the size gate; (6) a tax account under load: credits
  per refresh and rollovers per day at a stated rate; (7) the builder's software `R_REG` check in the wallet;
  (8) part 2, the eight items of its spec's §10: op 17's verify time and peak memory per shape, set and matrix
  and its price rows; prover time and memory, native and wasm32; the full transaction of each form with EIP-7825
  enforced, the untaxed step B beside it; proofs for the forms the spike only counted and the bounds at the other
  two sets; the verdict path per quorum; sizes of kinds 12 and 13; the cached verify against the rebuilt circuit
  (controller call 11); the estimator record of the 96-hint instance.
  Then ask the owner for the run and for the other heavy sessions to stop. After it every provisional mark is
  replaced by its measured figure, old → new, in the commits that hold them; a form that fits no chain is a line,
  never a refusal by the token (PTX-0041).
- [ ] **Step 5:** the branch is offered for merge. No merge and no testnet use by an agent; the calibration comes
  before any testnet use.

## The order of work

**Tasks run in the plan's written order, one builder per branch.** A group end runs when every task of its group
is committed. A task's "Needs" line names what it takes from earlier tasks; a "Waits for" line names a round
outside this plan. Two overlaps are kept and no other:

- **Part C on a branch of its own**, made from `pqz-tax`'s head once Tasks A1 to A4 are committed and kept level
  with it by merge commits: Tasks C1 to C7 need nothing later of Part A; Task C8 onward needs Tasks A11 and A12
  (the proof rows), Task C15 needs Task B1 (the provisional price of op 16 its pins rest on) and Task C16's
  Step 4 needs Task B2, each taken by merge. It merges into `pqz-tax` after Task
  C16, before Part D.
- **Part P's contract group, Tasks PC1 to PC6, on the branch `pqz-pool-tax`** (Part P), made from `pqz-tax`'s
  head after Part C merged into it (Task C16) and after Task PA7: Task PC2 onward needs Part C's tasks there.

Everything else is in line: Part A (A1 to A12, PA1 to PA7, A13, A14), Part B, Part C, then, with both build
branches in `dev`, Part D, Part E, Part F, Part H. Of Part P, Task PD0 follows Part D; the tasks marked **Waits**
follow the round each names (PD1 to PD3 the PQZ pool's L3 round; PE1 to PE3 its L4 round; PF1 and PF2 its node
round; PV1 and the verdict side of PF2 the lean verifier service).

**Never in parallel:** two tasks that edit `gen_set.py` or regenerate the pool's vector stages; two tasks that
edit `E/script/modules/entries.json` or `typed_ops.json`'s generator; two heavy runs in one work tree (one fixed
`capped` slot per tree).

## Questions for the spec, answered (2026-12-22)

Each was a place where the spec and the code differed or the spec did not say. None is open; a spec change is the
spec's own commit (`3d33de1c3`).

| # | Question | Answer | Where |
|---|---|---|---|
| 1 | Where the op tag and the forms' codes are pinned: in `pqz-stmt` by hand, as ops 1 to 7 (`pqz-core/stmt/src/lib.rs` `op_tag`), or generated | Generated, as the spec says. The precedent is the pool's tags (`gen_set.py` `pool_layouts`, written into the generated `sets.rs`). The codes too: once, in the generator's output | controller call 7; Tasks A2, A4, A5, A7 |
| 2 | What the tax ids' rows of `id-digests.json` hash | One digest for both tax labels, as the two built PQZL labels share one: the set constants, the eight tax headers, the tag and the codes. The built list of headers is not extended | Task A2 |
| 3 | Op 16's "gas row in `set.toml`" | `set.toml` holds no row per op. The rows are `pqz-core/nethermind/chain/engine-pqz.json`'s; spec corrected | Tasks B1, H5 |
| 4 | `ua-rs` "reads the terms through a list of nodes" | `ua-rs` has no network code. The SDK reads over `clients/scaas-rpc`; `ua-rs` checks the value and how it was served; the serving rule's tests run in the SDK. Spec corrected | controller call 4; Tasks D5, E1 |
| 5 | Which tests of §6.2 run on the built verifier route | All but five, which wait for the lean service (controller, 2026-12-22) | controller call 8; Task B2 |
| 6 | The node and `governance_bits.json` | The node reads no such file; the token checks the create masks; nothing is built in the node for them. The file's readers are `clientkeys`, every `ua-*`, the SDK and forge; spec corrected | Task C2 |
| 7 | The invoice's rows of `pay_request.json` | They wait for `scaas-qr` (controller, 2026-12-22); the spec's §6.8 already says so | "What waits"; Task E3 |
| 8 | The SDK refuses opening tokens for the built ops | It admits them for the taxed entry alone; the spec's §6.5 pays on opening tokens through the SDK, so no spec change | Task E2 |
| 9 | The file names of the SDK's gas rows | `clients/scaas-sdk/gas/reference/` (from `gas/inputs.json`) and `smartcontracts/evm/test/vectors/sdk_gas/`; spec corrected | Task H2 |
| 10 | The proof vectors' path at `n2048-kmax1024` | That set's files sit at `smartcontracts/vectors/pqz/` itself: `pqz/[<set>/]`; spec corrected | Task A12 |

Part 2, looked up on 2026-12-22 (spec lines of `docs/superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md`):

| # | Question | Answer | Where |
|---|---|---|---|
| 11 | PPX-0031 (`:972-979`, `:1006-1009`) has the invoice carry `tax_class` and names `TAX_CLASS_NOT_REQUESTED`; PTX-0015 as merged has a rate or an amount and `TAX_NO_MATCHING_CLASS` | PTX-0015 governs: PPX-0001 (`:92`) and PPX-0046 (`:1440-1442`) take it unchanged and the spec never repeats a shared rule. PPX-0031's wording is corrected in the spec's own commit | controller call 14; Task PD1 |
| 12 | The spec's §9.4 (`:1814-1817`): "`ua-rs` … reads go through a list of nodes" | As part 1's question 4: `ua-rs` has no network code; the SDK reads, `ua-rs` checks the value; spec corrected | Tasks PD1, PE1 |
| 13 | §9.9 (`:2067-2070`): "the existing rows of every file do not move", in files whose stages pin each other by sha256 (`clients/clientkeys/scripts/pqz-pool-vectors.mjs:384`, `:414`; `pqz-core/ffi/src/bin/pqz-pool-vectors.rs:623`) | The rows do not move; each file's `inputs` object does, once | controller call 12; Task PA7 |
| 14 | PPX-0063 (`:2008-2011`): class `poolNoteOut`, field `requestSig`, a subject | None is in the built service: its map has ops 1, 2, 7 and the disclosure (`scaas-pqz-verifier/src/lib.rs` `Plan::of`) and its wire has no class and no request signature. The row waits for the lean service | Task PV1 |
| 15 | PPX-0061 (`:1911-1918`): "one `call` row … an unsigned job of class `poolNoteOut`" | The node has the pool entries' allow-list rows (`scaas-node/src/typed.rs` `PLAIN`) and no pool job class, claim or dependent job. The row lands with the entry; the job waits for the node round | Tasks PC3, PF1, PF2 |
| 16 | PPX-0062 (`:2162-2168`): the holder check's two guards are "a requirement of the L3 plan" | The check it names is built in `dev` (`clients/ua-rs/src/pqz3k/handle.rs`), so its guard cases run today | Task PD0 |
| 17 | PPX-0002 changes the form of a token with feature 23: does a built fixture token move | Task PC1 reads `entries-fixture.json` and stops if a merged-form token carries feature 23; the rows of the other tokens cannot move | Tasks 0, PC1 |
| 18 | Part 1's Task A2 said `SET_DIGEST` stays; PPX-0062 (`:2152-2154`) says it moves | It moves: it hashes every constant of `PqzSet.sol` (`gen_set.py` `set_digest`). No reader pins its value. Task A2 is corrected | Tasks A2, PA1 |

## Owner questions

None is open: the gate is asked for once, after Task PC6 (controller call 10).

Asked when they arise: a parameter ruling if a form misses a target at a set (Task A3); a split if a
size line is crossed (controller call 9); a `debit_min_gas` bound a taxed form passes (Task C15). The owner's word
is needed for the push to `pqz-gate/pqz-tax` (Task PC6), for the full CI runs (Tasks H6 and H5) and the calibration (Task H5), and for
each chain's reset with the new router (Task H1).

## Coverage

### Rules

| Rule | Tasks |
|---|---|
| PTX-0001 | A1, A4, C8 |
| PTX-0002 | A1, A5, D1 |
| PTX-0003 | A1, C3 |
| PTX-0004 | A1, C12, E2 |
| PTX-0005 | C4, C11, E6, F2 |
| PTX-0006 | C3 |
| PTX-0007 | C4 |
| PTX-0008 | C2, C6, C11 |
| PTX-0009 | C11, C12 |
| PTX-0010 | A1, C10, E2 |
| PTX-0011 | A10, A11b, C13, D4, E1 |
| PTX-0012 | A1, A8, C11, D1 to D5 |
| PTX-0013 | A1, A5, D1, C11 (the class rows), F2 (the public-floor column) |
| PTX-0014 | C2, C3, C4, C6, C11 |
| PTX-0015 | C10, C11, D1, E2, E3, E4; the wire form and the signature PLANNED ("What waits") |
| PTX-0016 | A10, A11b, C13, D3, D8 |
| PTX-0020 | A4, A5, C10, C12, C13, D2, D3 |
| PTX-0021 | A2, A4, A11, B1, B2, C8, C10, F1 |
| PTX-0022 | A8, A9, A10, A11b, D2, D8 |
| PTX-0023 | A2, A3, A5, A6, A7 |
| PTX-0030 | C9, C10 |
| PTX-0031 | C10, C13, F1 |
| PTX-0032 | C9, C11, D6 |
| PTX-0033 | A8, B2, C8, C11, C12, D5 |
| PTX-0034 | A8, B2, C1, C8, C10, C12, C13, C14, D8, D9 |
| PTX-0035 | C10, C14, D9, E4 |
| PTX-0040 | F1, F2, F3 |
| PTX-0041 | C15, E5, F3, H2 |
| PTX-0042 | D6, D7 |
| PTX-0043 | D4, D5, E1; the registry keeping the scoped KEM record's signature in state (R24) is separate work before the freeze and no task here |
| PTX-0044 | D7, E7; the wrappers and `clientkeys` gain the call later (CLI-SGN-0088's work (2), PLANNED) |
| §6.1 parameter records | A2, A3 |
| §6.2 | A11, B1, B2, C16; the lean service's part PLANNED |
| §6.3 | C1 to C16 |
| §6.4 | D1 to D9; the wrappers PLANNED ("What waits") |
| §6.5 | E1 to E7 |
| §6.6 | PLANNED ("What waits"); the surface entry in E2 |
| §6.7 | F1 to F3 |
| §6.8 | A1, A10, A12, C2, C7, C9, C10, D7 |
| §6.9 | C15, C16 (the deploy), H1, H2, H5 |
| §7.4 | A5, A6, A7 |
| §8 | A3, C15, H5 |

### Tests the spec names

| Tests | Where | Task |
|---|---|---|
| `blockOrder` | `clientkeys` `test/tax.rule.test.js` | A1 |
| `tax_records_present` | `test_gen_set.py` | A3 |
| `tax_block_order`, `tax_len`, `tax_id_serves_only_tax` | `pqz-stmt` | A4 |
| `payment_seed_does_not_open_fee`, `fee_seed_does_not_open_payment`, `tax_enc_equal_keys_refused`, `tax_auditor_windows`, `tax_related_key_leaks` | `pqz-ffi` `tests/tax_groups.rs` | A8 |
| `guard_seals_whole_payment`, `guard_runs_with_zero_seals`, `guard_refuses_reused_seed`, `guard_fingerprint_is_the_sealers`, `guard_full_refuses`, `guard_shared_with_single_transfer` | `pqz-ffi` `tests/tax_guard.rs` | A9 (A10 completes the first) |
| `fee_seed_does_not_open_sealedref`, `sealedref_key_per_payId`, `sealedref_key_apart_from_seed_streams`, `sealedref_same_seed_same_reference_same_bytes`, `sealedref_key_per_context`, `guard_sealedref_samePayId_otherPlaintext_refused` | `pqz-ffi` `tests/tax_envelope.rs`, `tax_guard.rs` | A10 |
| `tax_verdict_id`, `tax_keys_all_checked`, `tax_request_shape_http`, `tax_disclose_owner_by_record`, `tax_leg_owner_lookup_refuses` | `scaas-pqz-verifier` | B2 (C16 on anvil) |
| `tax_request_admission`, `tax_request_auth_both_transports`, `tax_disclose_auditor_by_record` | `scaas-pqz-verifier` | PLANNED with the lean service (Part B) |
| `pqz_path`, `pqz_read`, `confidential_pqz`, `proof_store_over_lane_cap_refused` | `ua-rs`, SDK, node (the built readers under 2) | C1 |
| `test_bit34_msigGrant`, `test_masks_unchanged_otherKinds`, `test_bit34_kinds`, `test_bit21_unchanged`, `test_taxAccount_grantWords_refused`, `test_features_notEnableable`, `test_wrap_underlyingWithBit34_accepted` | `PqzTaxConfig.t.sol`, `GovLeg.t.sol` | C2 (the mapping case of the first: C6) |
| `test_class_modeTable`, `test_class_unusedParam_refused`, `test_class_add_atOnce`, `test_class_seventeenth_refused`, `test_class_tighten_waits`, `test_class_relax_atOnce_clearsPending`, `test_class_maturedPendingFolds`, `test_class_retire_waitsNotice`, `test_class_retire_cancelledBySet`, `test_class_retiredIdNeverReused`, `test_class_changeOneLeavesOthers`, `test_class_missingRole`, `test_class_wrongChainWord`, `test_init_taxRecipientRuleUnchanged` | `PqzTaxConfig.t.sol` | C3 (the payment case of `test_class_retire_waitsNotice`: C11) |
| `test_minAmt_zeroAtCreation`, `test_minAmt_raise_waits`, `test_minAmt_lower_atOnce_clearsPending`, `test_minAmt_maturedPendingFolds`, `test_minAmt_aboveMaxShielded_refused`, `test_minAmt_missingRole`, `test_minAmt_wrongChainWord`, `test_minAmt_feature23_off_frozen`, `test_minAmt_changeLeavesClasses`, `test_configUnchanged`, `test_feature23_off_settersRefused`, `test_feature23_off_pendingMatures` | `PqzTaxConfig.t.sol` | C4 (the payment case of `test_minAmt_raise_waits`: C11; the default account's case of `test_feature23_off_settersRefused`: C6) |
| `test_feeFloor_raise_waits`, `test_feeFloor_lower_atOnce`, `test_feeFloor_bothNonZero_refused`, `test_feeFloor_missingRole`, `test_feeFloor_bit23HolderRefused`, `test_feature33_off_floorsFrozen_feeLegChecked` | `PqzTaxConfig.t.sol` | C4 (the fee-leg part of the last: C12) |
| `test_taxAccount_defaultWhenUnset`, `test_taxAccount_entryWins`, `test_taxAccount_zeroReturnsToDefault`, `test_taxAccount_invalid`, `test_taxAccount_bit34Only`, `test_taxAccount_bit34CannotSetClassOrDefault`, `test_taxAccount_limitedGrant_maxUses`, `test_taxAccount_limitedGrant_validUntil`, `test_class_withoutDefaultAccount_refused`, `test_defaultAccount_zeroWhileClassExists_refused`, `test_feature34_off_mappingFrozen_taxStillPaid` | `PqzTaxConfig.t.sol` | C6 (the payment part of the last: C11) |
| `test_statementView_equalsVerified` | `PqzTax.t.sol` | C8 (completed in C10) |
| `test_PqzTaxAuthTypehashIsPinned`, `test_UAPqzPayWithTaxTypehashIsPinned`, `test_types_oneTable` | `PqzTax.t.sol` | C9 |
| `test_class_buyerNames_lands`, `test_entry_takesNoRequest`, `test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`, `test_batch_refused`, `test_outerStruct_bound`, `test_payId_bound`, `test_verdict_taxId`, `test_verdict_opBound`, `test_events_noAmount`, `test_event_feeOfLanding`, `test_credits_oneSlotPerLeg`, `test_supply_unchanged`, `test_senderRecoversFromState` | `PqzTax.t.sol` | C10 |
| `test_feature23_off_entryRefused`, `test_noClass_paymentRefused`, `test_taxAccount_auditorNamedLater_paymentRefused`, `test_taxAccount_keyRotated_oldProofRefused`, `test_mappingChanged_refused_nothingMoved`, `test_classChanged_refused`, `test_classRetired_refused`, `test_classUnknown_refused`, `test_wordsOfAnotherClass_refused`, `test_pendingMatures_oldProofRefused`, `test_minAmtChanged_refused_nothingMoved`, `test_minAmt_raise_inFlightAboveNew_refused`, `test_minAmt_restored_inFlightLands`, `test_class_relayerCannotChange`, `test_boundRelayer_onlyItLands`, `test_auth_eachBlockWordBound`, `test_auth_wrongPurpose`, `test_equalParties_refused`, `test_staleSenderVersion_refused`, `test_creditSeats`, `test_keyReused_eachPair`, `test_keyReused_precompileToken`, `test_unprovenKey_precompileToken_refused` | `PqzTaxConfig.t.sol`, `PqzTax.t.sol`, `PqzTaxKeys.t.sol` | C11 (`test_creditSeats` and `test_keyReused_eachPair` completed in C12, C13) |
| `test_noFeeLeg_wordsZero`, `test_feeFloorChanged_refused_onlyWithFeeLeg`, `test_blob_feeGroupSeparate` | `PqzTax.t.sol` | C12 |
| `test_envelope_noKemVersion`, `test_envelope_withoutPayId`, `test_envelope_length`, `test_envelope_inBlob`, `test_envelope_onOpeningToken_refused`, `test_sealedRef_length`, `test_sealedRef_withoutPayId`, `test_sealedRef_onRegistryKeyToken_refused`, `test_sealedRef_inBlob`, `test_sealedRef_strippedByRelayer`, `test_unusedField_refused`, `test_blob_layout`, `test_blob_equalLength_formsTold`, `test_blobSize_underCeiling`, `test_tail_onEveryForm` | `PqzTax.t.sol` | C13 |
| `test_taxedBlob_record`, `test_builtReaders_onTaxedEntry`, `test_entryPtr_isMainBlob`, `test_disclosure_taxedEntry_byRecord`, `test_disclosure_eachLeg`, `test_taxedBlob_auditorOfLanding`, `test_proofLog_taxedHeader`, `test_feeOfLanding_option`, `test_reads_recoverWithoutEvents` | `PqzTax.t.sol` | C14 |
| `test_twoLimits_perForm`, `test_noGasCondition_inEntry` | `PqzTaxGas.t.sol`, `PqzTax.t.sol` | C15 |
| `tax_balance_below_total`, `tax_equal_keys` | `ua-rs` | D2 |
| `tax_equal_opening_keys` | `ua-rs` | D3 |
| `tax_envelope_kem_record_checked` | `ua-rs` | D4 |
| `tax_registration_checked_before_encrypt`, `tax_key_cache` | `ua-rs` | D5 (the node and reorg cases of `tax_key_cache`: E1) |
| `tax_purposes_refused_on_generic_routes` | `ua-rs` | D6 |
| `tax_member_checked_call` | `ua-rs` | D7 |
| `tail_reader_refuses_fee_blob`, `tax_sealedref_failure_keeps_holder_check`, `tax_sealedref_failure_same_decisions`, `tax_restore_after_key_rotation`, `tax_reference_after_auditor_replaced`, `tax_envelope_reopen_key_replaced` | `ua-rs`, `clientkeys` | D8 |
| `tax_statement_from_log_after_terms_changed`, `tax_statement_rebuild_chain`, `tax_statement_rebuild_none_after_fee_change`, `tax_rebuild_fee_source` | `ua-rs` | D9 |
| `tax_key_reads_discovered_node`, `tax_assignment_false_genuine_keys`, `tax_envelope_msig_record_majority`, `tax_envelope_version_latest`, `tax_read_once_per_payment`, `tax_read_incomplete`, `tax_read_batch` | SDK test tree (the spec heads them `ua-rs`; controller call 4), the value cases in D4, D5 | E1 |
| `tax_invoice`, `tax_invoice_class_match`, `tax_invoice_price`, `tax_invoice_nothing_onchain`, `tax_warns_paid_payId` | SDK (the mapping itself: D1; the wire-form cases of `tax_invoice`: PLANNED, "What waits") | E3 |
| `tax_seller_match` | SDK | E4 |
| `tax_fit_twoLimits`, `tax_fit_capRead`, `tax_fit_signerAtTheBoundary` | SDK | E5 |
| `tax_minAmt_collapse_warns` | SDK | E6 |
| `tax_msig_uses_checked_call` | SDK | E7 |
| `tax_relay`, `tax_job_fields`, `tax_hex_args_refused`, `tax_verdict_taxId` | `scaas-node` | F1 |
| `tax_fee_floor_below_quote_refused`, `tax_fee_floor_scale`, `tax_fee_pub_reaches_operator`, `tax_fee_floor_reads_current_minAmt`, `tax_fee_payee_not_operator_refused` | `scaas-node` | F2 |
| `tax_exceeds_chain_limit_twoLimits`, `tax_terms_mismatch_terminal`, `tax_relay_ignores_opening` | `scaas-node` | F3 |

Named by the spec without an identifier, each with its task: the `rule.json` rows and the generator's two self-test controls (A1); the decoder negatives of §4.3 (A4, `tax_every_rule_rejects`); `pqzl/rust/tests/tax.rs`'s per-form proofs, per-row negatives and hook provers, through C, wasm32 and both verifiers (A5, A6, A7); the `opening.json` rows and the equal-KEM-key row (A9, A12); the `envelope.json` rows and negatives (A10, D4); the `verify_input`, plugin and `pqz-offchain` rows of op 16 (A11, B1); `pqz-vectors --check` and `pqz_kat.py --check` (A12); the `typed_ops.json` rows (C7, C9, C10, D7); the `selector_audit` rows and the node's allow-list equality (C7, C10); `PqzTaxInvariants.t.sol` (C14); the `guard_sealedref_…_otherContext_refused` case (A10); the SDK flow tests of §6.5 (E2); the node's e2e on anvil (F3); `worstcase_noise.json` unchanged (A12). The verifier-service spec's `tax_request_largest` and `tax_row_lands` wait with the lean service (Part B). Added by this plan (Review Focus): `test_feePayee_isBeneficiary_lands` (C12), `test_shieldIn_paysFromTopUp_bothKinds` (C10), `tax_rebuild_after_change_fresh_salt` (D2, E2), `tax_second_in_flight_refused_then_rebuilt` (E2), `test_noticeZero_inForceAtOnce` (C3, C4), `test_zeroPayee_refused` and `test_zeroTaxAccount_refused` (C11). Added after the Codex review of the plan: `tax_no_fee_leg_relayed_under_converting_rule` and `tax_hidden_fee_ua_config` (F2), the kind 2 cases of `tax_leg_owner_lookup_refuses` (B2), `pool_tax_fee_mode` (PD1).

### Part 2: rules

| Rule | Tasks |
|---|---|
| PPX-0001 | PA2, PA7, PC2, PC4 |
| PPX-0002 | PC1 |
| PPX-0010 | PA2, PA3 |
| PPX-0011 | PA1, PA2, PA6, PA7, B1, PC1 |
| PPX-0012 | PA1, PA3, PA5, PC4, PC5; the builder's and the service's checks PD1, PV1 (waiting) |
| PPX-0013 | PA5, PA7; PD1, PD3, PE1 (waiting) |
| PPX-0014 | PA2, PC2 |
| PPX-0015 | PA3, PA4 |
| PPX-0016 | PA3, PA6, PC3, PC4 |
| PPX-0020 | PC3 |
| PPX-0021 | PC4; the builder's `POOL_TAX_SUM` PD1 (waiting) |
| PPX-0030 | PC2; PD1, PD2, PE1, PE2 (waiting) |
| PPX-0031 | PC3, PC4; PD1, PD2 (waiting) |
| PPX-0040 | PC3 |
| PPX-0041 | PC2, PC5, PA7; the node's JSON PF1 (waiting) |
| PPX-0042 | PC3, PC4, PC5 |
| PPX-0043 | PC3, PC5 |
| PPX-0044 | PC3, PC6; PD3, PE3 (waiting) |
| PPX-0045 | PC3, PC6; PE3 (waiting) |
| PPX-0046 | PA3, PA5, PA7, PC4; PD1, PE2 (waiting) |
| PPX-0050 | PD2, PE3 (waiting) |
| PPX-0051 | PD3, PF1, PV1 (waiting) |
| PPX-0060 | PE1, PE2 (waiting) |
| PPX-0061 | the row PC3; PF1, PF2 (waiting) |
| PPX-0062 | PD0, PA1, PA7 (nothing of the pool moves); PD3, PE3; the release order H4 |
| PPX-0063 | `pqz-offchain` PA6; PV1 (waiting) |
| §9.1 | PA1 to PA7 |
| §9.2 | PA6, B1 |
| §9.3 | PC1 to PC6 |
| §9.4 | PD0; PD1 to PD3 (waiting); the wrappers PLANNED |
| §9.5 | PE1 to PE3 (waiting) |
| §9.6 | PLANNED ("What waits") |
| §9.7 | PC3 (the row); PF1, PF2 (waiting) |
| §9.8 | PV1 (waiting) |
| §9.9 | PA7, PC6 |
| §9.10 | PC6, H1, H4, PE2, B1, H5 |
| §10 | PC6 (the forge pins), H5 (the calibration list) |

### Part 2: tests its spec names

| Tests | Where | Task |
|---|---|---|
| `pool_tax_hint_budget` | `test_gen_set.py` | PA1 |
| `pool_tax_block_order`, `pool_tax_id_serves_only_tax`, `pool_tax_tags`, `pool_tax_len` | `pqz-stmt` | PA2 |
| `groups_per_form`, `auditor_windows` | `pqzh` `tests/pool_tax.rs` | PA3 |
| `pool_tax_cache_equals_rebuild` | `pqzh` `tests/pool_tax_cache.rs` | PA4 |
| `payment_seed_does_not_open_fee`, `rebuild_other_split_fresh_randomness`, `taxed_and_untaxed_seeds_apart`, `pool_tax_related_key_leaks`, `guard_registryKey_noEnvelope_stillGuarded` | `pqz-ffi` `tests/pool_tax_groups.rs`, `pool_tax_guard.rs` | PA5 |
| `Pool_schedule_complete_with_op17_starts`, `Pool_schedule_missing_an_op17_row_refused` | the plugin, `SpecTests.cs` | B1 |
| `test_form_taxFeature_twoStep`, `test_form_taxDisabledLater_staysTwoStep` | `PqzPoolInit.t.sol` | PC1 |
| `test_PqzPoolPayWithTaxTypehashIsPinned`, `test_statementView_equalsBuilder`, `test_packed_noUnusedBit` | `PqzPoolTax.t.sol` | PC2 |
| `test_stepA_thenTaxedStepB`, `test_taxedThenUntaxed_consumed`, `test_untaxedThenTaxed_consumed`, `test_stepA_unchanged`, `test_direct_anyone`, `test_relayerBound`, `test_feeModeA_lands`, `test_batch_refused`, `test_openUnderPause`, `test_verdict_idBound`, `test_class_named_lands`, `test_entry_takesNoRequest`, `test_sellerWithoutPqzKey_refused`, `test_observer_cannotFinish`, `test_events_noAmount`, `test_spendLog_event6`, `test_supply_feeBOnly`, `test_credits_oneSlotPerLeg`, `test_blob_noSenderObject`, `test_terms_readAfterChange`, `test_noFeeLeg_floorsInForce_wordsZero`, `test_sameStateBothRoutes` | `PqzPoolTax.t.sol` | PC3 |
| `test_class_unknownOrRetired_refused`, `test_wordsOfAnotherClass_refused`, `test_class_boundByCtx`, `test_ctx_eachFieldBound`, `test_relayer_cannotSwap`, `test_equalParties_refused`, `test_keyReused_eachPair`, `test_unprovenKey_precompileToken_refused`, `test_creditSeats_pool`, `test_payee_readAsUntaxed`, `test_refusalOrder`, `test_between_classTightened_oldProofRefused_newSplitLands`, `test_between_accountChanged`, `test_between_minAmtRaised`, `test_between_featureDisabled_taxedStillLands`, `test_between_lastClassRetired_thenDisabled_untaxedLands`, `test_between_announcedMaturesAfterDisable`, `test_between_featureDisabled_otherSettersOpen`, `test_between_allClassIdsUsed_taxedClosed`, `test_between_noHolderNoAdmin_taxedClosed`, `test_between_verifierRevoked_bothFormsHeld`, `test_between_secondClassAdded`, `test_between_classRetired`, `test_between_payeeDenied_bothForms`, `test_between_taxAccountIsEpochAuditor`, `test_between_keyRotated`, `test_between_linkPending` | `PqzPoolTax.t.sol` | PC4 (the two-group and shared-group cases of the seats and the key pairs: PC5) |
| `test_feeLeg_withFeeB_refused`, `test_unusedField_refused`, `test_openingsHash_bound`, `test_blob_layout`, `test_tail_onEveryForm`, `test_blobSize_underCeiling`, `test_noGasCondition_inEntry` | `PqzPoolTax.t.sol` | PC5 |
| `test_builtReaders_onTaxedPoolEntry`, `test_taxedBlob_record_pool`, `test_disclosure_taxedPoolEntry_byRecord`, `test_reads_recoverWithoutEvents`, `test_feeBlob_readByAddress`, `test_seller_checksTaxed`, `test_twoLimits_perForm` | `PqzPoolTax.t.sol`, `PqzPoolTaxGas.t.sol` | PC6 |
| `pool_tax_unknown_blob_never_skips` | `ua-rs` `tests/pqz3k.rs` | PD0 (the taxed controls with PD3) |
| `pool_tax_key_registration_checked`, `pool_tax_salt_source`, `pool_tax_envelope_kem_record_checked`, `pool_tax_key_cache`, `pool_tax_equal_opening_keys`, `pool_tax_equal_keys`, `pool_tax_no_split_refused`, `pool_tax_view_handle_refused`, `pool_tax_only_checked_build_proves`, `pool_tax_no_generic_signing`, `pool_tax_bundle_not_evidence`, `pool_tax_class_from_invoice` | `ua-rs` | PD1, waits for the pool's L3 round |
| `pool_tax_shown_values_complete`, `pool_tax_warns_paid_payId` | `ua-rs` | PD2, waits for the pool's L3 round |
| `pool_tax_recover_from_state`, `pool_tax_payer_reads_by_reencryption`, `pool_tax_restore_after_auditor_replaced`, `pool_tax_reader_checks_record`, `pool_tax_sealedref_failure_keeps_holder_check`, `pool_tax_sealedref_failure_same_rollover` | `ua-rs`, `clientkeys` | PD3, waits for the pool's L3 round |
| `pool_tax_envelope_msig_record_majority`, `pool_tax_envelope_version_latest`, `pool_tax_key_reads_discovered_node`, `pool_tax_assignment_false_genuine_keys`, `pool_tax_read_once_kept`, `pool_tax_read_partial_refused`, `pool_tax_envelope_quorum_at_read`, `pool_tax_auditor_replaced_before_landing` | SDK (the spec heads the read tests `ua-rs`; controller call 4) | PE1, waits for the pool's L4 round |
| `pool_tax_one_confirmation`, `pool_tax_fit_before_stepA`, `pool_tax_fit_capRead`, `pool_tax_fit_link`, `pool_tax_fit_envelopeCounts`, `pool_tax_warns_untaxed_unfit`, `pool_tax_warns_verifier_revocable`, `pool_tax_resplit_prompt`, `pool_tax_never_untaxed_silently`, `pool_tax_invoice_nothing_onchain`, `pool_tax_defaults`, `pool_tax_stepA_same_as_untaxed` | SDK | PE2, waits for the pool's L4 round |
| `pool_tax_read_trace_payer_equals_nonpayer`, `pool_scan_unknown_spend_event_refused`, `pool_tax_feasible_set_warning`, `pool_tax_ragequit_change_warns` | SDK | PE3, waits for the pool's L4 round |
| `pool_tax_relay`, `pool_tax_admission_by_kind`, `pool_tax_unsigned_floor_zero_refused_by_default`, `pool_tax_fee_floor_below_quote_refused`, `pool_tax_fee_payee_not_operator_refused`, `pool_tax_relay_ignores_opening`, `pool_tax_hex_args_refused`, `pool_tax_exceeds_chain_limit_twoLimits`, `pool_tax_terms_mismatch_terminal` | `scaas-node` | PF1, waits for the pool's node round |
| `pool_tax_verdict_id`, `pool_tax_verdict_needs_bound_lane`, `pool_tax_seller_verdict_not_renewed`, `pool_tax_stepB_claim_shared`, `pool_tax_child_waits_for_stepA` | `scaas-node` | PF2, waits for the pool's node round and the lean verifier service |
| `pool_tax_keys_all_checked`, `pool_tax_disclose_owner_by_record`, `pool_tax_no_decrypt` | `scaas-pqz-verifier` | PV1, waits for the lean verifier service |

Named by part 2's spec without an identifier, each with its task: the tag hashes and the id rows (PA1); the decoder negatives of PPX-0014 (PA2); the per-row negatives, the `Leg(j)`, `Copy(j)` and `U(g)` cases and the gadget's carry range (PA3); PTX-0022's table-driven guard cases on a pool build (PA5); the op 17 rows of `verify_input`, `pool.rs`, `pool_precompile.rs` and `pqz-offchain`, the wasm32 run (PA6); the `rule.json` section `pool`, `derive.json`, `typed.json`, `stmts.json`, `negatives.json`, `cheat.json`, `max-proof-len.json` rows and each reader's changed-cell test (PA7); `PqzPoolTaxInvariants.t.sol` and the `entries.json` rows (PC6); the one negative per check of PPX-0042 and the backstops (PC4); the service's entry rows (PV1); the node's e2e (PF2). Added by this plan (Review Focus): `test_zeroTax_lands_slotTaken` (PC3), `test_zeroPayee_refused` and `test_zeroTaxAccount_refused` (PC4),
`pool_tax_restart_between_steps` (PE1).

## Execution notes

- A task that cannot state its red (the test passes before the change) stops: the test cannot fail.
- A task that finds the spec and the code differ in a way the answered Questions do not cover stops and reports it
  with `file:line`; it does not choose.
- The estimates of the spec's §8 are not acceptance criteria. A figure far from its estimate is recorded beside it
  and reported.
