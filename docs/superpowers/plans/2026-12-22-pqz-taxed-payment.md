# PQZ taxed confidential payment, part 1 (paid from the confidential balance) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the taxed confidential payment from a PQZ balance on kinds 12 and 13: the shared rule block, the
relation `R_TX_TAX` with its two proof ids, the token entry `mtxConfidentialPayWithTax` and its configuration, and
every layer above it up to the SDK and the node, with the layers that wait named and given their reason.

**Architecture:** bottom-up by layer, each layer clean before the next. The core (`pqz-core`) gains eight forms of one
relation and everything the pqz gate reads, then the gate runs once on that tree. The contract takes the configuration
as linked libraries shared with the later Zether kinds, and the entry as one more PQZ debit behind declared
forwarders. `ua-rs` stays the one signer: a new facade command builds, a checked call signs. The SDK owns every chain
read; the node relays on public words. The pieces the pool route and the two Zether routes reuse are their own early
tasks, marked **generic**.

**Tech Stack:** Rust 1.100.1, C (the oracle), Python 3 stdlib and Sage (the parameter records), Foundry 1.9.0 with
solc 0.8.38, Node (`clientkeys`), .NET (the Nethermind plugin), anvil and the local PQZ Nethermind copy.

**Spec:** [PQZ taxed confidential payment, part 1](../specs/2026-12-22-pqz-taxed-payment.md) (rules PTX-0001 to
PTX-0044), with [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md), [CTR-AS-0032](../../decisions/CTR-AS-0032.md),
[CTR-GOV-0035](../../decisions/CTR-GOV-0035.md), [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md),
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md), and the Changes it makes in the
[verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md#VS-0003) and the
[QR spec](../specs/2026-11-28-qr-payloads.md#taxed-request). The spec is not reopened here: a task cites a rule by
its id and restates only the values a test asserts. The spec is final; its last commit corrects file names and who
makes the build read, the answers of "Questions for the spec" below.

**Status:** PLAN, not started (2026-12-22). Reviewed the same day by a fresh agent: 62 tasks became 55. Task ids are
stable: a merged task's id is not reused (B3 is in B2, B4 in C16, C5 in C4, D10, G1 and G2 in "What waits" and H4,
H3 in H5). Nothing of the spec is built and nothing is measured. Every relation,
derivation, seal and contract path this plan builds is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ only: the Zether routes have their own plans.

**Branch:** `pqz-tax`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`, then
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

**The order assumed.** (1) The spec branch into `dev`. (2) Parts A and B and Tasks C1 to C6 start at once: they
touch no file either build branch changed, but for Task A13's two CI files, where every edit is an added line, and
one comment line of `clients/ua-rs/src/lib.rs` in Task C2.
(3) `pqz-pool-l3-build` into `dev` before Task C7, the first task that adds rows to `wallet/eip712.rs`; if it is not
merged then, Tasks C7, C9 and C10 add their rows at the end of each table and the branch that merges second resolves
an added-lines conflict. (4) `zether-pool-l4-build` into `dev` before Part D starts; Part D and Part E start from a
`dev` that holds both, merged into `pqz-tax` by a merge commit. Part D reuses, and does not rebuild, what PQZ L3
adds for the pool's purposes: the refusal of a purpose that is in no generic list and the list of structs refused
by primary type (the spec's PTX-0042 names both).

**What later plans wait for here.** The PQZ pool route and the two Zether plans take the **generic** tasks as built:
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
- **Interfaces are stated as properties and their tests** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)). No
  task fixes a function signature or a struct layout. The names a task uses are the spec's (entries, views, errors,
  events, typed structs, vector files, test names) and the files it edits.
- **Measuring comes after the code** (owner 2026-12-22). No task waits for a measurement. The precompile's price for
  op 16 is provisional and is marked so in every file that holds it; Task H5 lists the calibration, which needs the
  owner's word and a quiet machine and comes before any testnet use. Contract sizes are read at each build; a
  crossed size line stops the task, and the split is asked of the owner then, with the sizes (controller call 9).
- **Gate once, on the final core tree.** Every edit of `pqz-core/{pqzl,stmt,ffi/src,params}`, of the gate scripts
  and of a file a gate step reads (harnesses, vectors, `negative.json`, the relation counts) is in Part A. A task
  of a later part that finds it needs such an edit stops and reports; the edit goes back to Part A's branch state
  and the gate restarts. The full gate is CI's `pqz-gate.yml`, a post-check: nothing waits for it.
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
- **R-stmt:** `CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml --release
  --offline -j2 --features set-<set> <filter>`.
- **R-pqzl:** from `pqz-core/pqzl/rust`, the cargo command of `gate.sh`'s step `rust` (its `CF` flags at
  `PQZ_SET=<set>`: `-j2 --release --offline --features c-oracle,test-hooks,bench` and the set's feature) with
  `--test <the task's file>`, through `scripts/capped`; then `python3 -I pqz-core/pqzl/params/to_rust.py --check`.
- **R-c:** the step scripts the task's files feed, each through `scripts/capped` with `PQZ_SET=<set>`:
  `pqz-core/pqzl/check_tbox_fixes.sh`, `pqz-core/pqzl/sv/check_sv_fixes.sh`, `pqz-core/pqzl/sv/diff.sh`,
  `pqz-core/pqzl/test/ub_test.sh`, and the bench comparison of step `fnv`.
- **R-ffi:** `CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path pqz-core/ffi/Cargo.toml --release
  --offline -j2 --no-default-features --features pqzl-rust,set-<set>,prove,test-hooks <filter>`; for
  `pqz-offchain`, the same with `--manifest-path pqz-core/ffi/offchain/Cargo.toml`.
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
| GA, the core tree | A1 to A13 | Task A14 |
| GB, verification | B1, B2 | the suites of `pqz-core/nethermind` and `scaas-pqz-verifier`; the anvil run is Task C16's Step 4 |
| GC, the bytecode | C1 to C15 | Task C16 |
| GD, the signer | D1 to D9 | every `ua-rs` test file of this plan both ways, `cargo clippy --locked --all-targets -- -D warnings`, R-ck in full, R-feat |
| GE, the SDK and the node | E1 to E7, F1 to F3 | the SDK's and the node's suites (the node suite alone on the machine), both Clippy passes |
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
| `PC/nethermind/Nethermind.Pqz/`, `Nethermind.Pqz.Test/`, `chain/engine-pqz-provisional-*.json`, `chain/provisional-rows.py` | op 16's rows, provisional | B1 |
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
  `pqz_bench.c`, the wasm runners); whether a gate step reads `PC/nethermind/`.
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
- **The existing ids' rows of `id-digests.json`, their headers, `SET_DIGEST` and every existing generated file are
  byte-identical** before and after (`--all --check` on the tree with the tax specs removed and with them).
- The four ids of a set are pairwise distinct; an unknown or a retired label is refused as today.
- The op tag is computed from its label and equals the spec's value; each form has a code, distinct from every
  built code; both are written once, into the generated files `pqz-stmt`, the Rust core and the C core read
  (controller call 7).
- `id-digests.json` gains one row per tax label, both with one digest, as the two built PQZL labels share one: it
  hashes the set constants the built digest hashes, the eight tax headers, the tag and the codes. The built
  digest's list of headers is not extended, so no existing row moves.

**Tests.** `test_gen_set.py`: new controls `tax: the two labels of a set`, `tax: an existing id's digest row moved:
refused`, `tax: the op tag and the eight codes`; a `PqzSet` test of the four ids.

- [ ] **Red:** the controls; expected `BAD` on each.
- [ ] **Green:** the generator. R-gen, R-fmt.
- [ ] **Mutants** (`TAX_TASK=A2`): the split label hashed for the unsplit id; a tax header folded into the built
  ids' digest; the split id written into `PqzSetIds.cs`; `F` or `A` dropped from the length formula; two forms given
  one code.
- [ ] **Commit** `pqz-tax A2: gen_set.py generates the tax ids, the eight specs and the taxed lengths`. Pins: the
  tax rows of `id-digests.json` `— → new`; every existing row unchanged.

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
- [ ] **Step 2:** R-gen: `tax_records_present` green; `to_rust.py --check`.
- [ ] **Step 3:** record `runs/2026-12-22-pqz-tax-params.txt`: per form and set the proof size `codegen.txt`
  gives beside `MAX_PROOF` 98,304 B and the spec's §8 estimate, and each target's figure. A form over
  `MAX_PROOF` is one line here and no refusal (PTX-0041, R12).
- [ ] **Step 4: Commit** `pqz-tax A3: the taxed forms' parameter files and records at four sets`.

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
- [ ] **Green:** R-ffi `tax_groups`; `--test ffi --test opening` unchanged.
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
- [ ] **Green:** R-ffi `tax_guard`; `--test opening` unchanged (`sealer_refuses_a_repeated_seed_enc`).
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
- `envelope.json` (both roles; section `groupRef`) is written by `CK/scripts/tax-vectors.mjs` and reproduced by
  `pqz-ffi` byte for byte.

**Tests.** `CK/test/tax.envelope.test.js` and `PC/ffi/tests/tax_envelope.rs`: seal, open, the recomputed `payId`;
the negatives of PTX-0011 and PTX-0016, one change each; a pool-delivery key from the same `ss` does not open;
`fee_seed_does_not_open_sealedref`, `sealedref_key_per_payId`, `sealedref_key_apart_from_seed_streams`,
`sealedref_same_seed_same_reference_same_bytes`, `sealedref_key_per_context`;
`guard_sealedref_samePayId_otherPlaintext_refused` and its `…_otherContext_refused`; `guard_seals_whole_payment`
completed.

- [ ] **Red:** both readers against a missing file.
- [ ] **Green:** R-ck; R-ffi `tax_envelope tax_guard`.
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
- [ ] **Green:** R-ffi; the fuzz build (`PC/fuzz/build.sh`) and a 60 s smoke of the new target.
- [ ] **Mutants** (`TAX_TASK=A11`): the split id served on the precompile path; the form's code left out of the
  transcript; `MAX_PROOF` not applied to op 16.
- [ ] **Commit** `pqz-tax A11: op 16 in pqz-ffi and pqz-offchain`.

### Task A12: The proof vectors and their checker

**Closes** the spec's §6.8 for `proof_pqzl_tax.json`, `negative.json`, `opening.json`.

**Required properties.** `pqz-vectors` writes, per set, one row per form (statement, witness, proof), a negative
per decoder rule and per row, and the `opening.json` rows of PTX-0022 (both groups; equal opening KEM keys);
`pqz_kat.py --check` rebuilds every taxed statement independently; `--check` fails on a missing or an extra file;
the existing files are byte-identical, `worstcase_noise.json` among them, and the bench hashes of the built
relations do not move. The rows seed the corpus of the fuzz target `tax_op16`.

- [ ] **Red:** `pqz_kat.py --check` on a hand-made directory without its checker entry: it fails "no checker".
- [ ] **Green:** `PQZ_SET=<set> scripts/capped pqz-core/ffi/vectors/run.sh tax write` at each of the four sets
  (generation), then R-vec at the default set; `git diff --stat` shows only new files and added rows.
- [ ] **Mutants** (`TAX_TASK=A12`): one statement byte changed in a row (the checker); a negative row that the
  verifier accepts (the Rust reader `negative_rows_reject`).
- [ ] **Commit** `pqz-tax A12: proof vectors, negatives and opening rows of R_TX_TAX at four sets`. Pins: existing
  files unchanged; the new files `— → new`.

### Task A13: The gate scripts, the relation counts, CI

**Closes** "every file the gate reads" (AGENTS.md "Gate once").

**Required properties.** Every written relation count and mask moves from the built 16 to the count with the eight
forms, in one commit, in each place Task 0 listed; the `ct` step's prover list holds the tax forms; `fuzz` runs
`tax_op16`; `pqz-gate.yml` and CI's `pqz` job run the new tests; `.github/ci_changes.py` selects, for
`smartcontracts/vectors/tax/`, the jobs of every reader this plan gives the files (`pqz`, `clientkeys`, the
contract, `ua-rs`, SDK and node jobs), all in this one edit, with the script's own test: both build branches
change this file, and a job selected before its reader exists costs nothing.

- [ ] **Red:** `sh pqz-core/gate-controls.sh` with the new counts expected; the selection read from
  `.github/ci_changes.py` for a diff that touches only `smartcontracts/vectors/tax/` (the jobs it prints, by the
  check Task 0 finds for that script).
- [ ] **Green:** both; R-fmt.
- [ ] **Commit** `pqz-tax A13: the gate's relation counts and CI's selection with the tax forms`.

### Task A14: GA's end, and the gate request

- [ ] **Step 1:** at the default set, once: R-gen, R-stmt, R-pqzl (the whole step), R-c, R-ffi, R-vec, R-ck; record
  `runs/2026-12-22-pqz-tax-group-a.txt` (`step | commit | rc | counts`).
- [ ] **Step 2:** no edit of the core paths is left in Parts B to H: walk their "Files" lines; any found is pulled
  into Part A now.
- [ ] **Step 3:** ask the owner for the push of the commit to `pqz-gate/pqz-tax` (the secret scan first, as its own
  step). The gate is a post-check; Part B and Part C do not wait for it. Its table and URL go to
  `runs/<date>-pqz-gate-<sets>-summary.txt`; a red is a finding, fixed after, and restarts the gate.

## Part B — L1: verification

### Task B1: The Nethermind plugin: op 16, a provisional price

**Closes** the spec's §6.2 "Precompile" (the plugin), PTX-0021's "never on the precompile path" for the split id.
**Needs** Tasks A11 (the library's op 16, which the plugin calls) and A12 (the rows).

**Required properties.** The schedule files gain op 16's rows under `PQZL_TAX_ID`, one per statement length of the
four `S = 0` forms per set, each marked provisional (controller call 6); no row exists for the split id, so it
answers zero as a row absent from the schedule does; the plugin's answer for every op 16 row of Task A12 equals
the library's; the start-up checks accept the schedule.

**Tests** (`PC/nethermind/Nethermind.Pqz.Test/`): op 16 rows in `PqzPrecompileTests.cs` and `ScheduleRulesTests.cs`.

- [ ] **Red / Green:** the plugin's test project through `scripts/capped dotnet test`, then `dotnet build-server
  shutdown`.
- [ ] **Mutants** (`TAX_TASK=B1`): a row for the split id; a row keyed without the statement length.
- [ ] **Commit** `pqz-tax B1: op 16 in the Nethermind plugin, price provisional`. Pins: the schedule rows
  `— → provisional figure`.

### Task B2: The verifier service on its built route: the entry's admission, and a leg's owner by the blob record

**Closes** the spec's §6.2 "Verifier service" for the built route and "A disclosure of a leg"; VS-0003's Change (the
row, the lengths, the ids, the keys); PTX-0033's related-key exclusion on `OFFCHAIN` tokens; PTX-0034 (3) for the
service.

**Required properties.** `Plan::of` knows `mtxConfidentialPayWithTax` with op byte 16; the statement's length is one
of the eight of a served set, checked before the id; word 1 is a tax id (`STATEMENT_PROOF_SYSTEM`) and equals the
token's tax id of its opening flag, read from the tax-id view (`PROOF_SYSTEM`); the verdict is signed with that
id; the statement equals the token's taxed statement view on `op.args` at the pinned block; the key list is every
key the statement names, in its order (five with a fee leg and the auditor), each through the built key check;
`op.args` decodes strictly; `MAX_DEPTH` and `body_limit` do not move; the request is the built one and gains no
field. **A disclosure:** for `verifyTransferAmount` the service reads `taxedEntry(entryRef)`; `part = 0` is the
built path unchanged; with `part = 1` leg 0 is the payee, leg 1 the tax account, leg 2 the fee payee only when the
record has `feeLeg`, read from the fee blob's code at the pinned block; the built length-based lookup is never
given a taxed blob; the lookup's own refusal for a leg the record does not have is `UNKNOWN_ENTRY`.

**Tests** (`scaas-pqz-verifier/tests/service.rs`, over the node trait's fake; on anvil in Task C16): `tax_verdict_id`,
`tax_keys_all_checked`, `tax_request_shape_http`, `tax_disclose_owner_by_record`, `tax_leg_owner_lookup_refuses`.

- [ ] **Red:** the five; expected `UNKNOWN_ENTRY` for the first three, and for the two of the disclosure the built
  lookup's answer for a taxed blob.
- [ ] **Green:** R-vs.
- [ ] **Mutants** (`TAX_TASK=B2`): the key list of op 1; the verdict signed with `proofSystemId()`; `MAX_DEPTH`
  raised; the id checked before the length; the taxed blob handed to the built lookup; leg 2 looked for in the
  main blob; leg 2 mapped to `other` without reading `feeLeg`.
- [ ] **Commit** `pqz-tax B2: scaas-pqz-verifier admits the taxed entry and finds a leg's owner by its record`.

**Waits with the lean service** ([its plan](2026-12-09-pqz-verifier-service.md), a task added there):
`tax_request_admission`, `tax_request_auth_both_transports`, `tax_request_largest`, `tax_row_lands`,
`tax_disclose_auditor_by_record`, and the buyer's `pqzAuth` as a field of the node's request (Task F1). Reason: they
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
`msig` clause of the grant check reads `MSIG_HOLDER_BITS`. A grant of 34 takes `validUntil`, `maxUses` and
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
count or an op list of `typed_ops.json` moves with them (Global Constraints).

**Tests.** `GovRouterTypehash.t.sol` (six pins), `TypedOps.t.sol` (six rows), `SelectorAudit.t.sol`;
`CK/test/typed-ops.test.js`; `UR/tests/entries.rs` `table_both_ways("gov_router")`; the node's
`typed_ops_kat_every_entry` and `allow_lists_equal_the_selector_audit_both_directions`.

- [ ] **Red:** the pins against absent constants.
- [ ] **Green:** R-forge, R-ck, R-ua (`--test entries --test wallet_typed`), R-node-eq, R-size.
- [ ] **Mutants** (`TAX_TASK=C7`): the chain word left out of one op's struct; a `uint64` rate in one type string;
  a router twin that charges a fee.
- [ ] **Commit** `pqz-tax C7: six router ops for the confidential tax configuration, and their rows`. Pins: the
  router's runtime size old → new (32,525 B in the baseline; controller call 9); the node's `ROWED`, `EXEMPT` and
  `GOVERNED` counts old → new; `typed_ops.json`'s op count 122 → 128.

### Task C8: The tax ids in the contract, the storage, the statement and its view

**Closes** PTX-0021 (the token's tax-id view), PTX-0033 step 6's statement and "a statement view", the storage of
PTX-0034.

**Required properties.** `E/src/pqz/PqzSet.sol` is the generated file of Task A2, installed, never edited; the
tax-id view returns the id of the token's opening flag. `PqzStorage` is appended after `entryAuditorEpoch` with
the blob record's mapping and the fee-of-landing mapping; nothing existing moves. The statement is built by the
token from state and the arguments: the debit header with the tax op tag, the tax id, words 6, 9 and 10 zero and
the public fee in word 8; the twelve block words, the token's state writing the nine it owns; the body in the
spec's order; `Σ` from state. The view returns exactly the bytes the entry verifies, and equals `pqz-stmt`'s
encoder on the rows of `proof_pqzl_tax.json`.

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
with the argument struct replaced. `typed_ops.json` gains: `PqzTaxAuth` signed by a single PQ key; the outer
struct with the enveloped calldata; a relayed row with a non-zero unbound `relayer` and `feeRecipient` whose digest
equals the zeroed form's. (The `msig` rows are Task D7's.) `clientkeys`, `ua-rs` and forge reproduce each digest;
the node reproduces the outer struct's once Task C10 adds its row.

**Tests.** `test_PqzTaxAuthTypehashIsPinned`, `test_UAPqzPayWithTaxTypehashIsPinned`, `test_types_oneTable`; the
readers of `typed_ops.json` in `CK` and `UR/tests/wallet_typed.rs`.

- [ ] **Red / Green:** R-forge, R-ck, R-ua.
- [ ] **Mutants** (`TAX_TASK=C9`): `uint256 taxFloor`; `uint64 taxRateLo`; `taxClass` left out; `bodyHash` from
  byte 640; a reproducer that does not zero an unbound `relayer`.
- [ ] **Commit** `pqz-tax C9: PqzTaxAuth and UAPqzPayWithTax, pinned, with their typed_ops rows`.

### Task C10: The entry lands: both declared forms, the payment group, the events

**Closes** PTX-0030, PTX-0031 (the struct), PTX-0015 (on chain), PTX-0021 (the verdict's id), PTX-0034 (the sender,
the credits, the main blob without the opening), PTX-0035 (the events), PTX-0010 (no `PayMeta`).

**Required properties.**
- Kinds 12 and 13 declare `mtxConfidentialPayWithTax` in both forms through `entries.json` and the generated
  forwarders; the body is in `PqzTaxLib`, which enters the shared link closure as Task C3's library did. It is on
  `mtxSelectors()` and `_uaAllowed`, refused in the batches, and
  the enveloped form's inner data is byte-identical to the direct calldata, at an outer fee of 0 too.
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
node's equality tests.

- [ ] **Red:** the landing control; expected: no such selector.
- [ ] **Green:** R-forge (with `test/modules/*` and `SelectorAudit.t.sol`), R-node-eq, R-ua `--test entries`,
  R-size.
- [ ] **Mutants** (`TAX_TASK=C10`): the token's own id passed to `requireVerdict`; `PqzTaxAuth` without `taxClass`;
  the entry batchable; `verifierFee` alone emitted as `fee`; the tax account's credit written before the payee's;
  a parameter of a request struct kept.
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

- [ ] **Red:** each negative beside the landing control of Task C10; expected: the call lands.
- [ ] **Green:** R-forge, R-size.
- [ ] **Mutants** (`TAX_TASK=C11`): the feature check removed; only the class's words compared (not `minAmt`); a
  carried `minAmt` below the value in force accepted; a payment marked stale on any change since signing; the
  mode bit of the envelope ignored; `_distinct` left out; the version comparison left out; the seat left off the
  tax account; the tax account's key read without `_usable`; each block word left out of the digest in turn.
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
record's flags; the record is one storage word. A build assert holds each blob under both ceilings at every set.

**Tests.** `test_envelope_noKemVersion`, `test_envelope_withoutPayId`, `test_envelope_length`,
`test_envelope_inBlob`, `test_envelope_onOpeningToken_refused`, `test_sealedRef_length`,
`test_sealedRef_withoutPayId`, `test_sealedRef_onRegistryKeyToken_refused`, `test_sealedRef_inBlob`,
`test_sealedRef_strippedByRelayer`, `test_unusedField_refused`, `test_blob_layout`,
`test_blob_equalLength_formsTold`, `test_blobSize_underCeiling` (also at a ceiling one byte under the largest
blob), `test_tail_onEveryForm`, `test_keyReused_eachPair` (`S = 1`).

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

## Part D — L3: `ua-rs` (after both build branches are in `dev`)

Order: D1 and D5, then D2, then D3 and D4, then D6; D7 beside them; D8 and D9 after D3. No task of this part edits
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

### Task D2: The taxed builder, forms without the opening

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

### Task D6: `PqzTaxAuth` is signed by a checked call only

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
`QrExpired` on a fixed clock; a tax field on a token with no live class is `QrFieldUnknown`; `payId =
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
  the only live class taken unasked; the untaxed payment taken unasked; a pending or cached rate matched.
- [ ] **Commit** `pqz-tax E3: the taxed invoice's rules in the SDK`.

### Task E4: The seller's read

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

**Closes** PTX-0044 (the SDK), CLI-SGN-0088's work (2) for the SDK.

**Required properties.** An `msig` buyer's taxed payment, and the SDK's `msig` flow for its prepared operations,
sign each slot through Task D7's call; the opaque interfaces are called 0 times.

**Tests.** `tax_msig_uses_checked_call` (a counting signer); CLI-SGN-0088's count over the SDK's `msig` suite.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`TAX_TASK=E7`): a slot signed from a caller's digest.
- [ ] **Commit** `pqz-tax E7: the SDK's msig flow uses the checked member call`.

## Part F — the node

### Task F1: The row's job: named fields, bounds, the verdict under the tax id

**Closes** PTX-0040 ("Row"), PTX-0031 (node JSON), PTX-0021 (the node takes the id from the tax-id view).

**Required properties.** The `ua_metatx` row of Task C10 builds its arguments from the named fields of PTX-0031 in
snake case (`tax_class`, `sealed_ref`), `pqzAuth`, `proof`, `pqz_verdict`, `pqz_fee`; every decode is bounded by
length and depth; a hex or packed form is `HEX_ARGS_REFUSED`; an unknown field (a `tax_request`, a
`tax_request_sig`) is refused; no new job kind; never on the mesh. The node asks for and attaches the verdict
under the token's tax id, and a renewed verdict takes the same id. To the service it sends the built request
(`token`, `chainId`, `op` with the entry and its args, the statement, the proof, the epoch) and no other field:
the built service refuses an unknown field (`VerdictRequest`, `deny_unknown_fields`), so the buyer's `pqzAuth` as
the request's own field is sent from the lean service's round on ("What waits").

**Tests** (`scaas-node`): `tax_relay`, `tax_job_fields`, `tax_hex_args_refused`, `tax_verdict_taxId`.

- [ ] **Red / Green:** R-node, R-node-eq.
- [ ] **Mutants** (`TAX_TASK=F1`): `proofSystemId()` read for the verdict; an unknown field ignored; the depth
  bound raised; a field added to the verifier request (the request's bytes are compared with the built shape).
- [ ] **Commit** `pqz-tax F1: the taxed entry's job in the node`.

### Task F2: The fee decision (**generic**)

**Closes** PTX-0040 ("Fee decision"), R10.

**Required properties.** New code of this row on the built rate lookup, comparison and quote. Only what reaches
the operator is counted, as one sum in token base units, converted once and exactly on the sum: the envelope's fee
as the rule states it, `txFee` scaled once when the beneficiary is the operator's UA, the hidden floor
`feeFloor + ⌊feeRateLo·minAmt / 10^6⌋` scaled once when `feePayee` is the operator's UA; never the verifier's fee.
The fee file gains the key `hidden_fee_ua`; a converting rule that names none counts neither part; a job whose
`feePayee` is another UA is `RELAY_FEE_REFUSED` under a rule that names one. Without a policy the node relays with
no check. `minAmt` and the floors are the values in force at send time, never cached. Of `rule.json` the node
reads the public-floor column only.

**Tests.** `tax_fee_floor_below_quote_refused`, `tax_fee_floor_scale`, `tax_fee_pub_reaches_operator`,
`tax_fee_floor_reads_current_minAmt`, `tax_fee_payee_not_operator_refused`.

- [ ] **Red / Green:** R-node; `node.fee.example.toml` holds the key's name and no secret.
- [ ] **Mutants** (`TAX_TASK=F2`): each mutant the spec's tests name (the floor without the scale, without the
  rate, each part decided alone, each part converted alone, the statement's fee word counted, `txFee` for any
  beneficiary, every envelope fee counted, a cached `minAmt`, the floor for an unnamed payee).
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

## Part H — operations, measuring, docs, the round's end

### Task H1: Releases, the catalogue, the deploy on a local chain

**Closes** the spec's §6.9 "Releases" and "Catalogue".

**Required properties.** Kinds 12 and 13 with the entry and the setters, and the GovernanceRouter with six ops,
enter the factory's catalogue as new versions through the deploy scripts (the two libraries are in the link
closure since Tasks C3 and C10, and the deploy ran in Task C16); the catalogue rows of kinds 12 and 13 state the taxed
entry, the tax proof ids per set and the `minAmt` setter; a
token's terms hash document names the tax mode at creation where the issuer discloses it. A new router address is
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

### Task H4: Docs and the register

- [ ] The built rules move to their component docs with the tag BUILT and **UNAUDITED**: `docs/contracts/
  pq-zero-knowledge.md` (CTR-PQZ-0056), `docs/contracts/asset-suite.md` §2.12 (CTR-AS-0032), the component doc that holds the
  governance bits' table (bits 33, 34), `docs/node/job-api.md`, `docs/clients/` (the signer, the SDK), `smartcontracts/vectors/README.md`
  (the `tax/` rows); each decision entry's status; the amended entries of the spec's §10 checked against the built
  code; the PLANNED lines of "What waits"; `COMPLETED.md`. R-docs, `python3 scripts/decisions_split.py --check`,
  `python3 scripts/features_table.py --check`, `python3 scripts/test_docs_check.py`. Commit `pqz-tax H4: docs of
  the taxed confidential payment`.

### Task H5: The review and the round's end

- [ ] **Step 1:** the review by the skill `scaas-review` ([docs/review.md](../../review.md), ARCH-POS-0022): the
  layer coverage first; one area per layer (core, verification, contract, `ua-rs` with `clientkeys`, SDK, node),
  a cross-layer area, a cryptography area read vertically (the bound rows through Rust, C, wasm32, both
  verifiers; the guard; the two seals), an adversarial area; a fresh Fable agent, then Codex for the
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
  per refresh and rollovers per day at a stated rate; (7) the builder's software `R_REG` check in the wallet.
  Then ask the owner for the run and for the other heavy sessions to stop. After it every provisional mark is
  replaced by its measured figure, old → new, in the commits that hold them; a form that fits no chain is a line,
  never a refusal by the token (PTX-0041).
- [ ] **Step 5:** the branch is offered for merge. No merge and no testnet use by an agent; the calibration comes
  before any testnet use.

## What can run in parallel

- **Today, before either build branch is in `dev`:** Task 0; Part A (one implementer at a time inside it, A1 → A14,
  but A8 to A10 beside A5 to A7 once A4 is in); Tasks C1 to C4 and C6 (no core input); Task F2's decision on given
  words (its simulation cases after Task C16).
- **After A12:** Tasks B1 and B2 (the plugin calls the library's op 16 and replays the rows), and Task C8 onward.
  Tasks C7, C9 and C10 add rows to `ua-rs` files `pqz-pool-l3-build` changes: after it is in `dev`, or at the end
  of each table ("Prerequisites"). **After C7 and C10:** Task F1.
- **After GC and both build branches in `dev`:** Part D in its order (D1 and D5, D2, D3 and D4, D6; D7 beside them;
  D8 and D9 after D3).
- **After GD:** Part E (E3 and E6 beside E1 → E2; E4, E5, E7 after E2) and Task F3.
- **Never in parallel:** two tasks that edit `E/script/modules/entries.json` or `typed_ops.json`'s generator; two
  heavy runs in one work tree (one fixed `capped` slot per tree).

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

## Owner questions

None is open. Asked when they arise: a parameter ruling if a form misses a target at a set (Task A3); a split if a
size line is crossed (controller call 9); a `debit_min_gas` bound a taxed form passes (Task C15). The owner's word
is needed for the push to `pqz-gate/pqz-tax` (Task A14), for the full CI run and the calibration (Task H5), and for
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
| PTX-0011 | A10, C13, D4, E1 |
| PTX-0012 | A1, A8, C11, D1 to D5 |
| PTX-0013 | A1, A5, D1, C11 (the class rows), F2 (the public-floor column) |
| PTX-0014 | C2, C3, C4, C6, C11 |
| PTX-0015 | C10, C11, D1, E2, E3, E4; the wire form and the signature PLANNED ("What waits") |
| PTX-0016 | A10, C13, D3, D8 |
| PTX-0020 | A4, A5, C10, C12, C13, D2, D3 |
| PTX-0021 | A2, A4, A11, B1, B2, C8, C10, F1 |
| PTX-0022 | A8, A9, A10, D2, D8 |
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
| §6.8 | A1, A10, A12, C2, C7, C9, D7 |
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

Named by the spec without an identifier, each with its task: the `rule.json` rows and the generator's two self-test controls (A1); the decoder negatives of §4.3 (A4, `tax_every_rule_rejects`); `pqzl/rust/tests/tax.rs`'s per-form proofs, per-row negatives and hook provers, through C, wasm32 and both verifiers (A5, A6, A7); the `opening.json` rows and the equal-KEM-key row (A9, A12); the `envelope.json` rows and negatives (A10, D4); the `verify_input`, plugin and `pqz-offchain` rows of op 16 (A11, B1); `pqz-vectors --check` and `pqz_kat.py --check` (A12); the `typed_ops.json` rows (C7, C9, D7); the `selector_audit` rows and the node's allow-list equality (C7, C10); `PqzTaxInvariants.t.sol` (C14); the `guard_sealedref_…_otherContext_refused` case (A10); the SDK flow tests of §6.5 (E2); the node's e2e on anvil (F3); `worstcase_noise.json` unchanged (A12). The verifier-service spec's `tax_request_largest` and `tax_row_lands` wait with the lean service (Part B). Added by this plan (Review Focus): `test_feePayee_isBeneficiary_lands` (C12), `test_shieldIn_paysFromTopUp_bothKinds` (C10), `tax_rebuild_after_change_fresh_salt` (D2, E2), `tax_second_in_flight_refused_then_rebuilt` (E2), `test_noticeZero_inForceAtOnce` (C3, C4).

## Execution notes

- A task that cannot state its red (the test passes before the change) stops: the test cannot fail.
- A task that finds the spec and the code differ in a way the answered Questions do not cover stops and reports it
  with `file:line`; it does not choose.
- The estimates of the spec's §8 are not acceptance criteria. A figure far from its estimate is recorded beside it
  and reported.
