# Zether taxed confidential payment (from the balance, then from the pool) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the taxed confidential payment on the regulated Zether kinds 10 and 11: Part 1 the relation
`Z_TX_TAX` and the entry `mtxConfidentialPayWithTax` (paid from the confidential balance), Part 2 the relation
`Z_POOL_OUT_TAX` and the entry `mtxPoolPayWithTax` (paid from a note of the token's pool), each through every layer
up to the SDK and the node, with the layers that wait named and given their reason.

**Architecture:** bottom-up by layer, each layer clean before the next: `zether-prover` (proofs, transcript, the
generator extension, vectors), the Solidity verifiers, the contract and the factory release, `ua-rs` with
`clientkeys`, the SDK, the node, operations and docs. Part 1 can be built, reviewed and merged alone; Part 2 starts
from Part 1's verifier units, range rules and configuration and adds only the pool's debit side. Everything the two
routes share with the PQZ route (the rule block, the configuration, the envelope, the build read, the invoice, the
relayer's fee decision, the router ops) is taken from the
[PQZ plan](2026-12-22-pqz-taxed-payment.md) and is not planned twice: a task here names the PQZ task it depends on
**by its title** (that plan's numbers may move) and adds only what kinds 10 and 11 need.

**Tech Stack:** Rust 1.100.1 (`zether-prover` on arkworks 0.6, `zether-pool` on arkworks 0.5 with Jellyfish PLONK,
wasm32), Foundry 1.9.0 with solc 0.8.38 and EIP-2537, Node (`clientkeys`), anvil.

**Spec:** [part 1, from the balance](../specs/2026-12-22-zether-taxed-payment.md) (rules ZTX-0001 to ZTX-0031) and
[part 2, from the pool](../specs/2026-12-22-zether-pool-taxed-payment.md) (rules ZPX-0001 to ZPX-0015), with
[CTR-ZTH-0054](../../decisions/CTR-ZTH-0054.md), [CTR-ZTH-0055](../../decisions/CTR-ZTH-0055.md), the Change of
[CTR-TOK-0029](../../decisions/CTR-TOK-0029.md) and the other Changes the two specs list (part 1's §10, part 2's
§9). The shared rules PTX-0001 to PTX-0016, PTX-0040, PTX-0041, PTX-0043 and PTX-0044 are the
[PQZ spec](../specs/2026-12-22-pqz-taxed-payment.md)'s. No spec is reopened here: a task cites a rule by its id and
restates only the values a test asserts. Spec line numbers below are of this branch at `490b39e5e`.

**Status:** PLAN, not started (2026-12-22). Reviewed the same day by a fresh agent: the eleven questions are
answered, the deploy moved into the contract groups, 44 tasks stay 44 (none lacked a deliverable). Nothing of either
spec is built and nothing is measured. Every relation,
derivation, seal and contract path this plan builds is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether only: the PQZ routes have their own plans, and the two
designs are never lumped.

**Branches:** `zether-tax` for Part 1, from `dev`, and `zether-pool-tax` for Part 2, from `zether-tax`'s head
after Group ZC, each its own worktree
(`scripts/vendor.sh link <main checkout> core kat research`, then `check`). Commits local, staged by explicit path,
`git commit --only -- <paths>` (`rtk proxy git …` where the hook rewrites), `git diff --cached --name-only` read
before each commit, the session's attribution lines, no `Signed-off-by`. No push and no merge: the owner says so.

**What it builds, and what waits.**

| Layer | Part 1 (ZTX) | Part 2 (ZPX) | Waits (PLANNED), and why |
|---|---|---|---|
| L0 `zether-prover` | Tasks Z1 to Z6 | Tasks P1 to P4 (`zether-prover/pool`) | none |
| L1 verification | Tasks Z7 to Z9 | Task P5 | none: EIP-2537 only, no new precompile (Z-R4) |
| L2 contract, factory release | Tasks Z10 to Z16 | Tasks P6 to P9 | other families: classical Zether is EVM-only (part 1's §2) |
| L3 `ua-rs`, `clientkeys` | Tasks Z17 to Z19; `clientkeys` rows with the task that needs them | Tasks P10, P11 | the wrappers `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`: they follow `ua-rs`'s API, which this round fixes (part 1's §6.4) |
| L4 SDK | Tasks Z20 to Z22 | Tasks P12 to P14 | none |
| Node | Task Z23 | Task P15; Tasks P16 and P17 PLANNED (Group PF) | P16 and P17 run after the node's pool round ([its plan](2026-12-09-zether-anonymity-node.md)): the admission, the announce and door A for unsigned pool entries are not built (`scaas-node/src/gateway.rs:391` answers `POOL_INTAKE_NOT_BUILT`) |
| L5 to L7 | recorded in Task Z25 | recorded in Task P18 | screens with their own rounds; they depend on the SDK call and on no rule of these specs (part 1's §6.6) |
| The invoice's wire form | Task Z19 builds the signing call over named fields | — | the QR bytes and `pay_request.json` wait for the crate `scaas-qr`, which stays PLANNED for the QR round (controller, 2026-12-22; the PQZ plan's "What waits") |
| Operations, docs | Tasks Z24, Z25 | Task P18 | the measurement runs of the specs' "to measure" lists: the owner's word and a quiet machine |

## Prerequisites and merge order

**The base.** `dev` at the commit that holds the four specs of 2026-12-22 and the PQZ plan (Task 0 records the
SHAs). Nothing of this plan is in `dev`: `ConfidentialPayWithTax`, `PoolPayWithTax`, `taxedEntry`, `blob_ext` and
`hidden_fee_ua` occur in no source file.

**The PQZ round comes first for the shared pieces.** Each is the PQZ plan's task of that title, read at its
reviewed state `3b0d3a92d` (55 tasks); a task here that names one starts when it is merged into `dev` (or into this
branch by a merge commit from `pqz-tax`). That plan will gain a Part 2 for the PQZ pool; nothing here depends on it:

| Shared piece | The PQZ plan's task (by title) | Needed by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` and its JS evaluation | "The rule block and its known answers" | Z2, Z4, P2 |
| The envelope's cryptography, `tax/envelope.json` with the family as an input | "The payment envelope and the group's sealed reference" | Z5, P3 |
| Bits 33 and 34, `MSIG_HOLDER_BITS` | "Bits 33 and 34, `MSIG_HOLDER_BITS`, the masks" | Z10 |
| Tax classes, `minAmt`, the fee floors, the tax account and its mapping (`ConfTaxLib` over `RegulatedStorage`) | "The tax classes"; "`minAmt` under bit 23 and the fee floors under `RELAY_FEE_MIN`; features 23 and 33 off"; "The tax account: the default and the mapping per seller" | Z10 |
| The six router ops, one op set for kinds 10 to 13 | "The six GovernanceRouter ops and their rows in every reader" | Z10 |
| The rule and the class mapping in `ua-rs` | "The rule and the class mapping in `ua-rs`" | Z17, P10 |
| The envelope and the KEM record's check in `ua-rs` | "The envelope in `ua-rs`, and the payment KEM record's check" | Z17, P10 |
| The build read's value and the key cache | "The build read's value, the registration evidence, the key cache" | Z17, Z20, P10 |
| The checked member call (CLI-SGN-0088) | "The checked member call" | Z17 |
| The one-block build read and the kept record | "The build read" | Z20, P13 |
| The invoice's rules and the repeated-`payId` warning | "The invoice's rules, over the decoded request" | Z21, P13 |
| The fit decision's machine and its gas rows | "Whether a payment fits, from the chain's own limits" | Z22, P14 |
| The setters' SDK calls and the `minAmt` warning | "The six setters, and the warning of a collapsed interval" | Z21 (lists them for kinds 10 and 11) |
| The node's fee decision and the fee file's key `hidden_fee_ua` | "The fee decision" | Z23, P15, P16 |

**What this plan needs the PQZ plan to say** (reported to its writer; that file is not edited from here):

1. "The payment envelope and the group's sealed reference": `tax/envelope.json` holds rows at family 1 as at family
   2, and each row's seed is an input of the row, so that a route's own seed derivation is tested in its own crate.
   The vector file and its JS side are built once, there. The Rust seal exists twice by design: in `pqz-ffi` under
   the PQZ seal guard, and in `zether-prover` (part 1's §6.1), Task Z5.
2. Its **generic** tasks in `ua-rs`, the SDK and the node (the rule and class mapping, the envelope's key choice
   and KEM record check, the build read's value and the key cache, the checked member call, the build read, the
   invoice's rules, the fit decision, the fee decision) compile and run without the `pqz` feature, as its task of
   the rule and the class mapping already states for itself: a build with `zether` alone reaches them.
3. "Bits 33 and 34 …": `test_masks_unchanged_otherKinds` pins the masks of kinds 10 and 11 per kind, so that Task
   Z10 moves those two rows and nothing else (the PQZ spec says the Zether round moves them).
4. "The tax classes": the configuration library enters a link list the Zether kinds can take, and the hook of "a
   valid tax account" is the kind's.
5. Its Part 2 (the PQZ pool) plans none of these again.

**Zether L4 (`zether-pool-l4-build`) is being built and is not in `dev`.** Read at its tip `7e6b48aa1` (its mutant
list 8 of 35 tasks) from its merge-base with this branch:

| File | `zether-pool-l4-build` | This plan |
|---|---|---|
| `clients/zether-prover/src/state.rs`, `clients/zether-prover/pool/src/tree.rs` | changed | not edited: Tasks Z5 and P3 add new files |
| `clients/ua-rs/src/facade/zether.rs`, `facade/zether_pool/`, `wallet/kem.rs`, `wallet/mod.rs`, `wallet/pool.rs`, `wallet/pool/{issue,kept,recover,view}.rs` | changed | Tasks Z17 to Z19, P10, P11 |
| `clients/scaas-sdk/src/confidential/mod.rs`, `error.rs`, `lib.rs`; new `confidential/pool*.rs` | changed | Tasks Z20 to Z22, P12 to P14 |
| `clients/scaas-rpc/src/{endpoint,evm,pool}.rs` | changed | Tasks Z20, P12 (reads only) |
| `.github/ci_changes.py`, `.github/workflows/ci.yml` | changed | Tasks Z6, P4 (added lines) |
| `smartcontracts/evm/`, `scaas-node/`, `clients/zether-prover/src/{bulletproofs,zether,typed,vectors}.rs`, `clients/zether-prover/pool/src/sigma.rs` | — | Parts ZA to ZC, Z23, P1 to P9, P15 |

`pqz-pool-l3-build` (not in `dev` either) changes `clients/ua-rs/src/wallet/eip712.rs` and
`wallet/entries/mod.rs`, where Tasks Z13, P3 and P6 add rows: they run after it is in `dev`, which the PQZ
plan's router-op task already needs, or add their rows at the end of each table.

**The order assumed.** (1) The spec branches and the PQZ plan into `dev`. (2) Groups ZA, ZB and ZC, and after
them P1 to P9, do not wait for L4: they touch no file L4 changed but the two CI files. (3) `pqz-pool-l3-build` and
`zether-pool-l4-build` into `dev`, then the PQZ plan's `ua-rs` and SDK parts, before Task Z17: Groups ZD and ZE
start from a `dev` that holds them, merged into `zether-tax` by a merge commit. Part 1 needs of L4 the files
above and, for Task Z21's notice alone, its dedications and its per-version key export; Part 2's Tasks P10 to P14
need L4 **finished** (its scan and records, its quotes and door, its two withdraws, "when a pool operation ends",
"another relayer"). (4) Part 1 merges alone after Task Z25. (5) Part 2 branches from `zether-tax`'s
head after Group ZC, takes Part 1's later work by merge, and merges after Part 1 is in `dev` and after Task P18, without its door: P16 and P17 (Group PF) are PLANNED until the
node's pool round and are built then, on their own branch from `dev` (controller, 2026-12-22).

**What Part 2 takes from Part 1 as built:** Z1 (the Bulletproofs at both widths), Z2 (the range list and
`tax_ranges.json`), Z7 (the inner-product verifier's new instance and the second store), Z10 (the configuration),
Z11 (the dependency cap and position 6), Z17 (the leg-key check, the KEM record's check on Zether), Z20 (the kept
record and the refresh rule), Z22 (the occupancy pricing).

## Global Constraints

- Kinds by name: 10 `NORMAL_ZETHER_REGULATED`, 11 `WRAPPED_ZETHER_REGULATED`. Kinds 2 and 3 declare no taxed entry
  and gain no row. Every landing control of Groups ZC and PC runs on both kinds.
- **Values the tests assert, copied from the specs:** `proofSystemIdTax =
  0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534` (the built label `…/n64-n64/v3` with
  `"/tax"`); `opTag = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH") =
  0x4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea`; statement `928 + 6P + 4P·M` with `P` = 128 B:
  2,720 B or 3,232 B; `BP64` 2,208 B, `BP128` 2,464 B; the proof prefix 8,992 B or 11,936 B; `blob()` 16,640 B
  unchanged, `blob_ext()` 16,384 B; the record `R` 1,296 B or 1,936 B; an envelope 1,680 B, stored 1,688 B; the
  labels `ZTX/pay-env/v1`, `SCAAS-ZETHER-POOL-TAXCREDIT-V1`, `SCAAS-ZETHER-POOL-PAYENV-V1`,
  `SCAAS-ZETHER-POOL-TAXMEMO-V1`; the envelope's family 1 (`zether-pool`); `MAX_DEPS` 5 → 7 with `ENV_ZETHER_TAX =
  5` and `ENV_ZETHER_POOL_TAX = 6`; spend kind 4; `splitMemo` 24 B; the pool's credit record 1,280 B or 1,920 B;
  rates in ppm, `10^6` = 100 %; `taxClass` 1 to 16.
- **Interfaces are stated as properties and their tests** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)). No
  task fixes a function signature or a struct layout. The names a task uses are the specs' (entries, views, errors,
  events, typed structs, vector files, test names) and the files it edits. Where a spec gives no file name, the
  name in "File Structure" is this plan's and is not an interface.
- **Code is written before anything is measured** (owner 2026-12-22). No task waits for a measurement. Gas and sizes
  are read from the tests and the build. A crossed size line stops the task with the sizes; a contract split is
  asked of the owner only then.
- **Nothing built moves unless a task names it.** `ZetherVerifier`, the burn verifier, the built inner-product
  verifier, the built generator store, `ZetherLib`, `ZetherDisclosure`, `ZetherPoolLib`, `ZetherPoolSpendLib`, the
  pool's PLONK verifier and keys, `Gens::blob()` with its `blobKeccak`, the built vectors and gas pins, and
  `smartcontracts/vectors/zether-pool/gates.json` stay byte-identical; Tasks Z16 and P9 assert it.
- **Local runs** (AGENTS.md "Verify", [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md),
  [ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)): a task runs its red, its own tests at the default set, its
  mutants, the build and, for a contract task, the size gate. The set-sensitive tests at the other three sets, the
  sweeps and the full matrix run on CI. Nothing is run locally that CI runs. No pqz gate: nothing of `pqz-core` is
  touched, and a task that finds it must touch it stops.
- Heavy commands (`cargo`, `forge`, `anvil`, `npm`) through `scripts/capped`, foreground, never inside `timeout`;
  no `sleep` or `until` loop; no background shell or `anvil` left behind.
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); **never lose ciphertext**
  (ZTX-0023, ZPX-0012); **explicit parameters** (ZTX-0021, ZPX-0010); every state-changing entry relayable at fee 0;
  every RPC consumer takes a list of nodes ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); no `fallback()`
  routing ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)); no consumer name in contracts, node code or docs.
- **Vectors are generated, then checked, and every reader moves in one commit.** No vector file is edited by hand.
  A task that adds or changes rows of a shared file names every reader and every pin of it, the `ua-*` wrappers'
  included: a wrapper's taxed entry waits, its reader of a shared vector file does not. The shared files this plan
  touches are `governance/governance_bits.json` (Task Z10), `factory/create3_kat.json` (Task Z11) and
  `typed/typed_ops.json` (Tasks Z13, P3); Task 0 lists, for each reader, whether it pins a row count.
- **Each task's inputs exist before it** in the order of its group; an input from another group or plan is named
  under "Depends on". A task that finds an input missing stops.
- **Allow-lists stay equal in both directions.** A contract task that adds a selector adds, in its commit, the row
  of `smartcontracts/evm/test/vectors/selector_audit/`, the node's row (`scaas-node/src/typed.rs`, the counts of
  `guard.rs`'s equality tests) and the copy in `clients/ua-rs/src/wallet/entries/`. Only the row: the node's own
  rules for it are Tasks Z23 and P15 to P17.
- **A transcript, statement or decoder bug** fixed in one implementation is checked in the same change in the Rust
  prover, its reference verifier, wasm32 and the Solidity verifier.
- Negative tests can fail: the positive control first, one change per negative, the state hash unchanged on every
  on-chain refusal.
- **Mutants:** one runner per part, `runs/2026-12-22-zether-tax-mutants.py` and
  `runs/2026-12-22-zether-pool-tax-mutants.py`, on `runs/mutants_lib.py` (so `scripts/mutant_guard.py`: a deadline
  per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in `runs/mutants/zether-tax/<task>.py`
  selected by `ZTAX_TASK=<id>`, record `runs/2026-12-22-zether-tax-<task>-mutants.txt`. Each mutant names the test
  that must kill it and that test's failure text. The task's code commit comes first, the mutants run against that
  SHA, and the task's last commit holds the mutant record only.
- **Pins move only with old → new figures in the commit** (gas, size, layout, typehash, vector digests). A new pin
  is written `— → new`. A task that names no pin moves none.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files carry their
  "generated, do not edit" header. No machine or temp path in a committed file; full output in git-ignored `.log`,
  committed summaries `step | commit | rc | counts`.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Gate recipes

The PQZ plan's recipes **R-forge**, **R-size**, **R-node**, **R-node-eq**, **R-ua**, **R-sdk**, **R-ck**,
**R-fmt**, **R-docs** and **R-feat** are used as written there (R-forge is `script/pqz/at-set.sh n2304-kmax4096
test --match-path '<the task's test files>'` from `smartcontracts/evm`, without an outer `capped`). Added here:

- **R-zp:** `cd clients/zether-prover && ../../scripts/capped cargo test --locked --features hazmat,test-hooks
  --test <the task's file>` (and `--lib <filter>` for unit tests); once per task also without `test-hooks`.
- **R-zp-wasm:** `cd clients/zether-prover && ZETHER_HAZMAT=1 ../../scripts/capped ./wasm-smoke.sh`.
- **R-zp-vec:** the vectors' generator of Task Z6 with `--check`, through `scripts/capped`; with `write` only in
  the task that regenerates.
- **R-pool:** `cd clients/zether-prover/pool && ../../../scripts/capped cargo test --locked --release --features
  test-hooks --test <the task's file>`; **R-pool-vec:** `../../../scripts/capped cargo run --locked --release
  --features test-hooks --bin zether-pool-vectors -- <the task's rows> --check`; **R-pool-wasm:**
  `../../../scripts/capped ./wasm-smoke.sh`.
- **R-cross:** `cd clients/zether-prover && ../../scripts/capped cargo build --locked --release --features hazmat
  --bin zether-cli`, then from `smartcontracts/evm`, with `ZETHER_CLI` set to that binary
  (`$PWD/../../clients/zether-prover/target/release/zether-cli`), `../../scripts/capped forge test --ffi
  --match-path test/zether/ZetherProverCross.t.sol`.
- **R-sdk** in Part 2 adds the feature `zether-anon` (L4's) to the PQZ plan's list.

### Group ends ([ARCH-POS-0043](../../decisions/ARCH-POS-0043.md))

| Group | Tasks | Its end runs once, before the next group depends on it |
|---|---|---|
| ZA, the prover | Z1 to Z6 | the last step of Z6: `zether-prover`'s whole suite both ways, both Clippy passes, R-zp-wasm, R-feat |
| ZB, the verifiers | Z7 to Z9 | the last step of Z9: every forge file of `test/zether/` at the default set, R-size |
| ZC, the bytecode | Z10 to Z16 | the last step of Z16: every forge directory at the default set, R-size, R-cross, R-node-eq |
| ZD, the signer | Z17 to Z19 | the last step of Z19: every `ua-rs` test file of this plan present on the branch, both ways, Clippy, R-ck in full, R-feat |
| ZE, the SDK and the node | Z20 to Z23 | the last step of Z23: the SDK's and the node's suites (the node suite alone on the machine), both Clippy passes |
| Part 1 | all Z | Task Z25: the full CI run (`ci-full`) on the branch, the local chain CI does not run, the review |
| PA, PB, PC, PD, PE | P1 to P4; P5; P6 to P9; P10, P11; P12 to P15 | as ZA to ZE, in the last step of P4, P5, P9, P11 and P15 |
| Part 2 | P1 to P15 | Task P18 |
| PF, the node's door (PLANNED) | P16, P17 | the last step of P17: the node's suite alone on the machine, its e2e, Clippy; a full CI run on its branch |

A group end's step is its task's last: it runs after the task's code commit and its mutant record, on that SHA,
and its summary is a commit of its own. A red found at a group end is fixed in its own commit and traced to its
task.

## Review Focus

Input classes the specs imply and none of their named tests exercise; each line's test is added to the task named.

1. **The relayer holds both fee roles.** Part 1: `beneficiaryUA = feePayee` (the public inner fee and the hidden
   fee reach one UA). Part 2: `relayer` and `feePayee` are one party (ZPX-0007 allows it). The parties'
   distinctness covers the sender and the legs only, so the payment lands, the seat is read once per name and both
   fees arrive. Task Z14 `test_feePayee_isBeneficiary_lands`; Task P7 `test_relayer_isFeePayee_lands`.
2. **A tax of zero.** A class with rate 0 and no floor, or a net so small that `⌊ρ·N / 10^6⌋ = 0`: `T = 0` is a
   valid payment, the tax leg encrypts 0, the tax account is credited and seated, the record and the index are
   written, the reader returns `T = 0`. Tasks Z3 and P2 (a `tax_roundtrip` row with `T = 0`); Tasks Z14 and P7
   `test_zeroTax_lands`.
3. **The sender's funds are still in `pending`.** The balance a build reads is the rolled-over one; a payer whose
   credits are not rolled over is refused `BALANCE_BELOW_TOTAL` although it holds enough. The SDK names the
   rollover as what is missing and builds nothing; after the rollover the same call builds. Task Z21
   `ztax_balance_in_pending_names_rollover`.
4. **Two payments in flight from one sender.** The second was built against the same `sendCounter` and `accSeq`:
   once the first lands it is `StaleSendCounter`; the SDK names that refusal, keeps the build read of ZTX-0005 (it
   is no refusal of the refresh rule) and proves anew only on the caller's word. Task Z21
   `ztax_second_in_flight_refused_then_rebuilt`.
5. **The pool entry where it must not exist.** A kind 10 or 11 token created without the pool property, and a kind
   2 or 3 token with the pool: the first refuses `mtxPoolPayWithTax` by the pool's own "pool off" refusal with the
   state hash unchanged, the second declares no such selector and the node sends nothing for it. Part 1 has this
   test for its entry (`test_taxSelector_absentOnKinds2_3`); Part 2's spec names none. Task P7
   `test_taxEntry_withoutPool_refused`, `test_poolTaxSelector_absentOnKinds2_3`; Task P15
   `zpool_tax_kind2_token_refused`.

## File Structure

`E` = `smartcontracts/evm`, `V` = `smartcontracts/vectors`, `CK` = `clients/clientkeys`, `ZP` =
`clients/zether-prover`, `PL` = `clients/zether-prover/pool`, `UR` = `clients/ua-rs`, `SDK` = `clients/scaas-sdk`.
A path marked *new* is created by the task named.

| Path | Responsibility | Task |
|---|---|---|
| `ZP/src/bulletproofs.rs`, `ZP/Cargo.toml` (feature `test-hooks`), `scripts/check_test_features.py`, `V/zether/generators_ext_bls12381.json` *new* | both widths, a proof on a formed commitment, `blob_ext()` | Z1 |
| `ZP/src/tax.rs` *new*, `ZP/tests/tax_statement.rs` *new*, `V/zether/tax_ids.json` *new*, `tax_ranges.json` *new*, `CK/src/zether-tax.js` *new*, `CK/test/zether-tax.test.js` *new* | the ids, the statement and its decoder, the range list, the rule's reader | Z2 |
| `ZP/src/tax_proof.rs` *new*, `ZP/src/zether.rs` (shared Σ parts only where a helper is exported), `ZP/tests/tax_proofs.rs` *new*, `tax_negative.rs` *new* | the prover, the reference verifier, the hook provers | Z3, Z4 |
| `ZP/src/tax_build.rs` *new*, `tax_state.rs` *new*, `ZP/src/{typed,api,wasm}.rs`, `ZP/src/bin/zether-cli.rs`, `ZP/Cargo.toml` and `Cargo.lock` (`ml-kem`), `ZP/tests/tax_build.rs` *new* | `seedPay`, the salt context, the envelope with family 1, the memo, the entry reader, the commands | Z5 |
| `ZP/src/vectors.rs`, `ZP/tests/vectors.rs`, `V/zether/tax_proofs.json`, `tax_negative.json`, `tax_wrap.json`, `tax_transcript.json` (all *new*), `.github/workflows/ci.yml`, `.github/ci_changes.py`, `V/README.md` | the proof vectors and their checker | Z6 |
| `E/src/zether/ZetherTaxVerifier.sol` *new* (the verifier, the inner-product instance, the second store's reader), `IZetherVerifier.sol`, `E/test/zether/ZetherTaxIpa.t.sol`, `ZetherTaxVerifier.t.sol`, `ZetherTaxMsm.t.sol`, `ZetherTaxDifferential.t.sol` (all *new*), `E/test/zether/helpers/` | L1 of Part 1 | Z7 to Z9 |
| `E/src/regulated/{Normal,Wrapped}ZetherRegulatedToken{,Core,Modules}.sol`, `E/test/as/confidential/ZetherTaxConfig.t.sol` *new*, `ZetherRegFixture.sol`, `PqzTaxConfig.t.sol` (two rows of `test_masks_unchanged_otherKinds`), `E/script/DeployBase.sol` (`_zetherLibs`), `E/test/helpers/Catalogue.sol`, `E/test/v2/LinkClosure.t.sol`, `V/governance/governance_bits.json`, `E/test/vectors/selector_audit/` | the configuration on kinds 10 and 11 | Z10 |
| `E/src/factory/{ChainEnvCode,IFactoryToken,IOpenFactory}.sol`, `E/src/zether/ZetherTaxLib.sol` *new*, `E/test/v2/Factory.t.sol`, `E/test/zether/pool/PoolEnvCap.t.sol`, `CK/src/factory.js`, `V/factory/create3_kat.json`, `scaas-node/src/typed.rs` (`ENV_MAX_DEPS`), `ZP/src/bin/zether-read-balance.rs`, `UR/src/factory.rs`, `docs/node/job-api.md` | the dependency cap and the role validation | Z11 |
| `E/src/zether/ZetherLib.sol` (`ZetherStorage`, appended only), `ZetherTaxLib.sol`, `IZetherToken.sol`, `ZetherStatements.sol` (not edited; its pattern), `E/test/v2/layout/`, `E/test/zether/ZetherTaxStatements.t.sol` *new*, `CK/scripts/typed-ops-vectors.mjs`, `CK/src/evm.js`, `V/typed/typed_ops.json`, `UR/src/wallet/eip712.rs`, `ZP/src/typed.rs`, `scaas-node/src/typed.rs` | storage, statement view, typed structs (Z12) and their rows (Z13) | Z12, Z13 |
| `E/src/zether/ZetherTaxLib.sol`, the kinds' cores and modules, `E/script/modules/entries.json` with what `gen_faces.py` generates, `E/test/zether/ZetherTax.t.sol`, `ZetherTaxLib.t.sol`, `ZetherTaxInvariants.t.sol`, `ZetherTaxGas.t.sol` (all *new*), `E/test/v2/LinkClosure.t.sol`, `E/test/helpers/Catalogue.sol`, `E/size-baseline/`, `E/test/zether/ZetherProverCross.t.sol` | the entry, its checks, effects, readers and pins | Z13 to Z16 |
| `UR/src/wallet/entries/zether.rs`, `UR/src/facade/zether_tax.rs` *new*, `UR/src/tax/` (the PQZ plan's, read), `UR/src/wallet/{kem,sign,uasig}.rs`, `UR/tests/ztax_*.rs` *new*, `UR/tests/no_oracle.rs` | the builder, the readers, the checked `pay-request` call | Z17 to Z19 |
| `SDK/src/confidential/ztax*.rs` *new*, `SDK/src/op/{state,prepared,quote,submit}.rs`, `SDK/src/{error,surface,binding_list}.rs`, `SDK/bindings/*/generated/` (regenerated with a new `SdkError` name), `SDK/tests/confidential_ztax*.rs` *new*, `SDK/gas/` | the build read on Zether, the payment, the fit | Z20 to Z22 |
| `scaas-node/src/{typed,guard,submit,config}.rs`, `tests/e2e.rs`, `docs/node/{job-api,ops}.md` | the row's job, its fee decision, fit and refusals | Z23 |
| `E/script/DeployBase.sol`, `E/script/zether/`, `smartcontracts/scripts/deploy.sh` | the deploy of a taxed release (the verifiers, the second store, six or seven dependencies) | Z16, P9 |
| `SDK/gas/inputs.json`, `E/test/vectors/sdk_gas/ZetherToken.json` | the catalogue rows, gas rows | Z24, P18 |
| `PL/src/tax_sigma.rs` *new*, `tax_range.rs` *new*, `tax_ctx.rs` *new*, `PL/Cargo.toml`, `PL/tests/tax_link.rs`, `tax_range.rs`, `tax_memo.rs` (all *new*), `PL/src/bin/zether-pool-vectors.rs`, `V/zether-pool/tax_proofs.json`, `tax_negative.json`, `tax_pool_transcript.json` (all *new*) | L0 of Part 2 | P1 to P4 |
| `E/src/zether/pool/ZetherPoolTaxVerifier.sol` *new*, `ZetherPoolTaxLib.sol` *new*, `ZetherPoolStore.sol` (appended), `ZetherPoolTypes.sol`, `IZetherPool.sol`, the kinds' pool module, `E/test/zether/pool/PoolWithdrawTax.t.sol`, `PoolWithdrawTaxGas.t.sol`, `ZetherPoolTaxVerifier.t.sol`, `ZetherPoolTaxMsm.t.sol` (all *new*), `PoolViews.t.sol`, `PoolInvariant.t.sol` | L1 and L2 of Part 2 | P5 to P9 |
| `UR/src/wallet/pool/pay_tax.rs` *new*, `wallet/pool/recover.rs`, `view.rs`, `UR/src/facade/zether_pool/`, `ZP/src/tax_state.rs`, `UR/tests/zpool_tax_*.rs` *new* | the pool builder and the kind-4 readers | P10, P11 |
| `SDK/src/confidential/pool_tax*.rs` *new* (with their `_tests.rs`, L4's pattern), `pool_scan.rs`, `pool_read.rs`, `pool_store.rs` | the scan with the taxed page, the payment, the warning, the fit | P12 to P14 |
| `scaas-node/src/{typed,guard,config,submit,gateway}.rs`, `scaas-node/node.fee.example.toml`, `docs/node/` | the pool entry's row, admission, door and settlement | P15 to P17 |
| `docs/contracts/`, `docs/node/`, `docs/clients/`, `docs/decisions/`, the pool's contract spec (its Changes) | the built rules, tagged BUILT, **UNAUDITED** | Z25, P18 |

## Controller calls (the owner may override each)

1. **ZTX-0014's open choice** (confirmed in review: the spec leaves it to the plan, and the upper generators are
   constants of the stores, not untrusted points, with scalar 0 in such a statement, so the sum is the same and
   CTR-ZTH-0053's rule on untrusted points is untouched). A statement with no 128-bit proof is folded over the
   first 64 generators only and does not read the second store; a statement with one is folded over all 128. The
   path is a function of the decoded block words (the range list), never of the proof's length. Both paths are in the
   differential
   test, and every gas row names its path. Reason: 128 unused MSM slots and a cold 16 KB code read on the modes that
   need neither (T3, T1 exact, fee (c)), where the regular-gas cap is the binding limit (part 1's §8).
2. **`zether-prover` gains the feature `test-hooks`**, as `zether-pool` has: the hook provers, the consistent
   out-of-range fixtures and the fixed random source live behind it, it is listed in
   `scripts/check_test_features.py`, and no product or wasm build turns it on. Today the crate has `bn254` and
   `hazmat` only (`clients/zether-prover/Cargo.toml:20-26`).
3. **New Rust code goes into new files** (`tax*.rs`), so that nothing here edits a file `zether-pool-l4-build`
   changed in L0 (`state.rs`, `pool/src/tree.rs`).
4. **Where the build read's serving rule is enforced:** the PQZ plan's controller call 4, unchanged. The SDK makes
   the read over `clients/scaas-rpc`; `ua-rs` takes it as a value with how it was served and checks the bytes. The
   tests the specs head "`ua-rs`" that need a lying or a recording node are written in the SDK's test tree under
   the specs' names. Both specs say so now.
5. **`ZetherStorage` is appended in `ZetherLib.sol`, and `ZetherLib`'s runtime and init bytecode must not move.**
   The struct lives in the library's file; Task Z12 appends the two mappings after `entryAuditorEpoch` and requires
   the built library byte-identical before and after (part 1's §5 says so now).
6. **The Zether hook of "a valid tax account"** is the kinds' own, in the cores of kinds 10 and 11, called by the
   configuration library through the hook the PQZ plan's controller call 2 defines.
7. **`zether-pool` calls `zether-prover`'s Bulletproofs through bytes.** The pool crate takes `zether-prover` as a
   dependency with default features off; the transcript state, the commitments, the values and the blindings cross
   as bytes and no arkworks type of either major is in the other's interface. Confirmed in review: both crates
   use the one transcript of zether.md §5, whose state is 32 bytes (`clients/zether-prover/src/transcript.rs:33`,
   `clients/zether-prover/pool/src/sigma.rs:14-17`), and the two arkworks majors already link in one build
   (`clients/ua-rs/Cargo.toml:103-108`). The pool crate's reference verifier needs the range proofs' check, so the
   composition cannot sit in `ua-rs` alone. The pool route's envelope is Task Z5's, through the same dependency.
8. **The invoice before the QR crate:** the PQZ plan's controller call 5; `scaas-qr` stays PLANNED for the QR
   round (controller, 2026-12-22). Task Z19 builds the Zether key's checked signing call over the request's named
   fields and the QR spec's pinned type string, because the QR spec gives that call to the Zether round; the wire
   bytes, the rows of `pay_request.json` and the wire cases wait for the QR round.
9. **Forge test files sit flat in `E/test/zether/` and `E/test/zether/pool/`**, beside the built ones, so that
   CI's path globs reach them with no workflow edit.

## Part 0 — entry

### Task 0: The entry record

**Produces** `runs/2026-12-22-zether-tax-entry.txt`. **Closes** nothing; it stops the plan when a line fails.

- [ ] **Step 1:** the base: `dev`'s SHA; the last commit of each of the four specs in it; for each row of "The PQZ
  round comes first" whether its task is merged; whether `pqz-pool-l3-build` and `zether-pool-l4-build` are
  merged; the table of "Zether L4" recomputed (`git diff --name-only <merge-base>..zether-pool-l4-build`).
- [ ] **Step 2: inventory, no decision.** One line each, with `file:line`: `ZP/src/bulletproofs.rs` `NMAX`, `Gens`,
  `blob`, `prove`, `verify`; `ZP/src/zether.rs` `TX_GAS_CAP`, `build_gas`, the multi-recipient prover and its salt
  context; `ZP/src/nonce.rs` `Nonces`; `PL/src/sigma.rs` `recipient_ok` and the ZAP-0065 link;
  `E/src/zether/ZetherLib.sol` `ZetherStorage`'s last field, `validateEnv`, `_answers`, `_recipients`, `_rollOver`,
  the built `AuditorKeyAsParty` check; `E/src/zether/ZetherLayer.sol` `_isZetherOp`;
  `E/src/zether/ZetherVerifier.sol` `ZetherInnerProductBase` and the generator store's address;
  `E/src/zether/pool/ZetherPoolStore.sol`'s last field; `E/src/factory/ChainEnvCode.sol` `MAX_DEPS`;
  `E/src/factory/OpenFactory.sol` `EnvInvalid`; every copy of the cap (`CK/src/factory.js`,
  `scaas-node/src/typed.rs` `ENV_MAX_DEPS`, `ZP/src/bin/zether-read-balance.rs`, `UR/src/factory.rs`);
  `UR/src/ua_portable.rs` `check_payment_kem_record_current`; `scaas-node/src/gateway.rs`'s pool refusal; every
  reader of `governance_bits.json`, `create3_kat.json` and `typed_ops.json` (`grep -rl` over `clients`,
  `scaas-node`, `smartcontracts/evm/test`), each marked "pins a count" or "reads rows".
- [ ] **Step 3:** the sizes of today's release build beside their lines (R-size): the faces and modules of kinds 10
  and 11, `ZetherLib`, `ZetherPoolLib`, `ZetherPoolSpendLib`, `OpenFactory`.
- [ ] **Step 4: Commit** `zether-tax T0: the entry record`.

# Part 1 — from the confidential balance (ZTX)

## Group ZA — L0: `zether-prover`

### Task Z1: Bulletproofs at 128 bits, a proof on a formed commitment, the generator extension

**Produces** the range-proof primitive both routes use. **Closes** ZTX-0013 ("Generators"; the widths),
CTR-ZTH-0018's Change, part 1's §6.1 (Bulletproofs).

**Required properties.**
- A single-value proof at width 64 or 128 (six or seven inner-product rounds); `be4(n)` is absorbed in `"bp.AS"`, so
  a proof of one width never verifies as the other.
- A proof can be made and checked on a commitment the caller forms (a shifted or a combined one) with a blinding
  the caller supplies; no blinding of such a proof is drawn. A proof can start on a transcript state it is handed,
  with the built per-proof labels.
- `Gens::blob()` and its `blobKeccak` are byte-identical to the built ones with the extension compiled in.
  `blob_ext()` is `G_64 … G_127 ‖ H_64 … H_127` (128 points, 16,384 B) with its own pinned hash. The 128-wide list
  is rebuilt in ZTX-0013's slot order from the two blobs; no code hashes or reads the two blobs end to end.
- `generators_ext_bls12381.json` holds the points, the hash of `blob_ext()` and the merged slot order; the built
  `generators_bls12381.json` files are not touched.
- The feature `test-hooks` exists (controller call 2); a value of `2^128` can be put through a proof only by it.

**Tests** (`ZP/src/bulletproofs.rs` unit tests, `ZP/tests/s2_crosscheck.rs` unchanged): `range_128_roundtrip`,
`range_128_rejects_2pow128`, `range_width_in_transcript`, `tax_generators_prefix`, `tax_generators_slot_order` (the
Rust side), `generators_match_s2` unchanged.

- [ ] **Red:** the five tests; expected: no width parameter, no `blob_ext`.
- [ ] **Green:** R-zp (`--lib bulletproofs`, `--test s2_crosscheck`), R-feat, R-fmt.
- [ ] **Mutants** (`ZTAX_TASK=Z1`): `be4(n)` left out of the absorb; the list read as the two blobs end to end
  (`H_0` at slot 64); seven rounds at width 64; the extension appended into `blob()`.
- [ ] **Commit** `zether-tax Z1: Bulletproofs at 128 bits and the generator extension`. Pins: `blob_ext()`'s hash
  `— → new`; `blobKeccak` unchanged (asserted).

### Task Z2: The ids, the statement and its decoder, the range list, the rule's reader

**Depends on** the PQZ plan's "The rule block and its known answers" (for `tax_rule_rows` and for R-ck, whose
first step is that task's generator).
**Closes** ZTX-0010 (the two constants), ZTX-0011 (the Rust side), ZTX-0013 (the predicates), ZTX-0001
(`rule.json`'s reader), PTX-0013 for Zether.

**Required properties.**
- The id and the op tag are generated constants, equal to the two values of "Global Constraints" and pinned by
  `tax_ids.json`; no hash is written by hand.
- The statement encoder gives `928 + 6P + 4P·M` bytes in ZTX-0011's order: header, the twelve block words,
  `taxClass`, the points without `be32(M)`; with `A = 0`, `Y_a` and every auditor point are `O`.
- The decoder checks, in ZTX-0011's order and before any point is read: op tag, id, `M` from `feePayee ≠ 0`, the
  length, the header's `fee < 2^64`, each block word's range, `feeRateLo = feeFloor = 0` without a fee leg,
  `taxClass` in 1 to 16.
- The range list is a function of the block words alone (`lowerByShift`, `upperFree`, `exact`, `feeByShift`, `w`),
  total over every block the decoder admits; `tax_ranges.json` is generated from the predicates and holds the rows
  of the mode table and the settings outside it that ZTX-0013 lists.
- Every row of `rule.json` is evaluated by the row alone; each row is marked ledger-reachable (a sum `≤ 2^54`) or
  arithmetic only.
- `clientkeys` reads `tax_ids.json` and `tax_ranges.json` and reproduces the statement bytes (part 1's §6.4).

**Tests** (`ZP/tests/tax_statement.rs`, `CK/test/zether-tax.test.js`): `tax_statement_len` (four forms),
`tax_range_list`, `tax_complete_on_rule` (the four lines ⇔ every difference in its width; (R) is Task Z3's),
`tax_rule_rows`, the decoder negatives one per rule, the two constants against `tax_ids.json`.

- [ ] **Red:** the test file against an absent module.
- [ ] **Green:** R-zp, R-ck, R-fmt.
- [ ] **Mutants** (`ZTAX_TASK=Z2`): each predicate forced true and forced false (eight); `10^6 − 1` replaced by
  `10^6` and by 0; the sign of each combination flipped; the shift dropped; one changed cell of `rule.json` read as
  accepted. (The two decoder-bound mutants are Task Z4's, where their fixtures exist.)
- [ ] **Commit** `zether-tax Z2: the tax ids, statement, decoder and range list`. Pins: the two constants `— →`
  their values.

### Task Z3: `Z_TX_TAX` in the prover and the reference verifier

**Closes** ZTX-0010 (ids apart), ZTX-0012, ZTX-0014 (Rust), ZTX-0015 (the honest side, (R)), ZTX-0016 (the
builder's and the verifier's part), ZTX-0030 (the prover).

**Required properties.**
- The Σ part is the multi-recipient one at `M = 2` or `3` with `v_0 = N`, `v_1 = T`, `v_2 = F`: no commitment,
  response or equation is added; the proof's prefix to `BP64(b′)` is byte for byte a multi-recipient proof made
  over the tax statement; the bound proofs follow in ZTX-0012's wire order; no length field.
- The whole statement is absorbed before any prover message; the range proofs run right after `c`; `V_Y`, `V_Z`,
  `V_X` are not absorbed. The reference verifier folds as ZTX-0014 states and as controller call 1 chooses.
- Each bound proof's blinding is computed mod `r` from `γ_j`; `s` and `t_j` are derived as CTR-ZTH-0030 derives
  them; every nonce is hedged as built, its secrets the multi-recipient ones and the whole statement.
- The witness check of PTX-0002 runs before any proof work and before a salt is drawn, with PTX-0012's names and
  `EQUAL_KEYS`, `BALANCE_BELOW_TOTAL`, `AMOUNT_RANGE`. The reference verifier refuses any two equal keys among
  `Y_f`, `Y_0`, `Y_1`, `Y_2` by their bytes, `D_out = O`, `D_aud_j = O` and two legs sharing an auditor copy.
- The tax verifier refuses every other id and tag; the built transfer verifiers refuse the tax id and tag. The
  built gas table and `TX_GAS_CAP` are not applied to a taxed build and stay as they are for the transfers.
- The memo at `M = 2, 3` is the built one.

**Tests** (`ZP/tests/tax_proofs.rs`): `tax_proof_len` (each row of ZTX-0013's table), `tax_roundtrip` (each form
`(F, A)` and each row, a row with `T = 0` among them), `tax_id_serves_only_tax`, `tax_equal_keys` (six pairs),
`tax_leg_isolation`, `tax_related_keys_limit` (the Rust part: the proof verifies and `3·N − T` is read),
`tax_build_ignores_gas_table`, the (R) case of `tax_complete_on_rule` (the top row with a public fee of 1 is
`AMOUNT_RANGE`; every accepting ledger-reachable row proves and verifies, an arithmetic-only row is never proven).

- [ ] **Red:** the file; expected: no taxed build.
- [ ] **Green:** R-zp, R-fmt.
- [ ] **Mutants** (`ZTAX_TASK=Z3`): a bound blinding drawn; the witness check after the salt; one key pair left out
  of the byte comparison; the statement absorbed after `"sigma.commit"`; `V_Y` formed with `ρ_hi`; the transfer's
  gas cap applied to the taxed build.
- [ ] **Commit** `zether-tax Z3: Z_TX_TAX in the Rust prover and its reference verifier`.

### Task Z4: The negatives: hook provers, consistent decoder fixtures, the wraparound rows

**Closes** ZTX-0015 (every line has no accepting proof), ZTX-0011 ("a decoder mutant has its own fixture").

**Required properties.**
- For each row of `rule.json` that refuses for its witness (a line of the rule broken by `N`, `T` or `F`, a
  builder name of PTX-0012) the honest prover refuses by the row's name, and a hook prover that skips the witness
  check gives a proof every verifier rejects, one change each beside its accepting neighbour. A row that refuses
  for its words (a class with another class's words) meets the arithmetic it is given: the prover does not
  refuse it and it has no such fixture; it is the token's `TaxTermsMismatch`, Task Z14.
- For each decoder check there is a fixture consistent in itself (the statement holds the out-of-range word and
  the proof was made over it): the verifier refuses it and the verifier without that one check accepts it.
- The wraparound fixtures are built as ZTX-0015's tests state, with the verifier called directly on a fabricated
  statement: `T*`, `F*` and `N*` each verify their bound proof alone and are refused by the leg's own proof.

**Tests** (`ZP/tests/tax_negative.rs`, feature `test-hooks`): `tax_negative_rows`, `tax_wrap_rows`, the decoder
fixtures (one per check, each with its accepting mutant verifier as the positive control).

- [ ] **Red / Green:** R-zp.
- [ ] **Mutants** (`ZTAX_TASK=Z4`): the reference verifier without proof 2, without proof 3, without proof 1 (each
  accepts its wraparound row); the decoder's rate bound removed; the decoder's `fee` bound removed.
- [ ] **Commit** `zether-tax Z4: the taxed relation's negatives and wraparound fixtures`.

### Task Z5: Around the proof: `seedPay`, the salt context, the envelope, the entry reader, the commands

**Depends on** the PQZ plan's "The payment envelope and the group's sealed reference" for the vector file alone
(`smartcontracts/vectors/tax/envelope.json`, rows of family 1; not the crate's own `vectors/envelope.json`, which is
the relay envelope). The Rust seal is this task's. **Closes** ZTX-0004 (the prover's side), part 1's §6.1 (the rest),
ZTX-0023 (the
production reader).

**Required properties.**
- `seedPay` is ZTX-0004's HKDF under `"ZTX/pay-env/v1"`; the label is used by no other derivation.
- The salt-context encoder is one function over a build's fields; for a taxed build it also holds the block words
  except `envHash`, `taxClass` and, per envelope, the role, the recipient, `be8(kemVersion)`, `keccak256(kemPk)`
  and `keccak256(salt_meta ‖ payNo)`; the builder hands it its own fields.
- The envelope is PTX-0011's with family 1, both roles, 1,680 B; no Zether key touches it; opening accepts `payNo`
  only when it gives `payId`, and every failure is one answer. The crate has HKDF and AES-GCM and no ML-KEM
  (`ZP/Cargo.toml`): the task adds `ml-kem` at the version `ua-rs` and `pqz-ffi` hold, encapsulating from the
  derived coins with no random source, as `pqz-core/ffi/src/opening.rs` does; no build takes a caller's coins.
- The entry reader, from the views' answers alone (`taxedCreditAt`, `taxedEntry`, `transferEntry`,
  `transferMemo`, `payEnvelope`), names the buyer, rebuilds `entryRef` from `fromUA` and `sendCounter`, and returns
  a receiver's leg; the tax account's result has no field for `N` or a rate. It lives in a new file (controller
  call 3) and decrypts only what it is handed as read from state.
- `zether-cli` and the wasm interface gain the taxed build and the reader as commands; the raw ones stay behind
  `hazmat`.

**Tests** (`ZP/tests/tax_build.rs`): the `envelope.json` rows with family 1 (seal, open, the recomputed `payId`),
`tax_env_seed_apart`, `tax_salt_covers_envelope` (the five pairs on the encoder, and the one whole build).

- [ ] **Red / Green:** R-zp, R-zp-wasm.
- [ ] **Mutants** (`ZTAX_TASK=Z5`): the label `ZTX/s/v2` reused; each of the five envelope fields left out of the
  context (five); the builder passes role 0 for both envelopes; the reader fills `N` for the tax account.
- [ ] **Commit** `zether-tax Z5: the envelope seed, the salt context and the taxed entry reader`.

### Task Z6: The vectors, wasm32, CI; ZA's end

**Closes** part 1's §6.7 (the Zether files), ZTX-0014 (`tax_transcript.json`).

**Required properties.** One generator with `--check` writes `tax_proofs.json` (per form `(F, A)` and per row of
ZTX-0013's mode table: the arguments, statement, witness, proof, the stored `R`, the memo and the tax record),
`tax_negative.json` (per decoder rule, per rule line and per equal-key pair a negative beside its positive),
`tax_wrap.json` and `tax_transcript.json` (the challenges of one proof per form). wasm32 replays the same rows.
`V/README.md` lists the files; CI's `zether-prover` job runs the check (added lines only).

**Tests.** `ZP/tests/vectors.rs` reads every row; the generator's `--check`; one changed byte turns a reader red.

- [ ] **Red / Green:** R-zp-vec with `write`, then `--check`; R-zp; R-zp-wasm.
- [ ] **Mutants** (`ZTAX_TASK=Z6`): a row regenerated under another salt accepted by `--check`.
- [ ] **Commit** `zether-tax Z6: the taxed payment's vectors`. Pins: the built vector files' digests unchanged
  (asserted).
- [ ] **ZA's end:** `zether-prover`'s whole suite with and without `hazmat` and `test-hooks`, `cargo clippy --locked
  --all-targets -- -D warnings` both ways, R-zp-wasm, R-feat, R-fmt. Record
  `runs/2026-12-22-zether-tax-ZA-summary.txt`.

## Group ZB — L1: the Solidity verifiers

### Task Z7: The inner-product verifier's new instance and the second generator store

**Closes** ZTX-0025 (rows 2 and 3 of its table; "Constructor cost"), ZTX-0013 ("Generators", in forge).

**Required properties.** A new stateless instance takes a per-proof width of 64 or 128 and a commitment given as
terms on slots; the second store is an SSTORE2 data contract holding `blob_ext()` with its pinned hash; the merged
list is read in ZTX-0013's slot order, index by index equal to the derivation; the built inner-product verifier
and the built store are not edited and are read unchanged. The deploy of the second store may be its own
transaction; its regular and state gas are logged, not asserted.

**Tests** (`E/test/zether/ZetherTaxIpa.t.sol`): `tax_generators_slot_order` (forge), `blob_ext()` against
`generators_ext_bls12381.json`, a 64-bit and a 128-bit proof of Task Z6's `tax_proofs.json` each alone, the built
instance's answers on the built vectors unchanged.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z7`): the two blobs read end to end; the width taken from the proof's length.
- [ ] **Commit** `zether-tax Z7: the inner-product verifier at two widths and the second generator store`. Pins:
  size-baseline rows `— → new` for the two units, with the reason.

### Task Z8: `ZetherTaxVerifier`

**Closes** ZTX-0010, ZTX-0011 (the decoder on chain), ZTX-0013, ZTX-0015 (the points the review must check),
ZTX-0016 (the verifier's refusals), ZTX-0025 (row 1; the role view).

**Required properties.**
- `verifyTransferTax(statement, proof)` answers as the Rust reference verifier on every vector row, the negatives
  and the wraparound rows included; a point outside the subgroup is `BadPoint`.
- The decoder runs before any scalar is formed and checks every range the integer argument uses, the header fee's
  among them. The combination scalars are those of ZTX-0013 for the decoded words; a shift is applied to the
  commitment its proof is checked on; proofs 2 and 3 are in every list.
- The six key pairs are refused by their bytes; `Y_f` or `Y_j = O`, `D_out = O`, `D_aud_j = O` and an auditor copy that any two
  legs share (each of the three pairs, `C_aud` and `D_aud`) are refused.
- **Without the auditor (`Y_a = O`)** every `C_aud_j`, `D_aud_j`, `A_aud_j` and `A_Daud_j` is `O` and every `z_tj` is 0, else
  refused: no equation reads these slots, so nothing else does. `A_aud_j = [k_vj]G` there would publish the amount.
- **E1, E2, E3_j, E4, E5, E6_j and E6′_j each have a fixture of their own**, a statement proven over the one wrong value the
  equation ties (`tax_negative.json`, `sigma`): each of their scalars is in another equation too, so no changed proof or
  statement byte shows that one of them is missing.
- What the token keeps itself (a party word that is its key's UA, no binding word on a direct call, `memoHash`, a fee's
  beneficiary, `amount` and `recipient`, the auditor's key as a party) is no refusal of the verifier, as in the Rust
  reference verifier (`token_rules` there); those negatives are the token's, Task Z14.
- It answers `proofSystemIdTax()` with ZTX-0010's id and the one-word view `taxRoleBalance()`, and does not
  declare `taxRolePool()`. It has no gas, block or width condition of its own.

**Tests** (`E/test/zether/ZetherTaxVerifier.t.sol`): `tax_roundtrip` (forge), `test_idsAndTagsApart`,
`test_blockWordOutOfRange_refused` (with the consistent fixtures of Task Z4), `test_widthBound`,
`test_boundProofDropped`, `test_shiftApplied`, `test_equalKeys_eachPair` (the mutant's control recovers `N − T`),
`test_auditorCopiesDistinct_tax`, `test_auditorOffLegFieldsRefused_tax` (each field of each leg, a proof made for the junk
it carries), `test_sigmaEquations_eachHasAFixture` (E3, E6 and E6′ on each leg), `test_dOutZero_refused`, the `tax_wrap.json` rows, the
list of every block of `tax_ranges.json` against the verifier's.

- [ ] **Red:** the file against the absent contract.
- [ ] **Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z8`): the byte comparison of the keys removed; proof 2 dropped; each predicate forced
  (as Task Z2's list, on the contract); a shift not applied; the decoder's rate bound and `fee` bound removed;
  the op tag, the id and the length unread; each of the five auditor-off fields unread; shared copies compared with leg 0
  alone; each of the seven Σ equations left out.
- [ ] **Commit** `zether-tax Z8: ZetherTaxVerifier`. Pins: its size-baseline row `— → new`.

### Task Z9: The merged check: every point in the MSM, the removals, the differential; ZB's end

**Closes** ZTX-0014 (the five requirements of CTR-ZTH-0053 for this form), ZTX-0012 (the removal tests).

**Required properties.** One MSM in ZTX-0014's equation order; every untrusted point is in it with its scalar, a
zero scalar too; shared generators and shared `V_j` are added mod `r`; `ρ` comes from a fork of the state after `c`
that absorbs the whole proof. An unmerged reference (one equation at a time) lives in the test tree only.

**Tests.** `ZetherTaxMsm.t.sol`: `test_everyTaxPointReachesTheMsm`, `test_rangeEquationsAloneRefused_tax`,
`test_sharedSlotsAddModR_tax`, `test_lowOrderPairAcrossEquationsRefused_tax`, each of E1 to E8 removed (the mutation
list of CTR-ZTH-0053 with the tax form). `ZetherTaxDifferential.t.sol`: the merged verifier against the reference
on the vectors and on every point, scalar, header word, block word and length mutated, on both generator paths of
controller call 1; the rows of `tax_transcript.json`.

- [ ] **Red / Green:** R-forge.
- [ ] **Mutants** (`ZTAX_TASK=Z9`): each of E1 to E8 removed; BP-1 and BP-2 of each range proof removed; a zero
  scalar's point skipped; a shared slot overwritten in place of added.
- [ ] **Commit** `zether-tax Z9: the taxed verifier's merged check and its differential`.
- [ ] **ZB's end:** every forge file of `E/test/zether/` at the default set through R-forge, R-size, R-fmt. Record
  `runs/2026-12-22-zether-tax-ZB-summary.txt`.

## Group ZC — L2: the contract and the factory release

### Task Z10: The configuration on kinds 10 and 11

**Depends on** the PQZ plan's "Bits 33 and 34, `MSIG_HOLDER_BITS`, the masks", "The tax classes", "`minAmt` under
bit 23 and the fee floors under `RELAY_FEE_MIN`; features 23 and 33 off", "The tax account: the default and the
mapping per seller" and "The six GovernanceRouter ops and their rows in every reader". **Closes** ZTX-0001 (the
contract rows), ZTX-0002 (set time), CTR-GOV-0035's and CTR-AS-0032's Changes for kinds 10 and 11.

**Required properties.**
- Kinds 10 and 11 add bits 33 and 34 in their own `_validBits()` and `_roleBits()` and bit 34 in their own
  `_contractOnlyBits()`; `GovernanceBits.REGULATED_ROLES` and the masks of kinds 8 and 9 keep their built values.
- The two kinds link the PQZ plan's configuration library (it enters their link list, `_zetherLibs` under
  `withRegulatedLib`, and the test helper's and `LinkClosure.t.sol`'s) and declare the same setters, views and
  events through forwarders, in the same slots of `scaas.regulated`; `maxShielded` reads `maxDecryptableShielded`;
  `ConfidentialConfig`, `init` and the create rows of kinds 10 and 11 are the built ones. The router ops are the
  PQZ plan's, unchanged: this task adds only the rows of kinds 10 and 11 in `selector_audit/`.
- `governance_bits.json`: the rows of bits 33 and 34 gain kinds 10 and 11 (and the sentence of bit 23 on those
  kinds); the row count does not move (35 after the PQZ plan's task). **Every reader moves in this commit:**
  `CK/src/evm.js` (`GOVERNANCE_BITS`) and `CK/src/regulated.js`; `UR/tests/vectors.rs` (`governance_bits_rows`) with
  the comment of `UR/src/lib.rs`; `SDK/src/admin/delay.rs` with `SDK/tests/governance_delay.rs`;
  `E/test/governance/GovBitsVector.t.sol`; and the bit table and vector test of each wrapper: `ua-c`
  (`include/scaas_ua.h`, `src/lib.rs`, `tests/test_vectors.py`), `ua-cxx` (`include/scaas_ua.hpp`, `src/lib.rs`,
  `tests/vectors_test.cpp`), `ua-qt` (`src/ua_kinds.rs`), `ua-py` (`scaas_ua/__init__.py`,
  `tests/test_vectors.py`), `ua-go` (`ua.go`, `ua_test.go`), `ua-cs` (`Scaas.Ua/Ua.cs`,
  `Scaas.Ua.Tests/VectorTests.cs`), `ua-dart` (`lib/src/table.dart`, `test/vectors_test.dart`), `ua-dart-frb`
  (`rust/src/api/ua.rs`, `lib/src/rust/api/ua.dart`, `test/vectors_test.dart`). The node reads no such file.
- The kinds' hook of a valid tax account (controller call 6): a UA registered as `zether-bls12381`; not
  `toUA(auditorKey)`; for a seller's entry, not that seller; eligible and not frozen as `setTaxRecipient` checks;
  else `TaxAccountInvalid(ua)`. Nothing is re-validated after set time.
- Kinds 2 and 3 answer `FeatureInvalidForKind` for bits 33 and 34.
- The PQZ round's `PqzTaxConfig.t.sol` `test_masks_unchanged_otherKinds` pins the built masks of kinds 10 and 11
  and `NoSuchRole(34)` there: those two rows move here, old → new, and its rows of kinds 8 and 9 and of the
  unregulated kinds do not.

**Tests** (`E/test/as/confidential/ZetherTaxConfig.t.sol`, one suite per kind): the PQZ spec's test list of
PTX-0005 to PTX-0009 and PTX-0014 under the same names (the PQZ plan's `test_noticeZero_inForceAtOnce` among them;
of a test that needs a payment, `test_feature34_off_mappingFrozen_taxStillPaid` among them, the setter part here
and the payment part in Task Z14, as the PQZ plan splits them),
`test_taxAccount_invalid`, the five `test_minAmt_*` tests, `test_configUnchanged_kinds10_11`,
`test_bits33_34_inMask_kinds10_11`, `test_bit34_msigHolder_kinds10_11`, `test_taxAccount_bit34Only`,
`test_taxAccount_grantWords_refused`, `test_bit21_unchanged`.

- [ ] **Red:** the file; expected `FeatureInvalidForKind` and no such function.
- [ ] **Green:** R-forge (with `test/v2/Layout.t.sol`, `test/governance/SelectorAudit.t.sol`,
  `test/governance/GovBitsVector.t.sol` regenerated with `WRITE_BITS=true`, then read), R-ck (the governance
  test), R-ua `--test vectors`, R-sdk `--test governance_delay`, each wrapper's vector test of the bits by its own
  runner (after a capped `dotnet`, `dotnet build-server shutdown`), R-node-eq, R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z10`): bit 34 put into `REGULATED_ROLES`; a creation field added to
  `ConfidentialConfig`; a SIGNING UA accepted as a tax account; the auditor key's UA accepted; the seller accepted
  as its own account; bit 34 left out of the contract-only mask.
- [ ] **Commit** `zether-tax Z10: the confidential tax configuration on kinds 10 and 11`. Pins: the runtime sizes
  of the two faces and the module that gains the forwarders, old → new; the two rows of
  `test_masks_unchanged_otherKinds`; `LinkClosure`'s
  release pins of kinds 10 and 11; `governance_bits_rows` 35 → 35 (the kinds
  of two rows move, the count does not); each wrapper's bit table, old → new kinds.

### Task Z11: Release dependencies: the cap 5 → 7 and the two verifier positions (serves Part 2)

**Closes** ZTX-0025 ("Release dependencies"), CTR-TOK-0029's Change, O3 and O6 of part 1's §12.

**Required properties.**
- `ChainEnvCode.MAX_DEPS` is 7; `ENV_ZETHER_TAX = 5` and `ENV_ZETHER_POOL_TAX = 6`. A taxed release of kinds 10 and
  11 has six dependencies without the pool (position 4 is `address(0)`) and seven with it, and no other length;
  kinds 2 and 3 and every built release keep four or five.
- Validation is `ZetherTaxLib`'s: positions 0 to 3, and 4 when non-zero, pass the built `ZetherLib.validateEnv`
  handed that slice, unchanged; position 5 has code and answers `proofSystemIdTax()` with ZTX-0010's id; position 6
  is present exactly when position 4 is non-zero, has code and answers the same id; position 5 answers
  `taxRoleBalance()` and not `taxRolePool()`, position 6 the reverse, each probe made as the built `_answers` makes
  it; the two addresses differ; else `BadInit`. A length above the cap is refused at publication with
  `EnvInvalid()` before this validation.
- Every copy of the cap moves in this commit: `CK/src/factory.js`, the node's `ENV_MAX_DEPS` with the bound
  controls of its `Env` parse (seven passes, eight is refused; today five and six),
  `zether-read-balance`'s bound, `UR/src/factory.rs` where it holds one, `IOpenFactory.sol`'s comment,
  `docs/node/job-api.md`, and `create3_kat.json` gains rows of six and seven dependencies beside the unchanged ones.
- Position 5 is Task Z8's verifier. Until Task P5 the pool's taxed verifier is a test double that answers
  `taxRolePool()` and the id.

**Tests.** `E/test/v2/Factory.t.sol` `test_env_taxedRelease_lengths`, `test_env_taxVerifierRoles` (its six cases);
`E/test/zether/pool/PoolEnvCap.t.sol` moved to the new cap; the node's `env_max_deps_equals_factory`;
every reader of `create3_kat.json` on the new rows: `CK/test/create3.test.js` with `CK/src/factory.js`,
`UR/tests/factory.rs` and `UR/tests/pqz_read.rs` with `UR/src/factory.rs`, `SDK/src/admin_tests.rs`,
`ZP/tests/read_balance.rs` with `zether-read-balance`, `E/test/v2/Create3Kat.t.sol` and `ChainNeutral.t.sol`. No
wrapper and no node file reads it.

- [ ] **Red:** the two forge tests; expected `EnvInvalid()` for six.
- [ ] **Green:** R-forge (with `test/v2/Create3Kat.t.sol`, `test/v2/ChainNeutral.t.sol`), R-ck, R-node (the
  test), R-ua (`--test factory --test pqz_read`), R-sdk (the admin tests), R-zp (`--test read_balance --bin
  zether-read-balance -- --include-ignored`), R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z11`): the cap kept at 5; the id compared alone; the right answer asked without the
  absence of the other's; the address comparison removed; a kind 2 release accepted with six.
- [ ] **Commit** `zether-tax Z11: release dependencies 5 → 7, the taxed verifiers' positions and roles`. Pins:
  `OpenFactory`'s runtime size and its baseline row old → new; the node's constant 5 → 7; `create3_kat.json`'s row
  count old → new.

### Task Z12: The storage, the statement and its view, the typed structs

**Closes** ZTX-0011 (the token builds the statement), ZTX-0021 (types), ZTX-0020 (the typed struct), ZTX-0023 (the
two appended mappings' layout).

**Required properties.**
- `ZetherStorage` gains the tax record and the credit index, appended after `entryAuditorEpoch`; nothing existing
  moves, the layout pins name the two, and `ZetherLib`'s runtime and init bytecode are byte-identical before and
  after (controller call 5).
- The token builds the statement of ZTX-0011: block words 0 to 2 from the keys the call carries, words 3 to 9 the
  call's terms, word 10 `payId`, word 11 `envHash` computed from the call's envelopes, then `taxClass`; the header
  as every Zether debit (`ZTX_V1_DIRECT` with 0, or `ZTX_V1_RELAYED` with the envelope's binding). A statement view
  (the arguments and the binding in, the bytes out, `ZetherStatements`' pattern) returns the same bytes.
- `ZetherTaxPay` has ZTX-0021's named members and types; a point is a `G1`; only a crypto object is `bytes`.
  `UAZetherPayWithTax` is ZTX-0020's struct, generated, its typehash pinned by forge here. Its rows of
  `typed_ops.json` and every reader of them land in Task Z13, with the selector: the node resolves every op of
  the file through a row of its own, and a node row that names an entry must equal `selector_audit` in both
  directions.
- The token answers `proofSystemIdTax` from the verifier at position 5.

**Tests.** `ZetherTaxStatements.t.sol` (the view against `tax_proofs.json`'s statements, four forms; the
`…_equalsVerified` case is completed in Task Z13); `test_UAZetherPayWithTaxTypehashIsPinned`;
`E/test/v2/Layout.t.sol`.

- [ ] **Red:** the typehash pin against an absent constant.
- [ ] **Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z12`): `taxClass` left out of the statement; `envHash` taken from calldata; a
  `uint64` rate in the type string.
- [ ] **Commit** `zether-tax Z12: the taxed statement, its view, ZetherTaxPay and UAZetherPayWithTax`. Pins: the
  layout's last label `entryAuditorEpoch` → the new last label; the typehash `— → new`; `ZetherLib`'s size row
  unchanged (asserted).

### Task Z13: The entry lands: direct, named and generic relay, one stored form

**Closes** ZTX-0020, ZTX-0025 (`ZetherTaxLib`, the forwarders, the rule tables), ZTX-0003 ("what does not exist").

**Required properties.**
- Kinds 10 and 11 declare `mtxConfidentialPayWithTax` in their ABI in both overloads; the body is `ZetherTaxLib`,
  a linked external library reached by declared forwarders and called by DELEGATECALL: it reads the token's
  storage and ticket, never its own.
- Direct: the proof alone authorizes. Named relay: the envelope signer authorizes the outer fee only, a fee of 0
  too. Generic relay: the inner call of `mtxExecute` and of `executeMetaTransaction`, byte-identical to the direct
  calldata. The UA paths share one binding and differ by the envelope's typed struct; the address path has its own.
- The selector is on `mtxSelectors()` and `_uaAllowed` of kinds 10 and 11 only, fee class `ABSOLUTE`, refused in
  `mtxBatch`; the rows of kinds 2 and 3 do not gain it. `selector_audit/`, the node's row and `ua-rs`'s copy land
  in this commit.
- `UAZetherPayWithTax`'s rows land in this commit in `typed_ops.json` (one relayed row with non-zero unbound
  `relayer` and `feeRecipient` equal to the zeroed form), `UR/src/wallet/eip712.rs`, `ZP/src/typed.rs`, `CK` and
  the node's `typed.rs`. **Every other reader of `typed_ops.json` that pins the op count or walks every op moves
  with it** (Task 0's list): in `ua-rs` `tests/entries.rs`, `tests/wallet_typed.rs`, `src/wallet/entries/mod.rs`
  and `fuzz/seeds.py`; in the SDK `tests/completeness.rs`, `src/surface.rs` and `src/op/prepared.rs`;
  `clients/scaas-cli/tests/cli.rs`; `CK/scripts/typed-ops-cast-check.mjs`; and the wrappers' readers (`ua-c` and
  `ua-py` `test_vectors.py`, `ua-go/wallet/pool_test.go`, `ua-cs` `PoolTests.cs`, `ua-cxx/tests/pool_test.cpp`),
  each run once here.
- One stored form on a `BUNDLE` token as on a `COMPACT` one. A payment that lands credits the three legs and debits
  the sender (the records and readers are Task Z15's).
- No request type, parameter, field or refusal exists in the ABI, `typed_ops.json` or the node's row.

**Tests** (`E/test/zether/ZetherTax.t.sol`, both kinds): `test_direct_and_relayed_sameCalldata`,
`test_relayed_feeZero`, `test_relayed_named_bindingInStatement`, `test_generic_bothPaths_crossBindingRefused`,
`test_uaPaths_oneBinding_twoSignatures`, `test_relayed_outerFeeRecipient`, `test_batch_refused`,
`test_percentOuterFee_refused`, `test_bothTokenModes_sameStoredForm`, `test_taxSelector_absentOnKinds2_3`,
`test_noRequestSurface`, `test_statementView_equalsVerified`; `ZetherTaxLib.t.sol` `test_delegatecallContext`;
`SelectorAudit.t.sol`; `E/test/v2/LinkClosure.t.sol`; the typed rows' readers: `E/test/metatx/TypedOps.t.sol`,
`CK/test/typed-ops.test.js`, `ZP/tests/typed_ops.rs`, `UR/tests/wallet_typed.rs`, the node's
`typed_ops_kat_every_entry`.

- [ ] **Red:** the file; expected: no such selector.
- [ ] **Green:** R-forge, `python3 script/modules/gen_faces.py --check`, R-ck, R-zp (`--test typed_ops`), R-ua
  (`--test entries --test wallet_typed`), R-sdk (`--test completeness`), the readers of the list above by their
  own runners, R-node-eq, R-size. A crossed size line stops the task with the sizes.
- [ ] **Mutants** (`ZTAX_TASK=Z13`): `nonce` left out of the binding; the selector added to `_isZetherOp`; one more
  parameter on the entry (the selector pin); the library reads its own storage; the entry admitted in `mtxBatch`;
  the unbound `relayer` not zeroed in the digest.
- [ ] **Commit** `zether-tax Z13: mtxConfidentialPayWithTax lands on kinds 10 and 11`. Pins: the faces' and one
  module's runtime sizes old → new; `ZetherTaxLib`'s row `— → new`; `LinkClosure`'s release pins; the node's
  `ROWED` and allow-list counts old → new; `typed_ops.json`'s op count old → new.

### Task Z14: The checks in order, and every refusal before the proof

**Closes** ZTX-0022, ZTX-0003 (on chain), ZTX-0002 (what each payment checks), ZTX-0016 (the token's refusals),
ZTX-0015 (the ledger controls), ZTX-0011 (`test_eachBoundWordBound`), PTX-0009 on this entry.

**Required properties.** The six steps of ZTX-0022 in its order, cheap first, every refusal moving nothing:
- step 1: feature 23, a live class, expiry, the counters, the built hooks for the sender and the beneficiary; the
  tax account and a non-zero `feePayee` take the fee-leg seat (`FeeRecipientFrozen`, `Denied`, `NotEligible`); the
  payee is not read;
- step 2: the class live and the terms its words in force; `toUA(tax.yTo) = taxAccountOf(toUA(net.yTo))`; the fee
  words against state with a fee leg, both 0 without one;
- step 3: each party a registered `zether-bls12381` UA, pairwise distinct by name; the auditor by mode; on a token
  that has an auditor key no party's key is that key, compared with the key in state and not with the call's `Y_a`;
- steps 4 to 6: the shapes, the public fee word, the statement and `verifyTransferTax`.
A field its form does not use is empty, 0 or `O`, else `BadPayload`.

**Tests** (`ZetherTax.t.sol`): one negative per check beside its control; `test_class_payerNamed`,
`test_class_boundByProof`, `test_creditSeats`, `test_allowlist_refused_kinds10_11`,
`test_auditorKeyAsParty_withoutCopies`, `test_auditorKeyAsParty_tax`, `test_auditorOptional_bothChoicesLand`,
`test_auditorFull_optOut_refused`, `test_taxAccount_auditorKeyReplacedLater_paymentRefused`,
`test_equalParties_refused`, `test_unusedField_refused`, `test_eachBoundWordBound`,
`test_legProofDropped_ledger`, `test_overspend_refused`, `test_taxToAccount`, `tax_related_keys_limit` (the
payment lands); added by this plan: `test_feePayee_isBeneficiary_lands`, `test_zeroTax_lands`,
`test_zeroPayeeKey_refused` and `test_zeroTaxKey_refused` (`net.yTo`, then `tax.yTo`, the point `O`: the token refuses it
before the verifier's `KeyZero`, which stays beside it; each is refused before the proof with the state hash
unchanged, `AccountNotRegistered` for the payee and, for the tax leg, step 2's refusal and then
`AccountNotRegistered` with the account's slot written by the test; each beside the landing control).

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z14`): the tax account's seat removed; the fee payee's seat removed; a seat added for
  the payee; the auditor key compared with the call's `Y_a`; a statement without `taxClass`; the tax account taken
  from the call; a check moved after the proof (the gas of its refusal).
- [ ] **Commit** `zether-tax Z14: the taxed entry's checks and refusals`.

### Task Z15: Effects, records, readers from state, events

**Closes** ZTX-0023, ZTX-0024, PTX-0011's contract tests on this entry, Z-R8, Z-R13, O5, O7.

**Required properties.**
- Sender, credits and supply move as ZTX-0023 states; `N`, `T`, `F` stay shielded.
- The record `R` under `entryPtrs[entryRef]` is byte for byte a multi-recipient record at `M = 2` or `3`, so
  `transferEntry`, `transferCiphertext` and the four disclosure kinds serve it unchanged; the memo is the built one.
- `taxedEntry(entryRef)` returns ZTX-0023's named fields in three words (`payId`'s unwritten when 0); the record
  holds the class id and never the words. `payEnvelope(entryRef, role)` reads one SSTORE2 contract whose parts are
  told by the record's two flags, never by length. `taxedCreditAt(ua, pendingSeq)` is written per leg at the
  credit; a plain transfer's, a shield's and a pool payment's credit read 0.
- Every reader of ZTX-0023's table reaches its objects by views alone. No class setter rewrites a record.
- `ConfidentialPaymentTaxed` and `TransferBundles` carry no amount but the public fee.

**Tests** (`ZetherTax.t.sol`): `test_record_isMultiRecord`, `test_taxedEntry_record`, `test_envelopes_toldByFlags`,
`test_creditIndex_eachLeg`, `test_reads_recoverWithoutEvents` (the receivers run Task Z5's reader through
`zether-cli`), `test_supply_unchanged`, `test_pastStatement_rebuilt_afterEverySetter` (its seven cases),
`test_events_noAmount`, the envelope tests of PTX-0011 (`PayEnvelopeLength`, `PayEnvelopeWithoutPayId`,
`PayEnvelopeNoKey`); `ZetherTaxInvariants.t.sol`.

- [ ] **Red / Green:** R-forge (the reader cases with `--ffi` and `ZETHER_CLI`, as R-cross builds it), R-size.
- [ ] **Mutants** (`ZTAX_TASK=Z15`): the index unwritten; `fromUA` unwritten; `taxClass` unwritten; the envelope
  pointer unwritten; the two flags swapped; a record rewritten by the class setter; a rebuild from the terms in
  force now.
- [ ] **Commit** `zether-tax Z15: the taxed payment's records, readers and events`.

### Task Z16: The gas pins per form, no gas condition in the entry, the cross test; ZC's end

**Closes** ZTX-0030 (the token and the verifier), part 1's §8 ("Test of this section"), §6.8 ("Gas rows", the forge
pins), ZTX-0010 ("nothing existing moves").

**Required properties.** A gas pin per row of §8's table, regular and state logged apart and each asserted against
its own limit; a form over either is a red row with its figure, never a skipped one. The pins are read from the
test (nothing is estimated); each names its generator path (controller call 1). The entry's code has no length,
gas or width branch of its own. `ZetherProverCross.t.sol` gains the taxed build through `zether-cli`, with its
existing rows byte-identical.

**Tests.** `ZetherTaxGas.t.sol` `test_twoLimits_perForm`; `ZetherTax.t.sol` `test_noGasCondition_inEntry` (the
dearest form lands under a block limit that holds it); the cross test.

- [ ] **Step 1 (red, green):** R-forge with `foundry.toml`'s `isolate` and gas limit, as the built gas tests run;
  R-cross.
- [ ] **Step 2:** write `runs/2026-12-22-zether-tax-gas-summary.txt`: each measured figure beside §8's estimate. A
  form over the cap of `2^24` is a line for the owner, never a refusal in the token.
- [ ] **Step 3 (the deploy):** from Task Z11 on a release of kinds 10 and 11 has six or seven dependencies and no
  other length, so the built deploy cannot create one, and Tasks Z21 and Z23 deploy on anvil. The deploy scripts
  (`E/script/DeployBase.sol`, `E/script/zether/`, `smartcontracts/scripts/deploy.sh`) deploy the tax verifier with
  its inner-product instance and the second store, and publish kinds 10 and 11 with six dependencies: position 5
  the tax verifier and position 4 `address(0)`. Today `_deployZether` hands the regulated kinds the five
  dependencies of kinds 2 and 3, the pool's verifier set at position 4; a sixth added to that list is `BadInit`
  (position 6 would be due). Kinds 2 and 3 keep their five; the test double of position 6 lives in forge fixtures
  only; the release with the pool has seven and is Task P9's. `E/test/zether/ZetherDeploy.t.sol` asserts five
  dependencies and the pool at position 4 for kinds 2, 3, 10 and 11: it moves here to six and `address(0)` at
  position 4 for kinds 10 and 11, five as today for kinds 2 and 3. The second store's bytes are compared with the
  prover's `blob_ext()`. Then the
  node's e2e deploy on anvil (`cd scaas-node && ../scripts/capped cargo test --test e2e -- --ignored`, the deploy
  cases) and `smartcontracts/scripts/deploy.sh evm` on anvil as CI runs it. Never beside the PQZ round's edit of
  `DeployBase.sol`.
- [ ] **Commit** `zether-tax Z16: gas pins per taxed form; the deploy of a taxed release; ZC's end`. Pins: every new
  gas pin `— → new`; the built
  Zether gas pins unchanged (asserted).
- [ ] **ZC's end:** every forge directory at the default set through R-forge, R-size, R-node-eq, R-fmt; the
  byte-identity of the units "Global Constraints" lists (the built build before and after, compared). Record
  `runs/2026-12-22-zether-tax-ZC-summary.txt`.

## Group ZD — L3: `ua-rs` (after L4 and the PQZ plan's `ua-rs` tasks are in `dev`)

Every decrypting or recovering command has `UR/tests/no_oracle.rs`'s form: the key-use counter at 0 on every
refusal, the landed input as the control.

### Task Z17: The taxed builder in `ua-rs`: the legs, the class, the envelope, the cache

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Depends on** the PQZ plan's "The rule and the class mapping in `ua-rs`", "The envelope in `ua-rs`, and the
payment KEM record's check", "The build read's value, the registration evidence, the key cache" and "The checked
member call". **Closes** ZTX-0005 (the builder's side), ZTX-0004 (the builder), ZTX-0003 (the builder's three
names), ZTX-0016 ("a wallet's part"), part 1's §6.4 (`ua-rs`).

**Required properties.**
- Under the feature `zether`, a new facade command wraps Task Z3's build. It takes the build read as one value
  with how it was served (controller call 4), with Zether's objects: `taxAccountOf(payee)`, the auditor's mode,
  epoch and key, each leg's key, per envelope `paymentKemLatest(ua, 1)` and the record at that version, the
  classes, `minAmt`, the floors. A read not served by the rule, or with an item missing, is `TAX_READ_UNVERIFIED`:
  no `s` drawn, no leg encrypted, no copy made, no envelope sealed, the prover not called.
- Each leg's key hashes to its UA, with an envelope or without one, else `RECIPIENT_KEY_MISMATCH` before any draw.
- The class is the one the invoice's rate or tax amount maps to, or the one the caller names; the builder never
  picks among several (`TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE`, `TAX_NO_MATCHING_CLASS`).
- The envelope is sealed with family 1 to the version `paymentKemLatest` names and to no other; the interface has
  no version input; the record is checked for the recipient UA, family 1, the version and the key bytes, signed by
  the key whose hash is that UA; a failed or undecidable check is `PAY_ENVELOPE_KEY_UNVERIFIED` with nothing sealed.
- The cache may hold a Zether public key (rehashed at every use) and a KEM record with the result of its check; it
  saves the check and never a read; an entry is used only when the read's `kemPkHash`, bytes and signature equal
  it, and is replaced only after the full check passed.
- A relaying envelope is signed by the built call; an `msig` signer goes through the checked member call. No
  command decrypts a leg or an envelope and returns anything to its source.
- Each Zether secret is the output of a one-way derivation from the seed.

**Tests** (`UR/tests/ztax_build.rs`): `ztax_leg_key_checked_each_leg`, `ztax_invoice_class_match`,
`ztax_envelope_kem_record_checked`, `ztax_envelope_latest_version`, `ztax_kem_cache_fresh_hash` (the cases a
read's value decides; the recording-reader cases in Task Z20), `zether_key_derivation_one_way`; the `envelope.json`
rows with family 1.

- [ ] **Red / Green:** R-ua (with `--features zether` in the cell CI uses for the Zether facade).
- [ ] **Mutants** (`ZTAX_TASK=Z17`): only an envelope's recipient checked; the first match taken; a class id read
  from the invoice; the KEM check skipped; the highest version number sealed to; the first version read sealed to;
  the read skipped on a cache hit; the second secret derived as the first plus a public offset.
- [ ] **Commit** `zether-tax Z17: the taxed builder in ua-rs`.

### Task Z18: Reading in `ua-rs`: the credits, the seller's check, the sender's recovery

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Closes** ZTX-0023 (the readers in the wallet), ZTX-0003 ("what the seller checks"), ZTX-0005 ("what a reused
record cannot notice", the reader's part).

**Required properties.** A receiver's call walks its own `pendingSeq` values from the last one handled and, per
taxed credit, returns its leg's amount, the buyer, the class id, `payId` and its envelope's `payNo` when it opens.
The seller's read returns the class of the record with `N` and `payNo` and reports whether they are what an
invoice meant. The tax account's read returns `T`, the class id, the parties and `payId`, and its result has no
field for `N` or a rate. The sender recovers from `sendCounter` and its key, and re-opens its own envelope from
the envelope, its version, `paymentKemAt` and `seedPay`; when the open does not succeed the reference is reported
as unavailable and no `payNo` is returned. Only legs read from chain state at named locations are decrypted.

**Tests** (`UR/tests/ztax_read.rs`): `ztax_seller_checks_class`, `ztax_taxCredit_reader_no_net`, the reader cases
of `ztax_envelope_reorg_replaced_key` (the restored wallet that reads `B`; the payee with `A`'s secret and with
`B`'s alone); `no_oracle` rows for the three reads.

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`ZTAX_TASK=Z18`): the reader fills `N` from the class view; a `payNo` reported without the open
  succeeding; a class id taken from the invoice in the seller's comparison.
- [ ] **Commit** `zether-tax Z18: the taxed payment's readers in ua-rs`.

### Task Z19: The checked `pay-request` signing call for a Zether-key UA; ZD's end

**Closes** the Zether round's work named by the QR spec's §3.2 ("a payee whose UA is a Zether key") and
CLI-QR-0002's Change; ZTX-0003 (the signing option and its integrator note).

**Required properties.** A checked call signs a `pay-request` with a Zether key (`zether-bls12381`, `0x0141`) under
the purpose the QR spec names, `scaas.ua.purpose.pay-request.v1` (no code declares it today: this task declares it
where no generic route signs it or is told it): it takes the request's named fields and their
`Expect`, rebuilds the digest from the QR spec's pinned type string, shows what it signs and only then signs with
the account's Schnorr; a request that differs from its `Expect`, or whose `to` is not the key's UA, is refused and
the key signs nothing. The call is under no generic single-key signer and takes no digest from its caller.
Nothing of the `pay-request` is built today: the check is `ua-rs`'s built Schnorr verification of that kind (its
`verify` module) over the rebuilt digest, and its failure is the result the PQZ plan's invoice rules name
`QrSignatureInvalid`. The digest's known answer is reproduced by a
literal EIP-712 encoder in the test; the rows of `pay_request.json` and the wire cases wait for the QR round
(controller call 8).

**Tests** (`UR/tests/ztax_invoice.rs`): `ztax_invoice_signature_wallet_only` (the cases over named fields: a
`pay-request` of a kind 10 token with `tax_rate_ppm` signed by the seller's Zether key verifies; one whose
signature does not verify is `QrSignatureInvalid`; the wallet cases are Task Z21's).

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`ZTAX_TASK=Z19`): the call signs a caller's digest; `to` not compared with the key's UA; the
  purpose of `zether-auth` used.
- [ ] **Commit** `zether-tax Z19: a Zether key signs a pay-request through a checked call`.
- [ ] **ZD's end:** every `ua-rs` test file of this plan present on the branch, with and without `--features vectors`, `cargo clippy
  --locked --all-targets -- -D warnings`, R-ck in full, R-feat. Record `runs/2026-12-22-zether-tax-ZD-summary.txt`.

The wrappers `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart` and `ua-dart-frb` wait (PLANNED, part
1's §6.4): each gains the entry with its own round and reads the same vector rows. Task Z25 records the line.

## Group ZE — L4: the SDK, and the node

**Built (2026-12-25, branch `zether-l4-side`):** Tasks Z20 to Z22 and Z24's gas rows, in `src/confidential/zether_tax*.rs`, their tests
in `zether_tax_tests.rs` under the names below where a case is the same. Two choices of form. The confirmation is a word over
the review (`zether_tax_review`), so a changed value, a paid reference or another tax account needs no flag of its own. The
modules `tax/{mod,invoice,terms,fit}.rs` are the PQZ round's, taken from `pqz-pool-l4-build` before it is in `dev`; the second
of the two branches to merge keeps the PQZ round's fuller files and this one's `zether` gates. **Waits:** Task Z23, for the fee
decision of the PQZ plan (the node round, owner 2026-12-24); the six setters of Task Z21; the rows of a credit to an account
written before (a forge run beside `test_sdkGas_payWithTax`).

A task of this group or of Group PE that adds an `SdkError` name regenerates `SDK/bindings/*/generated/` in its
commit, for each language of `SDK/bindings/langs`.

### Task Z20: The build read on Zether, the kept record, the one refresh rule

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Depends on** the PQZ plan's "The build read". **Closes** ZTX-0005 (the serving rule, the record, the refresh
rule, the batch, the residuals), O9, the owner's rulings on the kept record and on a replaced KEM record.

**Required properties.**
- The read of Task Z17's value is one read at one block, answered whole by one answer: a named or a default node
  alone, or discovered nodes only in agreement of at least three.
- It is made once, before the first build, and its whole answer is kept with the pending operation in the sealed
  store with ZTX-0005's one list (the read block; the seller and its tax account; the auditor's mode, epoch and
  key; each leg's key; each fee payee the read covered with its key; per envelope the latest version, its record
  and the result of its check; the class's words, `minAmt`, the floors; per credited account the occupancy of the
  slots its credit writes).
- A retry or a rebuild uses the record and asks a node nothing about the seller. The wallet reads again only in
  the three cases of the refresh rule, and the person confirms what changed before anything is proven: (1) a
  refusal that shows a value of the record changed, `ProofRejected` for a proof the wallet's own reference
  verifier accepts and a `TX_EXCEEDS_CHAIN_LIMIT` for a payment that fits by the record among them (the node's,
  or for a direct send the wallet's own estimate's, Task Z22);
  (2) the landed state shows a change, or the record is lost; (3) a fee payee not in the record, for which `keyOf`
  of that UA alone is read. A new read that changes nothing but its block ends the retries.
- Across payments nothing mutable is carried over. The batch option builds nothing until every item is there.

**Tests** (`SDK/tests/confidential_ztax_read.rs`, fake and recording nodes): `ztax_recipient_state_read_rule`,
`ztax_no_cached_selection`, `ztax_pending_record_reused` (every case and mutant the spec lists),
`ztax_envelope_reorg_replaced_key` (the retry and the two wallets), the recording-reader cases of
`ztax_kem_cache_fresh_hash`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`ZTAX_TASK=Z20`): a single discovered node let through; the assignment read by plain failover;
  a read at every rebuild; a rebuild after the mismatch from the old record; the changed account proven without
  the confirmation; a retry after `ProofRejected` from the old record; `taxAccountOf` read alone; the fee leg of
  the second relayer encrypted to the first relayer's key; a second proof after an unchanged new read; the build on
  its own batch item alone; a retry that reads the KEM record again.
- [ ] **Commit** `zether-tax Z20: the build read on Zether, kept with the pending operation`.

### Task Z21: The payment call, the invoice call, the receiver's call

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Depends on** the PQZ plan's "The invoice's rules, over the decoded request" and "The six setters, and the warning
of a collapsed interval"; L4's dedications and per-version key export (the notice). **Closes** part 1's §6.5 (the
flow), ZTX-0003 (the wallet), ZTX-0004 (the seller's wallet notice), ZTX-0005 ("the wallet shows what it resolved").

**Required properties.**
- One call reads (Task Z20), maps or takes the class, shows `N`, `T`, `F`, the class with its
  mode and bounds and what the read resolved (the tax account, whether the auditor reads, each envelope's
  recipient and version), and only after the confirmation builds (Task Z17; nothing is proven before it) and
  submits or relays. A tax account other than the one of its
  last payment to that seller waits for the user. No fee leg for a fee of 0. On an `OPTIONAL` token it offers the
  auditor choice with the built default. `payId` on by default with a fresh salt; both envelopes off unless asked.
- An invoice with a signature is checked before any read or proof; a wrong one is `QrSignatureInvalid` with zero
  sends; an unsigned one builds after the caller's confirmation; the calldata from a signed and from an unsigned
  invoice of equal content is byte-identical. Before it pays a `payId` its own record holds as paid it warns and
  waits. On `TAX_NO_MATCHING_CLASS` it asks for a new invoice.
- A second call makes a seller's invoice (the price, the tax as a rate or as an amount, the reference), signed by
  Task Z19's call or not. A third lists a receiver's taxed credits from state (Task Z18).
- The seller's wallet returns the notice of ZTX-0004 when it dedicates a KEM version and when it exports a
  per-version key, while that version is the last published.
- The setters' calls of the PQZ plan list kinds 10 and 11. The calls are entered in `surface.rs`,
  `binding_list.rs` and `op/prepared.rs` as their tests require; no gas figure is in code.

**Tests** (`SDK/tests/confidential_ztax.rs`, anvil): the landing per form on both kinds;
`ztax_changed_account_needs_approval`, `ztax_warns_paid_payId`, `ztax_invoice_signature_wallet_only` (the wallet
cases), `ztax_dedicated_version_notice`; added by this plan: `ztax_balance_in_pending_names_rollover`,
`ztax_second_in_flight_refused_then_rebuilt`.

- [ ] **Red / Green:** R-sdk; the anvil cases with `--test e2e -- --ignored` through `scripts/capped`.
- [ ] **Mutants** (`ZTAX_TASK=Z21`): a proof before the first confirmation; a proof before the confirmation of a
  changed account; a fee leg of 0 sent; an
  envelope on by default; a failed signature shown as unsigned; the notice given for a version that is not the
  last published; a silent rebuild after `StaleSendCounter`.
- [ ] **Commit** `zether-tax Z21: the SDK's taxed Zether payment`.

### Task Z22: Whether a payment fits, with the credits' occupancy

**Depends on** the PQZ plan's "Whether a payment fits, from the chain's own limits". **Closes** ZTX-0030 (the SDK),
O11, Z-R5.

**Required properties.** The decision is on the payment and not on the form alone: the form and its envelopes,
direct or relayed with the kind of the envelope's signer, what the entry writes for the auditor's epoch, and for
each credited account the occupancy of the slots its credit writes (never credited; a `pending` that holds points;
just rolled over, where the points were deleted and `pendingSeq` stayed; one point set priced as it stands). Both
limits are read through the list of nodes; `TX_EXCEEDS_CHAIN_LIMIT` carries the two figures and the two limits,
makes no proof and names what fits; the payment is never changed. At a retry the occupancy is the record's; a fee
payee with none recorded is priced at the dearest row. The decision is the payer's early answer and never the
guard: the guard is the node's own read at send time and, **for a direct send, the wallet's gas estimate of the
built transaction at the node it sends it through**. A `TX_EXCEEDS_CHAIN_LIMIT` from either, for a payment that
fits by the record, is case (1) of Task Z20's refresh rule: one new read, the decision made again, and where the
payment no longer fits the refusal with what fits, before any further proof. The rows come from `SDK/gas/`; until Task Z24 writes
measured rows the tests use rows of their own.

**Tests** (`SDK/tests/confidential_ztax_fit.rs`): `ztax_fit_capRead`, `ztax_fit_blockRead`,
`ztax_fit_paymentAtTheBoundary`, `ztax_fit_retry_after_rollover`; added by this plan:
`ztax_fit_direct_send_estimate` (`ztax_fit_retry_after_rollover`'s case sent directly: the retry fits by the
record, the estimate at the sending node refuses it with zero sends, one new read, then the refusal before any
further proof; the control without the rollover lands).

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`ZTAX_TASK=Z22`): a literal `2^24`; a decision on regular gas alone; a decision on the form
  alone; a credit priced by `pendingSeq ≠ 0`; the occupancy read at every retry; a retry from the old record after
  the node's refusal; a new fee payee priced at its cheapest row; a direct send without the estimate (the chain
  refuses the transaction).
- [ ] **Commit** `zether-tax Z22: TX_EXCEEDS_CHAIN_LIMIT for a taxed Zether payment, from the chain's limits`.

### Task Z23: The node: the row's job, the fee decision on it, fit and refusals; ZE's end

**Changed by the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (ABS-0001, ABS-0008), which wins where they differ.

**Depends on** the PQZ plan's "The fee decision". **Closes** ZTX-0031, ZTX-0021 (node JSON), ZTX-0030 (the node),
PTX-0040 on this row.

**Required properties.**
- The `ua_metatx` row of Task Z13 on contract kind `zether` builds its arguments from ZTX-0021's named fields in
  Solidity's spelling under `op.args.args`, with `auditorUA`, `auditorCheck` and `proof` beside it under `op.args` (ZTX-0021, controller call
  2026-12-26); every decode bounded by length and depth; a hex or packed form is
  `HEX_ARGS_REFUSED`; an unknown field (`tax_request` among them) and a missing one are `BAD_PAYLOAD`; no new job
  kind; never on the mesh. The node's calldata equals the wallet's and the contract's byte for byte. A job for a
  token of kind 2 or 3 is refused with nothing sent.
- The fee decision is the PQZ plan's, on this row: a job without a fee leg takes no decision and is relayed as
  the built rows are; with one, `paid = pub + floorBase` converted once, `txFee` this entry's
  public fee word, no verifier's fee, `hidden_fee_ua` as defined and loaded there; `minAmt` is the value in force
  at send time.
- The node holds no Zether secret of the fee payee and no KEM secret; two jobs equal in every public word get the
  same decision whatever their hidden `F`. It refuses `TX_EXCEEDS_CHAIN_LIMIT` from its own read; the refusals of
  PTX-0009 are terminal; never `dead` while a sent transaction may still land.
- `docs/node/job-api.md` and `docs/node/ops.md` carry ZTX-0031's operators' note.

**Tests** (`scaas-node`): `ztax_relay`, `ztax_job_reproduces_calldata`, `ztax_kind2_token_refused`,
`ztax_hex_args_refused`, `ztax_fee_floor_below_quote_refused` and its control (with the case this plan adds: a
fee of 0 and no fee leg under a converting rule and a positive quote is relayed), `ztax_fee_floor_scale`,
`ztax_fee_pub_reaches_operator`, `ztax_fee_payee_not_operator_refused`, `ztax_fee_floor_reads_current_minAmt`,
`ztax_relay_ignores_fee_leg`, `ztax_terms_mismatch_terminal`, `ztax_exceeds_chain_limit_twoLimits`; the e2e on
anvil with real proofs (`tests/e2e.rs`, `--ignored`).

- [ ] **Red / Green:** R-node, R-node-eq; `../scripts/capped cargo test --test e2e -- --ignored <the taxed test>`.
- [ ] **Mutants** (`ZTAX_TASK=Z23`): each part converted apart and added; `benFee` counted with no UA named; the
  floor from a cached `minAmt`; an unknown field ignored; the terminal refusal requeued; a literal limit; the
  occupancy taken from the job's sender.
- [ ] **Commit** `zether-tax Z23: the taxed Zether entry in the node`.
- [ ] **ZE's end:** the SDK's suite and the node's suite (the node's alone on the machine, `CAPPED_MEM` as
  AGENTS.md states for it), both Clippy passes, R-fmt. Record `runs/2026-12-22-zether-tax-ZE-summary.txt`.

## Group ZF — operations, docs, Part 1's end

### Task Z24: The catalogue, a local chain that enforces the cap, the gas rows

**Closes** part 1's §6.8.

**Required properties.** Kinds 10 and 11 enter the factory's catalogue as new releases whose env names the tax
verifier at position 5 (position 4 `address(0)` without the pool, Task Z11); the inner-product instance and the
second store are fixed inside the verifier; the catalogue rows state the taxed entry and `proofSystemIdTax`.
Nothing deployed is upgraded. The deploy itself is Task Z16's. Every contract deployed, the data contract's creator
included, is verified on the chain's explorer
after a deploy (the owner's step on a remote chain). The SDK's gas rows per chain profile (`SDK/gas/inputs.json`
into `SDK/gas/reference/`, `E/test/vectors/sdk_gas/ZetherToken.json`) are written from Task Z16's measured pins
and the local run, regular and state apart, with the occupancy rows ZTX-0030 reads.

- [ ] **Step 1:** the catalogue rows; a taxed payment of each fee mode lands through the SDK and through the node
  on a local chain that enforces the per-transaction cap (anvil with the cap set).
- [ ] **Step 2:** the gas rows. R-forge, R-size, R-sdk (the gas tests).
- [ ] **Step 3: Commit** `zether-tax Z24: catalogue and gas rows of the taxed Zether payment`. Record
  `runs/2026-12-22-zether-tax-local-chain.txt`. Pins: the `sdk_gas` rows `— → new`.

### Task Z25: Docs, the measuring list, the review, Part 1's end

- [ ] **Step 1 (docs):** the built rules move to `docs/contracts/zether.md` (CTR-ZTH-0054 with the Changes of part
  1's §10), `docs/contracts/asset-suite.md` (CTR-AS-0032, CTR-AS-0018), `docs/node/job-api.md`, `docs/clients/`
  (the signer, the SDK), `smartcontracts/vectors/README.md`, each tagged BUILT and **UNAUDITED**; each decision
  entry's status; the PLANNED lines of the wrappers, of L5 to L7 and of the invoice's wire form; `COMPLETED.md`.
  R-docs, `python3 scripts/decisions_split.py --check`, `python3 scripts/features_table.py --check`, `python3
  scripts/test_docs_check.py`.
- [ ] **Step 2 (the measuring list, no run):** write `runs/2026-12-22-zether-tax-measure-list.txt` with the five
  items of part 1's §8 "to measure" that Task Z16's pins do not already give (prover time and memory, native,
  wasm32 and on a phone; the deploy cost of the new verifier and the second store; the two levers, with their
  numbers, only if a form is over the cap). No agent starts a timing run: ask the owner for it and for the other
  heavy sessions to stop.
- [ ] **Step 3 (the review):** by the skill `scaas-review` ([docs/review.md](../../review.md), ARCH-POS-0022): the
  layer coverage first; one area per layer (prover, verifiers, contract and factory, `ua-rs` with `clientkeys`,
  SDK, node), a cross-layer area, a cryptography area read vertically (the range list and the fold through Rust,
  wasm32 and Solidity; the salt context; the envelope), an adversarial area; a fresh Fable agent, then Codex for
  the cryptography when the owner asks. Each P0 to P2 is verified by a fresh agent before its fix (ARCH-POS-0037).
- [ ] **Step 4:** the whole mutant list once on the final tree; `scripts/format.sh --check` over every language.
- [ ] **Step 5:** the full CI run, dispatched by hand on the branch after the owner's push word (`gh workflow run
  ci.yml --ref zether-tax -f full=ci-full`). The branch is offered for merge. No merge by an agent.
- [ ] **Commit** `zether-tax Z25: docs of the taxed Zether payment`.

# Part 2 — from the anonymity pool (ZPX)

Starts after Group ZC's end, on `zether-pool-tax` from `zether-tax`'s head ("The order of work"). The circuit crates, the setup, the keys and `gates.json` are not touched.

## Group PA — L0: `zether-prover/pool`

### Task P1: The taxed credit and its Σ link

**Closes** ZPX-0004 (the link, its transcript, the key check, the randomness), ZPX-0007 (the verifier's part).

**Required properties.**
- The credit is `dW`, `cCpW` and per leg `c_j`, `cA_j`, `dA_j`, `V_j`, with one `s` for the legs and its own `t_j`
  per auditor copy. The link proves knowledge of `(v_j, s, t_j, γ_j, r_0, r_1)` by L1 to L6; L5 uses the sum of the
  legs' value responses.
- The transcript is ZPX-0004's row under `"SCAAS-ZETHER-POOL-TAXCREDIT-V1"`, in its sequence (`a5` last); `e` is
  refused at 0. The init string is used nowhere else.
- With the copies absent, every `cA_j`, `dA_j`, `a3_j`, `a4_j` is `O`, `zT_j = 0`, L3 and L4 are skipped; present,
  every `dA_j ≠ O` and no two legs share a copy. Two equal keys among `Y_0`, `Y_1`, `Y_2` are refused by their
  bytes; `dW = O` and `cCpW = O` are refused.
- Before any draw the builder checks `toUA(Y_j) = ua_j` for every active leg, else `RECIPIENT_KEY_MISMATCH` with
  no credit and no proof bytes out; the reference verifier makes the same comparison.
- `s`, every `t_j`, `γ_j` and every nonce are fresh draws per proof, never derived from the note and never taken
  from the caller (ZAP-0068). The opening proof of `cCpW` is ZAP-0067's, role byte 2, over this entry's digest.

**Tests** (`PL/tests/tax_link.rs`, feature `test-hooks`): `tax_link_roundtrip`, `tax_link_sum_binding` (its two
mutants, each with its own positive control), `tax_link_each_equation`, `tax_recipient_key_each_leg`,
`tax_draws_recorded`.

- [ ] **Red / Green:** R-pool, R-fmt.
- [ ] **Mutants** (`ZTAX_TASK=P1`): each of L1 to L6 removed; L5 with `zV_0` alone; `a5` absorbed before the legs;
  `γ_0` reused as `γ_1`; only an envelope's recipient checked; the key comparison removed.
- [ ] **Commit** `zether-pool-tax P1: the taxed credit's link`.

### Task P2: The range proofs on the link's transcript, the merged check, the rule

**Depends on** Tasks Z1 and Z2, and the PQZ plan's "The rule block and its known answers". **Closes** ZPX-0005,
ZPX-0006, ZPX-0001 (the range rules taken).

**Required properties.**
- The list is Task Z2's without row 4, from `tax_ranges.json`, on the `V_j` of the link, in ZPX-0005's order; row 7
  is at 128 bits always. The proofs run on the link's transcript after `e`, through `zether-prover`'s Bulletproofs
  by bytes (controller call 7); the commitments of rows 5 to 7 are not absorbed again.
- The Bulletproofs' `secrets` are every `v_j`, every `γ_j`, `s` and the statement digest.
- The reference verifier checks the word ranges itself before it forms a scalar, and folds the link and every
  range equation into one MSM under the weight and in the order ZPX-0005 writes (the transcript's sequence, not
  the struct's member order).
- The witness check of PTX-0002 with the builder's names runs before any proof work; `w = N + T + F`; a split
  above `v − fee` has no witness.

**Tests** (`PL/tests/tax_range.rs`): `tax_pool_range_list` (the exact tax with fee (d) row at `F = 2^45`),
`tax_repeated_source`, `tax_negative_rows`, `tax_overspend`; a `tax_link_roundtrip` row with `T = 0`.

- [ ] **Red / Green:** R-pool; R-zp (`--lib bulletproofs`) unchanged.
- [ ] **Mutants** (`ZTAX_TASK=P2`): row 7 given the tax rows' width; an empty `secrets`; a leg's 64-bit proof not
  asked for (accepts `r − 5` beside `w + 5` under the three word settings ZPX-0005 names); the responses absorbed
  in the struct's member order; the word-range checks removed.
- [ ] **Commit** `zether-pool-tax P2: the taxed credit's range proofs and merged check`.

### Task P3: `ctx`, the unchanged circuit, the split memo, the envelope seed, recovery from pages

**Depends on** the PQZ plan's "The payment envelope and the group's sealed reference". **Closes** ZPX-0002,
ZPX-0003 (the prover's side), ZPX-0009.

**Required properties.**
- `ctx` is the EIP-712 digest of `ZetherPoolPayWithTaxCtx` reduced mod `r`, with `envHash` a member of the context
  and not of `p`. The recursive type string and its two `typed_ops.json` rows (one with both envelopes, one with
  none) are generated here, by `CK/scripts/typed-ops-vectors.mjs`, and reproduced by a literal EIP-712 encoder in
  `zether-pool`; the readers of `typed_ops.json` that pin its op count move as in Task Z13, and the node's walk
  of every op is one of them: the context gets a node row with no entry, as `PqzAuth` has (the entry's own row is
  Task P6's); forge pins the same rows in Task P6. `ctx` is the PLONK proof's public input, and the link, the range proofs, the auditor link
  (role 3) and the opening proof take the unreduced digest of this entry.
- A taxed withdraw's constraint system, verifying key and `POOL_KEY_DIGESTS` equal the hidden withdraw's byte for
  byte for each of the eight circuits (ids 8 to 15); `gates.json` does not move.
- `recordHash`, `seedPay` (from `ask`, under `"SCAAS-ZETHER-POOL-PAYENV-V1"`, with both KEM versions) and
  `splitMemo` (from `nsec`, under `"SCAAS-ZETHER-POOL-TAXMEMO-V1"`, 24 B) are ZPX-0009's; a memo is accepted only
  when its three values sum to the `w` that `wMemo` unmasks, and is shown as the payer's statement. The envelope
  itself is Task Z5's seal, called by bytes (controller call 7); this crate holds no second one.
- Recovery takes the read set of ZPX-0009 as values (the spend page, the leaf pages, the taxed page, the
  recipient's KEM key at the recorded version) and nothing chosen by a match; a missing leaf word makes the line
  wait; when the envelope does not open, the reference is unavailable and no `payNo` is returned.

**Tests** (`PL/tests/tax_memo.rs`): `tax_uses_hidden_circuit`, `tax_split_memo_roundtrip`,
`tax_split_memo_checked_against_wmemo`, `tax_mask_per_record` (its cases (a) to (e) and the `seedPay` cases),
`tax_seeds_per_attempt`, `tax_memo_label_apart`, `tax_envelope_seed_not_from_nsec`, `tax_recover_from_pages`,
`tax_seed_custody`; the `envelope.json` rows with family 1 and the pool seed; the two `typed_ops.json` rows of
the context; `CK/test/typed-ops.test.js`.

- [ ] **Red / Green:** R-pool; R-ck; the count readers of Task Z13's list; R-node-eq; `git diff --exit-code --
  smartcontracts/vectors/zether-pool/gates.json`.
- [ ] **Mutants** (`ZTAX_TASK=P3`): the memo's info ends at `changeLeaf`; `ikm = nsec` for the seed; the depositing
  participant's branch taken; `kemVersionTax` left out of the info; the latest KEM version read at recovery; the
  sum comparison skipped; a `payNo` reported without the open succeeding.
- [ ] **Commit** `zether-pool-tax P3: the taxed withdraw's context, split memo and envelope seed`.

### Task P4: The pool vectors, wasm32, CI; PA's end

**Closes** part 2's §5 ("Vectors").

**Required properties.** `zether-pool-vectors` gains the taxed rows with `--check`: `tax_proofs.json` (per form
`(F, A)`, per row of ZTX-0013's mode table and for one circuit of each ragequit mode: arguments, `ctx`, credit,
link, range proofs, PLONK proof, the stored records), `tax_negative.json` (per check, per link equation, per
equal-key pair and the wraparound row, each beside its positive), `tax_pool_transcript.json` (the state after each
absorb, `e` and the fold weight, for `M = 2` and `3` and both auditor choices). `tax/rule.json`,
`tax/envelope.json` and `tax_ranges.json` are read unchanged. CI's pool steps gain the check (added lines).

- [ ] **Red / Green:** R-pool-vec with `write`, then `--check`; R-pool (`--test vectors`); R-pool-wasm.
- [ ] **Commit** `zether-pool-tax P4: the taxed withdraw's vectors`.
- [ ] **PA's end:** the pool crate's suite default and with `test-hooks`, both Clippy passes, the built pool
  vectors' `--check` unchanged, R-feat. Record `runs/2026-12-22-zether-pool-tax-PA-summary.txt`.

## Group PB — L1

### Task P5: `ZetherPoolTaxVerifier`; PB's end

**Depends on** Tasks Z7 and Z11. **Closes** ZPX-0004, ZPX-0005 and ZPX-0007 (on chain), ZPX-0013 (the verifier
unit), ZTX-0025 (position 6).

**Required properties.** A stateless verifier of the taxed link with the range list and the one fold, calling
Part 1's inner-product instance and generator stores; it answers as the Rust reference verifier on every row of
Task P4's vectors; it checks the word ranges itself; it refuses two equal keys by their bytes; it answers the tax
proof-system id and `taxRolePool()` and does not declare `taxRoleBalance()`. It replaces Task Z11's test double at
position 6, and `test_env_taxVerifierRoles` runs with the two real verifiers.

**Tests** (`E/test/zether/pool/ZetherPoolTaxVerifier.t.sol`, `ZetherPoolTaxMsm.t.sol`):
`test_blockWordOutOfRange_refused`, `test_equalKeys_eachPair`, `test_widthBound`, `test_boundProofDropped`,
`test_shiftApplied`, `test_legProofDropped`, the removal and shared-slot tests of CTR-ZTH-0053 for this form, the
rows of `tax_pool_transcript.json`.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=P5`): the word-range checks removed; the key comparison removed; a leg's proof not
  asked for; each of L1 to L6 removed; the fold weight from the struct's member order.
- [ ] **Commit** `zether-pool-tax P5: ZetherPoolTaxVerifier`. Pins: its size-baseline row `— → new`.
- [ ] **PB's end:** every forge file of `E/test/zether/` and `E/test/zether/pool/` at the default set, R-size.

## Group PC — L2

### Task P6: The structs, `ctx`, the store, and the entry lands

**Closes** ZPX-0003 (the contract), ZPX-0010, ZPX-0012 (the effects), ZPX-0013 (`ZetherPoolTaxLib`, the
forwarders).

**Required properties.**
- Kinds 10 and 11 with the pool declare `mtxPoolPayWithTax` with ZPX-0010's named typed parameters; the body is
  `ZetherPoolTaxLib`, a linked external library called by DELEGATECALL, which enters the link lists as Task Z13's
  library did (`DeployBase.sol`'s `_zetherLibs` for the regulated kinds, `E/test/helpers/Catalogue.sol`,
  `LinkClosure.t.sol`'s release pins); `ZetherPoolLib` and `ZetherPoolSpendLib` are not edited. The
  member order is the generated type string's; the typehashes of `ZetherPoolPayWithTax` and
  `ZetherPoolPayWithTaxCtx` are pinned against Task P3's `typed_ops.json` rows, which forge reads here.
- `ctx` is computed by the contract and nothing it hashes is taken from calldata as a hash.
- The entry is sent by anyone; it is on no allow-list and is not batchable; its `selector_audit` class is
  `PERMISSIONLESS(unsigned; the proof of the spend secret is the authority)`; the node's row and `ua-rs`'s copy
  land in this commit. The node's test `a_shared_pool_entry_names_its_contract` gains `mtxPoolPayWithTax` in the
  commit that gives the entry its second family, here or in the PQZ plan.
- Effects: the note side as ZAP-0063 with kind 4; per leg `pending_j += (c_j, dW)`; the credit record under
  `poolTaxCredits[nullifier]` (appended to the pool's store, never under `poolCredits`) with its `keyEpoch`; the
  tax record with ZPX-0012's named fields; `PoolPaidWithTax` with no amount but the public fee.

**Tests** (`E/test/zether/pool/PoolWithdrawTax.t.sol`, both kinds): the landing per form;
`test_PoolPayWithTaxCtxTypehashIsPinned`, `test_ZetherPoolPayWithTaxTypehashIsPinned`, `test_sentByAnyone`,
`test_noteSide_asHiddenWithdraw`, `test_credits_eachLeg`, `test_creditRecord_perLeg`, `test_taxRecord_fields`;
`PoolViews.t.sol` `test_noPoolSelectorOnAllowLists` with this entry; `SelectorAudit.t.sol`; the layout pins;
`E/test/v2/LinkClosure.t.sol`; `test_delegatecallContext` for this library, as Task Z13's.

- [ ] **Red / Green:** R-forge, R-ck, R-pool (the context rows), R-node-eq, R-size. A crossed size line stops the
  task with the sizes.
- [ ] **Mutants** (`ZTAX_TASK=P6`): `envHash` taken from calldata; the record written under `poolCredits`; kind 3
  written; the library edits a built pool view's type.
- [ ] **Commit** `zether-pool-tax P6: mtxPoolPayWithTax lands on kinds 10 and 11 with the pool`. Pins: the pool
  module's size old → new; `ZetherPoolTaxLib` `— → new`; `LinkClosure`'s release pins of kinds 10 and 11; the pool store's last label
  old → new; the two typehashes `— → new`; the node's allow-list counts old → new.

### Task P7: The checks in order, the class, the bindings between the two entries

**Closes** ZPX-0011, ZPX-0008, ZPX-0007 (the entry), ZPX-0002 (the contract tests), ZPX-0003 (what is bound),
ZPX-0006 (the recipients).

**Required properties.** The seven steps of ZPX-0011 in its order, every refusal moving nothing and leaving the
nullifier unspent; the entry selects the token's hidden-withdraw circuit id only; the same proof bytes verify
under one entry's context word only; a note spent by either entry is `NullifierSpent` in both; the auditor link
and the opening proof are made for this entry's digest; a changed `taxClass`, envelope byte, KEM version or
`splitMemo` after proving is `BadProof`.

**Tests** (`PoolWithdrawTax.t.sol`): one negative per check; `test_taxEntry_selectsHiddenIdOnly`,
`test_plainProof_refusedByTaxEntry`, `test_taxProof_refusedByPlainEntry`,
`test_nullifier_spentOnce_acrossEntries`, `test_eachCtxFieldBound`, `test_auditorLink_fromPlainDigest_refused`,
`test_envelope_changedAfterProving`, `test_openingPok_fromPlainWithdraw_refused`,
`test_auditorCopies_allOrNone`, `test_auditorCopiesDistinct`, `test_class_payerNamed`, `test_class_boundByCtx`,
`test_noRequestSurface`, `test_equalParties_refused`, `test_auditorKeyAsParty`,
`test_auditorKeyAsParty_withoutCopies`, `test_dWZero_refused`, `test_unusedField_refused`, `test_creditSeats`,
`test_auditorOptional_bothChoicesLand`, `test_paused_refused`, `test_taxToAccount`,
`test_splitMemo_alteredByRelayer`; added by this plan: `test_relayer_isFeePayee_lands`, `test_zeroTax_lands`,
`test_taxEntry_withoutPool_refused`, `test_poolTaxSelector_absentOnKinds2_3`, `test_zeroPayee_refused` and
`test_zeroTaxAccount_refused` (a zero `payee`, a zero `taxAccount`: `AccountNotRegistered`, the nullifier unspent,
each beside the landing control; the second with the account's slot written by the test, after step 2's own
refusal is asserted).

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=P7`): the id selected without the hidden bit; the link handed the plain digest; a
  context without `envHash`; a context without `taxClass`; a seat removed (two); a seat added for the payee.
- [ ] **Commit** `zether-pool-tax P7: the taxed pool entry's checks and bindings`.

### Task P8: The pages and the readers from state

**Closes** ZPX-0012 (the views, the readers' table, a source of the landing for every word), P5 of part 2's §10.

**Required properties.** For a kind 4 spend `poolSpends` answers in the built struct with an all-zero `credit` and
`poolCredit(nf)` is all zero; the built answers for kinds 1 to 3 are byte-identical to those before this entry.
`poolTaxedSpends(from, n)` is a new declared view over the same ordered positions and page bound: for a kind 4
position the credit record with its `keyEpoch` and that epoch's auditor key, the tax record and the envelope data;
for any other position an empty element. `poolTaxed(nf)` returns that element for one nullifier. No index keyed by
a receiver is written. Each of the five readers reaches its objects by the ordered pages, views keyed by its own
UA and `paymentKemAt` of the recipients the page names. A rebuild of `ctx` reads no word from the value in force
now.

**Tests.** `PoolWithdrawTax.t.sol` `test_reads_recoverWithoutEvents`, `test_envelopes_toldByFlags`,
`test_pastCtx_rebuilt_afterEverySetter`, the envelope tests of PTX-0011; `PoolViews.t.sol`
`test_mixedPage_kinds1to4`; `PoolInvariant.t.sol` with taxed withdraws in the sequence.

- [ ] **Red / Green:** R-forge, R-size.
- [ ] **Mutants** (`ZTAX_TASK=P8`): the tax record unwritten; the parties unwritten; `splitMemo` unwritten; the
  page answering without the tax record; the two envelope flags swapped; a rebuild from a term in force now.
- [ ] **Commit** `zether-pool-tax P8: the taxed spends' page and readers`.

### Task P9: The gas pins per form, no gas condition; PC's end

**Closes** ZPX-0014 (the contract), part 2's §7 ("Test of this section").

**Required properties.** As Task Z16 for this entry: `PoolWithdrawTaxGas.t.sol` `test_twoLimits_perForm` logs
regular and state apart per form, for the cheapest and the dearest of the eight hidden circuits, and asserts each
against its own limit; the form the spec estimates over a cap of `2^24` (T2 within bounds with fee (d)) is a row
with its figure and is not removed. The entry has no gas, block or width condition.

**Tests.** `test_twoLimits_perForm`; `PoolWithdrawTax.t.sol` `test_noGasCondition_inEntry`; the pool's
`test_sdkGas_` rows for this entry.

- [ ] **Step 1:** R-forge with the built gas tests' settings; `runs/2026-12-22-zether-pool-tax-gas-summary.txt`
  sets each figure beside §7's estimate. If a form is over the cap, the three levers of §7's item 6 go to the
  owner with numbers; none is taken here.
- [ ] **Step 2 (the deploy):** as Task Z16's Step 3, which it extends and so needs, for a release with the pool:
  the pool's taxed verifier at position 6, seven dependencies, the pool's keys and digests the deployed ones;
  `ZetherDeploy.t.sol` moves to seven with the pool at position 4 for kinds 10 and 11; the node's e2e deploy on
  anvil, before Tasks P13 and P15 deploy.
- [ ] **Commit** `zether-pool-tax P9: gas pins per taxed pool form; PC's end`.
- [ ] **PC's end:** every forge directory at the default set, R-size, R-node-eq; the byte-identity of the pool's
  built units and keys ("Global Constraints"). Record `runs/2026-12-22-zether-pool-tax-PC-summary.txt`.

## Group PD — L3 (after Zether L4 is finished and merged)

### Task P10: The taxed withdraw's builder in `ua-rs`

**Depends on** Task Z17 and the PQZ plan's tasks it names. **Closes** part 2's §5 (L3, the build), ZPX-0004 (the
wallet's key check), ZPX-0009 (the KEM record's check on this route).

**Required properties.** `wallet/pool` gains the taxed withdraw in a new file beside the built withdraw: note
selection as today; the build read's value under ZTX-0005 before any draw; every leg's key read by `keyOf` and
compared with its UA; the class mapped from the invoice or named by the caller, never picked; the KEM record
checked before sealing, the version the last published; nothing is signed for the payer.

**Tests** (`UR/tests/zpool_tax_build.rs`): `zpool_tax_envelope_kem_record_checked`, `ztax_invoice_class_match` on
this builder, the build against Task P4's vectors.

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`ZTAX_TASK=P10`): the key check after the record's check; the first match taken; the KEM check
  skipped.
- [ ] **Commit** `zether-pool-tax P10: the taxed pool payment's builder in ua-rs`.

### Task P11: The kind-4 branches of every built reader; PD's end

**Closes** ZPX-0012 ("every built reader gets a kind-4 branch"; the receivers' walk; the payer's recovery by
values).

**Required properties.** The line walker follows a kind 4 spend as a kind 3 one on the note side (`w` from `wMemo`
with the change's leaf word, the change `v − w − fee`). A credit of a taxed spend is read per leg from the taxed
page: a reader's credit is the leg whose `Y_j` is its key; without the Zether key a leg is `unknown` and never
`w`; `unknown`, `unverified` and `above bound` keep their meaning per leg. The auditor reader returns one copy per
leg with its `keyEpoch`. The payer's recovery and each receiver's walk take the pages as values. The payer's returns the
split, the parties, the class, `payId` and its envelope. A receiver's returns its own leg alone, by ZPX-0012's
table: the payee `N`, `payId`, the class and the envelope of role 0; the tax account's holder `T`, the seller and
the envelope of role 1; the fee payee `F`; none of them the split. A spend below a checkpoint is shown as a taxed payment
whose details are not recovered.

**Tests** (`UR/tests/zpool_tax_read.rs`): `zpool_tax_recover_mixed_history`; the value cases of
`zpool_tax_recovery_pages_only` (the payer's recovered split, parties and envelope equal the ones sent; each
receiver's result holds its own leg's amount and no other); `no_oracle` rows.

- [ ] **Red / Green:** R-ua.
- [ ] **Mutants** (`ZTAX_TASK=P11`): the kind-3 fallback extended (reports `N + T`); kind 4 read as kind 3; one
  auditor copy returned for `M` legs; the fee payee's result filled with `N`.
- [ ] **Commit** `zether-pool-tax P11: kind-4 branches of the pool's readers`.
- [ ] **PD's end:** as ZD's. Record `runs/2026-12-22-zether-pool-tax-PD-summary.txt`.

## Group PE — L4 and the node

### Task P12: The scan with the taxed page, recovery's request trace, when a taxed payment has landed

**Depends on** L4's scan, records, checkpoints and "when a pool operation ends". **Closes** ZPX-0012 ("the read
rule of a scan", "below a checkpoint", "an older wallet", "when a taxed payment has landed"), P6.

**Required properties.**
- A scan reads `poolTaxedSpends` for the same positions and in the same call as `poolSpends` and `poolLeaves`,
  whatever the wallet holds. Beyond the pages it calls `paymentKemAt(recipient, 1, version)` for every kind 4
  entry of the read that carries an envelope, once per envelope, in page order then role order, or for none; no
  call is skipped for a cached record; every call is issued and answered or failed before any signature is
  verified, any cache is looked into or any envelope opened. It never calls `poolNullifier`, `poolTaxed`,
  `poolCredit` or `poolAuditorLink` for a recovery.
- Below a checkpoint the taxed detail is not read for a note; it returns with a reread from position 0 that a
  public cause makes, or with the named whole replay.
- Before any scan the SDK compares the token's release with its supported list and stops with
  `POOL_RELEASE_UNSUPPORTED`, the checkpoint untouched and no balance shown.
- The landed predicate is ZPX-0012's: landed, consumed, from the ordered pages at a final block.

**Tests** (`SDK/src/confidential/pool_tax_tests.rs`, recording nodes): `zpool_tax_recovery_pages_only` (the
recording-reader cases), `zpool_tax_recovery_trace_equal`, `zpool_tax_late_note_below_checkpoint`,
`zpool_tax_old_release_refused`, `zpool_tax_landed_predicate`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`ZTAX_TASK=P12`): `poolTaxed(nf)` asked; the KEM record fetched for its own spend only; the call
  skipped on a cache hit; a record verified before the next call is sent; a repeated recipient asked once; the
  spend's page reread for a late note; the predicate comparing the nullifier, the fee and the change alone.
- [ ] **Commit** `zether-pool-tax P12: the scan and the recovery of taxed pool payments`.

### Task P13: The payment call: the confirmation gate, the effective-set warning, the kept record

**Depends on** Task Z20, L4's withdraws, quotes, door and "another relayer", and the PQZ plan's "The invoice's
rules, over the decoded request". **Closes** part 2's §5 (L4), §6.2 (the warning, the reads before the payment),
ZPX-0008 (the wallet), P7.

**Required properties.**
- The call is a withdraw of the pool SDK and takes its rules whole: a relayer by default, a direct send only as
  the user's named choice, the newest root, the expiry rule, the confirmation gate before any proof.
- L4's announce reader refuses a field it does not know and picks the minimum by entry, so it is extended here
  (ZPX-0015 "The announce"): it takes `fee_min.pay_with_tax` and `hidden_fee_ua`, passes over a gateway without
  this entry's minimum, and the call binds `relayer`, `fee` and `feePayee` from the one announce before it proves:
  `fee`, in shielded units, so that `fee × shieldScale` plus the floor part that counts reaches the minimum; 32
  zero bytes of `hidden_fee_ua` count the public part alone. An announce without the two fields reads as today.
- Before it proves it shows, and the user approves, the list of part 2's §5 (the amounts, the public fee and its
  relayer, the class, the seller and the tax account, the change and who receives it, the auditor copies and link,
  each envelope's recipient and version, whether the invoice was signed, what a direct send links, what §6.2 says
  becomes public). A change of any of these on a rebuild is approved again.
- The kept record is Task Z20's with one item added: the deposit data behind the warning (the page positions and,
  up to them, each admitted deposit's public value or its hidden mark, the wallet's own deposit, the number of
  ragequits), not the three numbers. `D_min`, `K_max` and `K_min` are computed from it with no read at the first
  build and again whenever a public term of `D_min` moves; the text says "at most" and never "at least"; at
  `K_min = 1` and below the wallet's number the call waits; it never refuses.
- The refresh rule is Part 1's; on this route the verifier's refusal on a replaced auditor key is `BadAuditorLink`
  or `BadTaxSigma`. No read is keyed by a note, a label or a nullifier, before the payment or after it.
- The repeated-`payId` warning covers both routes.

**Tests** (`SDK/src/confidential/pool_tax_tests.rs`): `zpool_tax_confirmation_gate`, `zpool_tax_read_trace`,
`zpool_tax_effective_set_warning`, `zpool_tax_pending_record_reused`, `zpool_tax_cross_route_payId_warning`;
added by this plan: `zpool_tax_announce_fields` (an announce with the two fields parses and the three fee fields
are bound from it before the proof; a gateway without `fee_min.pay_with_tax` is passed over; the minimum of
another entry is not taken; a zero `hidden_fee_ua` leaves the hidden part uncounted; today's announce still
parses).

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`ZTAX_TASK=P13`): a proof before the gate; every admitted deposit counted; a hidden deposit
  counted into `K_min`; the ragequits ignored; a read at every rebuild; pages newer than the kept positions
  counted; the first build's three numbers kept; a retry from the old record after the verifier's refusal;
  `poolNullifier(nf)` asked before sending; the cached assignment reused; `paymentKemAt` skipped on a cache hit;
  `fee_min.withdraw_hidden` taken for this entry; `feePayee` bound from another gateway's announce.
- [ ] **Commit** `zether-pool-tax P13: the SDK's taxed payment from the pool`.

### Task P14: Whether a pool payment fits

**Depends on** Task Z22. **Closes** ZPX-0014 (the SDK).

**Required properties.** Task Z22's decision and its two guards (the direct send's estimate among them) with this
entry's inputs: the form and its envelopes, which of the
eight hidden circuits the token uses, the delivery, each credited account's occupancy, a public fee of 0 or not.
The dearest form is built and lands where the chain's cap holds it and is refused by name where it does not.

**Tests.** `zpool_tax_fit_capRead`, `zpool_tax_fit_blockRead`, `zpool_tax_fit_paymentAtTheBoundary`,
`zpool_tax_fit_retry_after_rollover`.

- [ ] **Red / Green:** R-sdk.
- [ ] **Mutants** (`ZTAX_TASK=P14`): Task Z22's list on this entry; the auditor link left out of the price.
- [ ] **Commit** `zether-pool-tax P14: TX_EXCEEDS_CHAIN_LIMIT for a taxed pool payment`.

### Task P15: The node's row for the pool entry (before the node's pool round)

**Depends on** the PQZ plan's "The fee decision" (the key `hidden_fee_ua` with its loader, shapes and
inheritance, built and tested there, before the two balance routes read it). **Closes** ZPX-0015 (the row, its
arguments, the key read for this function), ZAP-0084's row in the node.

**Required properties.** One row for `mtxPoolPayWithTax` on contract kind `zether` beside the pool's built rows,
equal to ZAP-0084's table in both directions; its arguments from ZPX-0010's named fields, every decode bounded by
length and depth; a hex or packed form refused; a direct send from a lane key, never the mesh; a token of kind 2
or 3 refused with nothing sent. The fee file's `hidden_fee_ua` resolves for the function `mtxPoolPayWithTax` under
the job's token by NODE-JOB-0037's order, through that loader unchanged.

**Tests** (`scaas-node`): `zpool_tax_relay`, `zpool_tax_hex_args_refused`, the load cases of
`zpool_tax_hidden_fee_ua_config` on this function's entry; added by this plan: `zpool_tax_kind2_token_refused`.

- [ ] **Red / Green:** R-node, R-node-eq.
- [ ] **Mutants** (`ZTAX_TASK=P15`): the token's value read past a function's override; the depth bound raised;
  the row accepted on the mesh.
- [ ] **Commit** `zether-pool-tax P15: the taxed pool entry's row in the node`.
- [ ] **PE's end:** as ZE's. Record `runs/2026-12-22-zether-pool-tax-PE-summary.txt`.

## Group PF — the node's door (PLANNED: after the node's pool round)

Not part of Part 2's merge. The node's admission, announce and door A for unsigned pool entries are not built
(`scaas-node/src/gateway.rs:391` answers `POOL_INTAKE_NOT_BUILT`; `POOL_FEE_BELOW_QUOTE`, `POOL_INPUT_STALE` and
`POOL_REPROVE` occur nowhere in `scaas-node/src`). Until this group is built a taxed pool payment is sent directly
or by a lane key (Task P15) and the SDK's relayer default answers the gateway's refusal by its name; Task P18
records the PLANNED line.

### Task P16: Admission and the announce

**Closes** ZPX-0015 ("Admission", "the announce"), P4, P8, P9, P11.

**Required properties.** `paid` is the public `fee × shieldScale` when `relayer` is this node's fee recipient plus
`floorBase` when `feePayee` is this node's `hidden_fee_ua` for the entry, in token base units, with one conversion
made once on the sum; the three rule states of ZPX-0015's table; else `POOL_FEE_BELOW_QUOTE` with zero sends; a
quote of 0 is met by every job; a rate of 0 with a positive quote takes no job. A node that names a hidden-fee UA
and no `fee_recipient` takes the entry on the hidden part alone. The announce gains `fee_min.pay_with_tax` (a
decimal string in token base units, absent when no job can be taken) and `hidden_fee_ua`, both from the one
resolved value the admission reads. The hidden `F` is never read.

**Tests.** `zpool_tax_admission` (every case, the worked example, the single-conversion case and the ends),
`zpool_tax_hidden_fee_ua_config` (the announce and admission cases), `zpool_tax_fee_floor_below_quote_refused` and
its control.

- [ ] **Red / Green:** R-node.
- [ ] **Mutants** (`ZTAX_TASK=P16`): a floor payable elsewhere counted; the public fee alone asked to meet the
  quote; `paid` compared without `rate`; `shieldScale` left out of the public part; left out of `floorBase`;
  ZAP-0093's refusal whenever `fee_recipient` is unset; each part converted apart; the threshold announced by a
  division; every job taken at a zero rate; the announce read from another source than the admission's.
- [ ] **Commit** `zether-pool-tax P16: one admission rule over both fee parts, and its announce`.

### Task P17: The door, the bounds, the settlement, the fit, the e2e; PF's end

**Closes** ZPX-0015 ("Gateway and identity", "Bounds and refusals", the operators' note), ZPX-0014 (the node), P10.

**Required properties.** Door A takes the entry as a `call` job in `~gateway`; its `intent_id` is the 32-byte
digest of `ZetherPoolPayWithTaxCtx` computed by the node from the named fields; the door's fee-0 rule reads `paid`
for this entry. The job claims its nullifier among the four entries of class `first_spend`. It keeps both bounds
of a pool job. A tax refusal seen in a simulation makes the job wait under `POOL_INPUT_STALE`; it ends `dead` with
`POOL_REPROVE` only on evidence at a final block that its bytes can never land (the block bound passed, the class
retired); a written nullifier ends it `consumed`, and the lane's own landed transaction is `mined` first. Two jobs
equal in every public word get the same decision. `TX_EXCEEDS_CHAIN_LIMIT` from the node's own read.

**Tests.** `zpool_tax_gateway_op`, `zpool_tax_refusal_not_terminal`, `zpool_tax_relay_ignores_fee_leg`,
`zpool_tax_exceeds_chain_limit`; the e2e on anvil with real proofs.

- [ ] **Red / Green:** R-node; the e2e with `--ignored` through `scripts/capped`.
- [ ] **Mutants** (`ZTAX_TASK=P17`): a door that reads the public `fee`; the job ended on the first simulated
  mismatch; `dead` on a written nullifier; the consumption read before the own receipt.
- [ ] **Commit** `zether-pool-tax P17: the taxed pool entry at the node's door`.
- [ ] **PF's end:** the node's suite alone on the machine, Clippy, R-fmt; the review of the two tasks; the full CI
  run on the branch after the owner's push word. Record `runs/2026-12-22-zether-pool-tax-PF-summary.txt`.

### Task P18: The catalogue, gas rows, docs, the review, Part 2's end

Runs after Task P15; it does not wait for Group PF.

- [ ] **Step 1 (operations):** the catalogue row naming the entry (the deploy is Task P9's); the `sdk_gas` rows per
  form, regular and state apart, from Task P9's pins and a local run on a
  chain that enforces the cap. R-forge, R-size, R-sdk.
- [ ] **Step 2 (docs):** CTR-ZTH-0055 and the Changes of part 2's §9 in the component docs, tagged BUILT and
  **UNAUDITED**; the Changes of ZAP-0063, ZAP-0066 and ZAP-0084 in the pool's contract spec; ZAP-0057, ZAP-0089,
  ZAP-0090, NODE-GW-0003, NODE-JOB-0030, ZAP-0077 and ZAP-0078 amended in their own specs for the rows this round
  took; the PLANNED lines of the wrappers, of L5 to L7 and of Group PF (the node's door). R-docs and the checks of
  Task Z25's step 1.
- [ ] **Step 3 (the measuring list, no run):** `runs/2026-12-22-zether-pool-tax-measure-list.txt` with the items
  of part 2's §7 that Task P9 does not give; the owner's word before any timing run.
- [ ] **Step 4:** the review as Task Z25's step 3, with the pool's areas (the link and the sum binding; the memo's
  mask; the request trace of a recovery; the anonymity set's warning); the whole mutant list on the final tree;
  the full CI run on the branch after the owner's push word (`gh workflow run ci.yml --ref zether-pool-tax -f
  full=ci-full`). No merge by an agent.
- [ ] **Commit** `zether-pool-tax P18: catalogue, gas rows and docs of the taxed pool payment`.

## The order of work

**Tasks run in the plan's written order, one builder per branch.** A group end runs when every task of its group
is committed. No task starts beside another; the only starts ahead of an input are these:

- **Z1 before the PQZ round's shared tasks:** it reads no shared piece. Task Z2 onward waits for the PQZ plan's
  "The rule block and its known answers" (`rule.json`, and `CK/scripts/tax-vectors.mjs`, which R-ck runs first),
  and Task Z5 for "The payment envelope and the group's sealed reference".
- **Groups ZA, ZB and ZC do not wait for Zether L4**; Tasks Z10 and Z12 to Z16 wait for the PQZ plan's contract
  tasks. Groups ZD and ZE wait for L4 and the PQZ plan's `ua-rs` and SDK parts.
- **Part 2 starts after Group ZC's end**, on `zether-pool-tax`, branched from `zether-tax`'s head and taking
  Part 1's later work by merge commits. Tasks P1 to P9 do not wait for L4; Tasks P10 to P14 wait for L4 finished
  and for Groups ZD and ZE; then P15, PE's end and P18. Part 1 merges into `dev` first. Group PF (P16, P17)
  follows the node's pool round, after Part 2 merged.

**Never in parallel:** two tasks that edit `E/script/modules/entries.json`, `E/script/DeployBase.sol` or
`typed_ops.json`'s generator, here or in the PQZ round; two heavy runs in one work tree (one fixed `capped` slot
per tree).

## Questions for the spec, answered (2026-12-22)

None is open. `P1` is part 1's spec, `P2` part 2's; a spec change is the specs' own commit, with no rule changed.

| # | Question | Answer | Where |
|---|---|---|---|
| 1 | "`ZetherLib` is not edited" against "appended to `ZetherStorage`", which is declared in `ZetherLib.sol:66` | The rule is the bytecode: the file gains the two mappings, the library's runtime and init bytes do not move. `P1` corrected | controller call 5; Task Z12 |
| 2 | `ua-rs` "reads … through a list of nodes" | `ua-rs` has no network code; the SDK reads, `ua-rs` checks the value. `P1` corrected | controller call 4; Tasks Z17, Z20 |
| 3 | "The test hook" of `zether-prover` | The crate gains the feature `test-hooks`, as `zether-pool` has (`clients/zether-prover/Cargo.toml:20-26` has `bn254` and `hazmat` only); no spec change | controller call 2; Tasks Z1, Z4 |
| 4 | `zether-cross` | No crate or job has that name: it is `ZetherProverCross.t.sol` through `zether-cli` (`.github/workflows/ci.yml:1505`). `P1` corrected | Task Z16 |
| 5 | Which crate makes the pool route's range proofs | The pool crate takes `zether-prover` as a bytes-only dependency; confirmed in review; `P2`'s sentence stands | controller call 7; Task P2 |
| 6 | "Beside `hidden.rs`" | `hidden.rs` is the hidden deposit; the hidden withdraw is in `withdraw.rs`. `P2` corrected | Task P10 |
| 7 | Where the new Zether vectors live | `smartcontracts/vectors/zether/`, as the spec says (the directory exists, with `state.json`); `<curve>` is `bls12381`, the only curve outside the legacy feature; no spec change | Tasks Z1, Z6 |
| 8 | The node and `governance_bits.json` | The node reads no such file; the token checks the create masks; the readers are `clientkeys`, every `ua-*`, the SDK and forge. `P1` corrected | Task Z10 |
| 9 | File names of the gas rows; the node as a reader of `create3_kat.json` | `clients/scaas-sdk/gas/reference/` and `test/vectors/sdk_gas/`; `create3_kat.json` is read by `clientkeys`, `ua-rs`, the SDK, `zether-read-balance` and forge, by no node file. `P1` corrected. The node's reading of `rule.json`'s public-floor column is its tests', as in the PQZ plan | Tasks Z11, Z24, P18 |
| 10 | Which of ZPX-0015's tests run before the node's pool round | The row and the fee file's key (Task P15). Admission, the announce, the door and the settlement wait, PLANNED (controller, 2026-12-22) | Group PF |
| 11 | The invoice's vectors and the Zether key's signature | The QR spec gives the checked signing call to the Zether round: it is built over the request's named fields, with no wire rows; the rows of `pay_request.json` and the wire cases wait for the QR round (controller, 2026-12-22) | controller call 8; Task Z19 |

## Owner questions

None is open. The owner's word is needed for each part's push and full CI run (Tasks Z25, P18, P17) and for the
measuring runs, on a quiet machine. Asked when they arise: a contract split, if a size line is crossed; the levers
of the specs' number sections, if a form is over the cap (Tasks Z16, P9).

## Coverage

### Rules

| Rule | Tasks | Rule | Tasks |
|---|---|---|---|
| ZTX-0001 | Z2, Z10 | ZPX-0001 | P2, P6, P7 (and Part 1's Z2, Z10) |
| ZTX-0002 | Z10, Z14 | ZPX-0002 | P3, P7 |
| ZTX-0003 | Z13, Z14, Z17, Z18, Z19, Z21 | ZPX-0003 | P3, P6, P7 |
| ZTX-0004 | Z5, Z15, Z17, Z21 | ZPX-0004 | P1, P2, P5, P7, P10 |
| ZTX-0005 | Z17, Z18, Z20, Z21 | ZPX-0005 | P2, P5 |
| ZTX-0010 | Z2, Z3, Z8, Z16 | ZPX-0006 | P2, P7 |
| ZTX-0011 | Z2, Z4, Z8, Z12, Z13, Z14 | ZPX-0007 | P1, P5, P7 |
| ZTX-0012 | Z3, Z9 | ZPX-0008 | P7, P13 |
| ZTX-0013 | Z1, Z2, Z7, Z8 | ZPX-0009 | P3, P7, P8, P10 |
| ZTX-0014 | Z3, Z6, Z9 | ZPX-0010 | P6, P7 |
| ZTX-0015 | Z3, Z4, Z8, Z14 | ZPX-0011 | P7 |
| ZTX-0016 | Z3, Z8, Z14, Z17 | ZPX-0012 | P6, P8, P11, P12 |
| ZTX-0020 | Z12, Z13 | ZPX-0013 | P5, P6 |
| ZTX-0021 | Z12, Z14, Z23 | ZPX-0014 | P9, P14; P17 (PLANNED) |
| ZTX-0022 | Z14, Z16 | ZPX-0015 | P15; P16, P17 (PLANNED, Group PF) |
| ZTX-0023 | Z5, Z12, Z15, Z18 | CTR-ZTH-0054 | all Z; docs Z25 |
| ZTX-0024 | Z15 | CTR-ZTH-0055 | all P; docs P18 |
| ZTX-0025 | Z7, Z8, Z11, Z13, Z16 (the deploy) | CTR-TOK-0029 (Change) | Z11, P5 |
| ZTX-0030 | Z3, Z16, Z22, Z23 | CTR-ZTH-0005, 0007, 0018, 0037 (Changes) | Z14, Z13, Z1, Z3; docs Z25 |
| ZTX-0031 | Z23 | CTR-AS-0018, CTR-AS-0032, CTR-GOV-0035 (Changes) | Z10; docs Z25, P18 |
| Part 1's §6.1, §6.2 | Z1 to Z9 | ZAP-0063, 0066, 0084 (Changes) | P6, P8; docs P18 |
| Part 1's §6.4 | Z17 to Z19; wrappers PLANNED | ZAP-0057, 0089, 0090, NODE-GW-0003, NODE-JOB-0030 | P15 to P17 |
| Part 1's §6.5, §6.6 | Z20 to Z22; L5 to L7 PLANNED | ZAP-0077, ZAP-0078 | P12 |
| Part 1's §6.7, §6.8, §8 | Z2, Z6, Z16, Z24, Z25 | Part 2's §5, §6.2, §7 | P4, P13, P9, P18 |

### Tests the specs name

| Test | Where | Task |
|---|---|---|
| `range_128_roundtrip`, `range_128_rejects_2pow128`, `range_width_in_transcript`, `tax_generators_prefix`, `tax_generators_slot_order` | `zether-prover`, forge | Z1, Z7 |
| `tax_rule_rows`, `tax_statement_len`, `tax_range_list`, `tax_complete_on_rule` | `zether-prover` | Z2 (the (R) part Z3) |
| `tax_proof_len`, `tax_roundtrip`, `tax_id_serves_only_tax`, `tax_equal_keys`, `tax_leg_isolation`, `tax_related_keys_limit`, `tax_build_ignores_gas_table` | `zether-prover`, forge | Z3, Z8, Z14 |
| `tax_negative_rows`, `tax_wrap_rows` | `zether-prover`, forge | Z4, Z8 |
| `tax_env_seed_apart`, `tax_salt_covers_envelope` | `zether-prover` | Z5 |
| `test_idsAndTagsApart`, `test_blockWordOutOfRange_refused`, `test_widthBound`, `test_boundProofDropped`, `test_shiftApplied`, `test_equalKeys_eachPair`, `test_auditorCopiesDistinct_tax`, `test_dOutZero_refused` | `ZetherTaxVerifier.t.sol` | Z8 |
| `test_everyTaxPointReachesTheMsm`, `test_rangeEquationsAloneRefused_tax`, `test_sharedSlotsAddModR_tax`, `test_lowOrderPairAcrossEquationsRefused_tax`; the differential | `ZetherTaxMsm.t.sol`, `ZetherTaxDifferential.t.sol` | Z9 |
| The list of PTX-0005 to PTX-0009 and PTX-0014; `test_taxAccount_invalid`, `test_minAmt_zeroAtCreation`, `test_minAmt_raise_waits`, `test_minAmt_lower_atOnce_clearsPending`, `test_minAmt_aboveMaxShielded_refused`, `test_minAmt_missingRole`, `test_configUnchanged_kinds10_11`, `test_bits33_34_inMask_kinds10_11`, `test_bit34_msigHolder_kinds10_11`, `test_taxAccount_bit34Only`, `test_taxAccount_grantWords_refused`, `test_bit21_unchanged` | `ZetherTaxConfig.t.sol` | Z10 |
| `test_env_taxedRelease_lengths`, `test_env_taxVerifierRoles`, `env_max_deps_equals_factory` | `Factory.t.sol`, `scaas-node` | Z11 (real verifiers P5) |
| `test_UAZetherPayWithTaxTypehashIsPinned`, `test_statementView_equalsVerified` | forge | Z12, Z13 |
| `test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`, `test_relayed_named_bindingInStatement`, `test_generic_bothPaths_crossBindingRefused`, `test_uaPaths_oneBinding_twoSignatures`, `test_relayed_outerFeeRecipient`, `test_batch_refused`, `test_percentOuterFee_refused`, `test_bothTokenModes_sameStoredForm`, `test_taxSelector_absentOnKinds2_3`, `test_noRequestSurface`, `test_delegatecallContext` | `ZetherTax.t.sol`, `ZetherTaxLib.t.sol` | Z13 |
| `test_class_payerNamed`, `test_class_boundByProof`, `test_creditSeats`, `test_allowlist_refused_kinds10_11`, `test_auditorKeyAsParty_withoutCopies`, `test_auditorKeyAsParty_tax`, `test_auditorOptional_bothChoicesLand`, `test_auditorFull_optOut_refused`, `test_taxAccount_auditorKeyReplacedLater_paymentRefused`, `test_equalParties_refused`, `test_unusedField_refused`, `test_eachBoundWordBound`, `test_legProofDropped_ledger`, `test_overspend_refused`, `test_taxToAccount` | `ZetherTax.t.sol` | Z14 |
| `test_record_isMultiRecord`, `test_taxedEntry_record`, `test_envelopes_toldByFlags`, `test_creditIndex_eachLeg`, `test_reads_recoverWithoutEvents`, `test_supply_unchanged`, `test_pastStatement_rebuilt_afterEverySetter`, `test_events_noAmount`; `ZetherTaxInvariants.t.sol` | forge | Z15 |
| `test_twoLimits_perForm`, `test_noGasCondition_inEntry` | `ZetherTaxGas.t.sol`, `ZetherTax.t.sol` | Z16 |
| `ztax_leg_key_checked_each_leg`, `ztax_invoice_class_match`, `ztax_envelope_kem_record_checked`, `ztax_envelope_latest_version`, `zether_key_derivation_one_way` | `ua-rs` | Z17 |
| `ztax_kem_cache_fresh_hash` | `ua-rs`, SDK | Z17, Z20 |
| `ztax_seller_checks_class`, `ztax_taxCredit_reader_no_net` | `ua-rs` | Z18 |
| `ztax_invoice_signature_wallet_only` | `ua-rs`, SDK | Z19, Z21 |
| `ztax_recipient_state_read_rule`, `ztax_no_cached_selection`, `ztax_pending_record_reused`, `ztax_envelope_reorg_replaced_key` | SDK (controller call 4), `ua-rs` | Z20 (the reader cases Z18) |
| `ztax_changed_account_needs_approval`, `ztax_warns_paid_payId`, `ztax_dedicated_version_notice` | SDK | Z21 |
| `ztax_fit_capRead`, `ztax_fit_blockRead`, `ztax_fit_paymentAtTheBoundary`, `ztax_fit_retry_after_rollover` | SDK | Z22 |
| `ztax_relay`, `ztax_job_reproduces_calldata`, `ztax_kind2_token_refused`, `ztax_hex_args_refused`, `ztax_fee_floor_below_quote_refused`, `ztax_fee_floor_scale`, `ztax_fee_pub_reaches_operator`, `ztax_fee_payee_not_operator_refused`, `ztax_fee_floor_reads_current_minAmt`, `ztax_relay_ignores_fee_leg`, `ztax_terms_mismatch_terminal`, `ztax_exceeds_chain_limit_twoLimits` | `scaas-node` | Z23 |
| `tax_link_roundtrip`, `tax_link_sum_binding`, `tax_link_each_equation`, `tax_recipient_key_each_leg`, `tax_draws_recorded` | `zether-pool` | P1 |
| `tax_pool_range_list`, `tax_repeated_source`, `tax_negative_rows`, `tax_overspend` | `zether-pool` | P2 |
| `tax_uses_hidden_circuit`, `tax_split_memo_roundtrip`, `tax_split_memo_checked_against_wmemo`, `tax_mask_per_record`, `tax_seeds_per_attempt`, `tax_memo_label_apart`, `tax_envelope_seed_not_from_nsec`, `tax_recover_from_pages`, `tax_seed_custody` | `zether-pool` | P3 |
| `test_blockWordOutOfRange_refused`, `test_equalKeys_eachPair`, `test_widthBound`, `test_boundProofDropped`, `test_shiftApplied`, `test_legProofDropped`; `ZetherPoolTaxMsm.t.sol` | forge | P5 |
| `test_PoolPayWithTaxCtxTypehashIsPinned`, `test_ZetherPoolPayWithTaxTypehashIsPinned`, `test_sentByAnyone`, `test_noteSide_asHiddenWithdraw`, `test_credits_eachLeg`, `test_creditRecord_perLeg`, `test_taxRecord_fields`, `test_noPoolSelectorOnAllowLists` | `PoolWithdrawTax.t.sol`, `PoolViews.t.sol` | P6 |
| `test_taxEntry_selectsHiddenIdOnly`, `test_plainProof_refusedByTaxEntry`, `test_taxProof_refusedByPlainEntry`, `test_nullifier_spentOnce_acrossEntries`, `test_eachCtxFieldBound`, `test_auditorLink_fromPlainDigest_refused`, `test_envelope_changedAfterProving`, `test_openingPok_fromPlainWithdraw_refused`, `test_auditorCopies_allOrNone`, `test_auditorCopiesDistinct`, `test_class_payerNamed`, `test_class_boundByCtx`, `test_noRequestSurface`, `test_equalParties_refused`, `test_auditorKeyAsParty`, `test_auditorKeyAsParty_withoutCopies`, `test_dWZero_refused`, `test_unusedField_refused`, `test_creditSeats`, `test_auditorOptional_bothChoicesLand`, `test_paused_refused`, `test_taxToAccount`, `test_splitMemo_alteredByRelayer` | `PoolWithdrawTax.t.sol` | P7 |
| `test_reads_recoverWithoutEvents`, `test_envelopes_toldByFlags`, `test_pastCtx_rebuilt_afterEverySetter`, `test_envelope_*`, `test_mixedPage_kinds1to4`; `PoolInvariant.t.sol` | forge | P8 |
| `test_twoLimits_perForm`, `test_noGasCondition_inEntry` | `PoolWithdrawTaxGas.t.sol`, `PoolWithdrawTax.t.sol` | P9 |
| `zpool_tax_envelope_kem_record_checked`; `ztax_invoice_class_match` on the pool builder | `ua-rs` | P10 |
| `zpool_tax_recover_mixed_history` | `ua-rs` | P11 |
| `zpool_tax_recovery_pages_only`, `zpool_tax_recovery_trace_equal`, `zpool_tax_late_note_below_checkpoint`, `zpool_tax_old_release_refused`, `zpool_tax_landed_predicate` | SDK (the value cases `ua-rs`) | P12 (P11) |
| `zpool_tax_confirmation_gate`, `zpool_tax_read_trace`, `zpool_tax_effective_set_warning`, `zpool_tax_pending_record_reused`, `zpool_tax_cross_route_payId_warning` | SDK | P13 |
| `zpool_tax_fit_capRead`, `zpool_tax_fit_blockRead`, `zpool_tax_fit_paymentAtTheBoundary`, `zpool_tax_fit_retry_after_rollover` | SDK | P14 |
| `zpool_tax_relay`, `zpool_tax_hex_args_refused` | `scaas-node` | P15 |
| `zpool_tax_admission`, `zpool_tax_hidden_fee_ua_config`, `zpool_tax_fee_floor_below_quote_refused` | `scaas-node` | P16 (the load cases P15) |
| `zpool_tax_gateway_op`, `zpool_tax_refusal_not_terminal`, `zpool_tax_relay_ignores_fee_leg`, `zpool_tax_exceeds_chain_limit` | `scaas-node` | P17 |

Named by the specs without an identifier, each with its task: the decoder negatives and their consistent fixtures
(Z2, Z4, Z8); the removal tests of E1 to E8 (Z9); the two constants against `tax_ids.json` (Z2); the
`envelope.json` rows with family 1 (Z5, Z17) and with the pool seed (P3); the `typed_ops.json` rows of
`UAZetherPayWithTax` (Z13) and of the context (P6, P3); the rows of `tax_transcript.json` (Z6, Z9) and of
`tax_pool_transcript.json` (P4, P5); the `selector_audit` rows and the node's allow-list equality (Z13, P6); the
layout pins (Z12, P6); the size gate and `LinkClosure` pins (Z7, Z8, Z13, P5, P6); the six- and seven-dependency
rows of `create3_kat.json` (Z11); the contract tests of PTX-0011 (Z15, P8); the one negative per check (Z14, P7);
the SDK landing tests (Z21, P13); the e2e on anvil with real proofs (Z23, P17); wasm32 over the same rows (Z6, P4);
`zether-cross` with the existing rows byte-identical (Z16). Added by this plan (Review Focus):
`test_feePayee_isBeneficiary_lands`, `test_zeroTax_lands`, `test_zeroPayeeKey_refused`,
`test_zeroTaxKey_refused` (Z14); `test_zeroPayee_refused`, `test_zeroTaxAccount_refused`,
`test_relayer_isFeePayee_lands`,
`test_zeroTax_lands`, `test_taxEntry_withoutPool_refused`, `test_poolTaxSelector_absentOnKinds2_3` (P7);
`ztax_balance_in_pending_names_rollover`, `ztax_second_in_flight_refused_then_rebuilt` (Z21);
`zpool_tax_kind2_token_refused` (P15). Added after the Codex review of the plan:
`ztax_fit_direct_send_estimate` (Z22), `zpool_tax_announce_fields` (P13), `test_delegatecallContext` of
`ZetherPoolTaxLib` (P6).

## Execution notes

- A task that cannot state its red (the test passes before the change) stops: the test cannot fail.
- A task that finds a spec and the code differ in a way the answered Questions do not cover stops and reports it
  with `file:line`; it does not choose.
- A task that depends on a PQZ task finds it by its title in the PQZ plan at the commit Task 0 records; if the
  title is gone, the task stops and Task 0 is redone.
- The estimates of the specs' number sections are not acceptance criteria. A figure far from its estimate is
  recorded beside it and reported.
