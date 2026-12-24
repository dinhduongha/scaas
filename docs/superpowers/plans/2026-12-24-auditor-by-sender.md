# The auditor of a payment, named by the sender: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** every payment of a confidential token names its auditor, signed by the sender, and the token checks it
against its own auditor list, the auditor's current key and, when the payment's flag asks it, an assignment.
**Spec (the authority):** [auditor by sender](../specs/2026-12-24-auditor-by-sender.md), ABS-0001 to ABS-0015; ruling
[CTR-GOV-0037](../../decisions/CTR-GOV-0037.md). Nothing here is built or measured; everything is **UNAUDITED**.
**Branch:** `auditor-by-sender`, from `dev` once the branches of Task 1's row are in it; offered for merge whole, after
Task 7. No agent pushes or merges.

| Task | Layer | Kinds | Starts when |
|---|---|---|---|
| 1 PQZ contract, with the shared consent and the router's shared entries | L2 | 4, 5, 12, 13 | `pqz-tax-contract` (Tasks PC1 to PC6 of the [PQZ taxed plan](2026-12-22-pqz-taxed-payment.md)) is in `dev`; Q1 below is answered |
| 2 Zether contract, with the prover's request layer | L0 edge, L2 | 2, 3, 10, 11 | after Task 1 (shared files); `zether-tax` and `zether-tax-pool` are in `dev`; N1 below is noted in the spec |
| 3 Node and verifier service | node | both | after Tasks 1 and 2; `pqz-tax-b2` (Task B2) is in `dev` |
| 4 `ua-rs`, `clientkeys`: PQZ | L3 | 4, 5, 12, 13 | after Task 1; `pqz-pool-l3-build` and `pqz-opening-debits` are in `dev` |
| 5 `ua-rs`: Zether | L3 | 2, 3, 10, 11 | after Task 2; `zether-pool-l4-build` is in `dev` (it changes the same readers) |
| 6 SDK | L4 | both | after Tasks 3, 4 and 5 |
| 7 Gas rows, docs, the round's end | all | both | after Task 6 |

Read on 2026-12-24: none of the seven branches named above is in `dev`. Tasks 3, 4 and 5 touch different files and may
run side by side.

## For the spec's writer, before the task named
- **Q1 (before Task 1): how a PQZ token finds "another listed auditor" with the same key (ABS-0003, `KeyReused`).** The
  list has no enumeration and no reverse word, so a token cannot compare a key with every entry's. Where the registry's
  line has a `0x0142` verifier the case cannot arise: the auditor's key must be proven, and a proven key has one UA
  (`keyOwner`). Without one it can. Proposed: one appended word per listed key, its hash to the auditor's UA, written at
  enrolment and enabling again; its limit is an auditor that rotated since its last consent. On Zether nothing is
  needed: the UA is `toUA(key)`, so an equal key is the same auditor.
- **N1 (before Task 2): "`zether-prover` is untouched" holds for the relation, transcript, statement and proof, not for
  the crate's request and reading layers.** (a) `src/api.rs` turns every `envelopeBinding` into `ZTX_V1_RELAYED` and
  refuses a binding word on a direct transfer, so ABS-0011's direct form (`ZTX_V1_DIRECT` with the tagged word) cannot
  be asked for today, and the relayed gas column does not follow from the existing rule. (b) `src/typed.rs` and
  `src/envelope.rs` hold the typed structs and the calldata of the changed entries. (c) `src/state.rs` parses the word
  that becomes `entryAuditorMeta`.
- **N2 (with Task 1): "`pqz-core` is untouched" has one exception,** the type string of `PqzAuth` in the vector generator
  `pqz-core/ffi/src/bin/pqz-vectors.rs`, from which the rows' `auth_digest` is computed. No library code changes.

## Rules for every task
- **The spec's ABS-0014 is the test list;** a task names the items it closes. Each negative has its positive control and
  one change, and is seen red first; a refusal on chain is checked by a storage diff. An item that cannot be built as
  stated stops the task. Interfaces are properties and tests; no signature is fixed here.
- **Local runs:** the task's own test files at `n2304-kmax4096`, the build and, for a contract task, the size gate; the
  commands are the [PQZ taxed plan's gate recipes](2026-12-22-pqz-taxed-payment.md#gate-recipes) (R-forge, R-size, R-vec,
  R-node, R-vs, R-ua, R-ck, R-sdk, R-fmt, R-docs), through `scripts/capped`, foreground. Nothing CI runs is run locally,
  and nothing at another set: those figures come from `ci-full` (Task 7).
- **Mutants:** the ones a task lists and no more, run once at its group's end (Group 1: Tasks 1 and 2; Group 2: Tasks 3
  to 6), on `runs/mutants_lib.py` and so `scripts/mutant_guard.py`; one record per group in `runs/`.
- **Size:** over a `size-baseline/` line, finish the contract code, then move functions into a linked external library,
  one with room first; never a `fallback()` route. A new library moves the `LinkClosure` pins, `script/PqzClosure.sol` for
  PQZ, `test/helpers/Catalogue.sol` and `script/DeployBase.sol`. Old → new sizes in the commit.
- **One commit per byte format:** a changed typed struct, selector or vector row lands with its generator, the regenerated
  file, the `selector_audit/` row, the node's `typed.rs` row with `guard.rs`'s counts, `ua-rs`'s `wallet/eip712.rs` and
  `wallet/entries/`, `clientkeys/src/evm.js` and every other reader a search of the file's name finds. Only the row: the
  node's and the clients' own rules are Tasks 3 to 6. Until then a client puts 0 in the new words, which a pool deposit, a
  burn and a refresh need and a payment with the auditor copy is refused for.
- **The shared structs stay as they are.** `PqzTransferArgs` and `ZetherMulti` are also members of the pools' hidden
  deposits, which carry no auditor field (ABS-0009): the payment entries take the new fields as named parameters beside
  them. Test: no typehash and no selector of a pool entry moves.
- **The taxed plans' tasks not yet built** (PQZ: D2, D3, D6, D8, D9, E1, E2, E4, E7, F1; Zether: Z17, Z18, Z20,
  Z21, Z23): one docs commit before Task 1 puts under each "Changed by the auditor-by-sender plan (ABS-0001, ABS-0008), which wins where they
  differ". Whichever is built second carries the fields.

## Task 1: PQZ contract (ABS-0001 to ABS-0010, ABS-0015)
**Files** (under `smartcontracts/evm/`): Modify `src/confidential/{AuditorRules,IConfidentialToken}.sol`;
`src/pqz/{PqzCore,PqzStateLib,PqzLayer,PqzTaxLib,PqzTaxLayer,PqzViewLib,IPqzToken,IPqzTaxedPayment}.sol`;
`src/pqz/pool/{PqzPoolWithdrawLib,PqzPoolExitLib,PqzPoolTaxLib}.sol` (the record only);
`src/governance/{GovernanceRouter,GovernanceRouterBase}.sol`; `script/modules/entries.json` and what `gen_faces.py` writes;
`test/v2/layout/namespaces.json`; `size-baseline/`; the scripts that sign `PqzAuth` (`script/pqz/e2e.py`,
`script/onchain/{mldsa_on_pqz.py,PqzKeys.s.sol}`). From the root: `pqz-core/ffi/src/bin/pqz-vectors.rs`,
`smartcontracts/vectors/pqz/pqz_kat.py`, `smartcontracts/vectors/typed/`. Create `test/pqz/PqzAuditorList.t.sol`; taxed cases
in `test/as/confidential/PqzTax.t.sol`, pool cases in `test/pqz/pool/`, router cases in
`test/governance/GovRouterAuditor.t.sol`.

**Required properties**
- **The landing** (op 1, op 7, `R_TX_TAX`): ABS-0001's four checks in its order, before any state change and before the
  proof. Every place that reads the shared `auditorUA` for the key, the party checks or an error's name takes the signed
  auditor. Flag 0 reads no assignment word.
- **The signature:** `PqzAuth` and `PqzTaxAuth` hold the three words, and the relayed entries' typed structs name the three
  fields. They are 0 on a burn, a refresh and a pool deposit; there a pool deposit's auditor copy stays the shared
  auditor's. The statement does not change.
- **The list and the assignments:** ABS-0003, ABS-0004 and ABS-0006 word for word; `D` is `setAuditorUA`'s own delay, never
  `PqzStorage.noticePeriod`. `setAuditorUA` gains the `KeyReused` check at the proposal and at the apply.
- **Holder entries:** the holder check, the chain word, `use(32)`, in that order; the five shared entries and
  `mtxEnrolAuditorUA` on the router, fee mode `NONE`, typehashes pinned. The five are generic: Task 2 adds none of them.
- **The record:** ABS-0008. The epoch keeps its place in the word, so a token without bit 32 writes today's bytes under
  flag 0. **Every** writer of an audited entry follows it, the pool's payouts included: on a token with bit 32 they write
  `shared = 1` with the epoch step A fixed, since the readers refuse an absent record there. A pool's own records
  (`spends`, step A) keep the epoch alone, not the packed word. The taxed blobs' record as ABS-0010.
- **Views and events** of ABS-0012, declared in every face; new storage after the last slot, layout pins old → new.

**Size today** (the baselines of `pqz-tax-contract`): `NormalPqzTokenQ` 34,995 B of its line 35,570;
`NormalPqzRegulatedTokenO` 35,510 and `WrappedPqzRegulatedTokenO` 35,524 of 35,570; the face `NormalPqzRegulatedToken`
34,162 of 35,386; `GovernanceRouter` 33,482 of 35,286. `PqzStateLib` (28,537 of 35,694), beside `setAuditorUA`, has the room:
the list's bodies start there.

- [ ] **Step 1: Tests, red:** items 1 to 12, 14 and 17 of ABS-0014 for PQZ. Item 5's direct case copies a pending call and
  changes one field. Item 14 covers every PQZ pool operation, and the payout's record on a token with and without bit 32.
- [ ] **Step 2: Build;** then the pins, old → new: `PqzAuth`, `PqzTaxAuth` and the entries' typehashes, the layout, the
  selectors, the gas pins at the default set.
- [ ] **Step 3: Vectors.** `typed_ops.json` gains the router structs and `AuditorListConsent` (the PQZ domain). The
  `pqz-vectors` rows are generated at the four sets (generation, not a test run); the diff of `smartcontracts/vectors/pqz/`
  holds `auth_digest` values alone, every proof byte-identical. R-vec at the default set.
- [ ] **Step 4: Commit.** Mutants for Group 1 (the spec's six): the list check dropped; the version comparison dropped; the
  flag read as 0; the other side checked; a level skipped; a disabled auditor not skipped.

## Task 2: Zether contract and the prover's request layer (ABS-0001 to ABS-0009, ABS-0011, ABS-0015)
**Files:** Modify, under `smartcontracts/evm/`, `src/zether/{ZetherLib,ZetherLayer,ZetherStatements,ZetherDisclosure,IZetherToken}.sol`,
`src/zether/{ZetherTaxLib,IZetherTaxToken}.sol` (from `zether-tax`), `src/governance/{GovernanceRouter,GovernanceRouterBase}.sol`,
`script/modules/entries.json` and its output, the layout and size files,
`script/{ZetherE2E.s.sol,onchain/ZetherMore.s.sol,onchain/zether_reg.py}`; from the root,
`clients/zether-prover/src/{api,typed,envelope}.rs` and their tests. Create `test/zether/ZetherAuditorList.t.sol`; taxed cases in
`test/zether/ZetherTax.t.sol`, pool cases in `test/zether/pool/PoolAuditorLink.t.sol`, a real proof in
`test/zether/ZetherProverCross.t.sol`.

**Required properties**
- **The landing** (single, multi-recipient, compact, `Z_TX_TAX`): ABS-0001's checks in its order, without a key version. The
  statement's `Y_a` is the shared key when `auditorUA` is its UA, else the key of the entry's consent.
- **The direct binding:** ABS-0011's tagged word under `ZTX_V1_DIRECT`, on a direct call with the copy on only. A relayed
  form keeps the envelope's binding under `ZTX_V1_RELAYED`, `mtxExecute`'s inner call included. With the copy off the word
  stays 0. The pools' deposits keep their statement digest. The statement views build the same bytes from the call's own
  fields.
- **The prover's request** can name that direct binding, apart from `envelopeBinding` and `unwrapBinding` and exclusive with
  both; it needs no `uaSigner` and takes the relayed gas column (ABS-0011). No edit in the transcript, relation, statement
  encoding or `proofSystemId`: the committed proof vectors stay byte-identical.
- **The list:** as Task 1 with `enrolAuditorKey` and `mtxEnrolAuditorKey`; `pop` over the `AuditorListConsent` digest, with
  CTR-ZTH-0095's tag and equation. Enabling again never asks a consent (ABS-0011).
- **The record and the views** as Task 1; `auditorKeyOf(entryRef)` answers from it, for `ZetherDisclosure` too.

**Size today** (the baselines of `zether-tax-pool`): the face `WrappedZetherRegulatedToken` 35,170 B of its line 35,386, so
its new declared entries will pass the line; `ZetherLib` 34,134 of 35,694. `ZetherTaxLib` took the checks of that face's own
entries before (36,060 → 33,837): the same lever first, and the list's bodies in a linked library of their own.

- [ ] **Step 1: Tests, red:** items 1 to 12, 14 and 17 of ABS-0014 for Zether (item 2 without the rotation). Item 5's direct
  case uses real proofs: a changed `auditorUA` or flag fails the proof, the untouched call lands. Prover: the direct binding's
  tag and word in the statement, both exclusivities, the gas column.
- [ ] **Step 2: Build;** pins old → new (typehashes, layout, selectors, the cells of `ZetherGasLimit.t.sol`).
- [ ] **Step 3: Vectors:** `typed_ops.json` (the changed structs; `AuditorListConsent` in the Zether domain, read by
  `typed.rs`), rows for the two digests of ABS-0011, and `vectors/zether/state.json` with entries of a token with bit 32.
- [ ] **Step 4: Commit.** Mutants (five): Task 1's without the version comparison.
- [ ] **Group 1's end:** the mutants of Tasks 1 and 2, once.

## Task 3: Node and verifier service (ABS-0007, ABS-0012; ABS-0010's keys)
**Files:** `scaas-node/src/{typed,guard,submit,abi,pqz,indexer}.rs`, `src/store/`, `tests/e2e.rs`;
`scaas-pqz-verifier/src/{abi,lib,http}.rs`, `tests/{service,anvil}.rs`; `docs/node/{job-api,indexer-feeds,store}.md`.

**Required properties**
- **Jobs:** `auditorUA`, the key version (PQZ) and `auditorCheck` are named, required JSON fields of every transfer and taxed
  row; the old shape is refused by name; `auditorCheck` above 2 is refused. The node never fills in or chooses an auditor.
- **Reads by the named auditor:** the guard's pending-version and scoped-key checks (`pqz_auditor`) ask for the job's
  auditor, not for `auditorUA()`; a pool job's stays the shared one.
- **Verdicts:** only `AuditorKeyMoved` is final. After `AuditorNotListed` or `AuditorNotAssigned` the job is not `dead` while
  its bytes are valid: until `validUntil`, or its nonce spent.
- **The indexer** keeps the list, the assignments and each entry's auditor and flag, the last two read from the entry's views
  in state, and answers ABS-0012's three questions, each bounded and paged. A reorganised block takes its rows back.
- **The verifier service** takes the three named inputs on op 1, op 7 and the taxed entry, builds the statement with the
  named auditor's key and refuses what the contract refuses, by the same names. A disclosure's key owner stays
  `auditorUAOf(entryRef)`; a pool statement keeps the shared auditor.

- [ ] **Step 1: Tests, red:** items 6 (the node's part), 15 and 17 of ABS-0014; the old job shape; each refusal's verdict; the
  indexer's three answers over an add, a disable, a regrouping and a reorganisation.
- [ ] **Step 2: Build,** with the operators' note on the changed job shape in `job-api.md`. **Commit.**
- [ ] Mutants (four): `AuditorNotAssigned` made final; the guard reading `auditorUA()`; the service taking the shared
  auditor's key; an old-shape job accepted.

## Task 4: `ua-rs` and `clientkeys`, PQZ (ABS-0006, ABS-0008, ABS-0010, ABS-0012)
**Files:** `clients/ua-rs/src/facade/pqz.rs`, `facade/pqz/`, `facade/pqz_pool/` (the three zero words; the record of a payout),
`pqz3k/handle*`, `wallet/{policy,eip712}.rs`, `wallet/entries/`, `bin/pqz-read.rs`; their tests; `clients/clientkeys/src/evm.js` and
tests.

**Required properties**
- **Signing:** the payment calls take the auditor, its key and version and the flag as named inputs, and the signed words are
  those the statement was built for: a mismatch is refused before signing. An `msig` cosigner is shown the three. A pool
  deposit, a burn and a refresh sign zeros.
- **Consent:** `AuditorListConsent` is signed under the purpose of `AuditorConsent`, by a checked call that names it; neither
  consent verifies as the other. The holder's six entries are built and signed like `mtxSetAuditorUA`.
- **Reading:** ABS-0008's three required inputs in `auditRead`, `proveDisclose AUDITOR`, the sender's recovery, the proven path
  and the taxed blobs. Every refusal of ABS-0008 comes before any secret is used (ARCH-POS-0013) and says nothing about the
  ciphertext.

- [ ] **Step 1: Tests, red:** item 13 of ABS-0014 for PQZ, on the state vectors of Task 1; item 5's digests with a non-zero
  unbound `relayer` and `feeRecipient`, in `ua-rs` and `clientkeys`; a pool payout read on a token with bit 32.
- [ ] **Step 2: Build. Commit.** Mutants (four): the current auditor in place of the recorded one; epoch 0 in place of the
  recorded epoch; both words absent accepted with bit 32; a contradictory record accepted.

## Task 5: `ua-rs`, Zether (ABS-0006, ABS-0008, ABS-0011, ABS-0012)
**Files:** `clients/zether-prover/src/state.rs` and its tests (the word's layout and the reading rule);
`clients/ua-rs/src/facade/zether.rs`, `wallet/{policy,eip712}.rs`, `wallet/entries/zether.rs`, `wallet/pool/recover.rs`; their tests.

**Required properties**
- **Building:** a transfer and a taxed payment take `auditorUA`, its key and the flag, and refuse a key whose `toUA` is not
  `auditorUA`. A direct build carries ABS-0011's word, a relayed one the envelope's; neither can be asked for as the other.
- **Consent:** the proof of possession over `AuditorListConsent`, built from named fields, by a call of its own.
- **Reading:** as Task 4, and the reader refuses when `toUA` of the key it would use is not the recorded auditor. The pool's
  own records are read as today.

- [ ] **Step 1: Tests, red:** item 13 of ABS-0014 for Zether on the state vectors of Task 2; both bindings; a key that is not the
  named auditor's.
- [ ] **Step 2: Build. Commit.** Mutants (five): Task 4's four; the `toUA` check dropped.

## Task 6: SDK (ABS-0007, ABS-0012, ABS-0015)
One task for both families, since the choice, the refusals and the nonce rule are one code; the reads and builds stay apart
(`confidential/pqz*.rs`, `confidential/zether.rs`).
**Files:** `clients/scaas-sdk/src/confidential/`, `src/op/{prepared,follow,submit}.rs`, `src/{admin,error,surface,binding_list}.rs`; the
generated bindings (a new error name regenerates them); `tests/{confidential,confidential_pqz,e2e}.rs`, `src/admin_tests.rs`.

**Required properties**
- **The two named options** with ABS-0012's defaults (the sender's resolution, flag 0). A flag the named auditor would not pass
  is refused before proving. The auditor, its listing and its key come from the same read as the other keys, under
  ARCH-POS-0015. The auditor and how it was chosen are in the review the wallet shows before it proves.
- **The recipient's resolution:** the main payee on a taxed payment; one transfer per resolved auditor on a multi-recipient
  transfer. Decoys never include the named auditor.
- **After a refusal:** a new read and a new build on the same nonce, zero sends in between, a changed auditor shown before it is
  signed. "Nonce spent" on the rebuild is the payment landed, across a restart too: never a build on a fresh nonce.
- **The auditor's and the sender's reads** hand `ua-rs` the creation bit and both words from one read, under the rule for a
  read that feeds a decryption. The holder's entries are in `admin`; the CLI and binding rows stay PLANNED in `surface.rs`.

- [ ] **Step 1: Tests, red:** item 16 of ABS-0014, for each family; a node that answers zero for the record; the restart
  between the refusal and the rebuild.
- [ ] **Step 2: Build. Commit.** Mutants (four): the flag check before proving dropped; the default flag 1; a fresh nonce after
  "nonce spent"; the tax account's resolution for the main payee's.
- [ ] **Group 2's end:** the mutants of Tasks 3 to 6, once.

## Task 7: Gas rows, docs, the round's end (ABS-0013; item 17 of ABS-0014)
- [ ] **Gas rows** at the default set: `test/vectors/sdk_gas/`, `clients/scaas-sdk/gas/` (`generate.py`, `gas8037_table.py`), with a
  shared auditor, a listed one, and flags 1 and 2 on the largest multi-recipient form; the measured slots beside ABS-0013's
  estimates.
- [ ] **Docs:** the built rules to `docs/contracts/{pq-zero-knowledge,zether}.md`, `docs/node/`, `docs/clients/` and
  `smartcontracts/vectors/README.md`, BUILT and **UNAUDITED**; CTR-GOV-0037's status; the feature table.
- [ ] **Review** by the skill `scaas-review`: an area per layer, the cross-layer, cryptography and adversarial areas; a fresh
  agent that wrote nothing here; each P0 to P2 verified before its fix.
- [ ] **The full suites, once:** `ci-full` on the branch after the owner's push word. The gas pins of the other three sets move
  from that run's figures. Locally only what CI does not hold: `scaas-pqz-verifier`'s and the SDK's opt-in anvil tests.
  `test/modules` at the other three sets is in no CI job and is not run here; the report says so. The pqz gate, asked for by
  a change under `pqz-core/ffi/src` (N2), is CI's post-check and blocks nothing.

## Coverage
| Rule | Tasks | | ABS-0014 item | Tasks |
|---|---|---|---|---|
| ABS-0001, 0002, 0015 | 1, 2; the client's side 6 | | 1 to 4, 7 to 12, 14 | 1, 2 |
| ABS-0003 to 0006 | 1, 2; signing 4, 5 | | 5 | 1, 2; the clients' digests 4 |
| ABS-0007 | 1, 2, 3, 6 | | 6 | 1, 2; the node 3 |
| ABS-0008 | 1, 2; readers 4, 5, 6 | | 13 | 4, 5 |
| ABS-0009 | 1, 2 | | 15 | 3 |
| ABS-0010, 0011 | 1 and 4, 2 and 5 | | 16 | 6 |
| ABS-0012, 0013 | 1 to 6, 7 | | 17 | 1, 2, 3, 7 |

**Not planned here** (the spec's PLANNED line, and "What stays"): the app cores and screens, the CLI and binding rows, the
catalogue release, the other families' rounds.
