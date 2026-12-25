# The auditor of a payment, named by the sender: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** every payment of a confidential token names its auditor, signed by the sender, and the token checks it
against its own auditor list, the auditor's current key and, when the payment's flag asks it, an assignment.
**Spec (the authority):** [auditor by sender](../specs/2026-12-24-auditor-by-sender.md), ABS-0001 to ABS-0015; ruling
[CTR-GOV-0037](../../decisions/CTR-GOV-0037.md). Nothing here is built; only the sizes in
[Size](#size-what-leaves-which-contract) are measured, on a probe. Everything is **UNAUDITED**.
**Streams (owner 2026-12-24):** no branch of its own; each part is built on the stream that already changes its files, and
goes to `dev` with that stream. No agent pushes or merges. `P` is the PQZ part of a task, `Z` the Zether part: two
commits, two sets of tests, never one for both.

| Part | Layer | Kinds | Stream (branch) | Starts when |
|---|---|---|---|---|
| 1 PQZ contract, with the shared consent and the router's shared entries | L2 | 4, 5, 12, 13 | `pqz-tax-contract` | Tasks PC1 to PC6 of the [PQZ taxed plan](2026-12-22-pqz-taxed-payment.md) are done there |
| 3P node and verifier service | node | 4, 5, 12, 13 | `pqz-tax-contract` | after 1; for the verifier service `pqz-tax-b2` (Task B2) is in `dev` and `dev` in the stream |
| 4 `ua-rs`, `clientkeys` | L3 | 4, 5, 12, 13 | `pqz-opening-debits` | 1 and `pqz-pool-l3-build` are in `dev` and `dev` in the stream |
| 6P SDK | L4 | 4, 5, 12, 13 | the PQZ pool L4 stream | 3P and 4 are in `dev` |
| 2 Zether contract, with the prover's request and reading layers | L0 edge, L2 | 2, 3, 10, 11 | `zether-pool-l4-build` | 1 (shared files), `zether-tax` and `zether-tax-pool` are in `dev` and `dev` in the stream |
| 3Z node | node | 2, 3, 10, 11 | `zether-pool-l4-build` | after 2; 3P is in `dev` |
| 5 `ua-rs` | L3 | 2, 3, 10, 11 | `zether-pool-l4-build` | after 2 |
| 6Z SDK | L4 | 2, 3, 10, 11 | `zether-pool-l4-build` | after 3Z and 5 |
| 7 gas rows, docs, the end | all | each stream its own | every stream | in the stream's own round end; no round of its own |

Read on 2026-12-24 against `origin/dev` a4ed9b23a: the local heads of `pqz-tax-contract`, `pqz-tax-b2`,
`pqz-opening-debits`, `pqz-pool-l3-build`, `zether-tax`, `zether-tax-pool` and `zether-pool-l4-build` are not in `dev`;
the PQZ pool L4 stream has no branch yet. A stream takes `dev` again before each part whose row names something in
`dev`.

The spec's writer has answered the three questions of this plan's first form (spec at b0ce1c3ec): `KeyReused` by a word
per key is ABS-0003; the layers of `zether-prover` and the `pqz-vectors` generator that change are in the spec's Goal
and ABS-0011. **One sentence of ABS-0003 is still owed by the spec's writer, and Task 1 Step 1 waits for it:**
`setAuditorUA` is one entry for the proposal, the confirmation and the cancel (`PqzStateLib.setAuditorUA`), and ABS-0003
does not say which of these calls writes the key word. Written at the proposal, a cancelled proposal binds the key for
ever, since no word is cleared.

## Rules for every task
- **The spec's ABS-0014 is the test list;** a task names the items it closes. Each negative has its positive control and
  one change, and is seen red first; a refusal on chain is checked by a storage diff. An item that cannot be built as
  stated stops the task. Interfaces are properties and tests; no signature is fixed here.
- **Local runs:** the task's own test files at `n2304-kmax4096`, the build and, for a contract task, the size gate; the
  commands are the [PQZ taxed plan's gate recipes](2026-12-22-pqz-taxed-payment.md#gate-recipes) (R-forge, R-size, R-vec,
  R-node, R-vs, R-ua, R-ck, R-sdk, R-fmt, R-docs), through `scripts/capped`, foreground. Nothing CI runs is run locally,
  and nothing at another set, vector generation included (Task 1, Step 3): those figures come from CI.
- **Mutants:** the ones a part lists and no more, run once at the end of its stream's parts, on `runs/mutants_lib.py` and so
  `scripts/mutant_guard.py`; one record per stream in `runs/`.
- **Size:** finish the contract code, then move functions into a linked external library; every entry stays declared
  ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)), never a `fallback()` route. **No `size-baseline/` row is moved:**
  what a part adds is paid by what it moves out, in the same commit. What leaves which contract is in
  [Size](#size-what-leaves-which-contract). A new library moves the `LinkClosure` pins, `script/PqzClosure.sol` for PQZ,
  `test/helpers/Catalogue.sol` and `script/DeployBase.sol`. Old → new sizes in the commit. A contract still over its row
  after the moves named there stops the part: its numbers go to the owner.
- **One commit per byte format:** a changed typed struct, selector or vector row lands with its generator, the
  regenerated file, the `selector_audit/` row, the node's `typed.rs` row with `guard.rs`'s counts, `ua-rs`'s
  `wallet/eip712.rs` and `wallet/entries/`, `clientkeys/src/evm.js`, and every other reader found by searching the
  file's name **and the struct's type string or the storage word's name** (`PqzAuth(` is hard-coded in
  `scaas-node/tests/e2e.rs`, `scaas-pqz-verifier/tests/anvil.rs` and `pqz_kat.py`; `entryAuditorEpoch` is read by
  `ua-rs`'s `facade/pqz.rs` and `bin/pqz-read.rs`, by the PQZ pool libraries and by `zether-prover`'s `state.rs`). Only
  the row: the node's and the clients' own rules are Tasks 3 to 6. The streams reach `dev` one by one, so this commit
  also keeps today's payments working: a client's present path signs the shared auditor's UA, its key version (PQZ) and
  flag 0 with the copy on, and zeros without it, on a pool deposit, a burn and a refresh.
- **The shared structs stay as they are.** `PqzTransferArgs` and `ZetherMulti` are also members of the pools' hidden
  deposits, which carry no auditor field (ABS-0009): the payment entries take the new fields as named parameters beside
  them. Test: no typehash and no selector of a pool entry moves.
- **The taxed plans' tasks not yet built** (PQZ: D2, D3, D6, D8, D9, E1, E2, E4, E7, F1; Zether: Z17, Z18, Z20, Z21,
  Z23): one docs commit before Task 1 puts under each "Changed by the auditor-by-sender plan (ABS-0001, ABS-0008), which
  wins where they differ". Whichever is built second carries the fields.

## Size: what leaves which contract
**Measured on 2026-12-24,** on a scratch copy of `zether-tax-pool` 0fef5d89a and `pqz-tax-contract` 731d57a57, by
building the one contract with the entries of the spec as forwarders (argument and return shapes assumed from ABS-0005
to ABS-0012; kinds 5 and 13 in the release profile). The new list libraries had placeholder bodies, so the faces, the
modules and the router are measured and the list libraries' own size is not. Each contract unchanged measured exactly
its row; the rows are the same at `pqz-tax-contract` 201a87bb5. A stub stays in the face, only bodies move.

**`GovernanceRouter`** (row 33,482 B, line 35,286). An entry costs: `mtxEnableAuditor` 129 B, `mtxDisableAuditor` 129,
`mtxSetUaAuditor` 139, `mtxSetUaAuditorGroup` 217, `mtxSetGroupAuditor` 207, `mtxEnrolAuditorUA` 337 (1,158 for Task 1);
`mtxEnrolAuditorKey` 409 (Task 2). The seven make 35,049. **What moves:** `GovernanceRouterBase._preAt`, the envelope
check and nonce of a clone on another registry, into the linked library `GovernanceRouterLib` that RH1 of the [role-holder plan](2026-12-24-role-holder-level.md) creates first (it goes before this Task 1; 4,256 B, measured again on RH1's tree): it frees
2,231 B, so 32,409 after Task 1 and **32,818** after Task 2. Its nonce words keep their slot. `MtxPipelineLib` has the
room too, but a change there moves every token's gas pins.

**The faces.** The 6 holder entries and 7 views cost 714 to 1,116 B on a legacy face (11 to 37 B for a write in plain
words the face already has a shape for, 62 to 150 for a new shape) and about 430 on a via-IR one; the payment entries'
new fields 100 to 144 (500 on kind 12). In a body module the same 13 entries cost 2,510 to 2,645 B each time, and the
modules have rows too. So:

1. **The auditor's entries leave the modules.** The face's declared forwarders of the 13, and of today's `setAuditorUA`
   / `setAuditorKey`, `auditorState` and `auditorUAOf` / `auditorKeyOf`, call the linked list library of the family
   directly (new, one for PQZ and one for Zether; each must stay under 24,576 B, where a contract needs no row). The
   library makes the holder check, the chain word, `use(32)` and the delay itself; the face keeps the guard. A face pays
   109 to 342 B more for it than for a module. Freed: `NormalPqzTokenQ` 34,995 → 33,459; module Z of kind 3 30,571 →
   28,676, of kind 10 28,775 → 26,584, of kind 11 33,990 → 32,096; in `ZetherLib` (34,134) the 4,069 B only
   `setAuditorKey` uses. That room carries the payment fields and the landing's call.
2. **The faces give their ledger or check bodies to a linked library,** as kind 11's already gave its checks:

| Face (kind) | Row | With all entries and fields | What moves | After |
|---|---|---|---|---|
| `NormalZetherToken` (2) | 22,466 | 23,522 | `_update`, `_poolMove`, the receiver check of `transferToUA` | 22,026 |
| `WrappedZetherToken` (3) | 29,564 | 30,996 | the same | 29,500 |
| `NormalPqzToken` (4) | 26,990 | 28,225 | the same | 26,739 |
| `WrappedPqzToken` (5) | 22,804 | 23,727 | the same | 22,713 |
| `NormalZetherRegulatedToken` (10) | 30,058 | 31,346 | `_regMove`, `_regSender`, the receiver check | 29,517 |
| `WrappedZetherRegulatedToken` (11) | 35,170 | 36,415 | `_update` and `_poolMove` with the checks already there, the bodies of `approve` and `transferFrom`, into `ZetherTaxLib` (21,325 → 23,540, no row) | **34,895** |
| `NormalPqzRegulatedToken` (12) | 34,162 | 35,559 | as kind 10 | 33,730 |
| `WrappedPqzRegulatedToken` (13) | 26,540 | not measured | as kind 5 | 26,437 |

The ledger body writes ERC-20's words at slots 0 to 2 and the UA ledger's, so the layout pins must cover them; order of
checks, errors and events do not change (tests: the token suites as they are, and a storage diff of each move against
the old body). `ERC20MetaTx` gets `virtual` marks only: no other kind's bytecode moves. The gas pins of these faces'
public moves do.

**Not measured, so measured first in Step 2 of Tasks 1 and 2:** the landing's code in `PqzTransferLib` (26,878),
`PqzTaxLib` (30,085), `PqzViewLib` (27,426), `PqzPoolDepositLib` (34,970, three more zero words in `PqzAuth`) and
`ZetherLib`, and the payment fields in the Q and Z modules. ABS-0001's checks are one function of the list library that
each landing calls; if a PQZ library is still over, `PqzCore.authDigest` moves next to it. The taxed payment's fields on
kinds 12 and 13 are not in the figures of those two faces, and the ledger body (814 B on kind 12) is their next lever.
What is still over after that goes to the owner with its number.

## Task 1: PQZ contract (ABS-0001 to ABS-0010, ABS-0015)
**Files** (under `smartcontracts/evm/`): Modify `src/confidential/{AuditorRules,IConfidentialToken}.sol`;
`src/pqz/{PqzCore,PqzStateLib,PqzLayer,PqzTaxLib,PqzTaxLayer,PqzViewLib,IPqzToken,IPqzTaxedPayment}.sol`;
`src/pqz/pool/{PqzPoolWithdrawLib,PqzPoolExitLib,PqzPoolTaxLib}.sol` (the record only);
`src/governance/{GovernanceRouter,GovernanceRouterBase}.sol`; `src/metatx/ERC20MetaTx.sol` (`virtual` only); the
libraries of [Size](#size-what-leaves-which-contract); `script/modules/entries.json` and what `gen_faces.py` writes;
`test/v2/layout/namespaces.json`; `size-baseline/`; the scripts that sign `PqzAuth` (`script/pqz/e2e.py`,
`script/onchain/{mldsa_on_pqz.py,PqzKeys.s.sol}`). From the root: `pqz-core/ffi/src/bin/pqz-vectors.rs`,
`pqz-core/ffi/vectors/run.sh`, `smartcontracts/vectors/pqz/pqz_kat.py`, `smartcontracts/vectors/{typed,pqz,pqz-pool}/`.
Create `test/pqz/PqzAuditorList.t.sol`; taxed cases in `test/as/confidential/PqzTax.t.sol`, pool cases in
`test/pqz/pool/`, router cases in `test/governance/GovRouterAuditor.t.sol`. The word's layout in
`clients/ua-rs/src/{facade/pqz.rs,bin/pqz-read.rs}`.

**Required properties**
- **The landing** (op 1, op 7, `R_TX_TAX`): ABS-0001's four checks in its order, before any state change and before the
  proof. Every place that reads the shared `auditorUA` for the key, the party checks or an error's name takes the signed
  auditor. Flag 0 reads no assignment word.
- **The signature:** `PqzAuth` and `PqzTaxAuth` hold the three words, and the relayed entries' typed structs name the three
  fields. They are 0 on a burn, a refresh and a pool deposit; there a pool deposit's auditor copy stays the shared
  auditor's. The statement does not change.
- **The list and the assignments:** ABS-0003, ABS-0004 and ABS-0006 word for word; `D` is `setAuditorUA`'s own delay,
  never `PqzStorage.noticePeriod`. The key word of ABS-0003, `auditorKeyOwner`, is read and written as ABS-0003 says: at
  enrolment, at enabling again with a new consent and by `setAuditorUA` (at which of its calls: the sentence owed
  above); never by a payment, never cleared, kept on a disable.
- **Holder entries:** the holder check, the chain word, `use(32)`, in that order; the five shared entries and
  `mtxEnrolAuditorUA` on the router, fee mode `NONE`, typehashes pinned. The five are generic: Task 2 adds none of them.
- **The record:** ABS-0008. The epoch keeps its place in the word, so a token without bit 32 writes today's bytes under
  flag 0. **Every** writer of an audited entry follows it, the pool's payouts included: a payout is an entry of the
  shared auditor, so by ABS-0008 it writes `shared = 1` with the epoch step A fixed on a token with bit 32. A pool's own
  records (`spends`, step A) stay as specified today (ABS-0009): the epoch alone, so where a pool library copies the
  epoch out of an entry's word it takes the epoch's bits. The taxed blobs' record as ABS-0010.
- **Views and events** of ABS-0012, declared in every face; new storage (the entries, `auditorKeyOwner`, the
  assignments, `entryAuditorUA`) after the last slot, layout pins old → new.

- [ ] **Step 1: Tests, red:** items 1 to 12, 14 and 17 of ABS-0014 for PQZ. Item 5's direct case copies a pending call and
  changes one field. Item 14 covers every PQZ pool operation, and the payout's record on a token with and without bit 32.
  Item 9's key word, with a cancelled proposal as the owed sentence decides it.
- [ ] **Step 2: Build;** then the pins, old → new: `PqzAuth`, `PqzTaxAuth` and the entries' typehashes, the layout, the
  selectors, the gas pins at the default set.
- [ ] **Step 3: Vectors.** `typed_ops.json` gains the router structs and `AuditorListConsent` (the PQZ domain). The
  `pqz-vectors` rows change in `auth_digest` and the description's type string alone, every proof byte-identical.
  Written locally at `n2304-kmax4096` only (R-vec with `write`). **The other three sets' files come from CI,** where
  today the generator only checks. This task adds it: `pqz-core/ffi/vectors/run.sh`, when `--check` differs, also runs
  `pqz-vectors` into `vectors/runs/gate-<set>-generated/`, a path `pqz-gate.yml`'s artifact already takes; the step
  stays red. So the first gate run is red at three sets by design; the run is asked for by a push to `pqz-gate/<name>`,
  on the owner's push word. The downloaded files are committed after that diff is checked; the generator's own `--check`
  and `pqz_kat.py --check`, which recomputes each digest in Python, pass at the four sets in the next gate run. Its
  table goes to `runs/<date>-pqz-gate-<sets>-summary.txt`. `vectors/pqz-pool/<set>/typed-signer.json` holds `PqzAuth`
  digests too (the three words 0): the stage `signed` of `clientkeys/scripts/pqz-pool-vectors.mjs`, which only hashes,
  writes it locally at `n2304-kmax4096` and in the same CI step at the two other pool sets.
  `step1.json` and `seeds.json` beside it name the sha256 of `statement_transfer.json` in their `inputs`: the same step
  writes them too, no row moved.
- [ ] **Step 4: Commit.** Mutants (the six ABS-0014 names, and one for the key word): the list check dropped; the
  version comparison dropped; the flag read as 0; the other side checked; a level skipped; a disabled auditor not
  skipped; the key word not read.

## Task 2: Zether contract and the prover's request and reading layers (ABS-0001 to ABS-0009, ABS-0011, ABS-0015)
**Files:** Modify, under `smartcontracts/evm/`,
`src/zether/{ZetherLib,ZetherLayer,ZetherStatements,ZetherDisclosure,IZetherToken}.sol`,
`src/zether/{ZetherTaxLib,IZetherTaxToken}.sol` (from `zether-tax`),
`src/governance/{GovernanceRouter,GovernanceRouterBase}.sol`, `script/modules/entries.json` and its output, the layout
and size files, `script/{ZetherE2E.s.sol,onchain/ZetherMore.s.sol,onchain/zether_reg.py}`; from the root,
`clients/zether-prover/src/{api,typed,envelope,state}.rs` and their tests. Create `test/zether/ZetherAuditorList.t.sol`;
taxed cases in `test/zether/ZetherTax.t.sol`, pool cases in `test/zether/pool/PoolAuditorLink.t.sol`, a real proof in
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
- **The prover's reading layer** (`state.rs`, ABS-0008, ABS-0011): the slot table's word `entryAuditorMeta` and the UA word,
  the listed auditor's key read by its UA, the three required inputs and each refusal before a secret is used. It lands with
  `vectors/zether/state.json`, one byte format in one commit.
- **The list:** ABS-0003 without the key word, which Zether does not need: no `auditorKeyOwner`, no `KeyReused`; the UA is
  `toUA(key)`, so one key is one entry and a second enrolment is `AuditorAlreadyListed`. Entries `enrolAuditorKey` and
  `mtxEnrolAuditorKey`; `pop` over the `AuditorListConsent` digest, with
  CTR-ZTH-0095's tag and equation. Enabling again never asks a consent (ABS-0011).
- **The record and the views** as Task 1; `auditorKeyOf(entryRef)` answers from it, for `ZetherDisclosure` too.

- [ ] **Step 1: Tests, red:** items 1 to 12, 14 and 17 of ABS-0014 for Zether (item 2 without the rotation). Item 5's
  direct case uses real proofs: a changed `auditorUA` or flag fails the proof, the untouched call lands. Item 9: the
  same key enrolled twice refused, and no key word in the layout. Prover: the direct binding's tag and word in the
  statement, both exclusivities, the gas column; the relayed digest in `typed.rs` with a non-zero unbound `relayer` and
  `feeRecipient` (item 5); `state.rs`'s refusals of item 13.
- [ ] **Step 2: Build;** pins old → new (typehashes, layout, selectors, the cells of `ZetherGasLimit.t.sol`).
- [ ] **Step 3: Vectors:** `typed_ops.json` (the changed structs; `AuditorListConsent` in the Zether domain, read by
  `typed.rs`), rows for the two digests of ABS-0011, and `vectors/zether/state.json` with entries of a token with bit 32.
- [ ] **Step 4: Commit.** Mutants (five): the spec's six without the version comparison.

## Task 3: Node and verifier service (ABS-0007, ABS-0012; ABS-0010's keys)
**Files, 3P:** `scaas-node/src/{typed,guard,submit,abi,pqz,indexer}.rs`, `src/store/`, `tests/e2e.rs`;
`scaas-pqz-verifier/src/{abi,lib,http}.rs`, `tests/{service,anvil}.rs`; `docs/node/{job-api,indexer-feeds,store}.md`.
**Files, 3Z:** the Zether rows of the same node files and docs. What both kinds share (the verdicts, the index of the
list and the assignments) is written by 3P; 3Z adds rows, tests and the Zether words, and nothing of the verifier
service, which is PQZ's alone.

**Required properties**
- **Jobs** (3P, 3Z): `auditorUA`, the key version (PQZ) and `auditorCheck` are named, required JSON fields of every
  transfer and taxed row; the old shape is refused by name; `auditorCheck` above 2 is refused. The node never fills in
  or chooses an auditor.
- **Reads by the named auditor** (3P): the guard's pending-version and scoped-key checks (`pqz_auditor`) ask for the job's
  auditor, not for `auditorUA()`; a pool job's stays the shared one.
- **Verdicts** (3P, tested again in 3Z): only `AuditorKeyMoved` with the signed version below the current one is final. After `AuditorNotListed` or
  `AuditorNotAssigned` the job is not `dead` while its bytes are valid: until `validUntil`, or its nonce spent.
- **The indexer** (3P, 3Z) keeps the list, the assignments and each entry's auditor and flag, the last two read from the
  entry's views in state, and answers ABS-0012's three questions, each bounded and paged. A reorganised block takes its
  rows back.
- **The verifier service** (3P) takes the three named inputs on op 1, op 7 and the taxed entry, builds the statement with the
  named auditor's key and refuses what the contract refuses, by the same names. A disclosure's key owner stays
  `auditorUAOf(entryRef)`; a pool statement keeps the shared auditor.

- [ ] **Step 1 of each part: Tests, red:** items 6 (the node's part) and 17 of ABS-0014, in 3P also 15; the old job
  shape; each refusal's verdict; the indexer's three answers over an add, a disable, a regrouping and a reorganisation.
- [ ] **Step 2 of each part: Build,** with the operators' note on the changed job shape in `job-api.md`. **Commit.**
- [ ] Mutants. 3Z (one): an old-shape Zether job accepted. 3P (four): `AuditorNotAssigned` made final; the guard reading
  `auditorUA()`; the service taking the shared auditor's key; an old-shape job accepted.

## Task 4: `ua-rs` and `clientkeys`, PQZ (ABS-0006, ABS-0008, ABS-0010, ABS-0012)
**Files:** `clients/ua-rs/src/facade/pqz.rs`, `facade/pqz/`, `facade/pqz_pool/` (the three zero words; the record of a
payout), `pqz3k/handle*`, `wallet/{policy,eip712}.rs`, `wallet/entries/`, `bin/pqz-read.rs`; their tests;
`clients/clientkeys/src/evm.js` and tests.

**Required properties**
- **Signing:** the payment calls take the auditor, its key and version and the flag as named inputs, and the signed words are
  those the statement was built for: a mismatch is refused before signing. An `msig` cosigner is shown the three. A pool
  deposit, a burn and a refresh sign zeros.
- **Consent:** `AuditorListConsent` is signed under the purpose of `AuditorConsent`, by a checked call that names it; neither
  consent verifies as the other. The holder's six entries are built and signed like `mtxSetAuditorUA`.
- **Reading:** ABS-0008's three required inputs in `auditRead`, `proveDisclose AUDITOR`, the sender's recovery, the
  proven path and the taxed blobs. Every refusal of ABS-0008 comes before any secret is used (ARCH-POS-0013) and says
  nothing about the ciphertext.

- [ ] **Step 1: Tests, red:** item 13 of ABS-0014 for PQZ, on the state vectors of Task 1; item 5's digests with a non-zero
  unbound `relayer` and `feeRecipient`, in `ua-rs` and `clientkeys`; a pool payout read on a token with bit 32.
- [ ] **Step 2: Build. Commit.** Mutants (four): the current auditor in place of the recorded one; epoch 0 in place of the
  recorded epoch; both words absent accepted with bit 32; a contradictory record accepted.

## Task 5: `ua-rs`, Zether (ABS-0006, ABS-0008, ABS-0011, ABS-0012)
**Files:** `clients/ua-rs/src/facade/zether.rs`, `wallet/{policy,eip712}.rs`, `wallet/entries/zether.rs`,
`wallet/pool/recover.rs`; their tests.

**Required properties**
- **Building:** a transfer and a taxed payment take `auditorUA`, its key and the flag, and refuse a key whose `toUA` is not
  `auditorUA`. A direct build carries ABS-0011's word, a relayed one the envelope's; neither can be asked for as the other.
- **Consent:** the proof of possession over `AuditorListConsent`, built from named fields, by a call of its own.
- **Reading:** as Task 4, over `state.rs` of Task 2, and the reader refuses when `toUA` of the key it would use is not the
  recorded auditor. The pool's
  own records are read as today.

- [ ] **Step 1: Tests, red:** item 13 of ABS-0014 for Zether on the state vectors of Task 2; both bindings; a key that
  is not the named auditor's; item 5's relayed digest with a non-zero unbound `relayer` and `feeRecipient`.
- [ ] **Step 2: Build. Commit.** Mutants (five): Task 4's four; the `toUA` check dropped.

## Task 6: SDK (ABS-0007, ABS-0012, ABS-0015)
6P is `confidential/pqz*.rs` with its tests, 6Z is `confidential/zether.rs` with its tests. The choice, the refusals and
the nonce rule are one code (`src/op/`, `src/admin.rs`): the part that starts first writes it with its own family's
tests, and the other takes it from `dev` and runs each test of Step 1 for its family.
**Files:** `clients/scaas-sdk/src/confidential/`, `src/op/{prepared,follow,submit}.rs`,
`src/{admin,error,surface,binding_list}.rs`; the generated bindings (a new error name regenerates them);
`tests/{confidential,confidential_pqz,e2e}.rs`, `src/admin_tests.rs`.

**Required properties**
- **The two named options** with ABS-0012's defaults (the sender's resolution, flag 0). A flag the named auditor would
  not pass is refused before proving. The auditor, its listing and its key come from the same read as the other keys,
  under ARCH-POS-0015. The auditor and how it was chosen are in the review the wallet shows before it proves.
- **The recipient's resolution:** the main payee on a taxed payment; one transfer per resolved auditor on a multi-recipient
  transfer. Decoys never include the named auditor.
- **After a refusal:** a new read and a new build on the same nonce, zero sends in between, a changed auditor shown
  before it is signed. "Nonce spent" on the rebuild is the payment landed, across a restart too: never a build on a
  fresh nonce.
- **The auditor's and the sender's reads** hand `ua-rs` the creation bit and both words from one read, under the rule for a
  read that feeds a decryption. The holder's entries are in `admin`; the CLI and binding rows stay PLANNED in `surface.rs`.

- [ ] **Step 1 of each part: Tests, red:** item 16 of ABS-0014 for its family; a node that answers zero for the record;
  the restart between the refusal and the rebuild.
- [ ] **Step 2 of each part: Build. Commit.** Mutants (four, at the part that writes the shared code; the last one in both):
  the flag check before proving dropped; the default flag 1; a fresh nonce after
  "nonce spent"; the tax account's resolution for the main payee's.

## Task 7: Gas rows, docs, the end (ABS-0013; item 17 of ABS-0014)
Each stream does these steps for its own parts, inside its own round end: PQZ rows and docs in the PQZ streams, Zether
rows and docs in the Zether one. CTR-GOV-0037 becomes BUILT for a family when that family's parts are in `dev`.
- [ ] **Gas rows** at the default set: `test/vectors/sdk_gas/`, `clients/scaas-sdk/gas/` (`generate.py`,
  `gas8037_table.py`), with a shared auditor, a listed one, and flags 1 and 2 on the largest multi-recipient form; the
  measured slots beside ABS-0013's estimates.
- [ ] **Docs:** the built rules to `docs/contracts/{pq-zero-knowledge,zether}.md`, `docs/node/`, `docs/clients/` and
  `smartcontracts/vectors/README.md`, BUILT and **UNAUDITED**; CTR-GOV-0037's status; the feature table.
- [ ] **Review** by the skill `scaas-review`: an area per layer, the cross-layer, cryptography and adversarial areas; a fresh
  agent that wrote nothing here; each P0 to P2 verified before its fix.
- [ ] **The full suites, once:** `ci-full` on the branch after the owner's push word. The gas pins of the other three
  sets move from that run's figures. Locally only what CI does not hold: `scaas-pqz-verifier`'s and the SDK's opt-in
  anvil tests. `test/modules` at the other three sets is in no CI job and is not run here; the report says so. The pqz
  gate, asked for by a change under `pqz-core/ffi/src` (Task 1, Step 3), is CI's post-check and blocks nothing.

## Coverage
| Rule | Tasks | | ABS-0014 item | Tasks |
|---|---|---|---|---|
| ABS-0001, 0002, 0015 | 1, 2; the client's side 6 | | 1 to 4, 7 to 12, 14 | 1, 2 |
| ABS-0003 to 0006 | 1, 2; signing 4, 5 | | 5 | 1, 2; the clients' digests 2, 4, 5 |
| ABS-0007 | 1, 2, 3, 6 | | 6 | 1, 2; the node 3 |
| ABS-0008 | 1, 2; readers 4, 5, 6 | | 13 | 2 (`state.rs`), 4, 5 |
| ABS-0009 | 1, 2 | | 15 | 3 |
| ABS-0010, 0011 | 1 and 4, 2 and 5 | | 16 | 6 |
| ABS-0012, 0013 | 1 to 6, 7 | | 17 | 1, 2, 3, 7 |

**Not planned here** (the spec's PLANNED line, and "What stays"): the app cores and screens, the CLI and binding rows, the
catalogue release, the other families' rounds.
