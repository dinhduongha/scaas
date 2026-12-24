# The role-holder level: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** any role takes any holder; one admin-set level per contract (0 any holder, 1 an `msig` or a contract, 2 a
contract only), read at every grant and never at a use; a raise at once, a lower after the delay.
**Spec (the authority):** [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md), its "Tests a plan must name" included.
Nothing here is built, no size here is measured. Everything is **UNAUDITED**.
**Streams (owner 2026-12-24):** no branch of its own; each task is built on the branch of its family and goes to `dev`
with it. No agent pushes or merges.

| Task | Layer | Branch | Waits for |
|---|---|---|---|
| RH1 the level, every kind, the DEX, the router's entry, the vectors | L2 contracts | `pqz-tax-contract` | PR #162 merged, `dev` taken back into the branch |
| RH2 the Zether kinds 10 and 11, bit 34 and `poolExclude` | L2 contracts | `zether-tax-pool` (PR #160) | RH1 in `dev`, `dev` in the branch |
| RH3 `ua-rs`, `clientkeys` | L3 | `pqz-opening-debits` | RH1 in `dev`, `dev` in the branch |
| RH4 node | node | the node round's branch | RH1 in `dev` |
| RH5 SDK | L4 | the PQZ pool L4 stream (no branch yet) | RH3 and RH4 in `dev` |

**PR #160 does not wait for RH1.** `GovernanceLib` is one library for all kinds, so RH1 retires the masks of every kind,
the Zether ones too, or nothing compiles. The branch that reaches `dev` second deletes the two `_contractOnlyBits()`
overrides of kinds 10 and 11 (with `TAX_ACCOUNT` on `zether-tax-pool`) in its merge of `dev`; if #160 is first, that is
RH1. #160 merges when green; RH2 is built on `zether-tax-pool` after RH1 is in `dev`, inside #160 while it is still open,
else as a follow-up PR from the same branch.
**RH1 goes before Task 1 of the [auditor-by-sender plan](2026-12-24-auditor-by-sender.md)** (controller call,
2026-12-24): both write the router, `entries.json`, `typed_ops.json` and the layout on `pqz-tax-contract`, and that
plan's Task 1 Step 1 still waits for a sentence of ABS-0003. RH1 creates two linked external libraries: the level's
(the setter and view bodies) and `GovernanceRouterLib`, holding `GovernanceRouterBase._preAt` only. From a face it moves
only what its own two entries push over the row. Task 1 then measures every size again on RH1's tree.

## Rules for every task

- Each negative has its positive control and one change, and is seen red first. Interfaces are properties and tests; no
  signature is fixed here. An item that cannot be built as stated stops the task.
- **Local runs:** the task's own test files at `n2304-kmax4096`, through `scripts/capped`, foreground, by the [gate
  recipes](2026-12-22-pqz-taxed-payment.md#gate-recipes) (R-forge, R-size, R-ck, R-ua, R-node, R-sdk, R-fmt, R-docs).
  Nothing CI runs is run locally, no other set. **Mutants:** the ones listed, once, at the end of the stream's group,
  through `scripts/mutant_guard.py`.
- **Size:** finish the contract code, then move functions into a linked external library, sizes before → after in the
  commit; every entry stays declared ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)). A contract still over after
  that goes to the owner with its number.

## Task RH1: Contracts (`pqz-tax-contract`)

**Files** (under `smartcontracts/evm/`):
`src/governance/{GovernanceLib,GovernanceBase,GovernanceBits,IGovernance,GovernanceRouterBase}.sol`; every
`_contractOnlyBits()` override and its callers (`src/{metatx,pqz,zether,regulated}/*Core.sol`,
`src/metatx/WrappedLib.sol`, `src/pqz/PqzWrappedLib.sol`, `src/zether/ZetherWrappedLib.sol`,
`src/regulated/RegulatedBase.sol`); `src/dex/{SCaaSDex,SCaaSDexAdmin}.sol`; `script/modules/{entries,face_abi}.json` and
what `gen_faces.py` writes; `test/v2/layout/`, `test/vectors/{selector_audit,sdk_gas}/`, `size-baseline/`. Create
`test/governance/GovHolderLevel.t.sol`; router cases in `GovRouterAdmin.t.sol`, `GovRouterTypehash.t.sol`,
`test/metatx/TypedOps.t.sol`. From the root: `smartcontracts/vectors/{typed,governance}/` and the row in each reader
(Step 3).

**Required properties**

- **The check.** `GovernanceLib._check` stays the one choke point of `init`, `initHolder`, `grantRole` (propose,
  confirm, the no-op on a whole holder) and `setGrant` (whole, limited, a leaf, an edit). It reads the level in force in
  place of the masks, the same for every role bit; the refusal stays `RoleNotContract(bit, account)`. The order of the
  other refusals and their names do not change. A revoke, a renounce and a use read no level. An EIP-7702 designator is
  an EOA.
- **No reader left** of `_contractOnlyBits()`, `MSIG_HOLDER_BITS`, `WRAPPED_CONTRACT_ONLY`, `REG_CONTRACT_ONLY`: they
  go, with the arguments that carried them. `_roleBits()` and `REGULATED_ROLES` are unchanged. Every kind of token hands
  its UA registry, the normal kinds too; where `_uaRegistry()` is 0 (the DEX), level 1 takes a
  contract only.
- **The state:** the level, and at most one pending lower with its `eta`. The word of `grantDelay` in `scaas.governance`
  has 12 free bytes, which hold all three: no new slot, no other slot moves. Every reader of the level goes through one
  function that applies a matured lower.
- **The setter and the view,** declared on all 12 token faces and the DEX: the admin, then the chain word, before any
  write; above 2 the setter's own error; the entry's table row by row; `D = max(noticePeriod(), grantDelay)` read at the
  call, by the token's existing `_auditorDelay()` and, on the DEX, from its own factory (never
  `PqzStorage.noticePeriod`). Three events. The bodies go into a new linked external library of the level; `GovernanceLib` keeps only the level
  read in `_check` and loses the mask arguments. Creation configs do not change.
- **The router:** one merged `mtx<Op>` with the target, the new level and the chain word as typed fields, fee 0 allowed;
  `mtxSelectors()` stays empty.
- **The ERC-165 id of `IGovernance`** moves if the two entries are declared there; its old value is searched as a hex
  literal before the commit.

- [ ] **Step 1: Tests, red.** The entry's list, item by item:
  - creation by seat, and the DEX's two bits; the encoded configs equal the built ones;
  - every later grant path × level 0, 1, 2 × the four grantees, on kinds 8, 1 (bit 3 included) and 12, with
    `poolExclude` on kind 12 by an EOA granted bit 5 at level 0; the DEX's own row;
  - a raise restricts later grants only: old holders (whole, limited, a leaf, one from `init`) and their leaves still
    act; each of the five edits of an old refused holder is `RoleNotContract`; its revoke, its renounce and the
    replacement land; the same edits of an accepted holder land;
  - the setter: refusals, the three events' fields, the view before, during and after the delay, every row of the table,
    one second before `eta` and at `eta`, `D = 0`, `noticePeriod()` changed after the call, `transferAdmin` and
    `renounceAdmin` over a pending lower, an admin of 0; relayed at fee 0;
  - bit 3 at the three levels, with a rate change under its timelock.
- [ ] **Step 2: Build.** The tests that pin today's refusal become a grant at level 0 and a refusal at the level that
  refuses that holder, none deleted: `GovRelax`, `GovIdentity`, `metatx/GovernanceLib`, `RegulatedInit`, `RegConfig`,
  `Tier2`, `Wrapped`, `PqzTaxConfig`, and the mask tests and helpers (`RegulatedSkeleton`, `test/helpers/KindMasks.sol`,
  `GovernanceLibHarness`); when #160 is in `dev`, also `test/as/confidential/ConfTaxSuite.sol` (`test_bit34_msigGrant`,
  `test_taxAccount_bit34Only`) and its caller `ZetherTaxConfig.t.sol`. `runs/mutants/pqz-tax/C2.py`: its three mask mutants give way to the level's. Pins old → new:
  the layout, the selectors, the setter's typehash, gas of the grant paths and of the setter (direct, relayed), and the
  catalogue's `LinkClosure` / `Catalogue.sol` pins of every changed kind, the DEX and the router (the release's test). **A gas
  pin of a role use that moves is a red.**
- [ ] **Step 3: One commit for the bytes.** `typed_ops.json` from `clients/clientkeys/scripts/typed-ops-vectors.mjs`,
  with a case whose unbound `relayer` and `feeRecipient` are not zero. Tests in CI hold this file and `selector_audit/`
  to each reader both ways, so the plain row lands here in all of them: `clientkeys/src/evm.js`, `ua-rs`
  `wallet/{eip712.rs,entries/router.rs}`, `scaas-node/src/typed.rs` with the counts in `guard.rs` and `submit.rs`,
  `zether-prover/tests/typed_ops.rs`, and the SDK's `PLANNED` list in `surface.rs`. `governance_bits.json` from
  `GovBitsVector.t.sol` (`"holder": "any"` on every role bit, the `holderLevel` sentence, the `msig` sentence and bit
  3's rewritten) with `clients/clientkeys/test/governance-bits.test.js`; its other readers (`ua-*`,
  `scaas-sdk/src/admin/delay.rs`) are searched by the file's name and changed only where a test holds the old text.
- [ ] **Step 4: Sizes,** measured before anything is moved. Rows today: `GovernanceLib` 15,691 B, `GovernanceRouter`
  33,482, `SCaaSDex` 33,463, and the faces and modules measured their rows exactly on 2026-12-24 (the auditor-by-sender
  plan's Size), so two entries put most of them over. **No row is raised** without the owner's word with the measured
  figure: `GovernanceLib` pays for the level read by the mask arguments it loses and stays under its row; the setter and
  view bodies are in the level's library. The router: `_preAt` goes into `GovernanceRouterLib`. A face or the DEX moves
  into a linked library only the bodies its two forwarders push over its row, sizes before → after. Each new library
  moves the `LinkClosure` pins, `Catalogue.sol`, `DeployBase.sol`. Each new library gets its own `size-baseline` row in the same commit, and the split checks of AGENTS.md
  (DELEGATECALL storage, `this`, `msg.sender`, return data; the admin delay is handed in as an argument, never read from
  the library's own storage) are named in the commit.
- [ ] **Step 5: Commit. Mutants (five):** the level clause dropped from `_check`; a leaf written beside `_check`; the
  `kindOf` comparison dropped at level 1; a lower in force before its `eta`; the level in force not ending a pending
  lower.

## Task RH2: Zether kinds 10 and 11 (`zether-tax-pool`)

**Files:** the kinds 10 and 11 level tests in `test/as/confidential/{ConfTaxSuite.sol,PqzTaxConfig.t.sol}` (the
bit-34 refusals there are RH1's when #160 is in `dev` first), `test/zether/pool/PoolExclude.t.sol`; the two
overrides when this branch is second (above); `governance_bits.json` regenerated in the merge of `dev` (bit 34 on kinds
10 to 13, `"holder": "any"`), with its JS test.

- [ ] **Step 1: Tests, red first** (the grants at level 0 before the merge of `dev`; if #160 is merged already, by the
  mutant): bit 34 on kinds 10 and 11, and bit 5 on a token with a pool, each granted to an EOA, a single-key UA, an
  `msig` and a contract at level 0, and refused at 1 and 2 as the entry says; an EOA holder's `poolExclude` lands,
  direct and relayed, and still lands after a raise; the pool reads its token's level and has none of its own;
  `test_configUnchanged_kinds10_11` holds.
- [ ] **Step 2: Build, pins and sizes** of kinds 10 and 11 again with the taxed entries on them. **Commit.** Mutant
  (one): RH1's first, against these tests.

## Task RH3: `ua-rs` and `clientkeys` (`pqz-opening-debits`)

**Files:** `clients/ua-rs/src/admin.rs` (the setter's typed struct in `ADMIN_OPS`), `src/wallet/policy.rs`,
`tests/{admin,wallet_typed,entries}.rs`;
`clients/clientkeys/test/typed-ops.test.js`.

**Required properties:** the setter is signed by the router's one merged entry, under the purpose every router op has,
against the caller's expected target, level and chain word: a mismatch is refused before signing. The digest zeroes an
unbound `relayer` and `feeRecipient` as `MetaTxLib.canon` does.

- [ ] **Step 1: Tests, red** (the vector's rows, built in RH1 Step 3, by the mutant): the vector's struct hash, digest
  and calldata in both languages, the non-zero unbound case included; a changed target, level and chain word each refused, the unchanged one signed.
- [ ] **Step 2: Build. Commit.** Mutants (two): the unbound `relayer` hashed as given; the level left out of the
  expected fields.

## Task RH4: Node (the node round)

**Files:** `scaas-node/src/{abi,submit}.rs`, `tests/e2e.rs`; `docs/node/{job-api,ops}.md`. The typed row is RH1's.

**Required properties:** no rule of its own. A simulated `RoleNotContract` and the setter's out-of-range error take
[NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009)'s table: the consumption check first, then `dead` with the
decoded error, zero sends. A note for operators on the new job kind.

- [ ] **Step 1: Tests, red:** the setter's job at fee 0 lands on a token and on the DEX; both errors decoded by name and
  `dead`; the same job with its nonce spent is `consumed`; an unreadable nonce keeps it `queued`; the row against the
  router's table and `selector_audit/` both directions (built in RH1 Step 3: by the mutant).
- [ ] **Step 2: Build. Commit.** Mutants (two): the out-of-range error undecoded; the consumption check skipped.

## Task RH5: SDK (the PQZ pool L4 stream)

**Files:** `clients/scaas-sdk/src/{admin,surface,error,binding_list}.rs`, `src/admin/`, `src/op/prepared.rs`,
`src/admin_tests.rs`, the generated bindings, `gas/`.

**Required properties:** the setter is an `admin` entry point and leaves `PLANNED`. The level read returns the level in
force, the pending value and its `eta`, from the contract's view, never from events. Before it sends a grant
(`grantRole`, `setGrant`, an edit too) the SDK reads the level, the grantee's code and, for a derived id, its kind in
the contract's registry, in one read on one node ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), and refuses
locally what the contract would refuse, by the same name; without a registry, level 1 takes a contract
only. A revoke and a renounce are never refused for the level. `hasRole` stays as it is.

- [ ] **Step 1: Tests, red:** the four grantees × three levels on a token and on the DEX; a matured and an unmatured
  lower; an old holder's edit refused and its revoke sent; zero sends on each refusal; a failed read is an error, never
  level 0.
- [ ] **Step 2: Build,** the gas rows from RH1's `sdk_gas` figures. **Commit.** Mutants (three): the local check
  dropped; an `msig` accepted on the DEX at level 1; a failed read taken as 0.

## The end, in each stream's own round end

- [ ] **Docs** of the task's layer, BUILT and **UNAUDITED**: the "SPECIFIED" lines that name CTR-GOV-0038 in
  `docs/contracts/`, `docs/clients/app.md`, the decisions and the audit prompt, found by searching the id. CTR-GOV-0038
  is BUILT for the contracts when RH1 and RH2 are in `dev`; its other layers with their tasks.
- [ ] **Review** by the skill `scaas-review`, a fresh agent; each P0 to P2 verified before its fix. **The full suites**
  once, `ci-full` on the branch, on the owner's push word; the other three sets' gas pins move from that run's figures.
- [ ] **Deploy** waits for the next catalogue release on the owner's word: every token kind and the DEX, and the router,
  which gets the new entry. Existing instances keep the built check.

**Not planned here** (the entry's PLANNED line): the other families, the app cores and the CLI. The on-chain scripts
that seat a forwarder contract as issuer keep working at level 0 and stay.
