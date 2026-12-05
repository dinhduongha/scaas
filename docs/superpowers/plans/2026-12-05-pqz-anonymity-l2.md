# PQZ anonymity, L2 (the contract layer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build layer L2 of the PQZ anonymity design on EVM: the pool property of the PQZ token kinds 4, 5, 12 and 13,
its state, its entries (§6), its views, its typed structs, the router op that relays the exclusion, the payment KEM
record space with family 2, and the release, gas rows and deploy that ship them.

**Architecture:** pool state lives in the token, in its own ERC-7201 namespace `scaas.pqz.pool`; the pool bodies and
the hash live in linked external libraries (PQP-4, owner's answer to §18 Q4); every entry and view is declared on the
token's face (ARCH-POS-29) and forwards into a library. Step 1 of a hidden deposit runs the token's own op-1 path with
the receiver replaced by the sink; every other proof goes to the precompile's ops 8–12 and 14 on a `PRECOMPILE` token
or to the inline verdict on an `OFFCHAIN` token (PQP-60). The token builds every statement from its state and the
entry's named arguments; the forge tests read L0's vector rows, and real proofs cross a real verifier in the deploy
e2e on the local Nethermind copy.

**Tech Stack:** Solidity 0.8.38 / Foundry 1.9.0 (`isolate = true`, Amsterdam), Python 3 stdlib (deploy and e2e
scripts, mutant runner), Node (`clientkeys`, the typed rows), Rust 1.100.1 only where a byte format moves in another
layer (Task 3).

**Spec:** [L2 contract](../specs/2026-11-30-pqz-anonymity-contract.md) (the authority for every rule: PQP-1 … PQP-9,
PQP-20 … PQP-42, PQP-60, PQP-61, PQP-70, PQP-71, PQP-80, PQP-81, PQP-108 … PQP-110, PQP-124), the
[overview](../specs/2026-11-30-pqz-anonymity.md) (§0 PQP-107, §1 rulings, §15 vectors and PQP-119, §22 PQP-120), the
layers below ([L0 core](../specs/2026-11-30-pqz-anonymity-core.md),
[L1 verify](../specs/2026-11-30-pqz-anonymity-verify.md)),
the [public wraps spec](../specs/2026-12-04-public-wraps.md) (PWR-1, PWR-2, PWR-11, PWR-16, PWR-19 edit the pool
contracts), rulings [ARCH-POS-38](../../decisions.md#ARCH-POS-38), [ARCH-POS-39](../../decisions.md#ARCH-POS-39),
[CTR-GOV-34](../../decisions.md#CTR-GOV-34), [ARCH-POS-29](../../decisions.md#ARCH-POS-29). The spec is not reopened
here: a task cites a rule by its id and restates only the values a test asserts.

**Status:** PLAN, not started (2026-12-05). The spec is SPECIFIED; nothing of L2 is built. Every relation, hash,
statement and contract this plan builds is **UNAUDITED**; the pool release is an audit unit
([ARCH-POS-14](../../decisions.md#ARCH-POS-14)). PQZ ≠ Zether: the Zether pool has its own L2 plan.

**Branch:** `pqz-pool-l2`, its own worktree from `dev` once the prerequisites below hold (`scripts/vendor.sh link
<main checkout> core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only --
<paths>` (`rtk proxy git …` where the hook rewrites), `git diff --cached --name-only` read before each commit, the
session's attribution lines, no `Signed-off-by`. No push and no merge: the owner says so.

## Prerequisites (Task 0 checks each; none is assumed)

1. **Branch `core-l0-spec` is merged into `dev`.** Every pool build waits for it (owner 2026-12-02). It changes
   `src/pqz/PqzSet.sol` and the registry's `0x0142` verifier, both read here.
2. **L0 is merged and reviewed clean.** L0 today is branch `pqz-anonymity-build`: Tasks 1–5 of the
   [L0 / L1 plan](2026-12-02-pqz-anonymity-l0-l1.md), built before the O4 watch-only revision and not merged; the
   plan's rework entry redoes them, then Tasks 6–21 follow.
3. **L1 is merged and reviewed clean, with its calibration** (L0 / L1 plan Tasks 22–30; PQP-53: the calibration is
   L1's exit gate and the owner's run). L2 is not built before it.
4. **The calibration's outcome is recorded:** each price under its ceiling, or the owner's decision where one is not
   (PQP-53); the list of sets that keep the merged hidden withdraw (PQP-3) fixed before the first build.
5. **The router op of CTR-GOV-34** is merged, or lands with this layer (Task 2 builds it if it is not there).

The verifier service is a side service, not L1 ([ARCH-POS-39](../../decisions.md#ARCH-POS-39)): L2 does not wait for
it. An `OFFCHAIN` pool token is tested with a test verifier UA that signs verdicts (the existing `PqzOffchainBase`
pattern); the service's own build is its own round.

**The public wraps** ([spec](../specs/2026-12-04-public-wraps.md); plan `2026-12-04-public-wraps.md` on branch
`public-wraps-plan`) wait for the pool release (PWR-11). This plan builds what the pool spec itself holds of them:
the three states of the pool field and its probe rule (PQP-1, PQP-2, which carry PWR-1 and PWR-2). It builds no hook:
`publicWrapConfig`, `publicWrapGas`, `PublicWrapNeedsPool` and `PublicWrapNeedsKeyKind` (PWR-8 … PWR-11) are the
public-wraps plan's Tasks B3 and B4, which read the interfaces Tasks 6 and 7 fix here.

## L0 / L1 artefacts this plan consumes

| Artefact (L0 / L1 plan task) | What it is | Used by |
|---|---|---|
| `PqzPoolPermMds.permute`, `PqzPoolPermP2.permute` in `src/pqz/pool/`, installed per lane (T1, T3) | the generated permutation per set and matrix; stubs at `n2816-kmax65536` | Task 4 |
| `PqzSet.HAS_POOL`, `PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`, `POOL_SELFTEST` (T4, T21) | the pool flag, the two verifier ids, the op-13 word | Tasks 6, 7, 9 |
| `vectors/pqz-pool/<set>/hash-{mds,p2}.json` (T1) | permutations, compressions, sponges per tag, roots after 0–5 inserts, the empty root, the index bounds | Tasks 4, 5 |
| `…/derive.json` (T17) | `π`, the sink seed and key, labels | Tasks 5, 7 |
| `…/notes.json` (T18) | note words, leaves, nullifiers, `c`, `vMemo`, `cw`, `linkCommit`, roots, every ciphertext | Tasks 10 … 19 |
| `…/typed.json` (T19) | every typehash of PQP-109, each `ctx`, the folded `memoHash` | Tasks 8, 10 |
| `…/stmts.json`, `proofs/*.bin.json`, `max-proof-len.json`, `step1.json`, `negatives.json` (T20) | statements and proofs per op, set and variant; step 1's op-1 statements | Tasks 9 … 19, 24, 28 |
| `…/cheat.json`, `forced.json` (T20) | cheat-witness and forced-circuit proofs | Task 28 (the chain refuses each) |
| `…/selftest.json` (T21) | the op-13 digest and its preimage | Tasks 6, 28 |
| the precompile's ops 8–12, 14 and their input rules (T22; PQP-50) | `…01` valid, `…00` otherwise, never a revert on a cryptographic failure | Tasks 9 … 19 (stand-in), Task 28 (real) |
| op 13 `OP_POOL_SELFTEST` and the schedule check (T21, T27; PQP-51) | one word, `POOL_SELFTEST` or another | Tasks 6, 28 |
| the priced rows and `poolSelftestGas` in `chain/engine-pqz.json` (T30; PQP-53) | the price per `(op, id, stmtLen)` | Tasks 6, 26, 28 |
| `pqz-core/nethermind/pool_ceilings.py`, `pool-ceilings.json` (T29) | the per-relation ceilings | Tasks 0, 26 |
| `pqz_prove` / `pqz-ffi` prove for ops 8–12, 14 (T16) | real proofs for the e2e | Task 28 |

A row L2 needs and L0 does not hold is requested from its generator (PQP-119: no generator recomputes a row another
owns; a reproducer alone is a defect). No vector, `PqzSet.sol` or generated library is hand-edited.

## Global Constraints

- Sets by name: pool sets `n2048-kmax1024`, `n2304-kmax4096` (the committed and design set), `n2560-kmax16384`;
  `n2816-kmax65536` has no pool (`PqzSet.HAS_POOL` false; the flag is read, never the name). Kinds: 4 `NORMAL_PQZ`,
  5 `WRAPPED_PQZ`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`.
- **No `fallback()` routing** (ARCH-POS-29): every entry and view is a declared function of the face; a body sits in
  a linked external library; a body module only behind declared forwarders, and only by the owner's word.
- **Size: this plan decides no split.** Lines of `scripts/size_gate.py`: release 35,386 B, module 35,570 B, library
  35,694 B, plain 35,286 B; ceiling 131,072 B runtime and 262,144 B init. Baseline today: `NormalPqzToken` 20,248,
  `WrappedPqzToken` 27,437, `NormalPqzRegulatedToken` 24,339, `WrappedPqzRegulatedToken` 31,882, `GovernanceRouter`
  31,285, `UARegistry` 35,049, `UARegistryAuxLib` 35,152. Where a task's build puts a contract over its line: stop,
  write the sizes into the task's run file, name the candidate levers
  ([evm-size-levers](../../research/evm-size-levers.md); a further linked library first, a body module second) and
  ask the owner. `size-baseline.json` is a ratchet: a row moves only with its reason and old → new in the commit.
- **Gas:** `foundry.toml`'s `isolate = true` and `gas_limit`; a pin moves only with old → new in the commit. A
  transaction fits only if regular + state gas fits the block (EIP-8037, ARCH-POS-33), and its regular gas fits 2^24.
  **No timing and no calibration by an agent.** An entry that does not fit, or keeps less than the spec's headroom:
  stop and ask (Task 26).
- **Pinned:** storage layout (`test/v2/layout/`), typehashes (`*TypehashIsPinned`), `LinkClosure` release pins.
- **Explicit parameters:** named, typed parameters and typed EIP-712; only a proof, a ciphertext, a key and a
  signature stay `bytes`. **Never lose ciphertext:** every pool ciphertext stays in state (SSTORE2), never only an
  event. **Never a decryption oracle** (ARCH-POS-13): no entry decrypts.
- Heavy commands through `scripts/capped`, foreground, never inside `timeout`; no `sleep` or `until` loop, no
  background shell or `anvil` left behind. `at-set.sh` takes no outer `capped`. Docker only with `--memory`.
- Mutants: one runner for the plan, `runs/2026-12-05-pqz-pool-l2-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-23](../../decisions.md#ARCH-POS-23)), a list per task selected by `POOL_TASK=<n>`, run in the mutants lane
  (`smartcontracts/evm/script/pqz/at-set.sh mutants <command>`), record `runs/2026-12-05-pqz-pool-l2-<n>-mutants.txt`.
  Each mutant names the test that must kill it and that test's failure text; "killed elsewhere" counts as a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit
  (code, passing tests, the task's mutant list) is made first; the mutants then run against that SHA; a survivor's
  fix is committed, then the mutants run again; the last commit of the task holds the mutant record only.
- Negative tests can fail: a positive control first, one change per negative. A test that expects a revert names the
  error and its arguments (the repo's `ExpectRevertLint`).
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a committed
  file (`mktemp -d` at run time, logs say `<tmp>`); full output in git-ignored `.log`, committed summaries `step |
  commit | rc | counts`.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Gate recipes

Sized per AGENTS.md "Smart contracts (EVM)" and the round rule (owner 2026-11-18: a task runs its own suites, its
mutants and every pin it moves; the full matrix runs once, at the round's end, Task 28).

- **G-pool** (every task of Parts B–D): `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test --match-path
  'test/pqz/pool/*'`, then `smartcontracts/evm/script/pqz/at-set.sh others test --match-path 'test/pqz/pool/*'`. Four
  sets: the pool's behaviour differs per set (statement lengths, the merged form, no pool at `n2816-kmax65536`).
- **G-default** (a task that edits code existing suites reach: Tasks 2, 3, 6, 7, 10, 20, 22, 25, 27): every forge
  directory at the default set, `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test`; then
  `smartcontracts/evm/script/pqz/at-set.sh others sensitive` and `… others modules` (gas pins move with bytecode).
- **G-size:** `cd smartcontracts/evm && T=$(mktemp -d) && ../../scripts/capped forge build src --sizes --json >
  "$T"/sizes.json && python3 ../../scripts/size_gate.py "$T"/sizes.json size-baseline.json`.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`.
- **G-ck:** `cd clients/clientkeys && ../../scripts/capped npm test`. **G-node:** `cd scaas-node &&
  ../scripts/capped cargo test && ../scripts/capped cargo clippy --all-targets -- -D warnings` (the node suite alone
  on the machine, AGENTS.md "Machine").
- **G-round:** Task 28.

## Review Focus

1. **A creation whose gas limit chooses "pool off".** A `DEFAULT` creation with the op 13 call starved must revert
   `ProbeGasLow`, never land with `poolOn() = false`: Task 6's sweep over every gas limit, direct and relayed.
2. **Step 2s landing out of order under `poolAssocStep() = 2`, with an exclusion in between** (two adjacent deposits,
   the second completed first; the first excluded before its step 2): Task 18's `nodeAt` tests against a full
   recompute.
3. **A digest lane `≥ q` anywhere a digest enters** (every struct field, each member of `path`, `vMemo`'s lanes 2–7
   under `CREATOR`): Task 8's per-field table test, re-run per entry in Tasks 10 … 19.
4. **A deferred fee whose recipient is refused, or whose registry is down or gas-starved, at the payment** (the link,
   step B): the redirect on a decision, the revert on no decision, nothing consumed: Task 20.
5. **A key rotation or an auditor replacement between step A and step B, or before the link**: step B and the link
   re-proved at the new version land; the obligation's auditor epoch does not move: Tasks 15, 16.

## File Structure

`P` = `smartcontracts/evm/src/pqz/pool/`, `T` = `smartcontracts/evm/test/pqz/pool/`.

| Path | Responsibility | Task |
|---|---|---|
| `P/PqzPoolTypes.sol` | structs of §6 and PQP-1, `PqzPoolDigest`, errors, events, constants (`POOL_SINK`, `PURPOSE_PQZ_POOL`, `POOL_DEPOSIT_TAG`, typehashes) | 3, 8 |
| `P/IPqzPool.sol` | the declared entries and views; `IPqzToken` inherits it | 6 … 21 |
| `P/PqzPoolHashMds.sol`, `P/PqzPoolHashP2.sol` | linked libraries, one ABI: `compress`, `sponge`, `tcompress` over the generated `permute` | 4 |
| `P/PqzPoolStore.sol` | the namespace `scaas.pqz.pool`: the storage struct and its slot | 5 |
| `P/PqzPoolTree.sol` | internal: the note tree, the association tree, the root rings | 5, 18 |
| `P/PqzPoolInitLib.sol` | linked: PQP-2's checks and resolution, PQP-3's constants, the sink check | 6, 7 |
| `P/PqzPoolStmtLib.sol` | linked: the statement builders and the statement views | 9 … 17 |
| `P/PqzPoolDepositLib.sol` | linked: step 1's pool effects, step 2, the public deposit, the delivery record | 10, 11, 12 |
| `P/PqzPoolWithdrawLib.sol` | linked: public withdraw, merged, step A, step B, the link, the fee rules | 13 … 16 |
| `P/PqzPoolExitLib.sol` | linked: ragequit, exclusion, the ASP root | 17, 18, 19 |
| `P/PqzPoolViewLib.sol` | linked: PQP-42's views and ordered pages | 21 |
| `P/PqzPoolLayer.sol` | abstract, between `PqzLayer` and the kinds' cores: the declared entries, the common checks, the token's hooks (`_regSender`, `_regReceiver`, `_regFeeTo`, the UA ledger) around the library calls | 6 … 21 |
| `src/factory/IFactoryToken.sol` | `ConfidentialConfig` gains `pqzPool`, `zetherPool`; `ENV_PQZ_POOL_SINK` | 3, 7 |
| `src/pqz/{PqzLayer,PqzCore,PqzStateLib,PqzTransferLib}.sol`, the eight kind files under `src/pqz/` and `src/regulated/` | the sink as op 1's receiver, the reserved ids, the faces' declarations | 3, 6, 10, 20, 22 |
| `src/governance/GovernanceRouter*.sol` | `mtxPqzPoolExclude`, `mtxZetherPoolExclude` | 2 |
| `src/ua/UARegistry*.sol` | the payment KEM record space | 25 |
| `T/PqzPoolFixture.sol`, `T/PqzPoolPrecompile.sol`, `T/*.t.sol` | the fixture, the priced stand-in, one test file per task | 4 … 24 |
| `test/v2/layout/namespaces.json`, `test/v2/LinkClosure.t.sol`, `test/vectors/selector_audit.json` | the pins | 5, 22, 27 |
| `smartcontracts/vectors/factory/create_config.json`, `smartcontracts/vectors/typed/typed_ops.json` | regenerated rows | 2, 3, 22 |
| `smartcontracts/evm/script/DeployBase.sol`, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/copy.sh` | the sink key, the libraries, the e2e | 27, 28 |
| `smartcontracts/evm/test/gas/SdkGasConfPqz.t.sol`, `test/vectors/sdk_gas.json`, `clients/scaas-sdk/gas/reference.json` | gas pins and rows | 26 |
| `docs/contracts/pq-zero-knowledge.md`, `docs/contracts/accounts.md`, `docs/decisions.md` | the component-doc text of the built rules | 27 |

## Controller calls (the owner may override each)

1. **The library cut** above (six pool libraries and two hash libraries). PQP-4 rules "linked external libraries";
   the cut is this plan's. Task 1 measures it. A re-cut after a measurement is a size lever: stop and ask.
2. **`PqzPoolLayer`** holds the forwarders and every call of a token hook, as `PqzLayer` does for op 1 (a library
   cannot call the token's overridable hooks); it holds no pool logic.
3. **The sink pointer's place in the env:** `deps[ENV_PQZ_POOL_SINK]`, index 1, after `ENV_PQZ_VERIFIER`; 0 where
   the release's set has no pool. `PqzStateLib.validateEnv` accepts one or two deps. (Open question 8.)
4. **The forge verifier is a stand-in** (`T/PqzPoolPrecompile.sol`, etched at the precompile's address; a
   `vm.mockCall` cannot run out of gas, PQP-2): op 13 answers the word the test sets and burns the price the test
   sets; ops 8–12 and 14 answer `…01` only for an input whose `keccak256` is in its accept set, which the fixture
   fills from `stmts.json` and `proofs/`, and `…00` otherwise. So a token whose statement differs from L0's row by
   one byte is refused in forge. Real verification is Task 28's e2e. The public-wraps plan's priced stand-in is this
   file: whichever branch lands first writes it, the other reuses it.
5. **The fixture reaches L0's rows by the token's own entries**: `T/PqzPoolFixture.sol` creates the token at the
   `chainUid` and address `notes.json` names and replays the fixture's deposits. (Open question 10.)
6. **Task order:** creation and state first, then deposits, withdraws, ragequit, association, the regulated kinds,
   views, relay lists, the ledger invariant, `OFFCHAIN`, the registry record, gas, release, round end.
7. **One commit moves `ConfidentialConfig` in every layer** (Task 3), as PQP-1 says the rows "move once, with that
   release" and AGENTS.md says a byte format changes everywhere at once. (Open question 2.)
8. **Task 2 builds both router ops of CTR-GOV-34** when neither is in `dev`: the router is fixed once per registry
   generation and CTR-GOV-34 puts both in one release; the Zether op is tested against a stub target. (Open
   question 3.)

## Size and gas: where this plan stops for the owner

| Point | What is measured | Lever candidates named, none chosen |
|---|---|---|
| Task 1, the faces | each of the four faces with every pool entry and view declared and forwarding; `WrappedPqzRegulatedToken` has 3,504 B to its line | a thinner forwarder shape; the views behind one linked library; a body module behind declared forwarders |
| Task 1, the libraries | each pool library against 35,694 B | a further library along the file's functions |
| Task 2 | `GovernanceRouter` (31,285 B today, line 35,286 B) with two ops | the ops' shared pipeline in `GovernanceRouterBase`; a linked library |
| Task 25 | `UARegistry` (237 B to its line) and `UARegistryAuxLib` (542 B) with the payment KEM entries and views | a fourth registry library (the trio is the owner's ruling of 2026-11-01) |
| Task 26 | every entry's regular gas against 2^24 with the spec's headroom, regular + state against the block | the two-step form for the merged withdraw (PQP-3); otherwise numbers to the owner |
| Task 27 | each kind's creation (regular + state) against the block with the pool's `initialize` | none here: numbers to the owner |

## Other chain families

PLANNED per [PQP-108](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-108): no family but EVM has a PQZ kind today
(Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos, each in its own row there). Each takes these rules in its own
PQZ round, with one rule on every chain. This plan plans nothing for them.

---

## Part A — entry, measurement, shared prerequisites

### Task 0: The entry gate

No code. **Files:** Create `runs/2026-12-05-pqz-pool-l2-entry.txt`.

- [ ] **Step 1:** `git merge-base --is-ancestor core-l0-spec dev`; the L0 and L1 merge commits in `dev` and their
  review ledgers closed with no P0 – P2 open; write each SHA.
- [ ] **Step 2:** `python3 -I pqz-core/params/sets/gen_pool_hash.py --check && python3 -I
  pqz-core/params/sets/gen_set.py --all --check`; `PqzSet.POOL_SELFTEST` non-zero and `HAS_POOL` true at the three
  pool sets, zero and false at `n2816-kmax65536`.
- [ ] **Step 3:** the calibration's record (L0 / L1 plan Task 30) present; `python3 -I
  pqz-core/nethermind/pool_ceilings.py --check` green, or the owner's written decision for each price above its
  ceiling; the sets that keep the merged form (PQP-3) written into the run file.
- [ ] **Step 4:** `scripts/vendor.sh check`; G-default green on the untouched branch (the baseline every later
  old → new figure reads).
- [ ] **Step 5:** any line red: stop. Nothing below starts.

Closes: the prerequisites; PQP-107's build order (b).

### Task 1: The size sketch, and the stop

The overview's §2 asks that the faces and libraries be measured before a plan is written; nothing is measured today
(open question 1). This task measures before any pool logic exists.

**Files:** a throwaway branch `pqz-pool-l2-sketch` (never merged): the declarations of `P/IPqzPool.sol` and
`P/PqzPoolTypes.sol` (every entry of §6, the twin, `poolExclude`, PQP-42's views, PQP-61's eight statement views),
`P/PqzPoolLayer.sol` forwarding each into library functions whose bodies only touch one storage word. Create
`runs/2026-12-05-pqz-pool-l2-size-sketch.txt` on the plan's branch.

- [ ] **Step 1:** write the sketch; G-size on it.
- [ ] **Step 2:** record, per face (four) and per body module that inherits `PqzPoolLayer`: size today, size with
  the sketch, the form's line, the margin. The sketch's library sizes are floors, not figures.
- [ ] **Step 3:** **every face under its line with at least 1 KB to spare:** go on. **Otherwise stop:** the table and
  the lever candidates of "Size and gas" go to the owner; no lever is applied and no later task starts until the
  owner answers.

No mutants (nothing merges). Closes: the overview's §2 size measurement; PQP-120's "size-gate rows, measured before
a plan".

### Task 2: The router ops of CTR-GOV-34

Skipped if `mtxPqzPoolExclude` is in `dev` at Task 0 (then only Task 18's pins remain).

**Files:**
- Modify: `smartcontracts/evm/src/governance/GovernanceRouter.sol`, `GovernanceRouterBase.sol`, `IGovernanceRouter.sol`
- Modify: `clients/clientkeys` typed-op table and `smartcontracts/vectors/typed/typed_ops.json` (regenerated)
- Test: `smartcontracts/evm/test/governance/GovRouterPoolExclude.t.sol`, `GovRouterTypehash.t.sol`,
  `test/governance/SelectorAudit.t.sol` with `test/vectors/selector_audit.json`

**Interfaces:**
- Consumes: CTR-GOV-34's table (both ops' parameters and type strings, verbatim).
- Produces: `mtxPqzPoolExclude(MetaTxLib.UAEnvelope e, address target, uint64 depositNo, bytes32 ref,
  PqzPoolDigest[] path, bytes32 chainUid, IUARegistry.UASig auth)` forwarding `poolExclude(depositNo, ref, path,
  chainUid)`; `mtxZetherPoolExclude(…)` forwarding `poolExclude(label, ref, siblings, chainUid)`; constants
  `UA_PQZ_POOL_EXCLUDE`, `UA_ZETHER_POOL_EXCLUDE`, `POOL_EXCLUDE_PQZ_SELECTOR`, `PQZ_POOL_DIGEST_TYPEHASH`.

- [ ] **Step 1: Write the failing tests:** `test_pqzPoolExcludeTypehashIsPinned`,
  `test_zetherPoolExcludeTypehashIsPinned` (each equals `keccak256` of CTR-GOV-34's string);
  `test_pqzExclude_forwardsNamedArgs` (a stub target records `depositNo`, `ref`, a 32-member `path` of distinct
  digests, `chainUid`; the signed digest equals `typed_ops.json`'s row); `test_pqzExclude_emptyPath`;
  `test_exclude_feeZeroRelays`; `test_exclude_siblingChainWord_refused` (nothing written, no grant debited);
  `test_exclude_wrongSigner_refused`; the Zether twins.
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/governance/GovRouter*'` in
  `smartcontracts/evm`. Expected red: the selectors do not exist (compile error).
- [ ] **Step 3: Implement** by `mtxSetAllowed`'s shape (`_uaCall`: the signed words and the call built apart).
- [ ] **Step 4: Run** the same; PASS. G-default, G-size (the router's row old → new; **over 35,286 B: stop**), G-ck,
  G-fmt.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `router-path-hash-skips-member` (one `path` member left out of the signed
  hash) killed by `test_pqzExclude_forwardsNamedArgs`; `router-chainword-unsigned` killed by
  `test_exclude_siblingChainWord_refused`; `router-forwards-other-selector` killed by
  `test_pqzExclude_forwardsNamedArgs`.
- [ ] **Step 6: Commit** `pqz-pool L2 T2: GovernanceRouter mtxPqzPoolExclude and mtxZetherPoolExclude (CTR-GOV-34)`.

Closes: PQP-110 (the router's half); CTR-GOV-34's contract and vector parts. The node's two `gov_router` rows: open
question 11.

### Task 3: `ConfidentialConfig` gains `pqzPool` and `zetherPool`, in every layer

A release that carries the field without building the pool (PQP-1): this task's tree is that release.

**Files:**
- Create: `P/PqzPoolTypes.sol` (`PqzPoolConfig` of PQP-1, verbatim; `ZetherPoolConfig` of ZAP-1, verbatim)
- Modify: `smartcontracts/evm/src/factory/IFactoryToken.sol` (the two fields after `pqzOpening`, `pqzPool` then
  `zetherPool`), every kind's unused-field check, `src/pqz/PqzStateLib.sol` (`init`)
- Modify: `clients/clientkeys/src/factory.js` (`CONFIG`, `creationInitArgs`), `clients/ua-rs` create-token
  `initArgs` builder, `clients/scaas-sdk` create-token builder, `scaas-node/src/typed.rs` (the `TokenConfig` STRUCTS
  row); `smartcontracts/vectors/factory/create_config.json` regenerated
- Test: `T/PqzPoolConfigField.t.sol`; the existing create-token tests of each layer

**Interfaces:**
- Produces: `IFactoryToken.ConfidentialConfig.pqzPool`, `.zetherPool`; on this tree `poolOn()` does not exist yet.

- [ ] **Step 1: Write the failing tests** (kinds 0–5, 8–13): `test_allZeroPoolFields_accepted_everyKind`;
  `test_pqzPool_nonEmpty_onNonPqzKind_reverts` (`ConfigFieldForOtherKind`); `test_zetherPool_mode2_onPqzKind_reverts`
  (`ConfigFieldForOtherKind`); `test_pqzPool_off_onPqzKinds_accepted`; `test_pqzPool_custom_refusedBeforePoolRelease`
  (`ConfigFieldForOtherKind`); `test_pqzPool_defaultOrOff_nonZeroField_reverts` (`PoolConfigInvalid(n)` at the first
  non-zero field, one row per field 2–9); `test_pqzPool_mode3_reverts` (`PoolConfigInvalid(1)`); the encoding row
  against `create_config.json`.
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/pqz/pool/PqzPoolConfigField.t.sol'`. Expected
  red: the struct has no such field (compile error).
- [ ] **Step 3: Implement**; regenerate `create_config.json` with its generator; move the four builders.
- [ ] **Step 4: Run** G-pool, G-default (creation gas pins of every kind move with the wider struct: old → new, at
  the four sets), G-size, G-ck, G-node, `clients/ua-rs` and `clients/scaas-sdk` create-token tests through
  `scripts/capped`, G-fmt.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `cfg-other-kind-unchecked` killed by
  `test_pqzPool_nonEmpty_onNonPqzKind_reverts`; `cfg-zether-field-read-on-pqz` killed by
  `test_zetherPool_mode2_onPqzKind_reverts`; `cfg-mode-bound-dropped` killed by `test_pqzPool_mode3_reverts`;
  `cfg-first-nonzero-skips-maxFee` killed by `test_pqzPool_defaultOrOff_nonZeroField_reverts`.
- [ ] **Step 6: Commit** `pqz-pool L2 T3: ConfidentialConfig.pqzPool / zetherPool in every layer; pool off until
  built (PQP-1)`, the pins old → new in the body, and the operators' note of the job shape change.

Closes: PQP-1 (the field, its order, the other design's field, `OFF` and `DEFAULT` before the pool is built). The
SDK's request naming (`pool: "default" | "custom" | "off"`) and `AUDITOR_BLIND_TO_POOL` stay the public-wraps plan's
Task B2.

---

## Part B — the pool's state and creation

### Task 4: The hash libraries and the digest

**Files:** Create `P/PqzPoolHashMds.sol`, `P/PqzPoolHashP2.sol`; add `PqzPoolDigest` helpers to
`P/PqzPoolTypes.sol`; Test `T/PqzPoolHashLib.t.sol`.

**Interfaces:**
- Consumes: `PqzPoolPermMds.permute` / `PqzPoolPermP2.permute`; `hash-{mds,p2}.json`; `notes.json`.
- Produces (both libraries, one ABI): `compress(uint256[8] l, uint256[8] r) → uint256[8]` (`C`);
  `sponge(uint8 tag, uint256[6] dom, uint256[] m) → uint256[8]` (`len(m) ≤ 19`); `tcompress(uint8 tag, uint256[8]
  x, uint256[8] y, uint256[6] dom) → uint256[8]`; in `PqzPoolTypes`: `pack(uint256[8]) → PqzPoolDigest`,
  `unpack(PqzPoolDigest) → uint256[8]` reverting `PoolNotCanonical()` on a lane `≥ PqzSet.Q`, `nfKey(PqzPoolDigest)
  → bytes32` = `keccak256(abi.encode(nf))`.

- [ ] **Step 1: Write the failing tests:** `test_compressRows`, `test_spongeRows_perTag`, `test_tcompressRows_perTag`
  (every row of the set's hash file, both matrices, tags 1–14 as the file lists them); `test_leafRows` and
  `test_labelRows` against `notes.json` / `derive.json` (`H_1`, `H_5`, `H_6`); `test_pack_isCanonical`
  (`w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`); `test_unpack_laneQ_reverts` (each of the 8 lanes at `Q`, one per
  row, `Q − 1` the control); `test_noPoolSet_reverts` (`PoolUnsupportedSet()` at `n2816-kmax65536`).
- [ ] **Step 2: Run** G-pool's first command with `--match-path 'test/pqz/pool/PqzPoolHashLib.t.sol'`. Expected red:
  the libraries do not exist.
- [ ] **Step 3: Implement** PQP-11's three modes exactly (capacity word 8 = tag, word 9 = `len(m)`, words 10–15 =
  `IV + dom`; `κ = (tag, 16, IV + dom)`).
- [ ] **Step 4: Run** G-pool; G-size (two new library rows, form `library`).
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `hash-sponge-len-word` killed by `test_spongeRows_perTag`;
  `hash-tcompress-kappa-on-x` killed by `test_tcompressRows_perTag`; `hash-compress-no-feedforward` killed by
  `test_compressRows`; `digest-lane-bound-off-by-one` killed by `test_unpack_laneQ_reverts`;
  `digest-pack-lane-order` killed by `test_pack_isCanonical`.
- [ ] **Step 6: Commit** `pqz-pool L2 T4: pool hash libraries per matrix, PqzPoolDigest packing`.

Closes: PQP-8 (the digest, its packing, the nullifier key); the Solidity side of PQP-10 and PQP-11.

### Task 5: The namespace, the pool constant and the note tree

**Files:** Create `P/PqzPoolStore.sol`, `P/PqzPoolTree.sol`; Modify `test/v2/layout/namespaces.json`,
`test/v2/Layout.t.sol`; Test `T/PqzPoolTree.t.sol` (a harness contract over the store).

**Interfaces:**
- Consumes: Task 4; `hash-*.json` (roots after 0–5 inserts, the empty root, the index bounds); `derive.json` (`π`).
- Produces: `PqzPoolStore.layout() → Layout storage` at `keccak256(abi.encode(uint256(keccak256("scaas.pqz.pool"))
  − 1)) & ~bytes32(uint256(0xff))`, holding PQP-9's records with the field widths the table gives;
  `PqzPoolTree.insert(Layout, PqzPoolDigest leaf) → uint32 index` (pushes the root), `reserve(Layout)`,
  `requireFree(Layout)` (`TreeFull()`), `isKnownRoot(Layout, PqzPoolDigest) → bool`, `root(Layout)`;
  `poolDom(bytes32 chainUid, address token) → uint256[6]` (PQP-6).

- [ ] **Step 1: Write the failing tests:** `test_namespaceSlotIsPinned`; `test_layoutIsPinned` (the JSON row);
  `test_emptyRoot_isZ32_andInRing`; `test_rootsAfterInserts_0to5` (the rows); `test_everyLeafStored`;
  `test_ring_keepsLast30` (the 31st insert makes the first root unknown; `min(rootCount, 30)`);
  `test_insertAtTwoPow32_reverts` and `test_lastIndexAccepted` (`nextIndex` set by `vm.store`: `2^32 − 1` inserts,
  `2^32` `TreeFull()`); `test_reserved_countsAgainstCapacity` (`nextIndex + reservedLeaves = 2^32` refuses);
  `test_poolDom_rows` (two chains, two tokens).
- [ ] **Step 2: Run**; expected red: no such library.
- [ ] **Step 3: Implement.** The empty subtrees `z_0 … z_32` are code constants per set and matrix, checked against
  the hash rows by `test_emptyRoot_isZ32_andInRing`.
- [ ] **Step 4: Run** G-pool; the layout test at the default set.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `tree-ring-29` killed by `test_ring_keepsLast30`;
  `tree-full-ignores-reserved` killed by `test_reserved_countsAgainstCapacity`; `tree-full-off-by-one` killed by
  `test_lastIndexAccepted`; `tree-leaf-not-stored` killed by `test_everyLeafStored`; `dom-token-omitted` killed by
  `test_poolDom_rows`.
- [ ] **Step 6: Commit** `pqz-pool L2 T5: namespace scaas.pqz.pool pinned, note tree, pool constant`.

Closes: PQP-4 (namespace, layout pin), PQP-6, PQP-7, PQP-9 (the records' layout).

### Task 6: Creation: the mode, the checks, eligibility, the probe

**Files:** Create `P/PqzPoolInitLib.sol`, `P/PqzPoolLayer.sol`, `P/IPqzPool.sol`, `T/PqzPoolPrecompile.sol`,
`T/PqzPoolFixture.sol`; Modify `src/pqz/PqzStateLib.sol` (`init` calls the pool's resolution after the token's own
self-test), the four cores (inherit `PqzPoolLayer`), the four faces (declare `poolOn`, `poolConfig`); Test
`T/PqzPoolCreate.t.sol`.

**Interfaces:**
- Consumes: Task 3; `PqzSet.HAS_POOL`, `POOL_SELFTEST`; op 13's input `u8(13) ‖ be32(0)` (PQP-51);
  `IOpenFactory.ProbeGasLow(uint256)`.
- Produces: `PqzPoolInitLib.resolve(PqzPoolConfig, uint8 kind, ConfidentialConfig) → bool on` (stores the config
  and the answer); views `poolOn() → bool`, `poolConfig() → PqzPoolConfig`; errors `PoolConfigInvalid(uint8)`,
  `PoolUnsupportedSet()`, `PoolUnsupportedOnThisChain()`; the stand-in's `setPoolSelftest(bytes32 word, uint256
  price)`.

- [ ] **Step 1: Write the failing tests**, PQP-2's creation vectors one test each: `DEFAULT` on kinds 4 / 5 eligible
  (`poolOn()` true, `poolConfig()` all zero); each ineligible case accepted with `poolOn()` false (`OFFCHAIN`; kinds
  12 / 13; `HAS_POOL` false; op 6 passes and op 13 answers `…00`), with `test_default_offchain_makesNoOp13Call` and
  `test_default_noPoolSet_makesNoOp13Call` (`vm.expectCall` count 0); `DEFAULT` without the precompile
  (`SelfTestFailed`); `OFF` on the four kinds; every `CUSTOM` refusal of PQP-2 with its field number (`hashMatrix >
  1` → 2, `hashKind ≠ 0` → 3, `ragequitMode > 1` → 4, `associationMode > 2` → 5, `CHAIN_DERIVED` on kinds 4 / 5 → 5,
  `CHAIN_DERIVED` with `LINEAGE` → 4, the three `aspUA` cases → 6, `auditorLink` with `auditorMode = NONE` → 7, the
  four `denominations` cases → 8, `maxFee = 0` on kinds 12 / 13 → 9); `CUSTOM` at `n2816-kmax65536`
  (`PoolUnsupportedSet()`); `CUSTOM` with op 13 answering another word (`PoolUnsupportedOnThisChain()`); `CUSTOM` on
  an `OFFCHAIN` token accepted with no op 13 call; **`test_probeGasSweep_default`** and
  **`test_probeGasSweep_custom`**: over every gas limit from the creation's floor to its full cost in steps of the
  stand-in's price / 64, direct and through `mtxCreateToken`, the creation reverts (`ProbeGasLow` once the probe is
  reached) or gives `poolOn() = true`, never `false`; `test_probe_returnsNoWord_reverts` (`ProbeGasLow`);
  `test_default_withAuditor_poolOn_linkOff`.
- [ ] **Step 2: Run**; expected red: `poolOn()` not declared.
- [ ] **Step 3: Implement** PQP-2 in its order (the mode first). The field numbers above where the spec gives none
  are open question 6: the test asserts the 1-based position of the field the check reads.
- [ ] **Step 4: Run** G-pool, G-default (the kind 4 / 5 creation gas pins move by one op 13 call: old → new at the
  four sets), G-size (**a face over its line: stop**).
- [ ] **Step 5: Mutants** (`POOL_TASK=6`; the spec's three first): `init-set-condition-dropped` killed by the
  `HAS_POOL`-false test; `init-offchain-condition-dropped` killed by `test_default_offchain_makesNoOp13Call`;
  `init-op13-not-compared` killed by the "`…00`" test; `init-failed-probe-read-as-off` killed by
  `test_probeGasSweep_default`; `init-custom-starved-read-as-unsupported` killed by `test_probeGasSweep_custom`;
  `init-regulated-default-on` killed by the kinds 12 / 13 test; one `init-custom-<field>-unchecked` per `CUSTOM`
  refusal, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L2 T6: pool creation, three modes, eligibility, the op 13 probe (PQP-1, PQP-2)`.

Closes: PQP-1 (resolution, `poolOn()`), PQP-2 (all but the sink and `poolAssocStep` rows, Task 7); PWR-1 and PWR-2's
PQZ half, so the public-wraps plan's Task B1 keeps only its own tests for PQZ.

### Task 7: Fixed at `initialize`: the sink key, `poolPsid`, the withdraw form, `poolAssocStep`

**Files:** Modify `P/PqzPoolInitLib.sol`, `src/factory/IFactoryToken.sol` (`ENV_PQZ_POOL_SINK`),
`src/pqz/PqzStateLib.sol` (`validateEnv`), `test/helpers/Catalogue.sol` (`pqzEnv`), the faces (five views); Create
`smartcontracts/evm/script/pqz/PoolSinkKey.sol` (the expansion the deploy script and the tests share); Test
`T/PqzPoolInit.t.sol`.

**Interfaces:**
- Consumes: Tasks 4–6; `derive.json` (the sink seed and key per set: its `keccak256`, first and last 4
  coefficients); `PQZH_POOL_ID_MDS` / `_P2`; Task 0's merged-form sets.
- Produces: views `poolConstant() → uint256[6]`, `poolSink() → (bytes32 sink, address pointer, bytes32 seed)`,
  `poolPsid() → bytes32`, `poolWithdrawForm() → uint8`, `poolAssocStep() → uint8`; error `PoolSinkKeyMismatch()`;
  constant `POOL_SINK = keccak256("scaas.pqz.pool.sink.v1")`.

- [ ] **Step 1: Write the failing tests:** `test_sinkSeedAndKey_rows` (PQP-5's seed from `chainUid` and
  `PqzSet.NAME`; the expansion's hash equals the row); `test_init_acceptsMatchingPointer`;
  `test_init_pointerNoCode_reverts`, `test_init_pointerOtherBytes_reverts`, `test_init_pointerOtherChainsKey_reverts`,
  `test_default_wrongPointer_reverts` (each `PoolSinkKeyMismatch()`); `test_poolOff_readsNoPointer`;
  `test_poolPsid_followsHashMatrix`; `test_emptyRoots_pushed` (the note ring, and the association ring under
  `CHAIN_DERIVED`); `test_withdrawForm_table`: form 1 only for `ALL`, no link, Cauchy, `PRECOMPILE` and a set in
  Task 0's list, on kinds 4, 5, 12 and 13 alike; form 2 for each single deviation (each association mode, the link,
  `hashMatrix = 1`, `OFFCHAIN`, `n2560-kmax16384`); `test_assocStep_followsMlDsaPath` (1 with the ML-DSA precompile
  on the registry's verification path, 2 without); `test_chainDerived_cauchy_whereStep2_reverts`
  (`PoolConfigInvalid(2)`).
- [ ] **Step 2: Run**; expected red: `poolSink()` not declared.
- [ ] **Step 3: Implement.** `initialize` expands the key and compares `keccak256` with the pointer's data past its
  leading zero byte. How the merged-form sets and the ML-DSA path are read: open questions 7 and 9; the task does not
  start until both are answered.
- [ ] **Step 4: Run** G-pool, G-default (creation gas: the expansion, old → new; **regular gas of the check over
  1 M, or the creation over the block: stop**, PQP-5), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `sink-check-dropped` killed by `test_init_pointerOtherBytes_reverts`;
  `sink-seed-uses-set-digest` killed by `test_sinkSeedAndKey_rows`; `sink-codesize-only` killed by
  `test_init_pointerOtherChainsKey_reverts`; `form-ignores-link`, `form-ignores-matrix`, `form-ignores-offchain`,
  `form-ignores-assoc` each killed by `test_withdrawForm_table`; `assocstep-constant-1` killed by
  `test_assocStep_followsMlDsaPath`.
- [ ] **Step 6: Commit** `pqz-pool L2 T7: sink key check, poolPsid, withdraw form, assoc step (PQP-3, PQP-5)`.

Closes: PQP-3; PQP-5 (the key, its pointer, the check); PQP-2's sink and `poolAssocStep` rows.

### Task 8: The typed structs, their typehashes and `ctx`; the common checks

**Files:** Modify `P/PqzPoolTypes.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolTyped.t.sol`.

**Interfaces:**
- Consumes: `typed.json` (PQP-109's strings, typehashes, one `ctx` per fixture).
- Produces: the eleven structs of PQP-109 with their typehash constants; `ctxOf*(struct) → bytes32` per struct (the
  EIP-712 `hashStruct`, every `bytes` hashed by the token); `PURPOSE_PQZ_POOL =
  keccak256("scaas.ua.purpose.pqz-pool.v1")`; the modifier-like internal `_poolCommon(bytes32 chainUid, address
  token, uint64 validUntilBlock)` with errors `PoolDisabled()`, `PoolTokenMismatch()`, `ChainUidMismatch(expected,
  got)`, `PoolExpired()`, in that order.

- [ ] **Step 1: Write the failing tests:** one `test_<Struct>TypehashIsPinned` per row of PQP-109 (eleven);
  `test_ctxRows` (every `ctx` of `typed.json`, with its non-zero relayer, fee recipient, recipient and salt);
  `test_ctx_bindsEveryField` (one field changed per row, the word differs); `test_commonChecks_order` (two faults
  at once give the earlier error, one pair per adjacent pair of the five checks); `test_digestFields_canonical`
  (table: every digest field of every struct at lane `Q`, `PoolNotCanonical()`).
- [ ] **Step 2: Run**; expected red: no such constants.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** G-pool.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `ctx-skips-delivery` and `ctx-skips-validUntil` killed by
  `test_ctx_bindsEveryField`; `common-chainuid-unchecked`, `common-token-unchecked`, `common-expiry-unchecked` each
  killed by `test_commonChecks_order`; `common-canonical-skips-w1` killed by `test_digestFields_canonical`.
- [ ] **Step 6: Commit** `pqz-pool L2 T8: pool typed structs, pinned typehashes, ctx, common checks (PQP-109)`.

Closes: PQP-109; §6's common checks and context word.

### Task 9: The two verification paths

**Files:** Create `P/PqzPoolStmtLib.sol` (the 192-byte header of PQP-40 and the dispatch); Modify
`P/PqzPoolLayer.sol`, `src/pqz/PqzCore.sol` (the verdict check takes the id to compare); Test
`T/PqzPoolVerify.t.sol`.

**Interfaces:**
- Consumes: ops 8–12, 14 and their answer rule (PQP-50); `stmts.json` headers; CTR-PQZ-29's `_check`.
- Produces: `_poolVerify(uint8 op, bytes memory statement, bytes calldata proof, PqzSignedVerdict calldata
  pqzVerdict)` reverting `ProofRejected()`; on `OFFCHAIN` the verdict's field 2 compared with `poolPsid`
  (`PqzVerdictMismatch(2)`), no precompile call; `header(bytes32 opTag, bytes32 ctx) → bytes` (192 B); the 31
  `opTag` constants of PQP-41, selected from the token's `A`, `C`, `L`, `U`.

- [ ] **Step 1: Write the failing tests:** `test_opTags_rows` (31 preimages and hashes);
  `test_header_rows` (offsets 0–160 against `stmts.json`); `test_precompile_calledWithOpStatementProof`
  (`vm.expectCall`); `test_precompile_zeroWord_reverts` (`ProofRejected()`); `test_precompile_nonWordAnswer_reverts`;
  `test_offchain_neverCallsPrecompile`; `test_offchain_verdictWithPqzlId_reverts` and
  `test_op1Verdict_withPoolId_reverts` (`PqzVerdictMismatch(2)` both ways); `test_offchain_statementHashBound`,
  `test_offchain_proofHashBound`; `test_precompileToken_nonEmptyVerdict_refusedAsOp1Does`.
- [ ] **Step 2: Run**; expected red.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** G-pool; `scripts/capped forge test --match-path 'test/pqz/PqzOffchain*'` (op 1's verdict path
  unchanged).
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `verify-answer-nonzero-accepted` killed by
  `test_precompile_nonWordAnswer_reverts`; `verdict-id-is-pqzl` killed by `test_offchain_verdictWithPqzlId_reverts`;
  `verdict-skips-proof-hash` killed by `test_offchain_proofHashBound`; `offchain-also-calls-precompile` killed by
  `test_offchain_neverCallsPrecompile`; `optag-ignores-U` killed by `test_opTags_rows`.
- [ ] **Step 6: Commit** `pqz-pool L2 T9: pool proofs by the precompile or the verdict (PQP-60, PQP-61)`.

Closes: PQP-60; PQP-61 (the verdict's id and hashes; no verifier fee on pool entries but step 1).

---

## Part C — the entries

Every task of this part: each entry declared on the four faces, `nonReentrant`, checks before effects, relayable at
fee 0; each statement view tested **byte for byte** against its `stmts.json` rows per variant (`test_<view>_rows`);
each proof-carrying positive uses the row's proof through the stand-in, and its first negative is the same call with
one statement input changed (`ProofRejected()`). `PAUSE` behaviour per §6 is one test per entry. G-pool and G-size
after each; a face or library over its line stops the task.

### Task 10: Hidden deposit, step 1 (PQP-20)

**Files:** Modify `P/PqzPoolLayer.sol`, `P/PqzPoolDepositLib.sol`, `P/PqzPoolStmtLib.sol`, `src/pqz/PqzLayer.sol`,
`PqzCore.sol`, `PqzTransferLib.sol` (the sink as op 1's receiver; the folded `memoHash`; the absent `O_t`; the
reserved-id refusals on op 1, op 7, `mtxShield`); Test `T/PqzPoolDepositHidden.t.sol`, `T/PqzPoolReserved.t.sol`.

**Interfaces:**
- Consumes: `step1.json` (op-1 statements per class with the folded word, `to = POOL_SINK`, `pk_t = pk_pool`);
  `typed.json` (`foldMemoHash`, the `UAPqzPoolDepositHidden` digest); Tasks 5–9.
- Produces: `mtxPoolDepositHidden(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery delivery, bytes
  proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)` and its `UAEnvelope` twin;
  `poolDepositHiddenStatement(t, commitment, delivery, binding) → bytes`; `sinkCredit[n]`; the deposit record; event
  `PoolDepositPending(n, depositor, entryRef)`; errors `PoolSinkRequired()`, `PoolSinkReserved()`,
  `PoolDepositsFull()`, `DeliveryMalformed()`, `PoolNotAdmitted(bytes32)`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows_perClass` (`R_TX`, `R_TX0`, `R_TXS`, PQZH op 1);
  `test_foldedMemoHash_rows` (empty and populated delivery); `test_toNotSink_reverts`; `test_lands_recordsAndEvent`
  (no pending slot, no `Credited`; `sinkCredit[n]` with `blob`, `uOff`, `vOff`; `reservedLeaves + 1`; the record's
  `source = 1`, `status = 1`, `salt`, `sendCounter`, `keyVersion`, `commitment`; the per-UA list);
  `test_ciphertextInState` (the op blob holds `u`, `v_t`); `test_totalShielded_asOp1` (with `shieldIn > 0` and a
  fee); `test_openingToken_emptyOpeningTo_fixedLayout` (the `O_t` slot zero bytes, the openings' hash
  `keccak256(0^OPEN ‖ [O_a])`); `test_openingToken_emptyOpeningTo_refusedOutsidePool` (plain op 1 to any UA);
  `test_auditorLeg_asOp1` (`FULL` always, `NONE` never, `OPTIONAL` by choice); `test_depositsFull`, `test_treeFull`
  (before the debit), `test_deliveryMalformed_table` (each length off by one; all-empty accepted);
  `test_twin_authOverUAPqzPoolDepositHidden_lands`; `test_twin_authOverUAPqzTransferSingle_refused`;
  `test_twin_authOmitsCommitment_refused`, `…OmitsDelivery_refused`; `test_paused_refuses`; `test_verifierFee_asOp1`
  (`OFFCHAIN`); in `PqzPoolReserved.t.sol`: op 1 and op 7 legs, `mtxShield` and every fee recipient refuse
  `POOL_SINK` (`PoolSinkReserved()`), a test per entry; `test_sinkKeyRead_onlyInsideDepositHidden`.
- [ ] **Step 2: Run**; expected red.
- [ ] **Step 3: Implement.** The token's class decides the relation before `memoHash` is folded (Codex ALL-20).
- [ ] **Step 4: Run** G-pool, G-default (op 1's own suites and pins: unchanged, or old → new), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `step1-memohash-unfolded`, `step1-fold-skips-delivery` killed by
  `test_foldedMemoHash_rows`; `step1-sink-not-required` killed by `test_toNotSink_reverts`; `step1-writes-pending-slot`
  killed by `test_lands_recordsAndEvent`; `step1-no-reserve` killed by `test_treeFull`;
  `op1-accepts-sink-receiver` killed by `PqzPoolReserved`'s op-1 test; `step1-empty-opening-everywhere` killed by
  `test_openingToken_emptyOpeningTo_refusedOutsidePool`; `twin-accepts-transfer-single-auth` killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L2 T10: hidden deposit step 1, sink records, reserved ids (PQP-20, PQP-5)`.

Closes: PQP-20; PQP-5 (sink records, reserved ids on op 1, op 7, `mtxShield`); PQP-9 (deposit record, per-UA list).

### Task 11: Hidden deposit, step 2 (PQP-21)

**Files:** Modify `P/PqzPoolDepositLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolDepositComplete.t.sol`.

**Interfaces:**
- Consumes: op 8; `stmts.json` / `proofs/` `NOTE-IN` `C0`, `C1`; Task 10's records.
- Produces: `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolNoteInStatement(PqzPoolNoteIn) → bytes`; the completion log; event `PoolDeposited(depositNo, leafIndex,
  leaf)`; errors `PoolCreditUnknown(uint64)`, `PoolCreditConsumed(uint64)`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows`; `test_statement_fromState_onlyLeafFromCalldata`
  (a record field changed by `vm.store` moves the statement; no calldata field but `leaf` does);
  `test_lands_insertsLeaf_setsStatus2_logsCompletion`; `test_reservedReleased`; `test_unknownCredit`,
  `test_publicDepositNo_refused` (`source = 2`), `test_consumedTwice`; `test_anyoneMaySend`;
  `test_openUnderPauseAndFreeze`; `test_expiredAttempt_freshProofLands`; `test_completionLog_packsEightPerSlot`;
  `test_noComplianceRead` (kinds 12 / 13: `vm.expectCall` count 0 on the compliance registry).
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `step2-leaf-unbound-to-proof`; `step2-commitment-from-calldata`;
  `step2-consumed-not-set`; `step2-reserved-not-released`; `step2-accepts-source-2`; each killed by the test of the
  same subject above.
- [ ] **Step 6: Commit** `pqz-pool L2 T11: hidden deposit step 2 (PQP-21)`.

Closes: PQP-21; PQP-9 (completion log).

### Task 12: Public deposit (PQP-24) and the delivery record (PQP-81)

**Files:** Modify `P/PqzPoolDepositLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolDepositPublic.t.sol`,
`T/PqzPoolDelivery.t.sol`.

**Interfaces:**
- Consumes: `typed.json` (`PqzPoolPublicDeposit`), `notes.json` (public leaves `H_1(d_lo, d_hi, passed, label,
  precommitment)`); `registry.requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, auth)`; the UA ledger's nonce map.
- Produces: `mtxPoolDepositPublic(PqzPoolPublicDeposit d, UASig poolAuth)`; the delivery record (`deliveryCount`,
  `leafIndex`, `depositNo`, SSTORE2 `pointer`); event `PoolDelivery(index, leafIndex)`; error
  `PoolDenomination(uint64)`, `PoolFieldForMode()`.

- [ ] **Step 1: Write the failing tests:** `test_leaf_rows` (`passed` 0 and 1); `test_denominationsOff_refused`,
  `test_denominationNotListed`; `test_passed2_refused`, `test_passed1_underLineage_refused`;
  `test_authByDepositor_required` (`AuthRejected()`), `test_signerNotPqzHolder` (`UAPqzHolder`);
  `test_nonceConsumed_replayRefused`; `test_frozenDepositor_refused`; `test_maxShielded_asMtxShield`;
  `test_balanceShort`; `test_depositsFull`, `test_treeFull`; `test_lands` (`denomination · shieldScale` public units
  into `SHIELD_POOL`, `totalShielded + denomination`, record `source = 2`, `status = 2`, `commitment =
  precommitment`); `test_paused_refuses`; delivery: `test_record_hidden_leafIndexSentinel_thenDepositRecords`,
  `test_record_public_leafIndex`, `test_record_withdrawPass_depositNoSentinel` (driven from Task 13 on),
  `test_storedBytesEqualCalldata`, `test_lengthsOnly_noRecipientNamed`.
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `pub-nonce-not-consumed`; `pub-passed-unchecked-lineage`;
  `pub-leaf-omits-passed`; `pub-cap-skipped`; `pub-denomination-any`; `delivery-kemct-len-unchecked`;
  `delivery-event-only` (the SSTORE2 write dropped; killed by `test_storedBytesEqualCalldata`).
- [ ] **Step 6: Commit** `pqz-pool L2 T12: public deposit, delivery record (PQP-24, PQP-81)`.

Closes: PQP-24; PQP-81 (the contract's part: lengths, storage, the record); PQP-39 is closed in Task 21.

### Task 13: Public withdraw without the link (PQP-26), `LINEAGE` and `CREATOR` fields

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolWithdraw.t.sol`, `T/PqzPoolFees.t.sol`.

**Interfaces:**
- Consumes: op 9; `stmts.json` / `proofs/` `WITHDRAW` (`A0`, `C0` / `C1`, `L0`); `notes.json` (nullifiers both
  modes, `vMemo`).
- Produces: `mtxPoolWithdraw(PqzPoolWithdraw w, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolWithdrawStatement(w) → bytes`; the nullifier record; the spend log; internal `_feeAmounts`, `_feeRecipient`,
  `_payoutDestination` (shared by Tasks 14–17); event `PoolWithdrawn(nf, changeIndex, recipient, amount, fee)`;
  errors `PoolNotRelayer()`, `PoolFeeTooHigh()`, `PoolFeeRecipient()`, `PoolAmountRange()`, `UnknownRoot()`,
  `UnknownAspRoot()`, `NullifierSpent()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows` (`C0`, `C1`); `test_checkOrder` (PQP-26's list, an
  adjacent pair per test); `test_relayerBound_otherSender`; `test_feeAboveMax` (`maxFee`, `maxFee + 1`; `maxFee = 0`
  unbounded), nullifier unspent after the refusal; `test_positiveFee_zeroRecipient`; `test_amountRange`
  (`amount + fee + feeL = 2^64`); `test_linkFields_nonZero_withoutLink` (`PoolFieldForMode()`);
  `test_recipient_reserved_table` (`POOL_SINK`, `SHIELD_POOL`, `UA_POOL`, zero with a positive amount
  `ZeroRecipient()`, the token's own address `TransferToSelf()`), the same table for `feeRecipient`;
  `test_treeFull`; `test_unknownRoot`, `test_rootAged31`; `test_aspRoot_nonZero_underAll` (`PoolNotCanonical()`);
  `test_nullifierSpent`; `test_lands` (the record, the spend log entry event 1, the change leaf inserted even when
  zero, `amount · shieldScale` to `recipient` and `fee · shieldScale` to `feeRecipient` out of `SHIELD_POOL`,
  `totalShielded − amount − fee`); `test_lineage_vMemoOrDelivery_refused` (`PoolFieldForMode()`);
  `test_creator_vMemoLanes2to7_nonZero` (`PoolNotCanonical()`); `test_creator_passDelivery_recorded`;
  `test_paused_refuses`; `test_spendLog_fullKey_andPackedEvents`.
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `wd-relayer-unbound`; `wd-fee-checked-after-spend`;
  `wd-root-window-unchecked`; `wd-nullifier-not-recorded`; `wd-zero-change-not-inserted`;
  `wd-recipient-reserved-unchecked`; `wd-fee-recipient-reserved-unchecked`; `wd-amount-range-wraps`;
  `wd-lineage-accepts-vmemo`; `wd-totalShielded-omits-fee`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T13: public withdraw, fee rules, payout destination (PQP-26)`.

Closes: PQP-26 (without the link); PQP-32 and PQP-33 (the contract's part of a withdraw: the mode fields, `vMemo`,
the nullifier per mode comes from the statement); §6's fee rules (amounts and beneficiaries at the first spend) and
public payout destination; PQP-9 (nullifier record, spend log).

### Task 14: The hidden payout and the merged hidden withdraw (PQP-27, PQP-35)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolWithdrawHidden.t.sol`.

**Interfaces:**
- Consumes: op 10; `stmts.json` / `proofs/` `WITHDRAW-HIDDEN` (`C`, `U`); op 1's blob layout (CTR-PQZ-23,
  CTR-PQZ-40) and credit checks.
- Produces: `mtxPoolWithdrawHidden(PqzPoolWithdrawHidden w, PqzPoolOutput out, bytes proof, PqzSignedVerdict
  pqzVerdict)`; `poolWithdrawHiddenStatement(w, out) → bytes`; internal `_creditPayout(bytes32 recipient, uint64
  keyVersion, bytes16 salt, PqzPoolOutput out, PqzPoolDigest nf) → bytes32 entryRef` (used by Tasks 15, 17);
  `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`; event
  `PoolWithdrawHidden(nf, changeIndex, recipient, fee)`; error `PoolWithdrawForm(uint8)`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows`; `test_form2Token_refused` (`PoolWithdrawForm(2)`),
  and from Task 15 `test_form1Token_stepARefused` (`PoolWithdrawForm(1)`); the recipient's credit checks, one test
  each (`AccountNotRegistered`, `StaleKeyVersion`, `PqzhHolderKind`, `AuditorAsParty` when `vAuditor` is present,
  `ZeroU`); `test_outLengths` (`BadPayload()`, each field off by one); `test_openingsHash_mismatch`;
  `test_vAuditor_presentIffAuditorMode` (and always on `OPTIONAL`); `test_blob_isOp1Layout` (parsed by the existing
  op-1 reader helper; `P(v_f)` and the sender-only fields zero); `test_pendingSlot_andCredited`;
  `test_entryPtr_andEntryRef`; `test_onlyFeeLeavesShieldPool`; `test_disclosure_leg0Only`;
  `test_ciphertextInState`.
- [ ] **Steps 2–4:** red, implement, G-pool, `scripts/capped forge test --match-path 'test/pqz/PqzState*'` (op-1
  readers unchanged), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `hid-form-unchecked`; `hid-keyversion-unchecked`;
  `hid-auditor-as-party-unchecked`; `hid-openingshash-unchecked`; `hid-auditor-copy-optional-dropped`;
  `hid-entryref-omits-nf`; `hid-pays-amount-publicly`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T14: hidden payout, merged hidden withdraw (PQP-27, PQP-35)`.

Closes: PQP-27; PQP-35.

### Task 15: The two-step hidden withdraw (PQP-28)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolTwoStep.t.sol`.

**Interfaces:**
- Consumes: ops 9 (`WITHDRAW-COMMIT`) and 11 (`NOTE-OUT`); their rows; Task 14's `_creditPayout`;
  `auditorUAs[epoch]` (CTR-PQZ-43).
- Produces: `mtxPoolWithdrawStepA(PqzPoolWithdrawStepA w, bytes proof, PqzSignedVerdict pqzVerdict)`,
  `mtxPoolWithdrawStepB(PqzPoolWithdrawStepB b, PqzPoolOutput out, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolStepAStatement(w)`, `poolStepBStatement(b, out)`; the step-A record; events `PoolStepA(nf, changeIndex,
  recipient, fee, feeB)`, `PoolStepB(nf, recipient, feeB)`; errors `PoolStepAUnknown()`, `PoolStepAConsumed()`,
  `PoolRecipientRefused(bytes32)`.

- [ ] **Step 1: Write the failing tests:** both statement views' rows; `test_stepA_feeRules_fee_feeB_feeL` (each at
  `maxFee` lands, at `maxFee + 1` `PoolFeeTooHigh()` with the nullifier unspent); `test_stepA_creditChecks_beforeSpend`
  (registration, `PqzhHolderKind`, `AuditorAsParty` against the epoch's auditor); `test_stepA_records`
  (`cw`, `recipient`, `wMemo`, `feeB`, `auditorEpoch`; `fee` paid; the change inserted; spend log event 3);
  `test_stepB_unknown`, `test_stepB_consumedTwice`; `test_stepB_ctxIsItsStruct`
  (**a copied step B with other openings is refused**; a proof for another nullifier is refused);
  `test_stepB_keyVersion_current` (`StaleKeyVersion`); **`test_rotationBetweenSteps_reprovedLands`**;
  **`test_auditorReplacedBetweenSteps`** (`pk_a` the record's epoch auditor's current key; the recipient that is the
  new auditor still receives); `test_stepB_keyReused`, `test_stepB_zeroU`; `test_stepB_paysFeeB_fromShieldPool`;
  `test_stepB_openUnderPause`; `test_stepB_anyoneMaySend`, `test_stepB_relayerBound`; `test_stepB_logsEvent5`;
  `test_noDeadline_recordKept` (a failed step B leaves the record).
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=15`): `stepB-ctx-omits-openingsHash`; `stepB-ctx-omits-nullifier`;
  `stepB-keyversion-from-stepA`; `stepB-auditor-current-epoch`; `stepB-consumed-not-set`; `stepA-feeB-unbounded`;
  `stepA-auditor-as-party-current-not-epoch`; `stepB-feeB-from-sender`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T15: two-step hidden withdraw (PQP-28)`.

Closes: PQP-28 (without the link and the regulated recheck: Tasks 16, 20); PQP-9 (step-A record).

### Task 16: The auditor link (PQP-36, PQP-29)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolLink.t.sol`.

**Interfaces:**
- Consumes: op 14 (`LINK`) and op 9's `L1` rows; `notes.json` (`linkCommit`).
- Produces: `mtxPoolLink(PqzPoolLinkOpen l, PqzPoolLink link, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolLinkStatement(l, link)`; the link record; event `PoolLinked(nf)`; errors `PoolLinkUnknown()`,
  `PoolLinkDone()`, `PoolLinkPending()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows`; `test_linkToken_zeroLinkCommit_refused`
  (`PoolFieldForMode()`); **`test_linkedWithdraw_paysNothingBeforeLink`** (`amount` and `fee` stay in `SHIELD_POOL`,
  `totalShielded` unchanged, the change spendable); **`test_stepB_beforeLink_refused`** (`PoolLinkPending()`);
  `test_link_unknown`, `test_link_twice`; `test_link_lengths_andLinkHash` (`BadPayload()`);
  `test_link_storesCiphertext_andKeyVersion` (SSTORE2 bytes equal calldata); `test_link_pays_public` (`amount` to the
  recorded recipient, `fee` to its recorded recipient, `feeL` to the link's; `totalShielded − amount − fee − feeL`);
  `test_link_pays_stepA` (`fee + feeL`; step B then pays `w` and `feeB`); `test_link_feeL_aboveMax_atWithdraw`
  (`maxFee`, `maxFee + 1`, for a linked public withdraw's `fee`, `feeL` and a linked step A's `fee`, `feeB`,
  `feeL`: PQP-9's pins); `test_link_auditorRotated_reprovedLands`; `test_link_auditorEpochFixedAtWithdraw`;
  `test_link_openUnderPause`; `test_link_logsEvent4`; `test_ledgerPin_note10` (PQP-9's pin: live 1, waiting for the
  link 2, waiting for step B 7; after the link paid out 2; after step B paid out 9).
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `link-withdraw-pays-fee-early`; `link-stepB-not-gated`;
  `link-linked-not-set`; `link-hash-unchecked`; `link-ciphertext-event-only`; `link-auditor-current-epoch`;
  `link-totalShielded-omits-feeL`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T16: auditor link, payouts released by the link (PQP-36, PQP-29)`.

Closes: PQP-29; PQP-36 (the contract's part; the auditor tool's read rule is L3's); PQP-26 and PQP-28 with the
link; PQP-9 (link record).

### Task 17: Ragequit (PQP-30, PQP-32, PQP-33)

**Files:** Create `P/PqzPoolExitLib.sol`; Modify `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolRagequit.t.sol`.

**Interfaces:**
- Consumes: op 12 (`RAGEQUIT-PUB`, `RAGEQUIT-HID`, `C0` / `C1`); `typed.json` (`PqzPoolRagequit`,
  `PqzPoolRagequitAuth`); Task 14's `_creditPayout`.
- Produces: `mtxPoolRagequit(PqzPoolRagequit r, PqzPoolOutput out, bytes proof, UASig poolAuth, PqzSignedVerdict
  pqzVerdict)`; `poolRagequitStatement(r, out)`; event `PoolRagequit(nf, depositNo, leafIndex)`; errors
  `PoolPayoutKind()`, `PoolNotDepositor()`, `PoolLeafUnknown()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows` (four variants); `test_checkOrder` (PQP-30's list);
  `test_payout0_and3_refused`; `test_payout1_zeroAmount`, `test_payout1_withOut`; `test_payout2_withAmount`,
  `test_payout2_outLengths`, `test_payout2_openingsHash`; `test_status1Record_refused`; `test_otherDepositor`;
  `test_leafIndexPastNext`; `test_nullifierSpent`; `test_payout2_staleKeyVersion`; `test_statement_usesStoredLeaf`;
  **`test_authOverProofHash_required`** (`AuthRejected()` without the depositor's `poolAuth`, with another proof's
  hash, by another UA); `test_public_paysDepositorsLedgerBalance` (`totalShielded − v`); `test_hidden_creditsDepositor`
  (`totalShielded` unchanged); **`test_openUnderPause_bothPayouts`**; `test_frozenDepositor_publicLands_valueFrozen`;
  `test_excludedDeposit_ragequits` (driven from Task 18); `test_creator_sameNullifierAsWithdraw_firstWins`;
  **`test_cooperativeExit_lineage`** (a note deposited for another owner: the owner's `C0` proof refused without the
  depositor's `poolAuth`, accepted with it, the payout the depositor's); `test_noAssociationCheck`.
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`; the first is PQP-11's G6 mutant): `rq-poolauth-check-dropped` killed by
  `test_authOverProofHash_required` and `test_cooperativeExit_lineage`; `rq-auth-omits-proofHash`;
  `rq-depositor-from-calldata-unchecked`; `rq-leaf-from-calldata`; `rq-refuses-under-pause`;
  `rq-public-pays-recipient-field`; `rq-nullifier-not-recorded`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T17: ragequit, both payouts, the cooperative exit (PQP-30)`.

Closes: PQP-30; PQP-32 and PQP-33 (the ragequit's part).

### Task 18: `CHAIN_DERIVED`: the association tree and the exclusion (PQP-37, PQP-110)

**Files:** Modify `P/PqzPoolTree.sol`, `P/PqzPoolExitLib.sol`, `P/PqzPoolDepositLib.sol`,
`P/PqzPoolWithdrawLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolAssoc.t.sol`, `T/PqzPoolExclude.t.sol`,
`T/PqzPoolExcludeRouter.t.sol`.

**Interfaces:**
- Consumes: op 9's `A1` rows; `hash-*.json`; Task 2's router and its constants; `GovernanceUse.use`,
  `_holderOnChain` (as `freeze`); CTR-GOV-34's relayed vectors in `typed_ops.json`.
- Produces: `PqzPoolTree.assocInsertFrontier`, `assocWriteNode` / `nodeAt(uint8 h, uint32 i)`, `assocExclude`;
  `poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid_)`; `assocEpoch`, the
  association ring; event `PoolExcluded(depositNo, ref)`; errors `PoolAlreadyExcluded()`, `PoolPathMismatch()`.

- [ ] **Step 1: Write the failing tests.** Tree: `test_step1Inserts_whereAssocStep1` (the frontier, in `depositNo`
  order); `test_step2Inserts_whereAssocStep2`; **`test_adjacentDeposits_completedOutOfOrder`** (the second first;
  the first's leaf is the second's level-0 sibling; the root equals a full recompute);
  `test_publicDeposit_insertsAssocLeaf`; `test_withdraw_aspRootWindow_ofCurrentEpoch` (`UnknownAspRoot()` for a root
  of an earlier epoch). Exclusion, PQP-37's order: `test_freezePairFirst` (the chain word for a role holder
  `ChainUidMismatch`; `FeatureNotSet`; `MissingRole`; `GrantExpired`; `GrantExhausted`; a later refusal reverts the
  debit); `test_poolDisabled`, `test_notChainDerived` (`PoolFieldForMode()`), `test_refZero` (`RefRequired()`),
  **`test_depositNoPastCount_nothingWritten`**, `test_alreadyExcluded`, `test_pathLaneNotCanonical`;
  `test_step1Form_pathReproducesRoot`, **`test_wrongPathForm_refused`** (32 siblings where 2, empty where 1);
  `test_effects_leafInTree` (leaf `0^8`, root recomputed, `assocEpoch + 1`, the window restarted, every earlier
  root void); **`test_status1Record_flagOnly`** (root and epoch unchanged; its step 2 inserts no association leaf);
  **`test_exclusionThenInserts_againstFullRecompute`**; `test_noReadmissionEntry`; `test_checksNeitherPauseNorFreeze
  State`; `test_tokenWithoutFreeze_hasNoExclusion`. Router: `test_selectorEqualsRoutersConstant`,
  `test_digestTypehashEqualsRouters`, `test_relayedVectors_landOnRealToken` (direct and relayed, CTR-GOV-34's
  authority set).
- [ ] **Steps 2–4:** red, implement, G-pool, `scripts/capped forge test --match-path 'test/governance/*'`, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `assoc-level0-sibling-empty`; `assoc-step2-inserts-excluded`;
  `excl-epoch-not-bumped`; `excl-window-not-restarted`; `excl-path-unchecked`; `excl-path-form-unchecked`;
  `excl-count-unchecked`; `excl-ref-zero-accepted`; `excl-use-not-debited`; `excl-status1-touches-root`;
  `wd-asproot-any-epoch`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T18: CHAIN_DERIVED association tree, poolExclude, router pins (PQP-37,
  PQP-110)`.

Closes: PQP-37; PQP-110 (the token's half and the pins); PQP-9 (association record); PQP-26 / PQP-28 with `A1`;
PQP-70's association insert.

### Task 19: `NAMED_ASP` (PQP-38)

**Files:** Modify `P/PqzPoolExitLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolAsp.t.sol`.

**Interfaces:**
- Produces: `mtxPoolPostAspRoot(PqzPoolAspRoot a, UASig auth)`; `aspRoots[30]`, `aspSeq`; event
  `PoolAspRoot(root, seq)`.

- [ ] **Step 1: Write the failing tests:** `test_signedByAspUA_lands`; `test_otherSigner_refused`;
  `test_notNamedAsp_refused` (`PoolFieldForMode()`); `test_nonceConsumed_replayRefused`; `test_expired`;
  `test_rootNotCanonical`; `test_ring_keepsLast30`; `test_withdraw_provesAgainstPostedRoot` (step A, the two-step
  form); `test_openUnderPause`; `test_noLeafListStored` (the entry writes only the ring, the sequence and the
  nonce).
- [ ] **Steps 2–4:** red, implement, G-pool, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `asp-any-signer`; `asp-nonce-not-consumed`; `asp-ring-29`;
  `asp-wrong-purpose` (signed under `PURPOSE_METATX` accepted); each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T19: NAMED_ASP roots (PQP-38)`.

Closes: PQP-38 (the contract's part; the witness data and the wallet's four states are L4's); PQP-9 (ASP record).

### Task 20: The regulated kinds 12 and 13 (PQP-70, PQP-71)

**Files:** Modify `P/PqzPoolLayer.sol`, `src/regulated/RegulatedBase.sol` and `RegulatedLib.sol` (a non-reverting
read of the fee-recipient hook's decision), the two regulated cores; Test
`smartcontracts/evm/test/as/confidential/PqzPoolRegulated.t.sol`, `PqzPoolFeeRedirect.t.sol`.

**Interfaces:**
- Consumes: `_regSender`, `_regReceiver`, `_regFeeTo`; the compliance registry's errors.
- Produces: internal `_feeToDecision(bytes32 feeTo, uint256 fee) → (bool decided, bool allowed)`; event
  `PoolFeeRedirected(nf, from, to, amount)`; the hooks called by every entry as §6's "Regulated checks" names.

- [ ] **Step 1: Write the failing tests**, **one per entry with a `DENIED` account and one with a not-`ALLOWED`
  account**: admission at step 1 and the public deposit (`PoolNotAdmitted(ua)`; a frozen or paused depositor; the
  lists; eligibility applied to the depositor itself); `test_step2_afterFreeze_lands`; the receiver check of every
  payout recipient (public withdraw, merged, step A, ragequit payout 2), with `test_frozenRecipient_receives`
  (never a freeze check); the fee-recipient hook at each payment; `test_feeIsWholeNote` (the whole note value in
  `fee`); **deferred fees**: `test_linkFeeRecipient_refusedByDecision_redirects` (one per decision:
  `FeeRecipientFrozen`, `NotAllowed`, `Denied`, `NotEligible`; the fee is added to a public payout, or paid in
  public units beside a hidden credit; `PoolFeeRedirected` emitted; nothing burned),
  **`test_registryUnavailable_reverts_nothingConsumed`**, **`test_hookGasStarved_reverts_nothingConsumed`** (a gas
  sweep: no gas limit turns a revert into a redirect), `test_redirect_needsPayoutRecipientAllowed`
  (`PoolRecipientRefused(ua)`, the fee and payout held together); **`test_stepB_recipientDeniedBetween`** (reverts
  with nothing consumed; lands once allowed again; a frozen one receives); `test_link_publicRecipientDeniedBetween`;
  `test_ragequit_payout1_runsNoReceiverCheck`, `test_ragequit_payout2_runsCreditChecks`; `test_forceDoesNotReachPool`;
  `test_kinds12and13_formByConditionsOnly` (PQP-3).
- [ ] **Steps 2–4:** red, implement, G-pool, G-default (`test/as/*` unchanged or old → new), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `reg-step1-no-admission`; `reg-public-no-admission`;
  `reg-payout-freeze-checked`; `reg-fee-recipient-unchecked`; `reg-outage-read-as-decision`;
  `reg-starved-read-as-decision`; `reg-redirect-skips-receiver`; `reg-stepB-no-recheck`; `reg-redirect-burns`; each
  killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T20: regulated kinds, admission, receiver and fee hooks, the redirect (PQP-70,
  PQP-71)`.

Closes: PQP-70; PQP-71 (what a test can show; its stated limits are text); §6's regulated checks and deferred-fee
rule.

### Task 21: Views, ordered pages, events; no resend entry (PQP-42, PQP-39)

**Files:** Create `P/PqzPoolViewLib.sol`; Modify `P/PqzPoolLayer.sol`, `P/IPqzPool.sol`; Test `T/PqzPoolViews.t.sol`.

**Interfaces:**
- Produces: PQP-42's views by their names (`poolRoots`, `poolLeaves(from, count)`, `poolNextIndex`,
  `poolReservedLeaves`, `poolNullifier(nf)`, `poolStepA(nf)`, `poolLink(nf)`, `poolDeposit(n)`,
  `poolDepositCount()`, `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, `poolDeliveries(from, count)`,
  `poolAssocRoots`, `poolAspRoots`, `poolDeposits`, `poolCompletions`, `poolSpends`).

- [ ] **Step 1: Write the failing tests:** one per view against the records a scripted history wrote (a public and a
  hidden deposit, a withdraw, a step A with its link and step B, a ragequit, an exclusion);
  `test_pages_countAbove100_refused`; `test_pages_pastEnd_short`; `test_poolSpends_fullKey_andRecordsUnderIt`;
  `test_viewsOnPoolOffToken` (`poolOn()` false; the others' answer); `test_everyEventOfPqp42_emittedOnce` (the list,
  `vm.expectEmit` per entry); **`test_noDeliverSelector`** (`mtxPoolDeliver`'s selector is absent from every face's
  ABI artifact); `test_walletRebuildsPathFromStateAlone` (leaves pages → the root).
- [ ] **Steps 2–4:** red, implement, G-pool, G-size (**the views are the largest face cost: over the line, stop**).
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `view-page-cap-dropped`; `view-spends-prefix-key`;
  `view-deposits-omits-excluded`; `view-completions-off-by-one`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T21: pool views, ordered pages, events (PQP-42)`.

Closes: PQP-42; PQP-39 (no entry, no selector).

### Task 22: Relay paths and allow-lists (PQP-124)

**Files:** Modify the faces' `mtxSelectors()` bodies and `_uaAllowed`, the batch refusal;
`smartcontracts/evm/test/vectors/selector_audit.json`; `smartcontracts/vectors/typed/typed_ops.json` (the
`UAPqzPoolDepositHidden` row, by `clientkeys`); Test `T/PqzPoolRelay.t.sol`, `test/governance/SelectorAudit.t.sol`.

- [ ] **Step 1: Write the failing tests:** `test_table_matchesSelectorAudit_bothWays` (PQP-124's table against the
  JSON in its classes `SIGNED`, `PERMISSIONLESS(reason)`, `BIT(5)`; a selector on a face and not in the table
  fails, and the reverse); `test_onlyStep1DirectOverload_onMtxSelectors`; `test_poolExclude_onNoList`;
  `test_noPoolSelector_batchable` (`mtxBatch` and `uaBatch`, every pool selector, `MtxNotBatchable`);
  `test_unsignedEntries_notReachableByGenericSelfCall`; `test_step1Twin_feeZeroRelays`;
  `test_boundRelayer_isMsgSender`.
- [ ] **Steps 2–4:** red, implement, G-pool, G-default, G-ck, G-node (the node's allow-list equality tests; a red
  there is open question 11, not a node edit made here), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `relay-withdraw-on-mtxselectors`; `relay-pool-selector-batchable`;
  `relay-exclude-ua-allowed`; `audit-row-missing` (a JSON row deleted); each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T22: pool relay paths and allow-lists (PQP-124)`.

Closes: PQP-124 (the contract's columns and `selector_audit.json`; the node rows are the node's round,
[NODE-JOB-30](../../node/job-api.md#NODE-JOB-30)).

### Task 23: The accounting ledger as an invariant (PQP-9)

**Files:** Create `T/invariant/PqzPoolLedger.t.sol` with its handler.

- [ ] **Step 1: Write the failing test:** a handler drives every entry on a token with `shieldScale ≠ 1`, a top-up
  (`shieldIn > 0`) and non-zero fees of every kind, on a linked `CHAIN_DERIVED` kind 13 token and on a plain kind 4
  token; after every receipt: `invariant_shieldPoolBalance` (`balanceOf(SHIELD_POOL) == totalShielded · shieldScale`),
  `invariant_ledgerPartition` (deposited = pending sink credits + live notes + waiting for the link + waiting for
  step B + paid out, the handler's shadow ledger moving one component between exactly two balances per receipt),
  `invariant_reserved` (`reservedLeaves` = sink credits not consumed), `invariant_capacity`.
- [ ] **Step 2: Run**; expected red only if an entry is wrong: the positive control is a handler-side fault flag
  (`FAULT=fee`) that must turn each invariant red once.
- [ ] **Steps 3–4:** fix what it finds in the owning task's file (a new commit under that task's title); G-pool.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`): `ledger-stepB-moves-totalShielded-by-w`; `ledger-link-omits-fee`;
  `ledger-ragequit-hidden-moves-total`; `ledger-public-deposit-unscaled`; each killed by a named invariant.
- [ ] **Step 6: Commit** `pqz-pool L2 T23: pool ledger invariants`.

Closes: PQP-9's accounting paragraph.

### Task 24: The `OFFCHAIN` token and the opening token, every entry

**Files:** Test `T/PqzPoolOffchain.t.sol`, `T/PqzPoolOpening.t.sol` (on `test/pqz/helpers/PqzOffchainBase.sol`).

- [ ] **Step 1: Write the failing tests:** every proof-carrying entry on an `OFFCHAIN` `CUSTOM` token with a signed
  verdict (an EOA verifier and an `mldsa65` one): lands, and is refused without a verdict, with a verdict over
  another statement, over another proof, under the token's PQZL id; `test_ragequit_needsVerdict` (PQP-60: no verdict,
  nothing leaves); `test_offchainForm_isTwoStep`; `test_stepB_quorumRaisedAfterStepA_waits` (the record kept; lands
  when a fitting quorum is set again); opening token: step 1's absent `O_t`, the payouts' `openingTo` /
  `openingAuditor` and `openingsHash` on the merged form, step B and the hidden ragequit, the blob's tail as
  CTR-PQZ-40.
- [ ] **Steps 2–4:** red where an entry mishandles the verdict; fix in the owning file; G-pool.
- [ ] **Step 5: Mutants** (`POOL_TASK=24`): `offchain-ragequit-no-verdict-needed`; `offchain-link-verdict-skipped`;
  `opening-payout-hash-unchecked-stepB`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T24: OFFCHAIN and opening-token passes over every pool entry`.

Closes: PQP-60 and PQP-61 per entry; the opening-token rows of PQP-20, PQP-27, PQP-28, PQP-30.

---

## Part D — the registry record, gas, release, round end

### Task 25: The payment KEM record space, family 2 (PQP-80)

Built once for both designs (ZAP-54 is the definition; PQP-80 restates none of it). Skipped if the record space is
in `dev` at Task 0; then only the family-2 rows below remain. Open question 3.

**Files:** Modify `smartcontracts/evm/src/ua/UARegistry.sol` and its libraries, `IUARegistry.sol`; the registration
vectors by their generator (`clients/clientkeys/scripts/ua-portable-vectors.mjs`); Test
`smartcontracts/evm/test/ua/UAPaymentKem.t.sol`.

- [ ] **Step 1:** G-size on a sketch of the entries and views first (`UARegistry` has 237 B to its line): **over a
  line, stop** before any logic.
- [ ] **Step 2: Write the failing tests**, the overview's §15 rows for the record: `UAPaymentKemRecord`'s typehash
  pinned; `setPaymentKemKey` under `PURPOSE_PAYMENT_KEM` with family 2, scheme 1, a 1,601 B key; family 0 and an
  unlisted family (`PaymentKemFamily`); versions write-once in any order, read by `paymentKemAt`, `paymentKemCount`,
  `paymentKemVersions` (`n ≤ 100`), `paymentKemLatest` (the last published); `paymentKemFamilies()`; registration
  with zero, one and two `UAPaymentKemAttr` entries under the six registration selectors, the split giving the same
  state word for word; the published payment request with family 2.
- [ ] **Steps 3–4:** implement ZAP-54 as written; G-default, `forge test --isolate --match-path
  'test/ua/{UAGas,UARegistryGroups}.t.sol'` through `scripts/capped`, G-ck, G-node, G-size, pins old → new.
- [ ] **Step 5: Mutants** (`POOL_TASK=25`): `pkem-version-overwrite`; `pkem-family-unlisted-accepted`;
  `pkem-latest-is-highest`; `pkem-wrong-purpose`; each killed by the test of the same subject.
- [ ] **Step 6: Commit** `pqz-pool L2 T25: payment KEM record space, family 2 (PQP-80, ZAP-54)`.

Closes: PQP-80.

### Task 26: Gas pins and gas rows (§10, PQP-120)

No timing. Forge gas under `isolate = true` is deterministic and is what a pin holds; the stand-in burns the
calibrated price of each `(op, id, stmtLen)` row (Task 0's schedule), so a pin includes the precompile.

**Files:** Create `T/PqzPoolGas.t.sol`; Modify `smartcontracts/evm/test/gas/SdkGasConfPqz.t.sol`,
`test/vectors/sdk_gas.json`, `clients/scaas-sdk/gas/reference.json` (by `generate.py`), `script/pqz/gas-inputs.py`
inputs; Create `runs/2026-12-05-pqz-pool-l2-gas.txt`.

- [ ] **Step 1: Write the pins**, one per row of PQP-120's variant table, at each of the three pool sets, for a
  `PRECOMPILE` and an `OFFCHAIN` token where both exist: regular and state gas apart (ARCH-POS-33), the worst row
  per set named; the first-insert rows (the frontier's 64 slots; the stored-node path's 66 slots at any insert).
- [ ] **Step 2: Run** G-pool; record each figure beside §10's estimate.
- [ ] **Step 3: Check every row:** regular gas `≤ 2^24` with the headroom §10 states for it, and regular + state
  against the block of each chain profile. **A row over 2^24, a merged-form row under ≈ 1 M of headroom at a set
  Task 0 kept in the list, or an entry no profile's block takes: stop**; the row, its estimate and the difference go
  to the owner (PQP-3: the merged form moves to two-step only by that decision).
- [ ] **Step 4:** regenerate `reference.json` and `sdk_gas.json`; `python3 -I
  smartcontracts/evm/script/pqz/gas-inputs.py --check`; the SDK's gas tests through `scripts/capped`.
- [ ] **Step 5: Mutants** (`POOL_TASK=26`): `gas-pin-reads-other-variant` (a pin pointed at the `A0` row for `A1`)
  killed by the pin; `gas-row-state-folded-into-regular` killed by the table's check.
- [ ] **Step 6: Commit** `pqz-pool L2 T26: pool gas pins and rows`, every pin new or old → new in the body.

Closes: §10's pins; PQP-120's gas rows; PQP-3's headroom condition, measured.

### Task 27: The release: libraries, pins, deploy scripts, docs

**Files:** Modify `smartcontracts/evm/script/DeployBase.sol`, `script/KindModules.sol`, `script/deploybook.py`,
`script/verify-blockscout.sh`, `test/helpers/Catalogue.sol` (`closureLibs`), `test/v2/LinkClosure.t.sol`,
`size-baseline.json`; `docs/contracts/pq-zero-knowledge.md`, `docs/contracts/accounts.md`, `docs/decisions.md`
(status lines), `docs/networks/chain-support.md`; Test `script/test_deploybook.py`, `script/pqz/test_e2e_linked.py`.

- [ ] **Step 1: Write the failing tests:** `LinkClosure` lists each pool library and both hash libraries for kinds
  4, 5, 12, 13 with its code hash; the deploy book holds the sink pointer per chain and set; the deploy helper
  refuses to write a pointer whose data's hash differs from the expansion; `test_publishOrder_refusedBeforeSchedule`
  (the script checks op 13 answers `POOL_SELFTEST` at the head block and the pointer is stored, before the approval:
  PQP-120, PWR-16).
- [ ] **Step 2–3:** red; implement: deploy and link the libraries; store the sink key once per chain and set by
  SSTORE2; check each kind's creation (regular + state) against the block (**does not fit: stop**); Blockscout
  verification of every deployed contract, the libraries included.
- [ ] **Step 4:** G-default, G-size (every new row with its form; the ratchet's moved rows old → new),
  `python3 script/test_*.py`, the anvil deploy of the node e2e (`cd scaas-node && ../scripts/capped cargo test
  --test e2e -- --ignored`).
- [ ] **Step 5: Docs:** the component-doc text of each rule the overview's §2 lists as changed (`ConfidentialConfig`;
  CTR-PQZ-07 and the credit path; CTR-PQZ-29; CTR-PQZ-21 / CTR-PQZ-22; the precompile table; `accounts.md`'s payment
  KEM record), each section tagged BUILT only where code and tests exist, **UNAUDITED**; the status lines of
  ARCH-POS-38 and CTR-GOV-34; G-docs.
- [ ] **Step 6: Mutants** (`POOL_TASK=27`): `deploy-sink-unchecked`; `deploy-publish-before-schedule`;
  `closure-omits-hash-lib`; each killed by the test of the same subject. **Commit** `pqz-pool L2 T27: pool release,
  LinkClosure pins, deploy scripts, component docs`.

Closes: PQP-4 (the `LinkClosure` pins); PQP-120 (the contract's parts: the catalogue release, the deploy scripts,
the size-gate rows, the publish order).

### Task 28: The round end: the matrix on CI, the deploy e2e, the gas rows

- [ ] **Step 1: The local final matrix:** `smartcontracts/evm/script/pqz/at-set.sh --clean n2304-kmax4096 test`,
  then `smartcontracts/evm/script/pqz/at-set.sh --clean others test` (a PQZ change: every forge directory at the
  four sets), G-size, G-fmt, G-docs, `python3 scripts/test_docs_check.py`.
- [ ] **Step 2: The secret scan, then the push, as two steps** (AGENTS.md "Security"), on the owner's word; then
  the round's matrix on CI ([ARCH-POS-32](../../decisions.md#ARCH-POS-32)): `gh workflow run ci.yml --ref
  pqz-pool-l2 -f full=ci-full` at the final commit. A red caused by the runner is rerun; any other red is fixed and
  the matrix dispatched again on the new final commit.
- [ ] **Step 3: The deploy e2e on the local Nethermind copy** (`pqz-core/nethermind/chain/copy.sh`, the plugin with
  ops 8–14 and the calibrated schedule; Docker with `--memory`): deploy by the scripts of Task 27, then with **real
  proofs** from `pqz_prove`, on a `PRECOMPILE` token of the design set: creation with `DEFAULT` (`poolOn()` true),
  step 1 and step 2, a public deposit, a public withdraw, the merged hidden withdraw, a ragequit of each payout;
  on a `CUSTOM` kind 13 token: `CHAIN_DERIVED` with the link, step A, the link, step B, an exclusion direct and
  through the router, the excluded depositor's ragequit; on an `OFFCHAIN` token with a test verifier UA: one
  deposit, withdraw and ragequit. **Negatives on the real verifier:** one row of `cheat.json` per op, `forced.json`'s
  row, and one named byte mutation per op, each refused (`ProofRejected()`), each beside its positive. A chain
  without the pool rows: `DEFAULT` accepted with `poolOn()` false, `CUSTOM` refused. Progress lines per step
  (`ok N/M`, `FAIL`), addresses and transaction hashes only, full output in a git-ignored log.
- [ ] **Step 4: The gas rows from the receipts:** regular and state gas per entry of step 3 beside Task 26's pin
  (the Nethermind figure is the chain's; forge skips EIP-7825, Nethermind enforces it); a receipt over its pin's
  quote is a finding. Commit `runs/2026-12-05-pqz-pool-l2-e2e-summary.txt` (`step | commit | rc | counts`) and the
  measured rows into the release data.
- [ ] **Step 5: Review:** a `scaas-review` round over the branch (one area per layer touched: the contract, and each
  layer Task 3 moved; a cross-layer, a cryptography and an adversarial area, ARCH-POS-22), looped until no P0 – P2
  is open. The code stays **UNAUDITED** until an AI audit round covers it at its commit (ARCH-POS-14).
- [ ] **Step 6:** report the branch, its final SHA, the CI run and the e2e summary to the owner. No merge and no
  pull request without the owner's word.

Closes: PQP-120 (the measured rows, the e2e); PQP-119 (the forge and chain readers of every pool row); the
round-end matrix.

---

## Execution notes

- Order: Task 0, then 1 (a stop), 2 and 3 (independent of each other), 4 → 9, 10 → 22 in order (11 needs 10; 13 →
  16 share the withdraw library; 18 needs 2, 13 and 17), 23 and 24 after 22, 25 at any point after 0, 26 after 24,
  27 after 26, 28 last.
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open questions; it does not
  choose.
- The public-wraps branch takes this branch at Task 7's commit for its B1 and at Task 27's for B4 (its branch
  strategy item 3).

## Out of scope, with the reason

| Item | Reason |
|---|---|
| PQP-10, PQP-11, PQP-12, PQP-40, PQP-41, PQP-52, PQP-111 | L0, the [L0 / L1 plan](2026-12-02-pqz-anonymity-l0-l1.md); PQP-12 (the SIS hash) is PLANNED |
| PQP-50, PQP-51, PQP-53 | L1, the same plan |
| PQP-62, PQP-63, PQP-95 (D-V) | the verifier service, a side service with its own spec and round (ARCH-POS-35, ARCH-POS-39) |
| PQP-94, PQP-95 (D-N), PQP-106, the node rows of PQP-124 and CTR-GOV-34 | the node, its own round |
| PQP-64, PQP-90, PQP-112 … PQP-115, PQP-126 | L3 `ua-rs`, built after L2 |
| PQP-91 … PQP-93, PQP-96 … PQP-105, PQP-116 … PQP-118 | L4, the SDK |
| PQP-121 … PQP-123, PQP-125 | L5 – L7 |
| PQP-108 | other families: PLANNED, each in its own PQZ round |
| PWR-3 … PWR-19 except PWR-1, PWR-2 | the public-wraps plan; it waits for this release (PWR-11) |
| The Zether pool (ZAP rows) | its own L2 plan; PQZ ≠ Zether |

## Appendix: every PQP row of the contract spec, and its task

| Row | Subject | Task |
|---|---|---|
| PQP-1 | the property, three states, field order | 3 (field, encoding), 6 (resolution, `poolOn()`) |
| PQP-2 | creation checks, eligibility, the probe | 6; the sink and `poolAssocStep` rows 7 |
| PQP-3 | fixed at `initialize`: `π`, sink pointer, `poolPsid`, form, `poolAssocStep` | 7 (`π` 5); the headroom condition 26 |
| PQP-4 | namespace and code | 5 (namespace, layout pin), 27 (`LinkClosure` pins); the library cut measured in 1 |
| PQP-5 | the sink, its key, reserved ids, sink records | 7 (key, check), 10 (records, reserved ids on op 1, op 7, `mtxShield`), 13 (payouts and fee recipients), 27 (the deploy's store) |
| PQP-6 | the pool constant | 5 |
| PQP-7 | the note tree, capacity | 5; `TreeFull` per entry 10, 12, 13 |
| PQP-8 | digests, salt words | 4; per entry 8 |
| PQP-9 | records and accounting | 5 (layout); 10 … 19 (each record); 23 (the ledger) |
| PQP-20 | hidden deposit, step 1 | 10; `OFFCHAIN` and opening rows 24 |
| PQP-21 | hidden deposit, step 2 | 11 |
| PQP-24 | public deposit | 12 |
| PQP-26 | public withdraw | 13; with the link 16; with `A1` 18 |
| PQP-27 | merged hidden withdraw | 14 |
| PQP-28 | two-step hidden withdraw | 15; the link 16; the regulated recheck 20 |
| PQP-29 | the link transaction | 16 |
| PQP-30 | ragequit, the cooperative exit | 17 |
| PQP-32 | `LINEAGE` | 13 (withdraw fields), 17 (ragequit); the relation is L0's |
| PQP-33 | `CREATOR` | 13 (`vMemo`, pass delivery), 17; the relation is L0's |
| PQP-35 | the auditor on hidden outputs | 14 |
| PQP-36 | the auditor link | 16 (contract); the auditor tool's read rule is L3's (PQP-112) |
| PQP-37 | exclusion | 18 |
| PQP-38 | `NAMED_ASP` | 19 (contract); witness lists and wallet states are L4's |
| PQP-39 | no on-chain resend | 21 (no selector); the off-chain resend is L3 / L4 |
| PQP-42 | views and events | 21; the creation views 6, 7 |
| PQP-124 | relay paths and allow-lists | 22; node rows out of scope |
| PQP-60 | who verifies | 9; per entry 24 |
| PQP-61 | the verdict, statement views | 9 (verdict); each view in 10 … 17 |
| PQP-70 | admission | 20; the association insert 18 |
| PQP-71 | what the issuer keeps and loses | 20 (tests); its limits are stated text |
| PQP-80 | payment KEM record, family 2 | 25 |
| PQP-81 | the delivery record | 12 (record), 13 (a pass), 10 (step 1); sealing is L3's |
| PQP-108 | other families | out of scope: PLANNED |
| PQP-109 | type strings and typehashes | 8; `UAPqzPoolDepositHidden`'s row 22 |
| PQP-110 | the exclusion through the router | 2 (router), 18 (token, pins) |
| §10 | gas | 26, 28 |
| PQP-119, PQP-120 (overview) | vectors' forge reader; release, deploy, gas rows | 4 … 24 (readers); 26, 27, 28 |

## Open questions, each with its answer (2026-12-06)

Every question below is answered in the table under the list, by its number. Kinds: **(a)** a clarification written
into the spec at the rule named, marked "clarification 2026-12-06, from the L2 plan" (those that move a rule's text
are listed in [ARCH-POS-31](../../decisions.md#ARCH-POS-31)'s Change of 2026-12-06; controller, the owner may override);
**(b)** the owner's, still open, the spec unchanged; **(c)** answered by a ruling made after this plan was written. A
task follows the spec as it now reads.

1. **Sizes before the plan.** The overview's §2 says the libraries' and faces' bytecode "are measured before a plan
   is written". Nothing is measured. Is Task 1 (a sketch, then a stop) accepted as that measurement, or is the
   measurement wanted before this plan is approved?
2. **Who moves `ConfidentialConfig` in the other layers.** PQP-1 says the node's STRUCTS row, the `ua-rs` and SDK
   builders and the create-token vectors "move once, with that release"; the public-wraps plan's Task B2 moves
   `mode` in those layers after its B1. This plan moves the encoding in Task 3 and leaves B2 the SDK's request
   naming and warning. Is that the split? And does the public-wraps B1 shrink to its tests (its own open point 2)?
3. **Shared with the Zether L2 plan:** the payment KEM record (PQP-80 is ZAP-54's), the router release with both
   ops (CTR-GOV-34) and the `zetherPool` field's struct. Which round builds each? This plan builds each one if it
   is not in `dev` at Task 0.
4. **PQP-2's eligibility lists both "its set has a pool (`PqzSet.HAS_POOL`)" and "the release publishes the pool
   verifier set (the set's pool ids in its `PqzSet`)".** At a set with a pool, can the second be false in a release
   that has the field? If not, is one read of `HAS_POOL` the whole check, or is a separate check of the two ids
   wanted?
5. **`ConfigFieldForOtherKind(uint8 field)` takes a number.** PQP-1 names the error for `pqzPool` on another kind,
   for `mode = 2` in `zetherPool` on a PQZ kind, and for `CUSTOM` before the pool is built, but gives no number for
   either field.
6. **`PoolConfigInvalid(uint8 field)` numbers.** PQP-2 gives the number for `mode` (1), for `CHAIN_DERIVED` with
   `LINEAGE` (4) and for the Cauchy case (2). For `CHAIN_DERIVED` on kinds 4 / 5, the three `aspUA` cases and
   `auditorLink` with `auditorMode = NONE` the plan assumes the 1-based position of the field named; confirm. The
   order between "`associationMode > 2`" (field 5) and the `LINEAGE` case reported as field 4 is taken as listed.
7. **How the merged form's set list is read.** PQP-3 names two sets (`n2304-kmax4096`, `n2048-kmax1024`), and the
   calibration may remove one "before the first build"; PQP-2 says a set is never read by its name. Is the list a
   generated `PqzSet` constant (a `gen_set.py` change, which moves `SET_DIGEST` and restarts L0's gate) or a
   comparison in the contract?
8. **Where the sink pointer sits in "the release's environment".** The env has `deps` with one PQZ entry today
   (`validateEnv` requires exactly one). The plan proposes `deps[1]`; the spec names no slot.
9. **`poolAssocStep()`:** which registry read tells "the ML-DSA precompile or the Solidity verifier" (PQP-3 cites
   CTR-UA-23 but names no view), and what does the view answer on a token that is not `CHAIN_DERIVED`?
10. **L0's proof fixtures and the token's state.** A forge test reproduces a statement byte for byte only if the
    token sits at the fixture's address and `chainUid` and its tree holds the fixture's leaves. The L0 / L1 plan does
    not say that its fixtures (Tasks 18, 20) describe a state reachable through the token's entries. Is that
    required of L0, or do the forge tests set state directly?
11. **The node's allow-list rows.** PQP-124 and CTR-GOV-34 give the node rows to the node's round; AGENTS.md asks
    that the node's lists equal `selector_audit.json` both ways. If the node's equality test goes red when Task 2 or
    Task 22 moves the JSON, which round adds the rows?
12. **The delivery record's sentinel.** PQP-9 writes `leafIndex = 2^32 − 1` while a hidden deposit is in the sink;
    PQP-7 makes `2^32 − 1` a valid leaf index. The two meet only at the tree's last leaf; is another marker wanted,
    or is the deposit record's `status` the stated disambiguation?
13. **PQP-26 checks "the delivery well formed" after the proof**, PQP-20 before the effects and before nothing
    costly. The order is followed as written; is the withdraw's order intended (a malformed delivery is refused only
    after the verification is paid for)?
14. **PQP-120's catalogue release names "one hash library per set and `hashMatrix`"**; a token of one set links
    both matrices' libraries only if a single implementation serves both `hashMatrix` values. The plan links both
    into each kind's release (the matrix is a creation option, PQP-1). Confirm, since it doubles the hash code in
    every kind's link closure.

### Answers

| # | Kind | Answer | Where | Tasks |
|---|---|---|---|---|
| 1 | (c) | Ruled (owner 2026-12-06): Task 1's sketch and stop is accepted as the measurement the overview's §2 asks for before a plan | [ARCH-POS-31](../../decisions.md#ARCH-POS-31) Change of 2026-12-06 (owner); overview §2 | 1 |
| 2 | (c) | This plan moves both pool fields of `ConfidentialConfig` in every layer, in Task 3's one commit (owner 2026-12-05: the shared pieces are built by the PQZ contract layer first). The public-wraps plan's B1 is left with its tests on the built release and B2 with the SDK's request naming and warning; that plan is edited on its own branch | [ARCH-POS-31](../../decisions.md#ARCH-POS-31) Change of 2026-12-05; [PQP-1](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-1) | 3 |
| 3 | (c) | This plan builds all three: both pool fields (Task 3), the router release with both exclusion ops (Task 2) and the payment KEM record (Task 25). The Zether L2 plan consumes them. "If it is not in `dev` at Task 0" no longer decides who builds | the same Change | 2, 3, 25 |
| 4 | (a) | One read of `HAS_POOL`; the ids are not compared. "A release without the pool ids" is the release that carries the field without building the pool | [PQP-2](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-2) | 6 |
| 5 | (a) | `ConfigFieldForOtherKind(4)` in every case: the number is `TokenConfig`'s group, and 4 is `conf` | [PQP-1](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-1) | 3, 6 |
| 6 | (a) | The field's 1-based position, as assumed: 5 for `CHAIN_DERIVED` on kinds 4 / 5, 6 for each `aspUA` case, 7 for `auditorLink`, 8 `denominations`, 9 `maxFee`; the two stated exceptions stay; the list's order is the checks' order | [PQP-2](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-2) | 6 |
| 7 | (a) | A generated flag `PqzSet.POOL_MERGED_WITHDRAW` from `set.toml`, added in L0's `gen_set.py` change (the L0 / L1 plan's file table names it); no comparison of names in the contract | [PQP-3](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-3) | 0, 7 |
| 8 | (a) | `deps[ENV_PQZ_POOL_SINK]`, index 1, as controller call 3; `validateEnv` accepts one or two dependencies, under the cap (its move to 5 is the Zether plan's Task 13, owner 2026-12-06; no task here touches the cap) | [PQP-5](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-5) | 5, 7 |
| 9 | (a) | `registry.verifierOf(mldsa65)`, then that verifier's `PRECOMPILE()`: 1 iff a verifier with a non-zero precompile, else 2; 0 on a token that is not `CHAIN_DERIVED` | [PQP-3](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-3) | 7, 18 |
| 10 | (a) | Not required of L0. The fixture names its token and ordered leaves; forge fills the tree by the token's entries where the fixture has that entry's rows, else through a harness over the same insert, and says which; each entry's own transition is tested through the entry. Controller call 5 stands in that form | [PQP-119](../specs/2026-11-30-pqz-anonymity.md#PQP-119) | 5, 10–17 |
| 11 | (a) | The commit that moves `selector_audit.json` or `typed_ops.json` adds the node rows the node's equality tests read (`typed.rs` row, `guard.rs` rule); the node's round keeps the job kinds and NODE-JOB-30. So Tasks 2 and 22 edit those node rows | [PQP-124](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-124) | 2, 22 |
| 12 | (a) | No other marker: a deposit's delivery reads its leaf from the deposit record (`status`, `leafIndex`); only a change's delivery (`depositNo = 2^64 − 1`) carries its own leaf index, `2^32 − 1` included | [PQP-9](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-9) | 10–13, 21 |
| 13 | (a) | Changed: the delivery check runs before the statement and the proof, as in PQP-20 and PQP-24 | [PQP-26](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-26), ARCH-POS-31's Change of 2026-12-06 | 13 |
| 14 | (a) | Confirmed: both hash libraries of the set in each kind's link closure, deployed once per set and shared by the four kinds | [PQP-4](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-4) | 4, 27 |

**Still the owner's:** the `UARegistry` size at Task 25 (237 B to its line and 542 B in `UARegistryAuxLib`,
against ZAP-54's estimate of about 1.5–3 KB for the payment KEM record), in "Size and gas" above. **Sketch running,
the owner decides on the numbers** (owner 2026-12-06): the sketch is on branch `registry-size-sketch`, run ahead of
Task 25; no lever is chosen here or there. One more rule moved with these answers, from the Zether
plan's question on paging: a paged view with `count > 100` reverts `PageTooLarge(uint256 n)`
([PQP-42](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-42); Task 21).
