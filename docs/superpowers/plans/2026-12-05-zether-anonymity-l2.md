# Zether anonymity, L2 (contract) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-05). The spec is SPECIFIED; nothing here is built. Every verifier, Σ link,
library and entry this plan builds is **UNAUDITED** until an AI audit round covers it at its commit
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool on BLS12-381
(EIP-2537); no PQZ rule, set or gate applies, and the PQZ pool's contract layer has its own plan.

**Goal:** build layer L2 of the Zether anonymity design on EVM: the token property `zetherPool` on kinds 2, 3, 10 and
11, its state, its seven entries and views, the Solidity verifiers (PLONK / KZG with the commit-and-prove column, the Σ
links, the opening proofs of knowledge), the verifying-key libraries, the shared Zether code changes, the env's fifth
dependency, the deploy, and the gas rows. It builds **none** of the three pieces shared with the PQZ design (the two
pool fields of `ConfidentialConfig`, the router release with both exclusion ops, the payment KEM record): those are
Part S of the PQZ pool's L2 plan, on branch `pool-shared`, and this plan consumes them
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-05).

**Architecture:** the pool state lives in the token, in the ERC-7201 namespace `scaas.zether.pool`; every entry and
view is declared on the token's face ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)) as a forwarder into the kind's
pool body module `<Kind>O` (CTR-TOK-0030's Change of 2026-12-06, controller call 10), whose `onlyDelegated` entry calls
a linked external library `ZetherPoolLib` (the bodies, the trees, the Σ links), which calls a second linked library
`PoseidonBls` once per tree update (the overview's §17 Q1, answered by the owner). The PLONK verifier and the linked
key libraries form the release's **pool verifier set**, one contract the token reaches through its env's verifier
references, as it reaches the transfer and burn verifiers (ZAP-0009). L1 has no file and no build: verification is
EIP-2537 on the chain, so the Solidity verifiers and key libraries are this layer's (ZAP-0071).

**Tech stack:** Foundry 1.9.0, solc 0.8.38, Amsterdam, `isolate = true`; the face generator
`smartcontracts/evm/script/modules/gen_faces.py`; Rust 1.100.1 for the two generator extensions in
`clients/zether-prover/pool/`; Node 26 for the `clientkeys` vector rows; Python 3 stdlib for the mutant runner.

**Spec (the authority):** [L2 contract](../specs/2026-11-30-zether-anonymity-contract.md) (ZAP-0001 … ZAP-0026, ZAP-0044 …
ZAP-0048, ZAP-0054, ZAP-0055, ZAP-0061 … ZAP-0063, ZAP-0066, ZAP-0069, ZAP-0072, ZAP-0084, ZAP-0085). Read with it: the
[overview](../specs/2026-11-30-zether-anonymity.md) (§0 ZAP-0071 build order (b), §1 rulings, §2 shared code, §14
ZAP-0079, §18 ZAP-0080), the [core](../specs/2026-11-30-zether-anonymity-core.md) for what the verifiers check (ZAP-0035 …
ZAP-0040, ZAP-0064, ZAP-0065, ZAP-0067, ZAP-0070, ZAP-0073), the [L0 plan](2026-12-02-zether-anonymity-l0.md),
[zether.md](../../contracts/zether.md), [ARCH-POS-0038](../../decisions/ARCH-POS-0038.md),
[CTR-GOV-0034](../../decisions/CTR-GOV-0034.md) and the [public-wraps spec](../specs/2026-12-04-public-wraps.md) (PWR-0002,
PWR-0011). The spec is not reopened here: a task cites a rule by id and does not restate it. Where the spec is silent the
plan lists a question (§ Questions) and invents no design.

**Branch:** `zether-pool-l2`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`,
then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after `git diff --cached
--name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner says so.

## Prerequisites

Nothing in this plan starts before the first two hold.

**Ruling (owner 2026-12-06):** Tasks 1–12 start before Prerequisites 1–2 hold (L0 not yet merged into `dev`), to save
time; the risk that an L0 interface still moves and a task is redone is accepted. Tasks 13 onward still wait for
Prerequisite 3.

1. **Branch `core-l0-spec` is merged into `dev`.** Every pool build waits for it (owner 2026-12-02). It is not in `dev`
   on 2026-12-05.
2. **L0 is merged into `dev` and reviewed clean** (build order (b), ZAP-0071). State on 2026-12-05: L0 Tasks 1–9 are
   built on branch `zether-anonymity-build` (head `61e736a25`), Task 10 is uncommitted in its work tree, the withdraw
   tasks are stopped for the O4 watch-only revision (the L0 plan's "Rework of the tasks built before O4"), and nothing
   is merged. This plan consumes the reworked L0 only: the key chain moves every withdraw circuit, key and proof row.
3. **Part S of the PQZ pool's L2 plan is merged into `dev`** (review X-1): branch `pool-shared`, that plan's Tasks 2,
   3 and 25 and its Task S-end, whose merge commit is this prerequisite. Part S waits only for `core-l0-spec`; it
   does not wait for the PQZ L0, L1 or calibration, and neither does this plan. What each task here reads of it:

   | Part S task (PQZ plan) | What it lands | Read here by |
   |---|---|---|
   | Task 3 | `IFactoryToken.ZetherPoolConfig` and `PqzPoolConfig` (both declared in `IFactoryToken.sol` and nowhere else), `ConfidentialConfig.pqzPool` / `.zetherPool` in every layer, ZAP-0001's rules for the Zether kinds on a release that builds no pool, the node's row with `mode` required, `test/v2/PoolConfigField.t.sol` | Tasks 13, 14 |
   | Task 2 | the router release with `mtxZetherPoolExclude`, its typehash, the constant of the forwarded Zether selector, the `typed_ops.json` rows, both `gov_router` node rows, the op's gas pin and rows measured over a stub target ("router and stub target") | Tasks 24, 25; Task 32 measures the op on the real token and replaces those rows, old → new (review R2-2) |
   | Task 25 | the payment KEM record for both families (`setPaymentKemKey`, `setPaymentRequest`, `paymentKems` at registration, the fourth registry library) | Tasks 28–30 (a check), 32 (the family-1 gas row is read, not measured again) |

   Tasks 1–12 read nothing of Part S and may start before it; Tasks 13, 14 and everything after wait for its merge.
4. **The release keys exist** (L0 Task 17 Step 3): keys generated from the published EIP-4844 transcript, pinned by
   `POOL_TRANSCRIPT_SHA256` (owner 2026-12-06, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change, no
   contribution of ours). No ceremony, operator step or contribution is waited for: the controller pins the 2^15
   sub-transcript as published and runs the key generator. What that step leaves: the key rows with `"srs":
   "release"`, `POOL_KEY_DIGESTS[0..18]` and the 19 release proof rows. Only Task 9 Step 7 (the key libraries under
   `src/`), Tasks 31–34 and 36 read them; every other task runs on the test-SRS harness under
   `test/`, as ZAP-0009 allows.
5. **L0 Task 16 is closed** by the owner's rulings of 2026-12-06 ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s
   Changes, the last one [`zether-deposit-lego-planned`](../../decisions/ARCH-POS-0031.md#zether-deposit-lego-planned)): CP-PLONK
   (circuit 18) is the deposit proof system built now; LegoGroth16 (circuit 19) stays specified and PLANNED, built in
   a round of its own. A release has 19 keys (16 withdraw, 2 ragequit, 1 deposit); the pool config keeps its seven
   fields, `depositProofSystem` included, and a `CUSTOM` creation naming 1 reverts `DepositProofSystemNotBuilt()`
   (ZAP-0002; answer 3).

**Build order (b), as it binds this layer:** the contract is built after L0, and the verifying-key libraries and
every proof-carrying test are in from its first merge. No task below merges a pool entry tested only on stubs: each
entry task names the L0 proof rows it verifies.

## Global Constraints

- AGENTS.md in full, "Smart contracts (EVM)", "Security", "Machine" and "Verify" above all.
- Heavy commands (`forge`, `cargo`, `anvil`, `npm`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop.
- **No timing and no gas calibration by an agent.** Forge gas under `isolate = true` and receipt gas only; the prover
  figures of ZAP-0048 are the owner's run.
- **Gas pins move only with old → new figures in the commit body.** `size-baseline/` is a ratchet; a moved row
  names its reason.
- **Size: measure, then stop.** The split the owner approved is the overview's §17 Q1: state in the token, the bodies
  in one linked library, Poseidon in a second, the keys in linked key libraries; and, since Task 1's sketch (owner
  2026-12-06, controller call 10), the pool's entries and views in one body module per kind, `<Kind>O`. **Any other
  split or size lever is the owner's**: a task whose contract crosses its form's T-1 line (`scripts/size_gate.py`: release 35,386 B, module
  35,570 B, library 35,694 B, plain 35,286 B) stops, reports the measured sizes and the candidate lever from
  `docs/research/evm-size-levers.md`, and waits. The plan decides no split.
- **No `fallback()` routing** (ARCH-POS-0029): every pool entry and view is in `IZetherToken`'s ABI and, on each face of
  the kinds the spec names for it (Part E), a declared forwarder into the kind's module O, the calldata passed
  through; the bodies stay in the linked external library.
- **Storage layout and typehashes are pinned**: `test/v2/layout/namespaces.json` for `scaas.zether.pool`; a
  `*TypehashIsPinned` test for every typed struct.
- **EIP-8037:** a transaction fits only if regular ≤ 2^24 where EIP-7825 applies and regular + state ≤ the block
  limit. No conclusion from `gas_used`.
- **No assumption about a chain:** the verifiers forward `gas()` (ZAP-0037); no fixed bound of one chain's EIP-2537
  prices.
- **Never lose ciphertext:** `R`, `R_w`, the auditor link and every delivery record stay in contract state (ZAP-0005,
  ZAP-0011, ZAP-0013); a test of each entry reads them back from state, never from an event.
- **No decryption oracle** (ARCH-POS-0013): no entry decrypts; the contract checks lengths, points and proofs only.
- **Explicit parameters:** named, typed parameters and typed EIP-712 as §5 writes them; the only `bytes` are a proof, a
  ciphertext, a key, a signature.
- Test keys from the insecure SRS live only under `test/`, never under `src/` (ZAP-0009). Every vector row made over it
  says `"srs": "test-insecure"`.
- Zether ≠ PQZ in code, tests and prose. Chain names `scaas-testnet` / "SCaaS testnet".
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files say "GENERATED by
  …, do not edit". No machine or temp path in a committed file (`mktemp -d` at run time, `<tmp>` in notes). Full
  output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-05-zether-pool-l2-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task chosen by
  `ZPL2_TASK=<n>`, record `runs/2026-12-05-zether-pool-l2-<n>-mutants.txt`. Each mutant names its killing test and that
  test's failure text; "killed elsewhere" is a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit (the
  code, its passing tests, the task's mutant list) is made first; Step 5's mutants run against that SHA; a survivor's
  fix is committed, then the mutants run again; the last commit, `<title>: mutants`, holds the record only.
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Smart contracts (EVM)" and the round rule (owner 2026-11-18: a task runs its own suites, its
mutants and every pin it moves; the full matrix runs once, at the round's end). The same recipes as the PQZ pool's L2
plan, for a change that is no PQZ change. **A pin an existing suite holds is moved by the task that moves it**, old →
new in that task's commit, at each set where it moves (review B-4).

- **G-zpool** (every task of Parts B–E): `cd smartcontracts/evm && ../../scripts/capped forge test --match-path
  'test/zether/pool/**'`.
- **G-kinds** (every task that edits a file a Zether kind inherits or links, or regenerates a face or module: Tasks
  2, 14–24, 26, 27, 31): at the default set the directories that hold Zether-kind pins, one run each,
  `../../scripts/capped forge test --match-path 'test/<dir>/**'` for every directory with a test that deploys a
  Zether kind: today `as`, `gas`, `governance`, `merge`, `metatx`, `modules`, `pqz`, `v2`, `wrap`, `zether`. The list
  is computed, not kept by hand, at the start of each task (`grep -rlE
  'NormalZether|WrappedZether|ZetherFixture|ZetherRegFixture|zetherEnv' test --include='*.sol' | cut -d/ -f2 | sort
  -u`, from `smartcontracts/evm`, less `helpers`, `legacy` and `research`), so a new directory is never missed (review
  R2-5; the PQZ plan's G-kinds is computed the same way); then `script/pqz/at-set.sh others sensitive` and `script/pqz/at-set.sh others modules` (no outer
  `capped`; gas pins move with bytecode, and a missed per-set pin once hid a red). With it: `python3
  script/modules/gen_faces.py --check`.
- **G-default** (Tasks 2 and 13, which edit code every Zether token or the factory reaches): every forge directory at
  the default set, one directory per call, then `others sensitive` and `others modules`. It contains G-kinds.
- **G-size:** `T=$(mktemp -d); ../../scripts/capped forge build src --sizes --json > "$T"/sizes.json; python3
  ../../scripts/size_gate.py "$T"/sizes.json size-baseline`.
- **G-pool** (the L0 crate, for the two generator extensions): the L0 plan's R-pool and R-pool-lint.
- **G-ck:** `cd clients/clientkeys && ../../scripts/capped npm test`.
- **G-node-eq** (every task that moves `selector_audit/`): the node's equality tests, `cd scaas-node &&
  ../scripts/capped cargo test -j 2 --lib -- guard::tests typed::tests`. **G-node** (Tasks 13, 26): `cd scaas-node &&
  ../scripts/capped cargo test && ../scripts/capped cargo clippy --all-targets -- -D warnings` (the whole suite needs
  6 GB, alone).
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language.
- **G-round:** Task 34.

**What every task that adds an entry or links a library also moves** (controller call 11; a task leaves its gates
green; reviews B-2, B-3): (a) the entry's `entries.json` rows for its kinds (Part E: all four, `poolExclude` and `poolAssocRoots` kinds 10 and
11 only), group `O` (controller call 10), and
the regenerated faces and modules (the face's declared forwarder and the entry of `<Kind>O`), with every size row the
commit moves, old → new; (b) its `selector_audit/` row in ZAP-0084's class, with the node rows the node's
equality tests read (the `typed.rs` row and its `guard.rs` rule, or the `NOT_ROWS` line with its reason where the test
takes one; ZAP-0084's clarification of 2026-12-06), then G-node-eq; (c) a library linked into a kind for the first time
joins `Catalogue.closureLibs` and `LinkClosure.t.sol`'s names in that commit. Tasks 26 and 31 keep the both-ways and
release checks over the whole.

## Review Focus

1. **A public input, evaluation or Σ scalar `≥ r` accepted** (the transcript hashes raw bytes, the linearisation
   reduces): `nullifiers[nf + r]` is a fresh slot and the note is spent twice. Tasks 7, 8, 10 verify L0's live forged
   rows (`aliasNullifier`, `aliasPermNext`, `aliasCpEval`) through the real verifiers; Task 19 adds the double spend
   through the entry.
2. **A precompile answer of the wrong length read as zeros** ("success, empty" makes every G1MSM the identity and
   passes the pairing): Task 7's `PrecompileMissing` tests on a twin whose precompile addresses are empty accounts.
3. **A starved support probe turning the pool off for the token's life** (ZAP-0002, PWR-0002): Task 11's sweep over every
   gas limit, direct and relayed, and Task 14's creation sweep.
4. **A deposit's `(t, transferProof)` reused by a plain transfer entry, or a plain transfer credited to `H_pool`**
   (ZAP-0005's invariant): Task 2's and Task 18's copied-pair negatives, both transfer entries.
5. **A payout that breaks `balanceOf(SHIELD_POOL) == totalShielded · shieldScale`** (a relayer or recipient equal to
   `SHIELD_POOL`, `UA_POOL` or the token; a fee paid without the subtraction): Task 19's `PoolPayee` vectors and Task
   27's invariant handler over every entry and both ragequit sources.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `smartcontracts/evm/src/zether/{ZetherVerifier,ZetherLib,ZetherStatements}.sol` | the pool `opTag`s, the pool statement builder, the decoy-floor exemption, the sink as receiver key (overview §2) | 2 |
| `smartcontracts/evm/src/zether/pool/PoseidonBls.sol` | linked library: `hash2` and the per-update tree calls (ZAP-0027's Solidity side) | 3 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolStore.sol` | the `scaas.zether.pool` namespace: one struct, one accessor | 4 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolTypes.sol` | constants: tags, purposes, type strings, typehashes, lengths, errors' home is the interface | 5, 16 |
| `smartcontracts/evm/src/zether/pool/IZetherPool.sol` (inherited by `IZetherToken`) | structs, entries, views, events, errors | 5 onward |
| `smartcontracts/evm/src/zether/pool/ZetherPoolLib.sol` | linked library: trees, derivations, Σ links and PoKs, the entry bodies, the views | 4–6, 10, 14–26 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolVerifier.sol`, `IZetherPoolVerifier.sol` | the pool verifier set: PLONK verify, the per-element checks, the support probe, `probeGas()`, the digests | 7, 8, 9, 11 |
| `smartcontracts/evm/src/zether/pool/keys/ZetherPoolKeys*.sol` (generated) | the release key libraries | 9 |
| `clients/zether-prover/pool/src/{keys.rs,bin/zether-pool-setup.rs,bin/zether-pool-vectors.rs}` | the Solidity key-library writer; the entry-bound rows; their release form (Task 31 Step 0) | 9, 18–24, 31 |
| `smartcontracts/evm/src/factory/{IFactoryToken,ChainEnvCode}.sol` | `ENV_ZETHER_POOL`, `MAX_DEPS = 5`. `ZetherPoolConfig` and the two pool fields are declared in `IFactoryToken.sol` by Part S (PQZ plan Task 3) and nowhere else | 13 |
| `smartcontracts/evm/script/modules/{entries.json,gen_faces.py}`, the generated `*ZetherToken*.sol` and `src/regulated/*Zether*` faces and modules | the declared forwarders of kinds 2, 3, 10, 11 and their pool body modules `<Kind>O` (group `O`, id 13; added by Task 14) | 13–26 |
| `scaas-node/src/typed.rs`, `clients/ua-rs/src/factory.rs`, `clients/clientkeys/src/factory.js`, `smartcontracts/vectors/factory/create3_kat.json`, `docs/node/job-api.md` | the env cap's copies (the `TokenConfig` encoding is Part S's) | 13 |
| `scaas-node/src/{typed,guard}.rs` | the node rows each pool `selector_audit/` row forces (ZAP-0084's clarification) | 17–24, 26 |
| `smartcontracts/evm/test/governance/GovRouterZetherPool.t.sol` | the token pinned against Part S's router release (no router source here) | 25 |
| `smartcontracts/evm/test/zether/pool/*.t.sol`, `test/zether/pool/harness/` | the tests; the test-SRS key libraries, the verifier-set twin, the fixture | every task |
| `smartcontracts/vectors/zether-pool/{typed,create,entries,delivery}.json` | ZAP-0079's rows this layer adds | 14, 16, 18–22 |
| `smartcontracts/evm/test/v2/layout/namespaces.json`, `test/v2/LinkClosure.t.sol`, `test/vectors/selector_audit/`, `size-baseline/` | pins, each moved by the task that breaks it (controller call 11) | 4, 9, 14, 17–24, 26 |
| `smartcontracts/evm/script/{DeployBase.sol,KindModules.sol,ZetherE2E.s.sol,verify-blockscout.sh}`, `test/helpers/Catalogue.sol` | deploy, link, the digest refusal, the fit check (`closureLibs` moves at Task 14) | 14, 31 |
| `smartcontracts/evm/test/gas/SdkGasConfZetherPool.t.sol`, `clients/scaas-sdk/gas/{inputs.json,reference/}`, `smartcontracts/evm/test/vectors/sdk_gas/` | the gas rows of ZAP-0080 | 32 |
| `docs/contracts/{zether,token-wrappers}.md`, `docs/node/job-api.md`, `docs/decisions.md` | the rules written in, status tags | 33 |
| `smartcontracts/evm/script/onchain/{ZetherPool.s.sol,zetherpool.sh,groups.json,sched.py,matrix.sh,notrun.json,verifiers.py,README.md}` | the pool group of the on-chain run (`script/onchain/matrix.sh`) and its coverage (controller call 30) | 36 |

## Controller calls (the owner may override each)

1. **Names and homes.** `ZetherPoolLib`, `PoseidonBls`, `ZetherPoolVerifier`, `ZetherPoolKeys<letter>`, the directory
   `src/zether/pool/`, the interface `IZetherPool` inherited by `IZetherToken`. The spec names the roles, not the files.
2. **The pool verifier set is one contract with the key libraries linked into it.** It answers
   `verify(uint8 circuitId, uint256[] calldata publicInputs, IZetherToken.G1[] calldata cCp, bytes calldata proof)`
   (reverting `BadProof` or `PrecompileMissing`), `keyBytes(uint8 circuitId) returns (bytes memory)` (ZAP-0009's digest
   preimage, served from the key library's own words), `POOL_KEY_DIGESTS(uint8) returns (bytes32)`,
   `POOL_TRANSCRIPT_SHA256()`, `isSupportedOnThisChain()` and `probeGas()`. The token's `initialize` computes
   `sha256(keyBytes(id))` for its four keys and compares with `POOL_KEY_DIGESTS(id)` (`PoolKeyDigest`), so the token,
   not the library's report, is the check (ZAP-0009). The spec fixes this behaviour and not the signatures (Question 4).
3. **The fifth env dependency.** `ChainEnvCode.MAX_DEPS` is 4 and the Zether kinds use all four positions
   (`ENV_ZETHER_TRANSFER` … `ENV_ZETHER_DISCLOSURE`). ZAP-0009 says the pool body reaches its verifiers "through the
   implementation's verifier references", so Task 13 raises `MAX_DEPS` to 5 and adds `ENV_ZETHER_POOL = 4`; "the
   release publishes its pool verifier set" (ZAP-0002) is `deps.length == 5` with a non-zero fifth entry. This touches
   the factory's env check and every clone's appended env. Confirmed by the owner 2026-12-06 (Question 1's answer).
4. **The two pool fields are Part S's** (PQZ plan Task 3; [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of
   2026-12-05; review X-3): `ZetherPoolConfig` is declared in `src/factory/IFactoryToken.sol`, beside
   `ConfidentialConfig`, and nowhere else; no file under `src/zether/pool/` or `src/pqz/` declares it. This plan adds
   no field and moves no reader of `ConfidentialConfig`; Task 14 turns the Zether field's rules from "no pool built"
   into ZAP-0002's.
5. **The Σ links and opening PoKs are verified in `ZetherPoolLib`** (ZAP-0073's table). If the library crosses its line,
   the task stops for the owner (Global Constraints); the plan names no second library.
6. **Entry-bound proof rows are generated in two steps**, as `ZetherStateVectors` does today: a forge fixture test
   writes `entries-fixture.json` (chain word, token address from a fixed CREATE3 salt, domain separator, `H_pool`,
   `poolId`, the depositor's counters, the registry keys), `zether-pool-vectors entries` reads it and writes
   `smartcontracts/vectors/zether-pool/entries.json` (each row's statement digest computed from the contract spec's
   type strings, `"ctxSource": "call"`, one seed per call), and the forge entry tests read that file and first assert
   their own token address and digests equal the row's. The hidden deposit's row also carries the transfer proof made
   by `zether-prover` under the pool `opTag` (L0 Task 4). No L0 row is replaced (the L0 plan's controller call 6).
7. **Tests live under `test/zether/pool/`**, inside the existing forge directory `test/zether`, so the per-directory
   gates and CI pick them up without a new matrix cell.
8. **ZAP-0054 is Part S's** (PQZ plan Task 25, both families). Tasks 28–30 here are one check that the registry
   release is in `dev`; no registry file is edited by this plan.
9. **This layer builds ZAP-0002 and the resolution of ZAP-0001 itself** (the public-wraps plan's open point 2), so that
   plan's Task B1 shrinks, for the Zether half, to its spec's test 21 run on the real release, and takes Task 14's
   commit. **Its Task B2 waits for Part S's Task 3 commit**, not for a commit of this plan (review X-7): that commit
   is the struct's final shape and carries the node's row with `mode` required (`BAD_PAYLOAD: … mode: missing`). B2
   keeps the SDK's request naming (`pool: "default" | "custom" | "off"`), the `AUDITOR_BLIND_TO_POOL` warning **and
   the SDK's read of `poolOn()`** (tested against a token of this design's B1 commit, Task 14; until then against a
   stub), and nothing of the node: the same remainder the PQZ plan states. **Its Task B3 takes Task 27's commit** (review X-8):
   the kind 3 release with the pool's `initialize` and first writes exists there on the test-SRS harness, and B3
   measures the creation, which reads the four key digests' cost and no release key. Task 31's commit (the release
   keys) is needed only for the published release, not for B3's build.
10. **Pool rows take group `O`, a body module of their own per kind** (owner ruling 2026-12-06, recorded as a Change
    under [CTR-TOK-0030](../../decisions/CTR-TOK-0030.md);
    it replaces this call's first form, "pool rows take group `K`", of review B-5). Each pool entry and view is a row
    of `entries.json` in group `O` (`GROUP_ID` 13). The modules are `NormalZetherTokenO`, `WrappedZetherTokenO`,
    `NormalZetherRegulatedTokenO` and `WrappedZetherRegulatedTokenO`; the PQZ pool takes the same letter on its kinds.
    The face keeps declared forwarders only (ARCH-POS-0029: no `fallback()` routing): `_forward(_MO)` for an entry,
    `_forwardView(_MO)` for a view, the calldata passed through with no decode in the face. The module's entries are
    `onlyDelegated` and their bodies call the linked `ZetherPoolLib`. Not N (the owner chose O). Not K (K is "kept in
    the token"). No pool row goes into an existing body module.
    **Why** (`runs/2026-12-05-zether-pool-l2-baseline.txt`, Steps 3, 5 and 3c): with the rows as K forwarders every
    face gained 12,349–13,387 B; `WrappedZetherToken` ended at 36,808 B, 1,422 B over its release T-1 line (35,386 B),
    and `WrappedZetherRegulatedToken` at 41,713 B, 6,327 B over. With module O the faces are 22,051 / 28,645 / 26,086
    / 33,320 B (+4,236 to +4,994 B, about 170–190 B a forwarder) and the O modules 20,426 / 20,447 / 22,338 / 22,359 B
    over an empty library; every existing module is unchanged; every face and O module is under both lines. The
    narrowest is `WrappedZetherRegulatedToken`, 33,320 B: 2,066 B under T-1 and 274 B under T-2 (33,594 B). The
    forwarding adds one DELEGATECALL frame with the calldata and return copies, about 3.9 K gas measured on a view.
    **Stop:** a face or an O module still over a line after the real build: the numbers go to the owner; no other
    lever is tried.
11. **Each task moves the pins it breaks** (reviews B-2, B-4; the PQZ plan's controller call 10): `Catalogue.closureLibs`
    and `LinkClosure`'s names with the first link of a library (Task 14), the `selector_audit/` row and the node
    rows with each entry (Tasks 17–24), every gas pin of an existing suite with the bytecode that moves it, as "Gate
    recipes" lists. No pin waits for a later task.
12. **Existing suites get the pool off** (review B-6; the PQZ plan's controller call 11): the shared test env of the
    Zether kinds (`Catalogue`'s Zether env, `EnvKit`) keeps **four** dependencies, so every existing kind 2 / 3
    creation is a `DEFAULT` token on a release without a pool verifier set: pool off, no probe run, no pairing at
    creation, and its pins move only with bytecode. A test that wants the pool takes `PoolFixture`'s five-dependency
    env. Task 14 lists the files and pins this (`test_sharedZetherEnvHasFourDeps_poolOff`).
13. **One pre-check for the transfer's cheap checks** (review B-10; ZAP-0015's clarification): `accSeq`, `sendCounter`
    and `t.validUntilBlock` are checked by one internal function of `ZetherLib` that the transfer entries and the
    hidden deposit both call; `ZetherPoolLib` holds no copy. Task 2 extracts it with no behaviour change, Task 18
    calls it directly before ZAP-0015 (6).
14. **The hidden deposit's transfer proof is `zether-prover`'s, made in three passes** (2026-12-09, Task 18; controller
    call, the owner may override): the forge fixture writes the state (`entries-fixture.json`); `zether-cli
    pool-entries prepare` runs `prepare_pool_deposit` from each row's seed (statement, memo); the fixture computes
    `ZetherPoolDepositHiddenStatement`'s digest `D` from that statement with the library's own typed builder and writes
    it into the fixture; `zether-cli pool-entries prove` proves the same preparation under the pool `opTag` over `D`
    (`prove_pool_deposit` takes `D` as an input: no EIP-712 code in `zether-prover`) and writes
    `entries-transfer.json` with the opening `s`; `zether-pool-vectors entries` makes the deposit proof, Σ link and
    opening PoK from both files. No dependency between the pool crate and `zether-prover` (the L0 plan's call 1).
15. **`ZetherLib.transferPool`, a public entry of the library** (2026-12-09, Task 18; controller call, the owner may
    override): module O forwards the hidden deposit's `(t, transferProof)` to it (CTR-ZTH-0094's `_lib`, a declared
    entry, no fallback routing), and it calls `transferMultiWith` with the pool leg on (the sink key from the pool's
    store, the binding `D`). +412 B to `ZetherLib`, under its T-1 line (over T-2: a notice).
16. **The deposit key's bases B_1..B_3 are read from the tail of `keyBytes(18)`** (2026-12-09, Task 18; controller call,
    the owner may override): ZAP-0009's preimage ends `… ‖ (u8 role ‖ u32be j ‖ B_1) ‖ B_2 ‖ B_3`, the preimage whose
    digest the token checked at creation.
17. **One task per run for Tasks 18–20** (2026-12-09; controller call): Task 18 is committed and reported alone; the node
    `guard.rs` `open_rows` extension for the permissionless withdraw row is Task 19's.
18. **The withdraw's proof rows are the pool crate's, from a forge fixture of their own** (2026-12-09, Task 19; controller
    call, the owner may override): `PoolWithdrawFixture.t.sol` (`WITHDRAW_FIXTURE=1`) writes `withdraw-fixture.json`
    (three tokens W0 kind 2 `LINEAGE`, W1 kind 2 `CREATOR`, W2 kind 10 `LINEAGE`, all `ALL`; public deposits whose right
    pair is the pool crate's test owner's note), and `zether-pool-vectors withdraws` proves each row under key 0 or 4
    into `withdraw-entries.json` (`withdraws --check` in CI). The alias row is the honest row with `nullifier = nf + r`:
    `NotAField` precedes every read and the verify, so no second proof is needed (the verifier's own alias refusal is
    L0's `forged.json` row).
19. **Task 19 checks `aspRoot` under every mode** (2026-12-09, Task 19; controller call, the owner may override):
    ZAP-0020 (4) whole, `UnknownAspRoot` declared now: under `CHAIN_DERIVED` the association window, under `NAMED_ASP` the
    first `min(aspSeq, 30)` slots of `aspRoots` (Task 23 writes them; until then nothing is known, fail closed), and with
    association `aspRoot` the eighth public input. Tasks 23 and 24 add the writers and their tests.
20. **A relayer outside the pool ids takes the `PUBLIC` recipient rule's own error** (2026-12-09, Task 19; controller
    call, the owner may override): `PoolPayee` for `SHIELD_POOL`, `UA_POOL` and the token; an unregistered or
    non-SIGNING derived relayer reverts as `mtxUnshield`'s recipient would (`UANotRegistered`, `UAKindNotAccepted`).
21. **Gates batched after Task 27** (owner 2026-12-09; changed by the owner the same day: mutants run per task again,
    the lists of Tasks 19 and 20 run before Task 21): per task, red first, its own tests, its mutants, build and size
    gate; every forge directory, every gas pin and the other three sets run once, after Tasks 27 and 35 (the batch runs
    after Tasks 27 and 35, owner 2026-12-09: Task 35 moves `ZetherLib`); the full matrix at Task 34 on CI.
22. **The ragequit's rows, its hidden-source and excluded tests, and its leaf mutant** (2026-12-09, Task 20; controller
    call, the owner may override): `PoolRagequitFixture.t.sol` (`RAGEQUIT_FIXTURE=1`) writes `ragequit-fixture.json` over
    `PoolWithdrawBase`'s scenario (the same tokens and deposits), and `zether-pool-vectors ragequits` proves six rows under
    key 16 (`LINEAGE`) or 17 (`CREATOR`) into `ragequit-entries.json` (`ragequits --check` in CI). A hidden deposit's
    note has no known opening in the test rows, so the hidden-source test sets a public label's record to source 1 by
    `vm.store` (the proof binds neither source nor depositor); `test_excludedLabelAccepted` sets `excluded` by
    `vm.store` until Task 24 brings `poolExclude`. The plan's `rq-leaf-from-calldata` has no literal form (the entry takes
    no leaf): its mutant is `rq-leaf-from-record` (the leaf at the label's own `leafIndex`), killed by
    `test_changeNoteRagequit` (the change at leaf 4 under a label whose deposit is leaf 0); `test_leafReadFromState` stays
    (a never-inserted note claimed at a filled index: `BadProof`). `Groups.t.sol`'s stub walk runs one call frame per
    kind (`routeKind`): with the seventeenth O entry the single frame ran out of memory (`MemoryOOG`).
23. **The auditor link's rows** (2026-12-09, Task 21; controller call, the owner may override): `PoolLinkFixture.t.sol`
    (`LINK_FIXTURE=1`) writes `link-fixture.json` over `PoolWithdrawBase`'s scenario and one more token L (kind 2,
    `LINEAGE`, `ALL`, `auditorLink` on, the auditor bit 32, its key replaced once so the rows are made under epoch 1),
    and `zether-pool-vectors links` proves three rows under key 1 into `link-entries.json` (`links --check` in CI): the
    honest row, the value mismatch (`Forge.sigma_value`, `cp_value_mismatch_auditor`) and circuit 1's
    `forgedCpOnPublicRow` (`Forge.cp_on_nf`); a forged row must be refused by the reference verifier and carries its
    refusal. `withdraws` and `links` are one generator over a table of files. The link's bases are the key's last
    committed column, read from the tail of `keyBytes(id)` as controller call 16 reads the deposit's. The plan's
    `al-epoch-not-absorbed` is the link checked under a constant epoch, killed by `test_linkUnderCurrentKeyOnly`, whose
    second half brings the rows' key back under a later epoch (the key alone would not kill it).
24. **`ZetherPoolLib` over its library T-1 line (35,694 B) from Task 21 on** (owner 2026-12-09): no split until the last
    source task (26); the split is decided then, before the batch after Task 27; the size gate's `ZetherPoolLib` error
    is known until then. Its baseline row stays unmoved so the gate keeps showing it; any other contract crossing its
    T-1 line still stops the task. Task 21: 34,112 → 36,683 B; Task 22: 36,683 → 43,644 B; Task 23: 43,644 → 44,409 B; Task 24: 44,409 → 46,620 B; Task 26: 46,620 → 47,483 B; the split (call 32): `ZetherPoolLib` 47,483 → 33,738 B, `ZetherPoolSpendLib` 22,551 B (new).
25. **The hidden withdraw's rows and mutants** (2026-12-09, Task 22; controller call, the owner may override):
    `PoolHiddenFixture.t.sol` (`HIDDEN_FIXTURE=1`) writes `hidden-fixture.json` over `PoolWithdrawBase`'s scenario and
    four kind-2 tokens (H0 `FULL` / `BUNDLE`, H1 `NONE` / `COMPACT`, H2 `OPTIONAL` / `BUNDLE`, H3 `OPTIONAL` /
    `COMPACT` with the auditor link), and `zether-pool-vectors hiddens` proves seven rows under keys 8 and 9 into
    `hidden-entries.json` (`hiddens --check` in CI): one honest row per auditor mode (`OPTIONAL` with and without the
    copy), the linked row, the value mismatch (`Forge.sigma_value`, `cp_value_mismatch_credit`) and `other_key`, a
    credit under a key that is not the recipient's (the token's auditor key; the reference verifier refuses it before
    the proof, `Input`). The entry carries no recipient key, so the plan's `wh-key-from-calldata` is a key other than
    the registry's (the token's auditor key), killed by `test_recipientKeyFromRegistry` on `other_key`;
    `wh-total-lowered-by-credit` lowers `totalShielded` by one unit more than `fee`. The withdraw's checks (3) to (6)
    are one helper `_spendChecks` with the hidden `wMemo` as a third word below `r`; the link's Σ and its PoK split into
    `_linkSigma` and `_linkKeep`, so ZAP-0062 (9)'s order (link Σ, credit Σ, PoK `cCpW`, PoK `link.cCp`) holds; the
    relayer's rules of ZAP-0020 (2) are one helper `_relayerPayee` both withdraws call. Lists 19's
    `wd-nf-range-skipped`, `wd-zero-change-not-inserted` and `wd-regfeeto-skipped` retargeted to the shared or now
    repeated text (same mutation). `Groups.t.sol`'s stub walk sends 4,096 zero bytes (was 2,048): the hidden
    withdraw's static head is 99 words.
26. **The ASP root's entry, rows and mutants** (2026-12-09, Task 23; controller call, the owner may override): one
    library call `ZetherPoolLib.setAspRoot` makes ZAP-0026's checks in its order (the common checks, `PoolFieldForMode`,
    `AspSeq`, `NotAField`), pushes the root into slot `aspSeq mod 30` and emits `PoolAspRoot`, and returns `aspUA` and
    its digest; the token then checks `aspUA`'s signature (`requireAuthorized`, `PURPOSE_ZETHER_POOL`), a refusal
    reverting the push with the call. `PAUSE` is not checked (ZAP-0026 names only the common checks).
    `PoolFieldForMode()` and `AspSeq()` take no arguments. `PoolAspFixture.t.sol` (`ASP_FIXTURE=1`) writes
    `asp-fixture.json` over `PoolWithdrawBase`'s scenario and one kind-2 token A (`LINEAGE`, `NAMED_ASP`, `aspUA` bob, a
    registered Zether UA), and `zether-pool-vectors asps` proves one row under key 2 into `asp-entries.json` (`asps
    --check` in CI), the note's label at position 1 of the ASP tree over `[OTHER_LABEL, label₀]` (the generator reads a
    row's `aspLabels` and `aspIndex`; the withdraw rows now print the proof's `aspRoot`, 0 without association, so the
    files of Tasks 19, 21 and 22 are unchanged). A root without the label is the row's proof against another posted root
    (`BadProof`); the hidden withdraw's window check is one test on an unposted root. The plan's
    `asp-window-unbounded` keeps every root after the thirtieth out of the ring (the first thirty stay known);
    `asp-unwritten-known` scans all 30 slots whatever `aspSeq`. `ZetherPoolAspRoot` joins the typed tables
    (`typed_ops.json`, clientkeys, ua-rs, zether-prover, scaas-sdk `PLANNED`, node `TYPED`, `selector_audit` `SIGNED`)
    as Tasks 17, 18 and 20 did.
27. **The exclusion's entry, rows and mutants** (2026-12-09, Task 24; controller call, the owner may override): the
    token's body runs `freeze`'s pair (`GovernanceUse.use(FREEZE, _holderOnChain(FREEZE, chainUid_), 0)`), then one
    library call `ZetherPoolLib.exclude` makes the rest of ZAP-0025's checks in its order (`PoolDisabled`,
    `PoolFieldForMode`, `RefRequired`, `LabelUnknown`, `LabelExcluded`, `AssociationPathStale` in `_assocZero`) and its
    effects; `PAUSE` is not checked (ZAP-0045). `poolExclude` carries `freeze`'s guard (`nonReentrant`) and its
    `selector_audit` row `BIT(5)` / `MissingRole` on kinds 10 and 11. `poolAssocRoots()` returns the ring, the window
    count (roots pushed since the last restart: the current root is slot `(window − 1) mod 30`) and `assocEpoch`.
    `poolDeposits(from, n)` returns two arrays, the labels and their `ZetherPoolDepositRecord`s, a page past the end
    short or empty. `LabelExcluded()` takes no arguments. `PoolExcludeFixture.t.sol` (`EXCLUDE_FIXTURE=1`) writes
    `exclude-fixture.json` and `exclude-ragequit-fixture.json` over `PoolWithdrawBase`'s scenario and two kind-10
    tokens (`CHAIN_DERIVED`, ragequit on): X with `FREEZE` and three public deposits (`ρ = 0xC0 … 0xC2`), Y without
    `FREEZE`, `RECORD` and `FORCE` (the regulated config check couples them) and one deposit (`ρ = 0xD0`);
    `zether-pool-vectors excludes` proves two withdraw rows under key 6 into `exclude-entries.json` (note 0 under the
    three-label root, note 1 under the root with label 0 at leaf 0: a fixture `aspLabels` entry `null` is leaf 0) and
    `exclude-ragequits` one ragequit row under key 17 (note 0) into `exclude-ragequit-entries.json` (`excludes --check`,
    `exclude-ragequits --check` in CI). A limited holder of bit 5 is a contract (`RoleNotContract` on a regulated
    bit; any holder once [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md) is built). The plan's `ex-debit-kept-on-revert` is not expressible in the EVM and is recorded, not counted.
28. **The token against the merged router** (2026-12-09, Task 25; controller call, the owner may override): the test
    builds on Task 24's scenario (`PoolExcludeBase`, whose tree helpers `_leavesOf` and `_tree` move there from
    `PoolExclude.t.sol`) and the fixture's own `GovernanceRouter`, which the factory names. A regulated bit's holder
    has code, so the relayed holders of bit 5 are ERC-1271 wallets (`MockWallet`, each signing the router's digest with
    its owner's key): one with an unbounded grant whose uses are counted, one with an expiry, one with one use, one
    without the bit. The row's digest is reproduced by a `GovernanceRouter` deployed at the row's
    `verifyingContract` under the row's chain word (the domain's salt); the row's router calldata is read word by word
    (its static layout) and the forwarded call decoded on `IZetherPool`'s ABI; sent to the real token it is refused by
    the holder's word check (`ChainUidMismatch` naming the row's word) and, under the token's word, `LabelUnknown`. A
    `label` / `ref` swap inside the token keeps both refusals, so the plan's `ex-params-swapped` is killed by
    `test_relayedFreshOpLandsOnRealToken` only; the decode test still runs in its command.
29. **The ordered spend page and the surface tests** (2026-12-09, Task 26; controller call, the owner may override):
    `poolSpends(from, n)` returns `(ZetherPoolSpendRecord[] spends, uint64 spendCount)`, each position the `nf`, its
    `ZetherPoolNullifierRecord` (`withdrawMemo` in it), its `ZetherPoolCreditRecord` and its
    `ZetherPoolAuditorLinkRecord`, all zero where none, so one struct serves every spend kind. Every other view of
    ZAP-0066 was declared by its task, so `poolSpends` is the only new one. `PoolViews.t.sol` holds two contracts: the
    surface, the pages and the bound over Task 24's scenario (whose row helpers move into `PoolExcludeBase`), and the
    recovery over Task 22's (whose row helpers move into `PoolHiddenBase`); the scenarios are not combined, since each
    row's proof binds its token's address. A pool selector is a face ABI name starting `pool` or `mtxPool`. The UA path
    refuses a selector off `_uaAllowed` with `MtxSelectorNotAllowed(sel)` (the probe's control `mtxRollOver`). The
    `selector_audit/` table test is `SelectorAuditZetherTest.test_zetherPoolRowsAsZap0084`. The plan's
    `abi-exclude-on-plain-face` is a `poolExclude` stub in the generated kind-2 face: a row in `entries.json` alone moves no
    bytecode until the generator runs. The node rows are unchanged: no new non-view entry.
30. **The pool group of the on-chain run is in this round; "on-chain run" / "full CI run" wording** (owner
    2026-12-09; number 27 is left to Task 24's call, which its rows cite). Task 36 adds the group `zetherpool` to the
    on-chain run (`script/onchain/matrix.sh`) and runs it on `matrix.sh local` in this round; `matrix.sh
    scaas-testnet` with the group follows the next reset of the SCaaS testnet, the owner's call, outside this round.
    In text written from now on, "the on-chain run (`script/onchain/matrix.sh`)" names that run and "the full CI run
    (`ci-full`)" the CI one; "matrix" alone is not used for either. Files are not renamed and earlier tasks' wording
    is not rewritten.
31. **Task 31 builds release-key proofs for every pool entry circuit** (owner 2026-12-09: "Task 31 builds release-key
    proofs for every pool entry circuit (the on-chain run and later clients need them)"). Task 31 Step 0 gives every
    entry generator of `zether-pool-vectors` a release form, `release <entry>`, over the transcript pinned by
    `POOL_TRANSCRIPT_SHA256`, from fixture forms written from chain state: keys 18, 0, 4, 1, 8, 9, 2, 6, 16 and 17.
    Task 31's three-entry e2e and Task 36's group use it; Task 36's open item 1 is closed.
32. **`ZetherPoolLib` split by flow** (owner 2026-12-09, option 1 of the measured breakdown after Task 26).
    `ZetherPoolLib` keeps init, config and sink, the note tree, the public and hidden deposits, the ASP root, the
    exclusion and association tree, the deliveries and every `pool*` view. A new linked external library,
    `ZetherPoolSpendLib`, takes the public withdraw with its auditor link, the hidden withdraw with its credit, and
    the ragequit (`withdrawOpen`, `withdrawChecks`, `withdrawFinish`, `withdrawHiddenChecks`,
    `withdrawHiddenFinish`, `ragequitChecks`, `ragequitFinish` and their private helpers). Each entry calls one
    library and neither library calls the other. The shared Σ, PoK, point, tree, delivery and typed-digest helpers
    stay `ZetherPoolLib`'s internal functions, compiled into both (accepted); the six that were private become
    internal, and `poolOpen`'s checks become the internal `_poolOpen`. No `fallback()`: the faces and module O keep
    their declared forwarders (ARCH-POS-0029). `ZetherPoolSpendLib` joins the Zether kinds' link closure (deploy
    `_zetherLibs`, `Catalogue.closureLibs`, `LinkClosure`); it links `PoseidonBls` only (one DELEGATECALL, the change
    leaf's insert). The split is its own commit before Task 27. In it, the earlier mutant lists follow the moved
    text into `ZetherPoolSpendLib` (the runner's `_follow`), and list 18's signature edit is anchored on the
    deposit's own call (the ragequit's, since Task 20, reads the same line).
33. **The ledger invariant runs on the proved rows already made; the matrix on Tasks 19, 20 and 24's tokens** (2026-12-09,
    Task 27; controller call, the owner may override). No new rows are proved for the handler. `PoolInvariant.t.sol`
    holds two handlers. `PoolLedgerInvariantTest`, on `PoolHiddenBase`'s scenario (W0 … W2, H0 … H3), runs the withdraw
    rows of Task 19 (both legs), the hidden rows of Task 22 and the ragequit rows of Task 20 in any order, plus fresh
    public deposits (at most 8 per token, so the rows' roots stay in the window). Row 2's note is made a hidden source
    in `setUp`, as `PoolRagequit.t.sol` does, so both ragequit sources run. `PoolHiddenDepositInvariantTest`, on Task
    18's scenario, runs the hidden deposit rows; with a beneficiary, the inner fee leaves `acc` and `totalShielded`.
    A row refused in the order drawn changes nothing. The handler's model is per token: `ap` (the accounts' shielded
    units) and `live` (the notes). Each file has a fixed-order test that pins the accepted count of every kind, so a
    loader that refuses everything cannot pass. `test_payoutAboveShieldPoolReverts` drains W0's `SHIELD_POOL` balance by
    a slot write. `PoolRegulatedMatrix.t.sol`, on `PoolExcludeBase` with Task 20's rows, has these cells, each from a
    snapshot:
    - kind 10 (W2, with X for the exclusion): six states × five entries;
    - kind 2: `pause` and `freeze` refused, every entry open;
    - kind 10 without `FREEZE` (Y): `freeze` and the exclusion are `FeatureNotSet(5)`.
    The hidden entries' `PAUSE` and admission cells stay in their own files' tests (Tasks 18 and 22). The invariants
    run 16 × 24 (inline config, as `ZetherInvariant.t.sol`). Task 18's row helpers move into `PoolEntryBase`.

---

## Part A — shared Zether code

### Task 1: Baseline, the size sketch and the stop (no source change)

**Files:** Create `runs/2026-12-05-zether-pool-l2-baseline.txt`

**Consumes (L0):** nothing. **Closes:** the "measure first" of §10's caution (review B-15); no ZAP row. Accepted by
the owner as the measurement (answer 1 of the PQZ plan, 2026-12-06).

- [ ] **Step 1:** on the branch, run G-size and record the runtime size and the distance to its T-1 line of:
  `ZetherLib` (31,727 B today, library line 35,694), the four faces `NormalZetherToken`, `WrappedZetherToken`,
  `NormalZetherRegulatedToken`, `WrappedZetherRegulatedToken` and each of their body modules (the fullest today:
  `WrappedZetherRegulatedTokenZ` 31,167 B). The router and the registry are Part S's and are not measured here.
- [ ] **Step 2:** measure the spike through its external harnesses: `PoseidonHarness` and `VerifierHarness` of
  `test/research/zether-anonymity/ZetherPoolSpike.t.sol`, each less its harness shell (the two libraries' functions
  are `internal`, so their own artifacts hold no body and are not the figure; Codex B-16), and record both sizes (the spec's 33 KB Poseidon figure, against the library T-2 line 33,903 and T-1 line 35,694).
- [ ] **Step 3: the sketch** (controller call 10), in a scratch copy that is not committed: every pool entry and view
  of §5 and ZAP-0066 added to `entries.json` as a group `K` row for its kinds (Part E: `poolExclude` and `poolAssocRoots`
  on kinds 10 and 11 only), each stub forwarding into an empty
  `ZetherPoolLib`; `python3 script/modules/gen_faces.py`; `forge build src --sizes`. Record each face and each module
  with the rows, old → sketch, and its distance to its line.
- [ ] **Step 3c: the same sketch with the rows in group `O`** (owner ruling 2026-12-06, controller call 10; scratch
  only): `gen_faces.py` given group `O` (id 13), the four `<Kind>O` modules in `script/KindModules.sol`, every pool
  row a declared forwarder on its face and an `onlyDelegated` entry of the module calling the empty `ZetherPoolLib`.
  Record every face and every module, the new ones included, old → sketch, with its distance to its T-1 and T-2
  lines, the faces' init sizes, and the gas the forwarding adds on one view and one entry.
- [ ] **Step 4:** record the gas pins the round will move, with today's figures: the creation pins of kinds 2, 3, 10,
  11 and the `ZetherMulti` transfer pins.
- [ ] **Step 5:** **stop conditions, reported to the owner before Task 2 with the numbers:** a face or module over
  its line in the sketch (no other grouping is tried here); `ZetherLib` with less than 2 KB left for Task 2; Poseidon
  over the library T-1 line. Commit the record: `zether-pool L2 T1: size sketch and gas baseline`.

### Task 2: The transfer verifier and `ZetherLib` under the pool `opTag`s (overview §2)

**Files:** Modify `src/zether/ZetherVerifier.sol`, `src/zether/ZetherLib.sol`, `src/zether/ZetherStatements.sol`,
`src/zether/ZetherTypes.sol`; Test `test/zether/pool/ZetherPoolStatement.t.sol`

**Interfaces:**
- Consumes (L0 Task 4): `smartcontracts/vectors/zether-pool/transfer_pool.json` (the transfer statement under both
  pool `opTag`s, `envelopeBinding = statementDigest`) and `derive.json` (`H_pool`).
- Produces: `ZetherTypes.OP_POOL_DEPOSIT_HASH = keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH")`,
  `OP_POOL_DEPOSIT_BUNDLE = keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/BUNDLE")`; in `ZetherLib`, the multi-transfer
  path taking `struct PoolLeg { bool on; bytes sinkKey; bytes32 statementDigest; }` (name free, one parameter): with
  `on`, the one receiver key is `sinkKey` (no UA, no registry lookup), the statement's `opTag` is the pool tag of the
  token's mode, `bindingTag = keccak256("ZTX_V1_DIRECT")`, `envelopeBinding = statementDigest`, the decoy floor is not
  applied, the memo's `toUA_1 = bytes32(0)`, and no `pending` is credited (the credit stays in `R` only, ZAP-0016).
  `ZetherLib._preTransfer(t)` (name free): the one internal check of `accSeq`, `sendCounter` and
  `t.validUntilBlock`, extracted from the transfer path with no behaviour change and called by both transfer entries
  and, in Task 18, by the hidden deposit directly before ZAP-0015 (6) (controller call 13; review B-10).

- [ ] **Step 1: Write the failing tests:** `test_poolStatementEqualsVector` (the Solidity builder's bytes equal each
  `transfer_pool.json` row, HASH and BUNDLE); `test_verifierAcceptsPoolTags` (a row's proof verifies);
  `test_proofSystemIdMultiUnchanged` (the pinned id of today); `test_plainEntriesRefusePoolStatement` (the row's
  `(t, proof)` sent to `mtxConfidentialTransfer` and to `mtxConfidentialTransferCompact` reverts, both: no `pending`
  moves; ZAP-0005's negative vector, first half); `test_transferToSinkKeyRefused` (a plain transfer whose leg key is
  `H_pool`: `AccountNotRegistered`); `test_decoyFloorStillAppliesToTransfers` (a token with `minDecoyFee > 0`: a plain
  transfer under the floor still `DecoyFeeOutOfRange`); `test_existingTransferPinsUnchanged` (today's `ZetherMulti`
  vectors and statement differential byte-identical).
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/zether/pool/ZetherPoolStatement.t.sol'`. Expected
  red: `OP_POOL_DEPOSIT_HASH` undeclared.
- [ ] **Step 3: Implement.** The exemption is a parameter of the library's floor check, never a token-side skip (§2).
- [ ] **Step 4: Run** the file, then G-default and G-size. `ZetherLib` over its T-1 line: stop for the owner
  (the lever candidates are §10's caution and `evm-size-levers.md`); do not move code on your own.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=2`): `z2-tag-any-entry` (the verifier's pool tags accepted on the plain
  entries) killed by `test_plainEntriesRefusePoolStatement`; `z2-binding-zero` killed by
  `test_poolStatementEqualsVector`; `z2-floor-skip-always` (the exemption taken without `on`) killed by
  `test_decoyFloorStillAppliesToTransfers`; `z2-sink-credits-pending` killed by Task 18's `test_sinkNeverCredited`
  (listed there).
- [ ] **Step 6: Commit** `zether-pool L2 T2: transfer verifier and ZetherLib under the pool opTags`, the transfer gas
  pins old → new in the body.

**Closes:** overview §2's shared-code list; ZAP-0015 (7)'s four pool rules (the library side); ZAP-0005's first guard.

## Part B — libraries and state

### Task 3: `PoseidonBls` (ZAP-0027, Solidity side)

**Files:** Create `src/zether/pool/PoseidonBls.sol` (from the spike's, constants regenerated by L0's
`gen_poseidon.py`); Test `test/zether/pool/PoseidonBls.t.sol`

**Interfaces:**
- Consumes (L0 Tasks 2, 15): `smartcontracts/vectors/zether-pool/{poseidon,hash2}.json`.
- Produces: `library PoseidonBls { function hash2(uint256 tag, uint256 a, uint256 b) external pure returns (uint256);
  function insert(uint256 leaf, uint256 index, uint256[32] memory frontier) external pure returns (uint256 root,
  uint256[32] memory next); function rootOf(uint256 leaf, uint256 index, uint256[32] calldata siblings) external pure
  returns (uint256); }` and the tag constants (`NODE`, `LEAF`, `PAIR`, `ASSOC`, the rest by L0's numbering); the empty
  subtrees `z_0 … z_32` as code constants (ZAP-0007).
  **As built (T4, 7538bfa21):** `rootOf` returns `(uint256 root, uint256[32] memory nodes)`, `nodes[ℓ]` the path's node
  at level `ℓ` (`nodes[0]` the leaf): ZAP-0025's frontier rewrite (Task 4's `_assocZero`) needs them.

- [ ] **Step 1: Write the failing tests:** `test_hash2EqualsVectors` (every `hash2.json` row, every tag);
  `test_permutationKat` (`poseidon.json`'s KAT); `test_zerosEqualVector` (`z_i` and the empty root from L0's
  `trees.json`); `test_inputAboveRRefused` (`a ≥ r`: `NotAField`); `test_gas_hash2` (a pin, the spike's 84,978 as old).
- [ ] **Step 2: Run** the file. Expected red: file not found.
- [ ] **Step 3: Implement.** Levers of ZAP-0048 (optimized partial rounds with a KAT) only if Step 4 needs them.
- [ ] **Step 4: Run** the file and G-size. Over the library T-1 line: stop for the owner with the size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=3`): `pos-round-const-swap` (two round constants swapped) killed by
  `test_permutationKat`; `pos-tag-dropped` (`hash2` ignores the tag) killed by `test_hash2EqualsVectors`.
- [ ] **Step 6: Commit** `zether-pool L2 T3: PoseidonBls linked library with its KAT`.

**Closes:** ZAP-0027 (Solidity side); ZAP-0007's constants.

### Task 4: The namespace and the trees (ZAP-0004, ZAP-0007, ZAP-0012, ZAP-0069)

**Files:** Create `src/zether/pool/ZetherPoolStore.sol`, `src/zether/pool/ZetherPoolLib.sol` (tree functions only,
internal for now); Modify `test/v2/layout/namespaces.json`, `test/v2/Layout.t.sol`; Test
`test/zether/pool/ZetherPoolTree.t.sol`, `test/zether/pool/harness/PoolTreeHarness.sol`

**Interfaces:**
- Consumes (L0 Tasks 3, 15): `trees.json` (insert sequences with a frontier crossing, the roots, the rebuilt tree
  with one leaf at 0).
- Produces: `ZetherPoolStore.Layout` with **every** field of §4 in one struct, so the layout is pinned once: the
  resolved config and `poolOn`; `sinkKey`, `poolId`; `nextIndex`, `frontier[32]`, `leaves`, `roots[30]`, `rootCount`;
  `nullifiers`, `withdrawMemos`, `spends`, `spendCount`; `deposits` (three slots per label), `depositLabels`,
  `poolNonce`; `deliveries`, `deliveryCount`; `assocFrontier[32]`, `assocRoots[30]`, `assocEpoch` and its window
  count; `aspRoots[30]`, `aspSeq`; `auditorLinks`; `poolCredits`. Tree functions: `_insert(bytes32 leaf) returns
  (uint32 index)` (`NotAField`, `TreeFull` at `2^32`), `_rootKnown(bytes32)`, `_assocInsert(bytes32 label)`,
  `_assocRootKnown(bytes32)`, `_assocZero(uint32 i, bytes32 label, bytes32[32] calldata siblings)` (ZAP-0025's rewrite
  rule and window restart).

- [ ] **Step 1: Write the failing tests:** `test_namespaceRootIsPinned` (ERC-7201 of `scaas.zether.pool`) and the
  layout rows of every field; `test_insertRootsEqualVector`; `test_emptyRootKnownFromCreation`;
  `test_windowKeepsThirty` (root 31 pushes root 1 out; a slot never written is never known);
  `test_treeFullAtTwoPow32` (`nextIndex` set by `vm.store`: `TreeFull`); `test_leafAboveRRefused`;
  `test_assocZeroEqualsRebuiltTree` (the vector of a tree rebuilt with the leaf at 0, for an index on each side of a
  frontier entry); `test_assocZeroStalePath` (`AssociationPathStale`, nothing written);
  `test_assocWindowRestarts` (`assocEpoch + 1`, every earlier association root unknown).
- [ ] **Step 2: Run** the file. Expected red: `ZetherPoolStore` not found.
- [ ] **Step 3: Implement.** One `PoseidonBls` call per tree update.
- [ ] **Step 4: Run** the file and `test/v2/**`. Record the insert gas (ring full, filling, first) against §10's
  measured rows.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=4`): `tree-window-31` killed by `test_windowKeepsThirty`; `tree-no-full-check`
  killed by `test_treeFullAtTwoPow32`; `assoc-frontier-not-rewritten` and `assoc-frontier-always-rewritten` killed by
  `test_assocZeroEqualsRebuiltTree`; `assoc-window-kept` killed by `test_assocWindowRestarts`.
- [ ] **Step 6: Commit** `zether-pool L2 T4: scaas.zether.pool namespace pinned, note and association trees`.

**Closes:** ZAP-0004, ZAP-0007, ZAP-0012 (state and known roots), ZAP-0069 (the contract's `TreeFull`).

### Task 5: `H_pool`, `poolId`, labels (ZAP-0005, ZAP-0006, ZAP-0024)

**Files:** Create `src/zether/pool/ZetherPoolTypes.sol`, `src/zether/pool/IZetherPool.sol`; Modify
`ZetherPoolLib.sol`; Test `test/zether/pool/ZetherPoolDerive.t.sol`

**Interfaces:**
- Consumes (L0 Task 4): `derive.json` (`poolId`, `H_pool`, one hidden and one public label).
- Produces: `_sinkKey(bytes32 chainUid, address token) returns (bytes memory)` (`HashToCurve.hashToG1`, `msg =
  chainUid ‖ token(20)`, the DST of ZAP-0005); `_poolId(bytes32 chainUid, address token) returns (uint256)` (`>> 34`);
  `_label(bytes32 chainUid, address token, bytes32 depositor, uint8 source, uint64 nonce) returns (bytes32)` (`mod
  r`; `source` 1 hidden, 2 public); the constants `PURPOSE_ZETHER_POOL`, `R` (the group order).

- [ ] **Step 1: Write the failing tests:** `test_deriveEqualsVector` (the three derivations against `derive.json`);
  `test_poolIdBelow222Bits`; `test_labelBindsEachField` (one field changed at a time: another label);
  `test_sinkKeyDstPinned`.
- [ ] **Step 2: Run.** Expected red: `_poolId` undeclared.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=5`): `der-shift-32` killed by `test_poolIdBelow222Bits`; `der-label-no-source`
  killed by `test_labelBindsEachField`; `der-msg-no-token` killed by `test_deriveEqualsVector`.
- [ ] **Step 6: Commit** `zether-pool L2 T5: H_pool, poolId and label derivations`.

**Closes:** ZAP-0006, ZAP-0024, ZAP-0005 (the derivation).

## Part C — verifiers and keys

### Task 6: The test-SRS harness (keys and a verifier-set twin under `test/`)

**Files:** Create `test/zether/pool/harness/PoolTestKeys.sol` (generated from L0's key rows by a
script the task adds under `test/zether/pool/harness/gen_test_keys.py`, with `--check`); Test
`test/zether/pool/PoolHarness.t.sol`

**Interfaces:**
- Consumes (L0 Tasks 14, 15): `keys.json` rows with `"srs": "test-insecure"` for circuits 0–18.
- Produces: `PoolTestKeys` (the same interface the release key libraries have, Task 9) and the test-key
  verifier-set twin, nothing else. `PoolFixture`, which deploys a token of a chosen kind and pool config at the fixed
  CREATE3 salt of controller call 6, is Task 14's: its config type is Part S's and its fifth dependency Task 13's, so
  this task compiles before Part S (Codex X-14).

- [ ] **Step 1: Write the failing test** `test_testKeysCarryInsecureMarker` (the harness library's
  `srs()` answers `"test-insecure"`) and `test_noTestKeyUnderSrc` (a file scan of `src/` finds no digest of a
  test-SRS key row).
- [ ] **Step 2–4:** red (`PoolTestKeys` not found), generate, green; `gen_test_keys.py --check` in the test.
- [ ] **Step 5: Mutants:** none (no logic); the marker test is the control.
- [ ] **Step 6: Commit** `zether-pool L2 T6: forge-only test-SRS key harness`.

**Closes:** ZAP-0009's "test keys only under `test/`".

### Task 7: The PLONK verifier, circuits without a committed value (ZAP-0035, ZAP-0036, ZAP-0037, ZAP-0070)

**Files:** Create `src/zether/pool/ZetherPoolVerifier.sol`, `IZetherPoolVerifier.sol` (from the spike's
`PlonkVerifierBls.sol`); Test `test/zether/pool/PoolPlonk.t.sol`,
`test/zether/pool/harness/PoolVerifierTwin.sol` (precompile addresses as constructor immutables)

**Interfaces:**
- Consumes (L0): Task 5's transcript header KAT (`transcripts.json`, the 64-bit widths); Task 13's `forged.json`
  (`aliasNullifier`, `aliasPermNext`) and `points.json` (per element: valid, off the curve, off the subgroup, a
  coordinate `≥ p`, the identity); Task 15's `proofs.json` for circuits 0, 2, 4, 6, 16, 17 and the wrong-length rows.
- Produces: controller call 2's `verify` for `cCp.length == 0`; errors `BadProof()`, `PrecompileMissing()`.

- [ ] **Step 1: Write the failing tests:** `test_acceptsProofRows` (each of the six circuits);
  `test_transcriptHeaderEqualsVector`; `test_refusesAliasNullifier` and `test_refusesAliasPermNext` (`BadProof`; the
  rows L0 shows live); `test_refusesPointFixtures` (each defect at each PLONK point position, `BadProof`, with the
  valid element as the control); `test_g1AddOnlyPointThroughMsm` (the off-subgroup fixture of a point used only in
  G1ADD refused); `test_wrongLength` (1,983 and 1,985 bytes: `BadProof`); `test_precompileEmptyAnswer` (on the twin,
  each of `0x0b`, `0x0c`, `0x0f` an empty account in turn: `PrecompileMissing`, never accepted);
  `test_forwardsAllGas` (no fixed gas bound: the verify passes on a twin whose precompiles cost ten times more);
  `test_gas_verify` (a pin; the spike's 487,432 as old).
- [ ] **Step 2: Run.** Expected red: `ZetherPoolVerifier` not found.
- [ ] **Step 3: Implement.** Every public input, evaluation and field word `< r`; every point through G1MSM or the
  pairing; answer lengths checked before use.
- [ ] **Step 4: Run** the file, G-size (plain line).
- [ ] **Step 5: Mutants** (`ZPL2_TASK=7`): `pv-skip-pi-range` killed by `test_refusesAliasNullifier`;
  `pv-skip-eval-range` killed by `test_refusesAliasPermNext`; `pv-skip-one-point-msm` killed by
  `test_g1AddOnlyPointThroughMsm`; `pv-empty-answer-as-zero` killed by `test_precompileEmptyAnswer`;
  `pv-skip-length` killed by `test_wrongLength`; `pv-header-usize` (32-bit widths) killed by
  `test_transcriptHeaderEqualsVector`.
- [ ] **Step 6: Commit** `zether-pool L2 T7: PLONK/KZG verifier with the < r and per-element checks`.

**Closes:** ZAP-0036 and ZAP-0037's verify rules (PLONK part); ZAP-0035 and ZAP-0070's contract side.

### Task 8: The commit-and-prove column in the verifier (ZAP-0038, ZAP-0064's order)

**Files:** Modify `ZetherPoolVerifier.sol`; Test `test/zether/pool/PoolPlonkCp.t.sol`

**Interfaces:**
- Consumes (L0): Tasks 6, 7, 10 proof rows for circuits 18, 1, 3, 5, 7 (one column) and 8–15 (one or two);
  Task 13's `aliasCpEval`; L0 Task 6's `forgedCpNotOpened` (condition 1's fixture, made for this verifier: a
  column the opening does not batch); Task 12's `forgedCpOnPublicRow` as a control only; Task 15's `β` preimage rows (circuit 18, one two-column
  hidden circuit) and the `cCp` point fixtures.
- Produces: `verify` with `cCp.length ∈ {1, 2}` in ZAP-0064's order (`cCpW`, then `link.cCp`); proof lengths 2,016 and
  2,048 by `circuitId` (§10's table).

- [ ] **Step 1: Write the failing tests:** `test_acceptsColumnRows` (all thirteen circuits);
  `test_betaPreimageEqualsVector`; `test_refusesAliasCpEval`; `test_refusesCpNotOpened` (`forgedCpNotOpened`: `BadProof`; Codex B-11);
  `test_cpOnPublicRow_acceptedByPlonkAlone` (the control: L0 makes `forgedCpOnPublicRow` accepted by the PLONK
  reference alone and refused by the full reference, so this standalone verifier must accept it; its refusal is
  Task 10's, `BadOpeningPok`, and the full entry's on circuit 1 in Task 21, `BadAuditorLink`);
  `test_columnOrderMatters` (the two points swapped on circuit 15: `BadProof`); `test_wrongColumnCount` (a point
  supplied to circuit 0, none to circuit 18: `BadProof`); `test_cCpPointFixtures`; `test_lengthsPerCircuit`.
- [ ] **Step 2: Run.** Expected red: the column rows revert `BadProof` (length).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file and Task 7's.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=8`): `cp-skip-absorb` killed by `test_betaPreimageEqualsVector`;
  `cp-skip-eval-range` killed by `test_refusesAliasCpEval`; `cp-order-swapped` killed by `test_columnOrderMatters`;
  `cp-count-unchecked` killed by `test_wrongColumnCount`; `cp-no-batch-term` (the column's term dropped from the
  batched opening) killed by `test_refusesCpNotOpened`.
- [ ] **Step 6: Commit** `zether-pool L2 T8: CP column in the PLONK verifier`.

**Closes:** ZAP-0038's verifier side; §10's proof-length table.

### Task 9: Key libraries, digests and the `initialize` check (ZAP-0009)

**Files:** Modify `clients/zether-prover/pool/src/keys.rs`, `src/bin/zether-pool-setup.rs` (`keys --solidity <dir>`,
`keys --check` extended to the written libraries); Modify `ZetherPoolVerifier.sol`; Create (generated, Step 7 only)
`src/zether/pool/keys/ZetherPoolKeys*.sol`; Modify `test/v2/LinkClosure.t.sol`; Test
`test/zether/pool/PoolKeys.t.sol`, `clients/zether-prover/pool/tests/setup.rs`

**Interfaces:**
- Consumes (L0 Task 14): `keys()`, `preimage_plonk`, the key rows and digests; (L0 Task 17 Step 3, Step 7 only) the
  release rows, generated from the published EIP-4844 transcript and pinned by `POOL_TRANSCRIPT_SHA256` (Prerequisite
  4; no contribution of ours).
- Produces: controller call 2's `keyBytes`, `POOL_KEY_DIGESTS`, `POOL_TRANSCRIPT_SHA256`; per key library
  `keyDigest(uint8 circuitId)` (its own report); in `ZetherPoolLib`, `_checkKeys(uint8[4] memory ids)` reverting
  `PoolKeyDigest(uint8 circuitId)`; `circuitId` by ZAP-0009's formula as `_withdrawId(bool hidden)` and `_ragequitId()`
  from the stored config, `_depositId()` the constant 18. As built: `_checkKeys(IZetherPoolVerifier set, uint8[4]
  memory ids)`, the set a parameter (its env slot, `ENV_ZETHER_POOL`, is Task 13's); the set also answers `keyDigest`.

- [ ] **Step 1: Write the failing tests:** Rust `solidity_writer_roundtrip` (the written library's key words equal
  the key row); forge `test_keyBytesEqualPreimageVector` (every circuit 0–18, byte-equal to L0's preimage rows);
  `test_digestEqualsSha256` ; `test_circuitIdFormula` (the 16 withdraw ids, 16 / 17, the deposit 18 on every config);
  `test_oneTestLibraryInReleaseDigestSetRefused` (`PoolKeyDigest` at `_checkKeys`);
  `test_libraryReportingReleaseDigestOverOtherBytes_refused` (a twin library whose `keyDigest` answers the release
  digest and whose `keyBytes` are another key's: `PoolKeyDigest`; Codex B-18);
  `test_keyOfAnotherVariantRefused` (the key of circuit 0 served for circuit 2); `test_linkClosurePinned`.
- [ ] **Step 2: Run** G-pool `--test setup`, then the forge file. Expected red: no `--solidity` flag.
- [ ] **Step 3: Implement.** The grouping into libraries is measured, each under the library line, and pinned by
  `LinkClosure` pins (ZAP-0009: at least two); the grouping is ZAP-0009's own, not a new split.
- [ ] **Step 4: Run** both, G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=9`): `key-trust-report` (`_checkKeys` compares the library's own
  `keyDigest`, no `sha256`) killed by `test_libraryReportingReleaseDigestOverOtherBytes_refused` (an honest test
  library reports its own digest, so the other test cannot kill it); `key-id-no-assoc-bit` killed by
  `test_circuitIdFormula`; `key-check-three` (the deposit key skipped) killed by a `_checkKeys` row per key.
- [ ] **Step 6: Commit** `zether-pool L2 T9: key library writer, digests, the token's own key check`.
- [ ] **Step 7 (after Prerequisite 4: the controller's key generation from the published transcript, no operator
  step):** generate the libraries under `src/` from the release rows, run `zether-pool-setup keys --check` against
  the published EIP-4844 transcript whose hash is `POOL_TRANSCRIPT_SHA256`, verify the 19 release proof rows through
  `ZetherPoolVerifier` (`test_releaseProofRows`, counted, a missing id fails), G-size, and commit `zether-pool L2 T9:
  release key libraries` with the `size-baseline/` rows (new). As built: `ZetherPoolVerifier` is the release set
  itself (a concrete contract; the test twins override its key views), its `POOL_KEY_DIGESTS` a pinned 19 x 32-byte
  table; the writer emits one file a library (`ZetherPoolKeys.sol`, `ZetherPoolKeysPart0..2.sol`: the link-closure
  walker reads `out/<name>.sol/<name>.json`); every library fits its form's limits, so no `size-baseline/` row is
  needed.

**Closes:** ZAP-0009's keys (19: 16 withdraw, 2 ragequit, 1 deposit).

### Task 10: Σ links and opening PoKs (ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0070)

**Files:** Modify `ZetherPoolLib.sol`; Test `test/zether/pool/PoolSigma.t.sol`

**Interfaces:**
- Consumes (L0 Task 12, 15): `transcripts.json` (`st` after every absorb and the challenge of the four transcripts),
  `sigma.json` and `pok.json` (per role, one negative per equation), the Σ / PoK point fixtures of `points.json`,
  the `cp_value_mismatch_<link>` and `cp_out_of_span` rows (`forgedCpOnPublicRow` is made from the latter, on circuit
  1: `test_cpOnPublicRow_BadOpeningPok` refuses it here).
- Produces (internal, the structs of §5): `_verifyDepositSigma(...)` (`BadSigma`), `_verifyAuditorLink(...)`
  (`BadAuditorLink`), `_verifyCreditSigma(...)` (`BadCreditSigma`), `_verifyOpeningPok(uint8 role, bytes32
  proofHash, ...)` (`BadOpeningPok`); each takes the unreduced 32-byte statement digest.

- [ ] **Step 1: Write the failing tests**, per transcript: `test_<t>TranscriptEqualsVector` (every `st`, the
  challenge); `test_<t>Accepts`; `test_<t>RefusesEachEquation` (L0's negative per equation);
  `test_<t>RefusesScalarAboveR`; `test_<t>RefusesPointFixtures`; `test_<t>RefusesValueMismatch`; and
  `test_creditAllowsIdentityOnlyWhereNamed` (`a3 = a4 = O` and `cWa = dWa = O` without the auditor copy, refused
  elsewhere); `test_pokBindsRoleAndProof` (another role byte, another proof hash: refused);
  `test_zeroChallengeRefused` (by a harness that sets the transcript state).
- [ ] **Step 2: Run.** Expected red: `_verifyDepositSigma` undeclared.
- [ ] **Step 3: Implement.** As built: every Σ, PoK, credit and link point that is the identity is refused before the
  transcript and before any precompile, except the credit without the auditor copy (`cWa = dWa = a3 = a4 = O`, `zT = 0`,
  `Y_a` absorbed as `O`); with the copy, `a3 = O` or `a4 = O` is refused too, stricter than L0's reference, which leaves
  them to the equations (controller, 2026-12-06). `test_zeroChallengeRefused` tests the shared `_nonZero` check: no
  transcript state gives `e = 0`.
- [ ] **Step 4: Run** the file, G-size. `ZetherPoolLib` over its line now or later: stop for the owner.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=10`): one `sig-drop-eq-<t>-<k>` per equation, each killed by its row of
  `test_<t>RefusesEachEquation`; `sig-stmt-reduced` (the digest absorbed `mod r`) killed by
  `test_<t>TranscriptEqualsVector`; `sig-skip-scalar-range`; `pok-no-role`; `sig-identity-anywhere`.
- [ ] **Step 6: Commit** `zether-pool L2 T10: Σ links and opening PoKs with their transcripts`.

**Closes:** the Solidity side of ZAP-0039, ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0070; ZAP-0036's Σ rows.

### Task 11: The support probe, `probeGas()` and `ProbeGasLow` (ZAP-0037, ZAP-0002, PWR-0002)

**Files:** Modify `ZetherPoolVerifier.sol`, `IZetherPool.sol` (`error ProbeGasLow(uint256 gasLeft)`, the factory's
signature and selector); Test `test/zether/pool/PoolProbe.t.sol`, `harness/PoolVerifierTwin.sol` (floor 0, one
must-succeed call priceable)

**Interfaces:**
- Consumes (L0): nothing new (the probe's inputs are fixed curve points).
- Produces: `isSupportedOnThisChain() returns (bool)` (never `false` for gas), `probeGas() returns (uint256)` (a
  constant: the bisected floor + 10 %), the named caps of the refusal calls.

- [ ] **Step 1: Write the failing tests:** `test_probeTrueWithPrecompiles`; `test_probeFalseWithout0f` (the twin's
  `0x0f` an empty account: `false`, the chain's answer); `test_probeRefusalCalls` (a twin whose `0x0f` accepts an
  off-subgroup G1 or G2 input: `false`); `test_probeGasIsBisectedFloor` (re-derived on the twin with floor 0, plus
  10 %, equal to the constant); `test_probeUnderFloorReverts` (every gas limit below the floor: `ProbeGasLow`, never
  `false`); `test_mustSucceedFailureReverts` (the twin prices one must-succeed call above `probeGas()`:
  `ProbeGasLow`, cured by more gas); `test_noStipend` (the probe receives all the caller's gas).
- [ ] **Step 2: Run.** Expected red: `probeGas` undeclared.
- [ ] **Step 3: Implement.** No timing: the bisection is a forge search over gas limits, deterministic.
- [ ] **Step 4: Run** the file.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=11`; the public-wraps spec's M33 and M44 classes): `probe-no-floor`;
  `probe-must-succeed-as-false`; `probe-low-gas-return-false` (today's `ZetherVerifier` rule kept);
  `probe-floor-as-stipend`; each killed by the test of its name above.
- [ ] **Step 6: Commit** `zether-pool L2 T11: pool verifier set support probe, probeGas, ProbeGasLow`.

**Closes:** ZAP-0037's support check; ZAP-0002's probe rule (the verifier-set side).

### Task 12: LegoGroth16, circuit 19 — not in this round

LegoGroth16 is PLANNED (owner 2026-12-06, [`zether-deposit-lego-planned`](../../decisions/ARCH-POS-0031.md#zether-deposit-lego-planned)),
built in a round of its own; this task builds nothing. The creation refusal `DepositProofSystemNotBuilt()` on a
release without circuit 19's key is Task 14's (`test_custom_lego_DepositProofSystemNotBuilt`, beside the same
config at 0 accepted).

## Part D — the token property

### Task 13: The env's fifth dependency, cap 4 → 5 (ZAP-0009 "The slot"; CTR-TOK-0029's Change)

**Files:** Modify `src/factory/ChainEnvCode.sol` (`MAX_DEPS = 5`, the comment of `requirePresent`),
`src/factory/IFactoryToken.sol` (`ENV_ZETHER_POOL = 4` only: the structs are Part S's), `src/factory/OpenFactory.sol`
(no source edit: `publishTokenEnv` reads the constant; its bytecode, size row and release pins move),
`IOpenFactory.sol` (the comment), `test/v2/Factory.t.sol` (the test that holds the 4), `ZetherLib.sol`
(`validateEnv`: four or five), `clients/ua-rs/src/factory.rs` (`MAX_DEPS`), `clients/clientkeys/src/factory.js`,
`scaas-node/src/typed.rs` (`ENV_MAX_DEPS`), `smartcontracts/vectors/factory/create3_kat.json` (one five-dependency
env row added, the existing rows byte-identical), `test/v2/Create3Kat.t.sol` (`_envs()` gains the fifth row; it
writes the KAT file), `clients/zether-prover/src/bin/zether-read-balance.rs` (`deps <= 5`, its doc comment, its test:
five accepted from the new KAT row, six `None`; the cap's fifth copy, Codex B-13), `docs/node/job-api.md` and `docs/contracts/token-wrappers.md` (the
bound as stated there; review B-9); Test `test/zether/pool/PoolEnvCap.t.sol`

**Unblocked by:** Prerequisite 3 (Part S merged). Ruled by the owner 2026-12-06
([CTR-TOK-0029](../../contracts/token-wrappers.md#CTR-TOK-0029)'s Change).

**Interfaces:**
- Consumes (L0): nothing. Consumes (Part S, PQZ plan Task 3): `IFactoryToken.ZetherPoolConfig`,
  `ConfidentialConfig.zetherPool`, and `test/v2/PoolConfigField.t.sol`, whose Zether rows (`DEFAULT` and `OFF`
  accepted and off on kinds 2, 3, 10, 11; `CUSTOM` refused `ConfigFieldForOtherKind(4)`; `mode = 2` in `pqzPool` on a
  Zether kind refused; the field order) are that task's tests and mutants, not this one's (review X-4).
- Produces: `ChainEnvCode.MAX_DEPS = 5`, `ENV_ZETHER_POOL = 4`; `validateEnv` accepting four dependencies (no pool
  verifier set published) or five with code at the fifth.

- [ ] **Step 1: Write the failing tests**, each seen failing on the old cap: forge `test_envTakesFiveDeps`
  (`publishTokenEnv` of a Zether env with five dependencies) with its positive control (four accepted) and
  `test_envRefusesSix` (green before and after: the bound still binds); `test_cloneOfFiveDepsInitializes`;
  `test_validateEnvFourOrFive` (three and six `BadInit`, a fifth without code `BadInit`); `ua-rs`
  `chain_env_kat_rows` on the new KAT row and its six-dependency negative; `clientkeys` `create3.test.js` building
  the same row; the node's env-bounds test with five and with six.
- [ ] **Step 2: Run.** Expected red: `test_envTakesFiveDeps` reverts `EnvInvalid`; `test_cloneOfFiveDepsInitializes`
  reverts `EnvMissing`; `chain_env_kat_rows` gets `None` from `clone_env`; `create3.test.js` throws "at most 4 deps";
  the node answers `BAD_PAYLOAD` for five.
- [ ] **Step 3: Implement**, one commit with every copy of the cap; the KAT file regenerated by forge
  (`WRITE_CREATE3_KAT=true` on `test/v2/Create3Kat.t.sol`, which writes it; `clientkeys`, `ua-rs` and the reader only
  read it; Codex B-14), `git diff` showing the old rows untouched.
- [ ] **Step 4: Run** G-default (`OpenFactory`'s and every kind's runtime move with the constant: size rows, release
  pins and creation gas pins old → new, at each set where they move), G-size, G-ck, G-node, the `ua-rs` command of
  `ci.yml`'s header, `zether-prover`'s test (the reader's KAT test), G-docs. **Re-run `test/v2/PoolConfigField.t.sol` unchanged:** green before and after, since
  this task changes no rule of the two fields.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=13`): `env-cap-six` (`MAX_DEPS = 6`) killed by `test_envRefusesSix`;
  `env-cap-init-four` (`requirePresent` kept at 4) killed by `test_cloneOfFiveDepsInitializes`;
  `env-zether-any-count` (`validateEnv` without the count check) killed by `test_validateEnvFourOrFive`;
  `env-uars-cap-four` (`factory.rs` left at 4) killed by `chain_env_kat_rows`.
- [ ] **Step 6: Commit** `zether-pool L2 T13: env dependency cap 4 -> 5, ENV_ZETHER_POOL`, every moved pin old → new.

**Closes:** ZAP-0009's slot. ZAP-0001's field, order and other-design rows are closed by Part S (PQZ plan Task 3) and
re-run here.

### Task 14: Creation checks, resolution and what `initialize` fixes (ZAP-0002, ZAP-0003, ZAP-0001's `poolOn()`)

**Files:** Modify `ZetherPoolLib.sol` (`init`), `ZetherLib.sol` (the call from `init`, the probe no longer folded
into "unsupported"), `IZetherPool.sol`, `script/modules/entries.json` and the regenerated faces (`poolOn`,
`poolConfig`, `poolSink`, `poolId`, group `O`: the first pool rows, so **this task adds module O**, controller call
10), `script/modules/gen_faces.py` (group `O`, id 13), the four generated modules `NormalZetherTokenO`,
`WrappedZetherTokenO`, `NormalZetherRegulatedTokenO`, `WrappedZetherRegulatedTokenO`, `script/KindModules.sol` (each
of kinds 2, 3, 10, 11 lists its `<Kind>O`, and its libraries where it lists them; review B-2 (a)),
`test/modules/Groups.t.sol` (the pool rows' test), the `size-baseline/` rows the commit moves;
`test/helpers/Catalogue.sol` (`closureLibs` of kinds 2, 3, 10, 11
gain `ZetherPoolLib` and `PoseidonBls`; the shared Zether env stays at four dependencies; a release of each of the
four kinds pins its O module with the others), `test/v2/LinkClosure.t.sol` (the two names; the O module's pin);
Create `test/zether/pool/harness/PoolFixture.sol` (the token deployment over the test-key verifier set, the
five-dependency env); `test/v2/PoolConfigField.t.sol` (the Zether
`CUSTOM` row replaced, below); Create `smartcontracts/vectors/zether-pool/create.json` (written by the test); Test
`test/zether/pool/PoolCreate.t.sol`

**Interfaces:**
- Consumes (L0 Task 14, through Task 6's harness): the four key digests of the token's options; Tasks 5, 9, 11, 13
  here; Part S's `ZetherPoolConfig`.
- Produces: `ZetherPoolLib.init(IFactoryToken.ZetherPoolConfig calldata c, uint8 kind, ...)`; views `poolOn()
  returns (bool)`, `poolConfig() returns (IFactoryToken.ZetherPoolConfig memory)`, `poolSink() returns (G1 memory)`,
  `poolId() returns (uint256)`; errors `PoolDisabled()`, `PoolKeyDigest(uint8)` (`PoolConfigInvalid(uint8)` is Part
  S's).

- [ ] **Step 1: Write the failing tests**, one per creation vector of ZAP-0002, each written to `create.json`:
  `test_default_plainKinds_eligible_on` (kinds 2 / 3 over the five-dependency env: on, the all-zero defaults stored);
  `test_default_noVerifierSet_off` (four dependencies: accepted, `poolOn()` false);
  `test_sharedZetherEnvHasFourDeps_poolOff` (controller call 12: `Catalogue`'s env, every existing fixture);
  `test_default_kinds10_11_off`; `test_off_everyZetherKind`; `test_custom_refusal_<case>`, one per `CUSTOM` refusal
  of ZAP-0002 against an accepted config, in the list's order, with a two-fault row per neighbouring pair pinning the
  order (answer 9); `test_custom_lego_DepositProofSystemNotBuilt` (`depositProofSystem = 1`, nothing
  deployed, the same config at 0 accepted; answer 3); `test_custom_noVerifierSet_ConfigFieldForOtherKind` (four dependencies: `(4)`; this replaces
  Part S's `test_ownField_custom_refusedBeforePoolRelease` for the Zether kinds, which is edited to this case in
  `PoolConfigField.t.sol`); `test_custom_probeFalse_VerifierUnsupported`; `test_default_probeFalse_off` (no revert);
  `test_probeStarvedOrFailing_ProbeGasLow_bothModes`; `test_defaultCreationOverEveryGasLimit` (direct and through
  `mtxCreateToken`: the creation reverts or gives `poolOn() = true`, never false); `test_auditorDoesNotChangeDefault`
  (`auditorMode = FULL`: on, link off); `test_initFixes` (`H_pool`, `poolId`, the empty root in the window, the empty
  association root under `CHAIN_DERIVED`); `test_defaultBuildsAsCustom` (a release whose key digests do not match:
  `PoolKeyDigest` under `DEFAULT` too); `test_tokenWithoutPoolEntriesRevert` (each entry on a pool-off token:
  `PoolDisabled`, a row added by each entry task).
- [ ] **Step 1b: module O, each property with its test** (controller call 10; the plan states no signature):
  (1) **one group:** every pool row of a kind is in group `O`, `<Kind>O` holds the kind's pool rows and no other
  entry, no pool row is kept in the face and none is in another module, and no kind outside 2, 3, 10, 11 gains a
  module from this plan: `test_g_poolEntriesRunInO` in `test/modules/Groups.t.sol`, against a per-kind table in the
  test that each entry task extends with its rows (`poolExclude` and `poolAssocRoots` on kinds 10 and 11 only);
  (2) **the face only forwards:** each pool selector called on the face reaches `<Kind>O` and no other module, and
  the face returns the module's bytes: `test_g_everyStubForwardsToItsModule`, which walks `kindModuleNames`, so the
  four new modules are covered once listed; (3) **no direct call:** every entry of `<Kind>O` called on the module
  itself reverts `NotDelegated()`: `test_m_directCallRefused`; (4) **the module is the kind's:**
  `test_m_constructorChecksEveryModule` (a release with a missing or foreign O is refused) and
  `test_m_layoutEqualsTheKind` (O's storage layout is its kind's); (5) **O is last in `modules()`** (group ids in
  order, 13 after R's 12) and **pinned in the env after the libraries** with its code hash, its link references
  (`ZetherPoolLib`, and `PoseidonBls` through it) inside the closure: `test_envLibsEqualLinkClosure` and
  `test_linkClosureWithRegulatedLib` in `test/v2/LinkClosure.t.sol`, `test_moduleOpcodes` over O;
  (6) **the generator is the source:** `python3 script/modules/gen_faces.py --check` green, no generated file edited
  by hand; (7) **the size gate reads O as a module:** G-size lists each `<Kind>O` under the module lines (the form
  comes from `KindModules.sol`'s list). A count one of these tests pins moves old → new in the commit. The
  differentials of `test/modules/Diff*.t.sol` keep every existing row as it is: a pool row has no pre-split body, so
  where a differential would walk it, it is left out by its group, with that reason, and no existing comparison is
  weakened.
- [ ] **Step 2: Run** G-zpool. Expected red: a compile error, `poolOn` is not a member of `IZetherToken`.
- [ ] **Step 3: Implement.** The token reads `probeGas()` by an ordinary call and calls the probe only with that gas
  present, forwarding all (PWR-0002).
- [ ] **Step 4: Run** G-zpool, G-kinds (the four kinds' bytecode moves: their pins in every directory G-kinds
  computes and in the set-sensitive list old → new in this commit; no existing creation turns a pool on,
  controller call 12), G-size (the four faces' rows old → new with this ruling as the reason; each `<Kind>O` under
  the module lines, a baseline row for it only where the gate asks for one, form `module`; **a face or an O module
  over a line: the numbers go to the owner, no other lever is tried**), `test/v2/LinkClosure.t.sol` green with the
  two libraries and the four O modules, `test/modules/**` green at the default set and through `at-set.sh others
  modules`.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=14`): `init-default-on-regulated` killed by `test_default_kinds10_11_off`;
  `init-probe-false-on-failed-call` (the public-wraps spec's M33 class) killed by
  `test_probeStarvedOrFailing_ProbeGasLow_bothModes`; `init-custom-probe-false-as-off` killed by
  `test_custom_probeFalse_VerifierUnsupported`; `init-skip-key-check-on-default` killed by
  `test_defaultBuildsAsCustom`; `init-chain-derived-plain-kind`, `init-chain-derived-lineage-accepted` and
  `init-denominations-nine`, each killed by its `test_custom_refusal_<case>`; `init-shared-env-five` (`Catalogue`'s
  env given the fifth dependency) killed by `test_sharedZetherEnvHasFourDeps_poolOff`; `grp-pool-row-in-z` (one pool
  row's group set to `Z` in `entries.json`, the files regenerated) killed by `test_g_poolEntriesRunInO`;
  `o-entry-not-delegated-only` (the `onlyDelegated` guard dropped from one entry of a generated `<Kind>O`) killed by
  `test_m_directCallRefused` and by `gen_faces.py --check`.
- [ ] **Step 6: Commit** `zether-pool L2 T14: zetherPool creation checks, resolution, poolOn`, every moved pin old →
  new. **This commit fixes the interface the public-wraps plan's Task B1 (Zether half) reads.**

**Closes:** ZAP-0002, ZAP-0003, ZAP-0001 (resolution), ZAP-0066 (`poolOn`, `poolConfig`, `poolSink`, `poolId`), ZAP-0044's
creation half.

## Part E — entries

Every entry task: the entry is declared in `IZetherPool` and on the faces of the kinds the spec names for it,
through `entries.json` (group `O`, controller call 10) / `gen_faces.py`: **`poolExclude` and `poolAssocRoots` on the
faces of kinds 10
and 11 only** (ZAP-0025: `CHAIN_DERIVED`, kinds 10 / 11; a plain kind has no bit 5, so the entry would be dead
there), every other entry and view, `mtxPoolSetAspRoot` included (ZAP-0026: `NAMED_ASP` is open to every kind), on
the four faces (Codex B-17). It is `nonReentrant`, runs the common checks first (`PoolDisabled`, `Expired`, a withdraw's
`IAdmin.ChainUidMismatch`), has one test per check in the spec's order (each negative against the accepted call, one
change, and a two-fault row per neighbouring pair of checks pinning the order), and reads every stored record back
from state. **In the same commit** (controller call 11, "Gate recipes"): its `selector_audit/` row in ZAP-0084's
class with the node rows the equality tests read, and every pin of an existing suite its bytecode moves, old → new.
**Its Step 4 is always** G-zpool, G-kinds, G-size and, where it added an audit row, G-node-eq. **Its Step 2's red**,
unless the task names another, is a compile error: the entry or view is not a member of `IZetherPool`. A face or
module over its line: stop for the owner; for a face or an O module the numbers go to the owner and no other lever
is tried (controller call 10). **Module O in every entry task:** `gen_faces.py` writes the face's declared forwarder
and the `onlyDelegated` entry of the kind's `<Kind>O`, and "the faces" in a task's **Files** means both. The task
adds its rows to `test_g_poolEntriesRunInO`'s table (Task 14, Step 1b). Each state-writing entry has, in its own
test file, one test of the kind of `test_p_twoCallsAfterAForwardedEntry` (`test/modules/Paths.t.sol`): a second call
into the token in the same transaction, after the entry returned or reverted, is not refused by the guard. A killer named in a Step 5 is the Step 1 row of that content, written
under that name.

### Task 15: Delivery records and their hash (ZAP-0011, ZAP-0055 contract side)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`; Create `smartcontracts/vectors/zether-pool/delivery.json`
(by `clientkeys`, the lengths and hashes only at this layer); Test `test/zether/pool/PoolDelivery.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces: `struct ZetherPoolDelivery { uint8 kemScheme; bytes kemCt; bytes
sealedNote; bytes creatorMemo; }` (the third member is `sealedNote`: `sealed` is a Solidity reserved word,
ARCH-POS-0031's Change of 2026-12-06, in every layer); `_deliveryHash(ZetherPoolDelivery calldata) returns (bytes32)` (`bytes32(0)` for the
one empty form, else `keccak256(abi.encode(delivery))`); `_checkDelivery(d, bool creator)` (`DeliveryMalformed`:
`kemScheme == 1`, 1,600 / 93 / 49-or-0); `_storeDelivery(uint32 leafIndex, d)` (SSTORE2, `deliveries[i]`,
`deliveryCount`); views `poolDeliveries(uint32 from, uint32 n)`, `poolDeliveryCount()`.

- [ ] **Step 1: tests:** `test_emptyFormHashIsZero`; `test_populatedHashEqualsVector`; `test_malformedForms`
  (`kemScheme = 0` with one non-empty field, each length off by one, a `creatorMemo` under `LINEAGE`, none under
  `CREATOR`, `kemScheme = 2`); `test_recordReadBackFromState`.
- [ ] **Steps 2–4:** red (compile error: `_deliveryHash` undeclared), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=15`): `del-empty-with-field-ok` and `del-length-unchecked` killed by
  `test_malformedForms`; `del-hash-of-empty-nonzero` killed by `test_emptyFormHashIsZero`.
- [ ] **Step 6: Commit** `zether-pool L2 T15: delivery records and deliveryHash`.

**Closes:** ZAP-0011; ZAP-0055's contract checks (the sealing and the request are L3's).

### Task 16: Typed structs, type strings and their pins (§5, ZAP-0085)

**Files:** Modify `ZetherPoolTypes.sol`, `ZetherPoolLib.sol`; Modify `clients/clientkeys` (a generator
`scripts/zether-pool-typed-vectors.mjs` and its test); Create `smartcontracts/vectors/zether-pool/typed.json`; Test
`test/zether/pool/PoolTyped.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces the typehash constants and digest builders for
`ZetherPoolDepositHiddenStatement`, `ZetherPoolDepositHidden`, `ZetherPoolDepositPublic`, `ZetherPoolWithdrawCtx`,
`ZetherPoolWithdrawHiddenCtx`, `ZetherPoolRagequitStatement`, `ZetherPoolRagequit`, `ZetherPoolAspRoot`, under the
token's `SaltedEIP712` domain; `sigmaHash`, `auditorLinkHash`, `creditHash` as §5 writes them; `ctx = digest mod r`.

- [ ] **Step 1: tests:** one `test_<Struct>TypehashIsPinned` per struct (the string of §5 / ZAP-0085, referenced types
  sorted by name); `test_digestsEqualVector` (both digests of every entry from `typed.json`, with a non-zero relayer
  and recipient); `test_nestedTransferIsUAZetherTransferHash` (the nested `ZetherMulti` hashed as the transfer
  entries hash it); `test_auditorLinkHashZeroWhenOff`; `test_ctxIsDigestModR`; `test_noCallerSuppliedHash` (the
  builders take the bytes, never a hash).
- [ ] **Steps 2–4:** red (compile error: the typehash constants undeclared), implement, green; G-ck.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=16`): `typ-ctx-unreduced` killed by `test_ctxIsDigestModR`;
  `typ-link-hash-includes-responses` killed by `test_digestsEqualVector`; `typ-chainuid-from-calldata` (a signed
  struct's `chainUid` taken from an argument) killed by `test_digestsEqualVector`'s row with a foreign word.
- [ ] **Step 6: Commit** `zether-pool L2 T16: pool typed structs and pinned typehashes`.

**Closes:** ZAP-0085, ZAP-0019 and ZAP-0061 (the digests), the statement / signed split of §5.

### Task 17: `mtxPoolDepositPublic` (ZAP-0017, ZAP-0018, ZAP-0010)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolDepositPublic.t.sol`

**Interfaces:** Consumes (L0 Tasks 3, 15): the leaf rows of `notes.json` (`hash2(LEAF, hash2(PAIR, denomination,
label), rightPair)`). Produces: the entry of §5.2; views `poolDeposit(bytes32 label)`, `poolNonce(bytes32 ua)`,
`poolLeaves(uint32 from, uint32 n)`, `poolNextIndex()`, `poolRoots()`, `poolDepositCount()`; event `PoolDeposited`;
errors `PublicDepositsOff`, `DenominationUnknown`, `PoolNonce`, `LabelTaken`.

- [ ] **Step 1: tests:** the accepted deposit (leaf equal to the vector, record three slots with `source = 2`, `ref`
  as `denomination ‖ salt`, `depositLabels` appended, `totalShielded` and `SHIELD_POOL` moved, nonce + 1); each check
  of ZAP-0017 in order; `test_roomExactAndOneOver` (`AmountOutOfRange(denomination, room)`, nonce, balances and tree
  unchanged); on kinds 10 / 11 `_regSender` then `_regReceiver` with each error and under `PAUSE`; a native id and an
  `msig` depositor; `test_leafComputedOnChain` (no leaf argument exists).
- [ ] **Steps 2–4:** red (compile error: `mtxPoolDepositPublic` not a member), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=17`): `dp-nonce-not-bumped` killed by `test_acceptedDeposit` (nonce + 1);
  `dp-no-room-check` and `dp-total-not-raised` killed by `test_roomExactAndOneOver`; `dp-admission-after-signature`
  killed by `test_admissionBeforeSignature` (a frozen depositor with a bad signature: the kind's error, not
  `UAUnauthorized`); `dp-receiver-hook-skipped` killed by `test_regReceiverOnDepositor`.
- [ ] **Step 6: Commit** `zether-pool L2 T17: mtxPoolDepositPublic`.

**Closes:** ZAP-0017, ZAP-0018, ZAP-0010, ZAP-0012 (`depositLabels`), ZAP-0045 (the public payer), part of ZAP-0014.

### Task 18: `mtxPoolDepositHidden` (ZAP-0015, ZAP-0016, ZAP-0005's invariant)

**Files:** Modify `ZetherPoolLib.sol`, `ZetherLayer.sol` (the forward into `ZetherLib` with Task 2's `PoolLeg`), the
faces; Modify `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (`entries`, controller call 6),
`clients/zether-prover/src/{vectors.rs,bin/zether-cli.rs}` (`pool-entries`, controller call 14); Create
`smartcontracts/vectors/zether-pool/{entries-fixture,entries-transfer,entries}.json`; Test
`test/zether/pool/PoolDepositHidden.t.sol`, `harness/PoolEntryFixture.t.sol`

**Interfaces:**
- Consumes (L0): Task 4's transfer prover under the pool `opTag`; Tasks 7, 12 (the deposit circuit 18, its Σ link and
  PoK, the P1 call taking `D`); Task 15's generator; the `cp_value_mismatch_deposit` row made entry-bound here.
- Produces: the entry of §5.1 returning `label`; errors `PoolDepositLegs`, `PoolSinkKey`, `PoolDecoyFee`,
  `BadSigma`, `BadOpeningPok`.

- [ ] **Step 1: tests:** the accepted deposit on a BUNDLE and on a commit-reveal token, with and without a
  beneficiary fee, self and with a delivery (the record `R` read back from state with `Y_t1 = H_pool`, the memo's
  `toUA_1 = 0`, the transfer event's recipient word 0, `acc` debited, `sendCounter + 1`, one leaf, one record, one
  label); each check of ZAP-0015 in order, the stale `accSeq` / `sendCounter` / `t.validUntilBlock` before any verify
  (asserted by gas: no precompile call made); `test_sinkNeverCredited` (no `pending` slot of any id changes);
  `test_copiedPairRefusedByBothTransferEntries` (ZAP-0005's negative vector, second half);
  `test_valueMismatchRefusedBySigma` (`BadSigma` alone); `test_labelFromOwnCounter` (two depositors' concurrent
  deposits both land); `test_signedAfterProving` (a changed proof byte: the registry's `UAUnauthorized`); kinds
  10 / 11 admission in ZAP-0015 (3)'s order; under `CHAIN_DERIVED` the association leaf inserted (after Task 24).
- [ ] **Steps 2–4:** red (compile error: `mtxPoolDepositHidden` not a member), implement, generate `entries.json`,
  green; G-pool.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=18`): `dh-skip-sigma` killed by `test_valueMismatchRefusedBySigma`;
  `dh-skip-pok` and `dh-pok-on-other-point` killed by `test_check10_BadOpeningPok`; `dh-ctx-from-signed-digest`
  killed by `test_acceptedDeposit` (the row's proof is under the statement digest); `dh-sink-key-unchecked`,
  `dh-legs-two` and `dh-decoy-fee-allowed` killed by `test_check2_<error>`; `dh-verify-before-counters` and
  `dh-own-counter-copy` (the cheap checks done by a copy in `ZetherPoolLib`, controller call 13) killed by
  `test_staleCountersCostNoVerify`; Task 2's `z2-sink-credits-pending` killed by `test_sinkNeverCredited`.
- [ ] **Step 6: Commit** `zether-pool L2 T18: mtxPoolDepositHidden`, its gas pin (new) with §10's estimate beside it.

**Closes:** ZAP-0015, ZAP-0016, ZAP-0005 (both guards), ZAP-0045 (the hidden sender), part of ZAP-0014.

**Follow-up to Task 18 (BUILT, UNAUDITED; mutant list `18b`).** The deposit after a real transfer comes with L3 Task 20's
auditor rows; until then a counter set in storage, with stand-in verifiers, holds the whole width. Pin [ZAP-0010](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0010)'s
counter in the layout and both deposit views (Tasks 24 and 26). First test a hidden deposit at counter zero,
then one after unrelated transfers by that sender. Check the stored word and both views against the signed
counter, rebuild the label and `entryRef`, and check a public deposit returns zero. Run red, then update
`ZetherPoolStore`, `ZetherPoolTypes`, the deposit writes and view projection in `ZetherPoolLib`, the layout
pin and ABI readers. Regenerate the deposit rows, run G-pool and kill the mutant storing the incremented counter.
Check the affected gas rows and size gate before closing the follow-up.

### Task 19: `mtxPoolWithdraw`, public amount (ZAP-0019, ZAP-0020, ZAP-0021, ZAP-0008, ZAP-0047)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `ZetherPoolTypes.sol`, `ZetherLayer.sol`, `ZetherLib.sol`
(`_credit` internal), the faces; Modify `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (`withdraws`,
controller call 18), `scaas-node/src/{typed,guard}.rs`; Create
`smartcontracts/vectors/zether-pool/{withdraw-fixture,withdraw-entries}.json`; Test
`test/zether/pool/PoolWithdraw.t.sol`, `harness/PoolWithdrawFixture.t.sol`

**Interfaces:**
- Consumes (L0): Tasks 8, 9 (circuits 0 and 4, their public-input order, ZAP-0030 / ZAP-0033); entry-bound proof rows by
  Task 18's generator; `aliasNullifier` made entry-bound.
- Produces: the entry of §5.3 for `associationMode = ALL` and `auditorLink` off; `poolNullifier(bytes32 nf)` (named
  fields `kind`, `changeIndex`, `amount`, `fee`, and `withdrawMemos[nf]`); `spends`, `spendCount`; event
  `PoolWithdrawn`; errors `PoolLeg`, `PoolPayee`, `FeeWithoutRelayer`, `UnknownRoot`, `AspRootForbidden`,
  `NullifierSpent`, `DeliveryForbidden`, `AuditorLinkForbidden`.

- [ ] **Step 1: tests:** both legs accepted (`PUBLIC`: units out of `SHIELD_POOL`, `totalShielded` down by `amount +
  fee`; `ZETHER`: `pending += [amount]G`, `pendingSeq + 1`, `totalShielded` down by `fee` only); the change leaf
  inserted, a zero change too; a zero-value withdraw; each check of ZAP-0020 in order, the root scan and the nullifier
  read before any precompile call; `test_payeeVectors` (recipient or relayer equal to `SHIELD_POOL`, `UA_POOL`, the
  token: `PoolPayee`, `totalShielded` unchanged); `test_aliasNullifierCannotDoubleSpend`; `test_relayerDoesNotBindSender`
  (any sender); `test_noSignatureNeeded`; kinds 10 / 11: `_regReceiver` on a `PUBLIC` recipient, `_regFeeTo` on a
  paid relayer, a frozen recipient still credited, the `ZETHER` leg unchecked, `PAUSE`; under `CREATOR` a delivery
  accepted and stored, under `LINEAGE` `DeliveryForbidden`; a root with 29 newer roots pushed is accepted; after the 30th it is `UnknownRoot` (ZAP-0007's ring of 30; Codex B-23).
- [ ] **Steps 2–4:** red (compile error: `mtxPoolWithdraw` not a member), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=19`): `wd-nullifier-not-written` and `wd-nf-range-skipped` killed by
  `test_aliasNullifierCannotDoubleSpend`; `wd-fee-not-subtracted` killed by `test_bothLegsAccepted`;
  `wd-payee-shield-pool-ok` killed by `test_payeeVectors`; `wd-zero-change-not-inserted` killed by
  `test_zeroChangeInserted`; `wd-ctx-without-chainuid` killed by `test_foreignChainUid`
  (`IAdmin.ChainUidMismatch`, and a proof made under another word `BadProof`); `wd-verify-before-root-scan` killed by
  `test_staleRootCostsNoVerify`; `wd-regfeeto-skipped` killed by `test_frozenRelayerRefused`.
- [ ] **Step 6: Commit** `zether-pool L2 T19: mtxPoolWithdraw (public amount)`, gas pins new.

**Closes:** ZAP-0019, ZAP-0020 and ZAP-0021 (less the auditor link and the association window), ZAP-0008, ZAP-0047, ZAP-0069.

### Task 20: `mtxPoolRagequit` (ZAP-0022, ZAP-0023)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `ZetherPoolTypes.sol` (`SPEND_RAGEQUIT`), `ZetherLayer.sol`,
the faces; Modify `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (`ragequits`, controller call 22), the
node, client and SDK rows; Create `smartcontracts/vectors/zether-pool/{ragequit-fixture,ragequit-entries}.json`; Test
`test/zether/pool/PoolRagequit.t.sol`, `harness/PoolRagequitFixture.t.sol`

**Interfaces:** Consumes (L0 Task 11): circuits 16 and 17, public inputs `(leaves[leafIndex], leafIndex, label,
amount, nullifier, poolId, ctx)`; entry-bound rows. Produces: the entry of §5.4; event `PoolRagequit`; errors
`LabelUnknown`, `LeafUnknown`.

- [ ] **Step 1: tests:** both sources (hidden: `pending[depositor] += [amount]G`; public: `totalShielded -= amount`,
  units to the depositor); a change note ragequit at its spend's `changeIndex`; each check of ZAP-0022 in order;
  `test_openUnderPause`; `test_frozenDepositorRagequits` (paid, still frozen); `test_noReceiverCheck` (a denied
  depositor paid); `test_excludedLabelAccepted` (after Task 24); `test_cooperativeRagequit` (the owner's proof, the
  depositor's signature, the payout to the depositor); `test_onlyRecordedDepositorSigns`;
  `test_sameNullifierAsWithdrawUnderCreator` (a ragequit after a withdraw of one note: `NullifierSpent`);
  `test_nothingInserted`; `test_openAtFullTree` (`nextIndex = 2^32` by `vm.store`).
- [ ] **Steps 2–4:** red (compile error: `mtxPoolRagequit` not a member), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=20`): `rq-pause-checked` killed by `test_openUnderPause`;
  `rq-freeze-hook-applied` killed by `test_frozenDepositorRagequits`; `rq-leaf-from-record` (controller call 22, for
  `rq-leaf-from-calldata`) killed by `test_changeNoteRagequit`; `rq-payout-to-sender` killed by
  `test_cooperativeRagequit`; `rq-public-total-not-lowered` killed by `test_bothSources`; `rq-any-signer` killed by
  `test_onlyRecordedDepositorSigns`.
- [ ] **Step 6: Commit** `zether-pool L2 T20: mtxPoolRagequit`, gas pins new.

**Closes:** ZAP-0022, ZAP-0023, ZAP-0046's exit, ZAP-0069 (ragequit open at a full tree).

### Task 21: The auditor link on the withdraws (ZAP-0013 link, ZAP-0020 (6) and (8))

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `ZetherPoolTypes.sol` (`ZetherPoolAuditorLinkRecord`),
`ZetherLayer.sol`, the faces; Modify `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (`links`, controller
call 23); Create `smartcontracts/vectors/zether-pool/{link-fixture,link-entries}.json`; Test
`test/zether/pool/PoolAuditorLink.t.sol`, `harness/PoolLinkFixture.t.sol`

**Interfaces:** Consumes (L0 Tasks 10, 12): circuits 1, 3, 5, 7 with the `label` column, the auditor-link Σ and its
PoK, `cp_value_mismatch_auditor`. Produces: the link path of `mtxPoolWithdraw`; `auditorLinks[nf]` (384 B by
SSTORE2, `keyEpoch`); `poolAuditorLink(bytes32 nf)`; errors `AuditorLinkRequired`, `BadAuditorLink`.

- [ ] **Step 1: tests:** an accepted linked withdraw (the record read back, `keyEpoch` the token's `auditorEpoch`);
  absent link on a linked token (`AuditorLinkRequired`); one non-zero field on an unlinked token
  (`AuditorLinkForbidden`, each field in turn); `test_linkUnderCurrentKeyOnly` (after an auditor key change the old
  link refused: `BadAuditorLink`); the value-mismatch row (`BadAuditorLink` alone); `test_cpOnPublicRow_refusedByEntry` (circuit 1's
  `forgedCpOnPublicRow`, which the standalone verifier accepts in Task 8: the entry refuses it with the vector's first
  refusal, `BadAuditorLink`, the auditor commitment equation failing before the opening PoK; Codex L0 round-2 X-3);
  `test_linkPok_BadOpeningPok` (a valid link whose opening PoK of `link.cCp` is not: `BadOpeningPok`, the PoK checked in
  the same call).
- [ ] **Steps 2–4:** red (`test_acceptedLinkedWithdraw` reverts `AuditorLinkForbidden`: Task 19 refuses every
  link), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=21`): `al-skip-sigma` killed by `test_valueMismatch_BadAuditorLink`;
  `al-skip-pok` killed by `test_linkPok_BadOpeningPok`; `al-epoch-not-absorbed` killed by
  `test_linkUnderCurrentKeyOnly`; `al-record-not-stored` killed by `test_acceptedLinkedWithdraw` (the record read
  back).
- [ ] **Step 6: Commit** `zether-pool L2 T21: auditor link on the withdraw`.

**Closes:** ZAP-0013 (the link record), the rest of ZAP-0020 / ZAP-0021.

### Task 22: `mtxPoolWithdrawHidden` (ZAP-0061, ZAP-0062, ZAP-0063, ZAP-0013 credit)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `ZetherPoolTypes.sol`, `ZetherLayer.sol`, the faces, `selector_audit/` (four Zether kinds), `scaas-node/src/{typed,guard}.rs`, the vectors generator (`hiddens`); Test `test/zether/pool/PoolWithdrawHidden.t.sol`, `harness/PoolHiddenFixture.t.sol`, `vectors/zether-pool/hidden-{fixture,entries}.json`

**Interfaces:** Consumes (L0 Tasks 10, 12): circuits 8–15 (ZAP-0064's public inputs and column order), the credit Σ,
both PoKs, `cp_value_mismatch_credit`, the `wMemo` rows (`cp_out_of_span` is circuit 1's row, refused in Tasks 10
and 21, not used again here). Produces: the entry of §5.7;
`poolCredits[nf]` (`R_w`, 640 B, inline under BUNDLE, by SSTORE2 under commit-reveal; `keyEpoch`);
`poolCredit(bytes32 nf)` (`R_w`, `keyEpoch`, that epoch's auditor key); event `PoolWithdrawnHidden`; errors
`PoolAuditorCopy`, `BadCredit`, `BadCreditSigma`.

- [ ] **Step 1: tests:** an accepted hidden withdraw per auditor mode (`FULL` with the copy, `NONE` without,
  `OPTIONAL` both ways), record `(3, changeIndex, 0, fee)`, `withdrawMemos`, `pending += (cW, dW)`, `totalShielded`
  down by `fee` only; `R_w` read back in both disclosure modes; each check of ZAP-0062 in order;
  `test_recipientKeyFromRegistry` (a credit under another key: `BadCreditSigma`); `test_auditorCopyRules`;
  `test_dWAndCcpWNotIdentity`; with the auditor link, both columns and both PoKs; the value-mismatch row (`BadCreditSigma` alone).
- [ ] **Steps 2–4:** red (compile error: `mtxPoolWithdrawHidden` not a member), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=22`): `wh-skip-credit-sigma` killed by `test_valueMismatch_BadCreditSigma`;
  `wh-key-from-calldata` killed by `test_recipientKeyFromRegistry`; `wh-copy-rule-optional-half` killed by
  `test_auditorCopyRules`; `wh-credit-record-not-stored` and `wh-memo-not-stored` killed by
  `test_acceptedPerAuditorMode` (both read back); `wh-total-lowered-by-credit` killed by the same test's
  `totalShielded` assertion.
- [ ] **Step 6: Commit** `zether-pool L2 T22: mtxPoolWithdrawHidden`, gas pins new.

**Closes:** ZAP-0061, ZAP-0062, ZAP-0063, ZAP-0013 (the credit record).

### Task 23: `NAMED_ASP`: `mtxPoolSetAspRoot` and the ASP window (ZAP-0026, ZAP-0012, ZAP-0044)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `ZetherLayer.sol`, the faces (`add_zether_pool.py`, `gen_faces.py`);
Test `test/zether/pool/PoolAsp.t.sol`, `harness/PoolAspFixture.t.sol`; vectors `asp-fixture.json`, `asp-entries.json`; the
typed tables of controller call 26

**Interfaces:** Consumes (L0 Tasks 8, 10): circuits with the association bit (2, 3, 6, 7, 10, 11, 14, 15) and the
association rows of `trees.json`. Produces: the entry of §5.6; `poolAspRoots()` with `aspSeq`; the `aspRoot` check of
both withdraws under `NAMED_ASP`; event `PoolAspRoot`; errors `PoolFieldForMode`, `AspSeq`, `UnknownAspRoot`.

- [ ] **Step 1: tests:** a root posted by `aspUA` and read back; each check of ZAP-0026 (`seq`, a zero root, `≥ r`,
  another signer, another mode); a withdraw against a root with the label accepted, then refused once 30 newer roots
  pushed it out; a root without the label: the proof row for it refused (`BadProof`); a slot never written never
  known; under `ALL` any non-zero `aspRoot` `AspRootForbidden`.
- [ ] **Steps 2–4:** red (compile error: `mtxPoolSetAspRoot` not a member), implement, green.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=23`): `asp-seq-unchecked` and `asp-zero-root-ok` killed by
  `test_setAspRootChecks`; `asp-window-unbounded` killed by `test_rootLeavesWindowAfterThirty`;
  `asp-unwritten-known` killed by `test_unwrittenSlotNeverKnown`.
- [ ] **Step 6: Commit** `zether-pool L2 T23: NAMED_ASP roots and the association check`.

**Closes:** ZAP-0026 (the contract's part; the witness lists are the wallet's), ZAP-0012 (ASP), ZAP-0044 (`NAMED_ASP`).

### Task 24: `CHAIN_DERIVED`: admission and `poolExclude` (ZAP-0025, ZAP-0012, ZAP-0045, ZAP-0046)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `entries.json` (rows for kinds 10 and 11 only, group `O`:
the faces under `src/regulated/*Zether*` and their modules `NormalZetherRegulatedTokenO` and
`WrappedZetherRegulatedTokenO`; no `poolExclude` or `poolAssocRoots` row for kinds 2 / 3, so `NormalZetherTokenO`
and `WrappedZetherTokenO` hold neither, which `test_g_poolEntriesRunInO`'s table pins; `poolDeposits` for the
four kinds), `ZetherLayer.sol`, the faces (`add_zether_pool.py`, `gen_faces.py`); Test
`test/zether/pool/PoolExclude.t.sol`, `harness/PoolExcludeFixture.t.sol`; vectors `exclude-fixture.json`,
`exclude-entries.json`, `exclude-ragequit-fixture.json`, `exclude-ragequit-entries.json` (controller call 27)

**Interfaces:** Consumes (L0): the association-path proof rows and Task 4's `_assocInsert` / `_assocZero`. Produces:
`poolExclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings, bytes32 chainUid_)`; `poolAssocRoots()` with
`assocEpoch`; the association insert in both deposits; `poolDeposits(uint32 from, uint32 n)` (the ordered page of
ZAP-0012 and ZAP-0066, on the four faces: `test_readerRebuildsTreeFromPages` reads it, so it lands here and not in Task
26; Codex B-20); event `PoolLabelExcluded`; error `LabelExcluded`.

- [ ] **Step 1: tests:** CTR-GOV-0034's authority set, direct, each negative beside its control (bit 5 disabled
  `FeatureNotSet`; a stranger `MissingRole` whatever its word; a holder with a sibling chain's word
  `ChainUidMismatch`, nothing written, no grant debited; `GrantExpired`; a one-use grant refused on a second deposit
  `GrantExhausted`; `ref = 0` `RefRequired()`); `PoolDisabled` and `PoolFieldForMode` after `freeze`'s two checks;
  `LabelUnknown`, `LabelExcluded`; a stale path leaving the use count, the tree and the records unchanged; after an
  exclusion the label's withdraw proof refused under every later root and its ragequit accepted;
  `test_reExclusionImpossible`; `test_openUnderPause`; `test_readerRebuildsTreeFromPages` (the contract's root from
  `poolDeposits` pages with `excluded`); `test_noFreezeNoExclusion` (a token without bit 5).
- [ ] **Steps 2–4:** red (compile error: `poolExclude` not a member), implement, green. The audit row is `BIT(5)`.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=24`): `ex-holder-check-only` killed by `test_authority_FeatureNotSet`;
  `ex-use-check-only` killed by `test_authority_siblingChainWord`; `ex-window-not-restarted` killed by
  `test_excludedLabelCannotWithdraw`; `ex-label-removed-from-list` killed by `test_readerRebuildsTreeFromPages`;
  `ex-pause-checked` killed by `test_openUnderPause`. (`ex-debit-kept-on-revert` is not expressible in the EVM:
  recorded as such, not counted.)
- [ ] **Step 6: Commit** `zether-pool L2 T24: CHAIN_DERIVED admission and poolExclude`, gas pin new (§10: ≈ 4.7 M
  estimate).

**Closes:** ZAP-0025 (the token's entry), ZAP-0012 (`CHAIN_DERIVED`), ZAP-0044, ZAP-0045, ZAP-0046.

### Task 25: The token against the merged router (CTR-GOV-0034; tests only)

The router op `mtxZetherPoolExclude`, its typehash, its vectors, its size and gas rows and both `gov_router` node
rows are Part S's (PQZ plan Task 2; CTR-GOV-0034's Change of 2026-12-06). This task builds none of them (review B-1).

**Files:** Test `test/governance/GovRouterZetherPool.t.sol`; the tree helpers into
`test/zether/pool/harness/PoolExcludeFixture.t.sol` (controller call 28). No source file.

**Interfaces:** Consumes (L0): nothing. Consumes (Part S): the merged `GovernanceRouter`, its constant of the
forwarded Zether selector, the `typed_ops.json` rows of the op. Consumes Task 24's `poolExclude`.

- [ ] **Step 1: tests:** `test_selectorPinAgainstToken` (`IZetherPool.poolExclude.selector`, of
  `poolExclude(bytes32,bytes32,bytes32[32],bytes32)`, equals the router's constant, and the forwarded call decodes on
  the real token); `test_relayedAuthoritySet` (Task 24's authority set through the router, each negative beside its
  control, nothing written and no grant debited on a refusal); `test_relayedVectorDigestAndDecode` (the `typed_ops.json` row of
  the op, made in Part S for a stub target with its own label and siblings: its digest is reproduced by the merged
  router, and its forwarded calldata decodes on the real token's ABI to the row's `label`, `ref`, 32 `siblings` and
  chain word; the row is never sent to land, since its target, label and path are not this token's);
  `test_relayedFreshOpLandsOnRealToken` (an op signed in the test by the bit-5 holder for the real token's state:
  its address as `target`, a deposited label, the association tree's current 32 siblings; relayed through the
  router it excludes the label: the record says `excluded`, the leaf is 0, `assocEpoch + 1`) (review R2-7); `test_relayedAtFeeZero`;
  `test_relayedStalePath` (`AssociationPathStale` bubbles, the use count unchanged).
- [ ] **Step 2: Run** the file. Tests only, so the red is shown per test by its mutant in Step 5, each run once
  before the commit.
- [ ] **Step 4: Run** `test/governance/**`, G-zpool.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=25`, on the token only): `ex-params-swapped` (`label` and `ref` swapped in the
  token's entry) killed by `test_relayedVectorDigestAndDecode` (the decoded `label` is the row's `ref`) and
  `test_relayedFreshOpLandsOnRealToken`;
  `ex-holder-check-only` (Task 24's) killed again by `test_relayedAuthoritySet`.
- [ ] **Step 6: Commit** `zether-pool L2 T25: poolExclude pinned against the router release`.

**Closes:** ZAP-0025's pin (R2-X-2) and its relayed vectors on the real token.

### Task 26: The ordered pages, the relay table and the ABI (ZAP-0066, ZAP-0084)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, `entries.json` and the faces,
`test/vectors/selector_audit/` (no new row: each entry task added its own; this task holds the table test),
`scaas-node/src/{typed,guard}.rs` only where the both-ways test still names a gap; Test
`test/zether/pool/PoolViews.t.sol`, `test/governance/SelectorAudit.t.sol`; the row helpers into
`harness/PoolExcludeFixture.t.sol` and `harness/PoolHiddenFixture.t.sol` (controller call 29)

**Interfaces:** Consumes (L0): nothing. Produces: `poolSpends(uint32 from,
uint32 n)` (per position `nf`, its record, the memo, for kind 3 `R_w` and its `keyEpoch`, with the link `(cA, dA,
cCp)` and its `keyEpoch`; `spendCount`; `poolDeposits` is Task 24's), every other view of ZAP-0066 not yet declared; named fields only.

- [ ] **Step 1: tests:** `test_everyEntryDeclaredOnItsKinds` (the ABI of each of the four faces against a per-kind
  table in the test: every entry and view of §5 and ZAP-0066 with the kinds that carry it, both ways, so a selector on
  a face the table does not name fails too); `test_plainFaces_haveNoPoolExclude` (kinds 2 and 3: neither
  `poolExclude` nor `poolAssocRoots` in the ABI, and a call to either selector reverts as an undeclared one);
  `test_noFallbackReachesPool` (an undeclared selector reverts on the face, and on each `<Kind>O` called directly);
  `test_g_poolEntriesRunInO` over the complete row set (per kind, the pool selectors of the face's ABI equal the
  entries of its `<Kind>O`, both ways; no pool selector in another module of the kind; the count read from the
  per-kind table, not written as a number);
  `test_pagesInOrder` after a mixed history; `test_pageBound` (`n = 100` served; `n = 101`: `PageTooLarge(101)`, answer 7);
  `test_recoveryNeedsNoKeyedRead` (a reader rebuilds every deposit, spend, memo, credit and link from the pages
  alone); `test_noPoolSelectorOnAllowLists` (`mtxSelectors()` and `_uaAllowed` unchanged from the pre-pool release,
  R2-X-7); the `selector_audit/` rows of ZAP-0084's table, each class as written.
- [ ] **Steps 2–4:** red (compile error: `poolSpends` not a member; then `test_everyEntryDeclaredOnItsKinds` red on
  the table), implement, green; G-zpool, G-kinds, G-size on
  all four faces and their modules, and **G-node** in full (review B-3: the node's
  `allow_lists_equal_the_selector_audit_both_directions` over every pool row, each a node row or a `NOT_ROWS` line
  with its reason, as ZAP-0084's table and its clarification say).
- [ ] **Step 5: Mutants** (`ZPL2_TASK=26`): `vw-page-skips-excluded` killed by `test_pagesInOrder`;
  `vw-spends-without-credit` killed by `test_recoveryNeedsNoKeyedRead`; `vw-page-clamped` (`n = 101` served as 100)
  killed by `test_pageBound` (`PageTooLarge(101)`); `sel-pool-entry-on-mtx-list` killed by
  `test_noPoolSelectorOnAllowLists`; `abi-exclude-on-plain-face` (a `poolExclude` row added to `entries.json` for kind 2) killed by
  `test_plainFaces_haveNoPoolExclude` and the table test; `sel-audit-row-dropped` (one pool row removed from `selector_audit/`) killed
  by `SelectorAudit.t.sol` and by the node's equality test.
- [ ] **Step 6: Commit** `zether-pool L2 T26: pool views, ordered pages, relay classes`.

**Closes:** ZAP-0066, ZAP-0084, ZAP-0056's contract precondition (ordered pages).

### Task 27: The ledger invariant and the regulated matrix (ZAP-0014, ZAP-0045 … ZAP-0047)

**Files:** Test `test/zether/pool/PoolInvariant.t.sol`, `test/zether/pool/PoolRegulatedMatrix.t.sol`; Task 18's row helpers into `harness/PoolEntryFixture.t.sol` (controller call 33). **`test/zether/ZetherInvariant.t.sol` is not edited** (Codex B-19): its token has the pool off (controller call 12), its check is
a sum over its three users with no per-balance bound, and the sink keeps no aggregate account (ZAP-0005), so there is
nothing to except.

**Interfaces:** Consumes (L0): a set of entry-bound proof rows large enough for the handler (generated by Task 18's
generator with a seed list). Produces: nothing.

- [ ] **Step 1: tests:** the invariant handler calling both deposits, both withdraws on both legs and both ragequit
  sources, with the pool handler's own conservation check (the harness knows every amount): `invariant_poolConserves`,
  `Σ (acc + pending) over the handler's accounts + Σ live note values == totalShielded` and `Σ deposits = Σ (w + fee)
  + Σ ragequits + Σ live note values`; `invariant_shieldPoolBacksTotal`, `balanceOf(SHIELD_POOL) == totalShielded ·
  shieldScale`; `test_payoutAboveShieldPoolReverts` (`_poolMove`); the matrix kind × `PAUSE` ×
  `FREEZE` × lists × entry with each cell's expected error or success (deposits and withdraws stop under `PAUSE`,
  ragequit and exclusion stay open; a token without `PAUSE` or without `FREEZE` as ZAP-0025 states).
- [ ] **Step 2: Run** the two files. Tests only over built entries, so the red is shown by mutant: each of Step 5's
  three mutants is applied once before the commit and turns its invariant red.
- [ ] **Step 3–4:** no source change; green; G-zpool, G-kinds (`ZetherInvariant.t.sol` green and unchanged).
- [ ] **Step 5: Mutants** (`ZPL2_TASK=27`): `wd-fee-not-subtracted`, `rq-public-total-not-lowered` and
  `dp-total-not-raised` run again, each killed here by `invariant_shieldPoolBacksTotal`, and
  `inv-live-notes-left-out` (the handler's check without `Σ live note values`) killed by `invariant_poolConserves`
  on the first deposit.
- [ ] **Step 6: Commit** `zether-pool L2 T27: pool ledger invariant and regulated matrix`.

**Closes:** ZAP-0014, ZAP-0045, ZAP-0047 (the matrix).

## Part F — the payment KEM record (ZAP-0054): a check, no build

ZAP-0054 is built for both families by Part S (PQZ plan Task 25; controller call 8; reviews B-1, X-2): the record,
`setPaymentRequest`, `paymentKems` at registration with the six selectors and the topic, every reader in one commit,
and the registry's size under the owner's ruling (answer 11). Nothing of it is built or edited here.

### Tasks 28–30: The registry release is in `dev` (one check)

The three numbers are kept so that later tasks and other plans keep theirs.

**Files:** none edited. Record in `runs/2026-12-05-zether-pool-l2-baseline.txt`.

- [ ] **Step 1:** name Part S's merge commit (the PQZ plan's Task S-end writes it) and confirm it is an ancestor of
  this branch.
- [ ] **Step 2:** on this branch run the registry's payment KEM tests of that task unchanged (`test/ua/**`), family 1
  rows included: green. `PoolFixture`'s registry answers `paymentKemFamilies()` with bit 1 set. The family-1 gas
  rows of `setPaymentKemKey` and `setPaymentRequest` are required by name in `sdk_gas/` and `gas/reference/`
  (PQZ plan Task 25's gas tests; Codex X-13): absent = stop.
- [ ] **Step 3:** red or absent: **stop and report**; this plan builds no part of the record. Green: write the
  commit and the counts into the record. No commit of source.

**Closes:** nothing here; ZAP-0054's contract part is closed by Part S. Its seed path, the payer by UA, the wallet
rule and the auto-split are L3 and L4 (Appendix).

## Part G — release

### Task 31: Deploy, link, the digest refusal (ZAP-0080) and the release-key entry proofs (controller call 31)

**Files:** Modify `script/DeployBase.sol`, `script/KindModules.sol`, `script/ZetherE2E.s.sol`,
`script/verify-blockscout.sh`, `test/helpers/Catalogue.sol`, `test/v2/LinkClosure.t.sol`,
`clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (the release form of the entry generators, Step 0); Test
`test/zether/ZetherDeploy.t.sol`, `script/test_deploybook.py`, the generator's own tests

**Interfaces:** Consumes (L0 Task 17 Step 3): the release key rows and digests (Prerequisite 4: generated from the published EIP-4844
transcript, no contribution of ours); the entry generators of Tasks 18–24 and their fixture forms. Produces: the
release of kinds 2, 3, 10 and 11 with `PoseidonBls`, `ZetherPoolLib`, the key libraries and the pool verifier set as
the fifth env dependency; the new transfer verifier and `ZetherLib` release; **the path that proves pool entries
under the release keys** (owner 2026-12-09, controller call 31), which Steps 2–4's e2e and Task 36's group use, and
later clients.

- [ ] **Step 0: the release-key entry proofs** (owner 2026-12-09). The entry generators of `zether-pool-vectors`
  gain a release form in the crate's own style: the existing `release` subcommand, which takes the transcript, takes
  an entry subcommand after it, `zether-pool-vectors release <entry> write|--check <transcript.json> <dir>`, with
  `<entry>` one of the entry generators: `entries` (key 18, the hidden deposit), `withdraws` (0, 4), `links` (1),
  `hiddens` (8, 9), `asps` (2), `excludes` (6, Task 24's association key), `ragequits` (16, 17) and
  `exclude-ragequits` (17). These ten keys are every pool key an entry of this plan proves under; the release form
  covers each generator table, not a chosen three. `release write|--check <transcript.json> [dir]` (the 19 fixed
  rows of `proofs-release.json`) and every test-string form stay as they are. Required properties:
  - **The release string only.** The transcript's sha256 equals `POOL_TRANSCRIPT_SHA256` and the keys made from it
    equal `keys-release.json` and `keys::POOL_KEY_DIGESTS`, each refused by name before any proof (the checks
    `release` makes today, one code path, not a copy); no release-form row is proved over `Powers::test_insecure`.
  - **The same rows as the test form.** Each generator reads the same fixture form (`entries-fixture.json` with
    `entries-transfer.json`, `withdraw-fixture.json`, `link-fixture.json`, `hidden-fixture.json`, `asp-fixture.json`,
    Task 24's `exclude-fixture.json` and `exclude-ragequit-fixture.json`, `ragequit-fixture.json`), here written from
    chain state by the e2e or the on-chain group into a directory made at run time (`mktemp -d`), never into
    `smartcontracts/vectors/`, and writes its output file into that directory, each file and row marked `"srs":
    "release"` and its comment naming the release keys. Each row's circuit is the one its table and fixture name;
    each honest row is verified by the reference verifier under the release verifying key before it is written; a
    forged row is refused as in the test form. One seed per call: the same fixture gives the same bytes (`--check`).
  - **Nothing committed moves.** Every committed entry file's test-form `--check` stays green, byte for byte.
  - **Tests, red first** (the generator's own tests, under `capped`; red: `release entries` is refused as usage):
    a positive control per key (each of the ten: a row proved by the release form and verified under its release
    verifying key); per key, the row proved under the test keys refused by the release verifying key and the
    release-form row refused by the test verifying key; a transcript with one byte changed and a `keys-release.json`
    with one key row changed each refused by name with no file written; an unknown entry subcommand after `release`
    refused as usage; two runs over one fixture byte-identical. On the contract side: on Step 2–4's anvil release, a
    test-key row of an entry Step 2–4 calls refused `BadProof` by `eth_call` beside the accepted release-form row;
    the test-SRS harness (Task 6) refusing a release-form row (`BadProof`).
  - **Mutants** (`ZPL2_TASK=31`): `rel-entries-test-string` (the release form proving over the test string) killed by
    the positive controls; `rel-transcript-unpinned` (the transcript's sha256 not compared) killed by the changed
    transcript; `rel-keys-unchecked` (`keys-release.json` not compared) killed by the changed key row;
    `rel-first-key-only` (each row of a table proved under the table's first key) killed by the positive controls of
    keys 4, 9 and 17.

- [ ] **Step 1: tests:** the deploy refuses a key library whose digest is not the release's (`PoolKeyDigest`, a
  whole test-key set caught by the script's release pins); every library's `LinkClosure` pin, and each kind's O module in its release (deployed with the kind's other modules,
pinned in the env after the libraries, last in `modules()`, its own deploy under the release gas check every module
takes); the deploy's fit check
  (the token's creation and the largest entry against the chain's limits by regular ≤ 2^24 and regular + state ≤
  block; it reads the rows of `sdk_gas/` by name and is tested here against a fixture table, one row that fits
  and one that does not, since the measured rows are Task 32's, which runs after; Codex B-21; a release that does
  not fit is refused by name before sending); every deployed
  contract, body module (the four `<Kind>O` with the others) and library in the Blockscout-verify list; `mtxSelectors()` and `_uaAllowed` of the deployed release
  equal to the pre-pool lists.
- [ ] **Steps 2–4:** red, implement, green; the anvil deploy e2e (`cd scaas-node && ../scripts/capped cargo test
  --test e2e -- --ignored`) and `ZetherE2E.s.sol` extended with one hidden deposit, one withdraw and one ragequit on
  anvil (no `anvil` left running). The anvil release links the release key libraries (Prerequisite 4); the three
  proofs are made in the run, in sequence, by Step 0's path: the script writes each entry's fixture form from the
  token's state and statement views into a directory made at run time, `zether-cli pool-entries prepare|prove`
  (controller call 14) makes the hidden deposit's transfer proof, and `zether-pool-vectors release entries`,
  `release withdraws` and `release ragequits` make the entry proofs (`vm.ffi`, the path `ZetherE2E.s.sol` uses for
  transfers today); no second prover path. The e2e reads the three records back from state (Codex B-22). **The
  release these scripts make of kind 3 is a local test release** (anvil): the public-wraps spec puts the hook in the first pool release of kinds 3 and 5, so its publication on a shared chain
  waits for the public-wraps plan's B3 (the spec's "Build when"); no step of this plan publishes a pool release of
  kind 3 to a shared chain.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=31`): `dep-skip-digest-pin`; `dep-skip-fit-check`; Step 0's four.
- [ ] **Gates** (ARCH-POS-0043, per task): red first, its own tests (Step 0's, Step 1's and the e2e), its mutants,
  the build (the crate under `capped`, `forge build`) and the size gate (G-size); the sweeps (G-kinds, the other
  sets) run at the group's end.
- [ ] **Step 6: Commit** `zether-pool L2 T31: release-key entry proofs` (Step 0) and `zether-pool L2 T31: deploy and
  link the pool release`.

**Closes:** ZAP-0080 (catalogue release, deploy scripts), ZAP-0009's deploy-side refusal; Task 36's open item 1.

### Task 32: Gas rows (ZAP-0048, ZAP-0080's table)

**Files:** Create `test/gas/SdkGasConfZetherPool.t.sol`; Modify `test/gas/SdkGasRouter.t.sol` (the `mtxZetherPoolExclude` row re-measured on the real
token); Modify `clients/scaas-sdk/gas/inputs.json`, regenerate
`clients/scaas-sdk/gas/reference/` and `test/vectors/sdk_gas/`; Create
`runs/2026-12-05-zether-pool-l2-gas.txt`

- [ ] **Step 1:** one measured row, regular and state apart, per entry and per variant of ZAP-0080's table, and the
  rows ZAP-0048 names: the integrated maximum (a first credit, deliveries, the auditor link, BUNDLE), the token's first
  hidden deposit with a delivery, a hidden credit to a `pendC`-only and to a fully populated `pending`, a worst-case
  root scan, the token's creation with the property, `poolExclude` direct, and **the relayed `mtxZetherPoolExclude` on the real token** (review R2-2): Part S
  measured that op where no Zether token existed, over a stub target (its row is "router and stub target"), so
  this step measures it through the merged router into this layer's `poolExclude` on a `CHAIN_DERIVED` token with a
  populated association tree, per holder key class, and **replaces the stub row**: the forge gas pin and the
  `gas/reference/` / `sdk_gas/` rows of the op, old (the stub figure) → new, in the commit body. Test
  `test_gas_relayedZetherPoolExclude_realToken` asserts that the measured call ran the exclusion (the label's record
  says `excluded`, `assocEpoch + 1`) and that the pinned figure is above the direct `poolExclude` row. The family-1
  payment KEM record's row is Part S's (PQZ plan Task 25): read from the gas files, not measured again.
- [ ] **Step 2:** each chain profile's verdict (regular ≤ 2^24 where EIP-7825 applies, regular + state ≤ the block
  limit); the pool's minimum block limit from the integrated maximum.
- [ ] **Step 3: stop rule** (ZAP-0048): a measured entry within ≈ 1 M of 2^24 stops the build and goes to the owner
  with its numbers and ZAP-0048's levers (frontier written only where needed, optimized partial rounds with a KAT, a
  root mapping beside the ring); the plan applies none on its own.
- [ ] **Step 4:** regenerate the two gas files (`generate.py`, its test), pin each row with old → new (old = §10's
  estimate, tagged so) in the commit body; correct §10's two cautions (B-15) with the measured split. Then run
  `test/zether/ZetherDeploy.t.sol`'s fit check on the measured rows; a release that does not fit: stop, the numbers
  to the owner (Codex B-21).
- [ ] **Step 5: Mutant** (`ZPL2_TASK=32`): `gas-relayed-exclude-stub-target` (the measurement's `target` left at
  Part S's stub) killed by `test_gas_relayedZetherPoolExclude_realToken` (no record is `excluded`; the figure is
  below the direct row).
- [ ] **Step 6:** commit `zether-pool L2 T32: measured pool gas rows`. No wall-clock figure; the prover figures of
  ZAP-0048 are the owner's.

**Closes:** ZAP-0048, ZAP-0080's gas rows.

### Task 33: Component docs and status tags

**Files:** `docs/contracts/zether.md` (a pool section, BUILT only where code and tests exist; CTR-ZTH-0006, -0020, -0026,
-0034, -0045, -0046, -0047 and §7's header table as overview §2 lists), `docs/contracts/token-wrappers.md` (CTR-TOK-0030's
group table gains the row **O**, id 13: the pool's entries and views on kinds 2, 3, 10, 11, links `ZetherPoolLib`
and `PoseidonBls`, with the letter in the list of letters above the table; CTR-TOK-0025's
Zether rows, CTR-TOK-0029's bound if Task 13 left a line), `docs/node/job-api.md` (the env bound, checked again;
review B-9), `docs/decisions.md` (an entry for each changed rule and for each controller call the owner confirmed),
the spec files' status lines, `TODO.md` with the next commit. `docs/contracts/accounts.md` (ZAP-0054) is Part S's.

- [ ] G-docs green; `python3 scripts/test_docs_check.py`. Commit `zether-pool L2 T33: component docs for the pool`.

### Task 34: The round end (ARCH-POS-0032)

- [ ] **Step 1:** on the final tree, `--clean` runs: `script/pqz/at-set.sh --clean others sensitive` and `…
  modules`; G-size; the whole mutant list once more (`ZPL2_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, read the hits, then push by explicit SHA): `gh workflow run ci.yml --ref
  zether-pool-l2 -f full=ci-full` (every forge directory, the set-sensitive tests at the four sets, node and e2e,
  clients, vectors, `zether-prover` with `zether-pool-vectors --check` and `keys --check`).
- [ ] **Step 3:** what CI does not run, on the machine: the anvil deploy e2e and `ZetherE2E.s.sol` of Task 31; the
  node's Docker + Synapse e2e only if a node file moved in Tasks 13, 17–24 or 26 (Docker capped with `--memory`).
- [ ] **Step 4:** record `runs/2026-12-05-zether-pool-l2-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL, the gas rows' file). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`, one area for
  the contract layer, a cross-layer, a cryptography and an adversarial area), looped until no P0, P1 or P2 is open.
  The verifiers, the links and the shared Zether code are audit units of the release's AI audit round; until then
  **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`. The public-wraps branch takes this
  branch at Task 14's commit (its B1, Zether half) and at Task 27's (its B3: the kind 3 release with the pool's
  `initialize` and first writes, on the test-SRS harness; controller call 9, review X-8); its B2 takes Part S's Task
  3, not a commit of this plan. L3 (`ua-rs`) starts once this layer is merged and reviewed clean (ZAP-0071).

### Task 35: The inner fee's beneficiary takes any UA (CTR-ZTH-0005's Change of 2026-12-08)

Listed last, **run before Task 31**: it moves `ZetherLib`'s bytecode, so the release pins of Task 31 and the gas rows
of Task 32 are made after it. No statement, transcript, relation or typed struct moves: no vector and no
`proofSystemId` changes, and no client changes.

**Files:** Modify `src/zether/ZetherLib.sol` (the inner fee: the check that the beneficiary is registered as
`zether-bls12381` leaves, with the comment that belonged to the confidential credit of before plan 5h) and
`src/zether/ZetherLayer.sol` (the beneficiary under the unshield's existing recipient check, CTR-ZTH-0051; no new
check and no new error); Test `test/zether/ZetherFeeBeneficiary.t.sol` (name free); every existing test that pins
`AccountNotRegistered` for a beneficiary states the new behaviour in the same commit.

**Required properties** (on every entry that names a beneficiary: the transfer formats, the unshields, and the hidden
deposit where Task 18 is built):
- **Paid:** a beneficiary that is the native id of an address receives exactly `fee · shieldScale` on its public
  balance, from `SHIELD_POOL`; so does a registered SIGNING derived UA of another kind, on the UA ledger
  (`UATransfer`). A registered Zether UA is paid as before (the positive control). `totalShielded` falls by `fee`, and
  `balanceOf(SHIELD_POOL) == totalShielded · shieldScale` holds after the call.
- **Refused, with the error an unshield to the same recipient gives** (each test runs that unshield beside it and
  compares the error): `SHIELD_POOL` (`ShieldPoolNotPayable`), `UA_POOL` (`UAPoolNotPayable`), the token itself, a
  derived UA that is not registered. A refused call changes no state.
- **Zero** pays nothing: no move out of `SHIELD_POOL`, `totalShielded` unchanged by a fee, the sender's debit is `v`
  alone.
- The fee is no registration: after a fee to a native id the registry holds no new record.

- [ ] **Step 1: tests** of the properties above, each negative beside its positive control.
- [ ] **Step 2: red:** the native-id and SIGNING-UA tests fail with `AccountNotRegistered(beneficiary)`; the
  `SHIELD_POOL` and `UA_POOL` tests fail on the error name (`AccountNotRegistered` in place of the unshield's); the
  zero-beneficiary and registered-Zether-UA tests pass before and after.
- [ ] **Step 3:** drop the zether-kind check; put the beneficiary under the unshield's recipient check.
  `_requireRegistered` stays for the sender and the receivers.
- [ ] **Step 4:** G-default (the code every Zether token reaches: every forge directory at the default set, one
  directory per call, then `script/pqz/at-set.sh others sensitive` and `others modules`), G-size, G-docs. Every gas
  pin and size row that moves, old → new, in the commit body, at each set where it moves; `ZetherLib`'s `LinkClosure`
  pin with them. A face or module over its line: stop for the owner with the numbers (controller call 10).
- [ ] **Step 5: Mutants** (`ZPL2_TASK=35`): `fee-beneficiary-zether-check-restored` (the zether-kind check put back)
  killed by the native-id test with `AccountNotRegistered`; `fee-beneficiary-payee-check-dropped` (the recipient
  check removed) killed by the `SHIELD_POOL` test (no revert; the pool invariant fails) and by the unregistered
  derived UA test; `fee-zero-beneficiary-pays` (the zero branch returns the fee) killed by the zero-beneficiary test.
- [ ] **Step 6: Commit** `zether-pool L2 T35: the inner fee's beneficiary takes any UA`; then `docs/contracts/zether.md`
  (CTR-ZTH-0005's Change and §7's fee paragraph) and `docs/decisions/CTR-ZTH-0005.md` say BUILT with the commit, and
  ZAP-0016's note loses its "until then".

**Closes:** CTR-ZTH-0005's Change of 2026-12-08 (owner; the recipient rule: controller call).

### Task 36: The pool group of the on-chain run (owner 2026-12-09, controller call 30)

Listed last, **run after Task 31 and before Task 34**: it calls the pool entries on Task 31's anvil release (the four
kinds' faces and `<Kind>O` modules, `ZetherPoolLib`, `PoseidonBls`, the pool verifier set as the fifth env dependency,
over the release keys) with the release-key proofs made the way Task 31's `ZetherE2E.s.sol` makes them; it runs after
Task 35 too (Task 31's release pins follow Task 35). Task 34 records its run beside Task 31's anvil e2e (Task 34 Step 3:
what the full CI run (`ci-full`) does not run). No `src/` file, vector, gas pin, size row or `selector_audit/` row
moves.

The on-chain run (`script/onchain/matrix.sh`) calls the exposed entries of every deployed contract on a real chain:
`matrix.sh local` (a fresh anvil, and the local Nethermind copy for the PQ groups) and `matrix.sh scaas-testnet` (its
RPC, after a reset and deploy). At `d66c76380` no group calls a pool entry: every group script creates its Zether
tokens with `ZetherPoolConfig(0, …)` (pool off), and the entry list the run seeds from
(`smartcontracts/evm/runs/2026-11-15-burner-wrap-caps-entries/coverage.json`) predates the pool rows; after Task 31
its three calls in `ZetherE2E.s.sol` reach the zether group, nothing more. This task adds
the group `zetherpool` (not `pool`: Zether ≠ PQZ; a PQZ pool group belongs to that design's plan).

**Files** (under `smartcontracts/evm/`): Create `script/onchain/ZetherPool.s.sol` (on `OnchainBase`:
`_init("zetherpool")`, `_book` every token, `_neg` / `_negData` the refusals, `_writeBook`) and its driver
`script/onchain/zetherpool.sh` (as `zether.sh`: `zether-cli` and the pool prover refused by name when missing, stale
or built without `hazmat`; the forge runs; `coverage.py forge`, `trace`, `neg`); Modify `script/onchain/groups.json`
(the pool verifier set under `zether`; `ZetherPoolLib` and `PoseidonBls` under `libraries`, `via` the four Zether
kinds; the key libraries `via` the verifier set), `sched.py` (`zetherpool` in `ALL`, its self-test rows),
`matrix.sh` (the group in `GROUPS` after `zether`, its case in `group()`, its compile step under `capped`: the pool
prover, `zether-cli`, `forge build src script/onchain/ZetherPool.s.sol`; the seed list below), `notrun.json`,
`verifiers.py` (the pool verifier set), `README.md` (the group's row; "Before any target"); Create
`runs/2026-12-09-zether-pool-l2-onchain-entries/coverage.json` (`coverage.py gen` on Task 31's build: the seed list
`matrix.sh` copies in place of the 2026-11-15 one) and `runs/2026-12-09-zether-pool-l2-onchain-local.txt` (the runs
note: `coverage.py note --net local`, the summary rows).

**Interfaces:** Consumes Task 31 (the release booked in `deployments/local-31337-testnet.json`, the release-key entry
proofs of its Step 0, `zether-pool-vectors release <entry>`, for every circuit the group calls, `ZetherE2E.s.sol`'s
statement views read by `vm.ffi`); Tasks 17–24 and 26 (the entries and views; the
fixture forms `entries-fixture.json`, `withdraw-fixture.json`, `link-fixture.json`, `hidden-fixture.json`,
`asp-fixture.json`, `ragequit-fixture.json` and Task 24's, which the script writes from chain state into a temp dir
made at run time, `mktemp -d`, never into `smartcontracts/vectors/`, for the same generators to read);
`zether-cli pool-entries prepare|prove <dir>` (controller call 14) for the hidden deposit's transfer proof; Part S's
router op `mtxZetherPoolExclude`. Produces: no contract, no vector, no prover.

**What the group calls**, on each pool-capable kind the deploy books (2, 3, 10, 11), on tokens the script creates
on the deploy's factory and release with every `ZetherPoolConfig` field named; the configs of kinds 10 and 11 name the
deploy's `ComplianceRegistry` with KYC, as `zether_reg.py` writes them for the zether group. One script over the four
kinds, no generated regulated twin: `poolExclude` and `poolAssocRoots` exist on kinds 10 and 11 only.

| Token | Config | Calls |
|---|---|---|
| `P`, each kind | `LINEAGE`, `ALL`, link off | `mtxPoolDepositPublic`; `mtxPoolDepositHidden` (with a delivery); `mtxPoolWithdraw` on both legs (`PUBLIC`, `ZETHER`), direct and through a paid relayer; `mtxPoolWithdrawHidden`; `mtxPoolRagequit` from both sources |
| `L`, each kind | `LINEAGE`, `ALL`, auditor link on (bit 32, its key set) | the linked `mtxPoolWithdraw` and the linked `mtxPoolWithdrawHidden`; `poolAuditorLink` read back |
| `A`, each kind | `LINEAGE`, `NAMED_ASP`, `aspUA` a native id the script's key signs for | `mtxPoolSetAspRoot` (the ASP tree over the token's labels), a withdraw against that root |
| `D`, kinds 10, 11 | `CREATOR`, `CHAIN_DERIVED`, bit 5 held by one native id and granted once (one use) to another | both deposits (the association leaf inserted, `poolAssocRoots` moved); `poolExclude` direct by the holder; `mtxZetherPoolExclude` through the deploy's `GovernanceRouter` at fee 0 by the grantee; the excluded label's withdraw refused under the newer root and its ragequit accepted; a withdraw of a label not excluded under the association root |

After the writes, every pool view of ZAP-0066 (`poolDeposit`, `poolNonce`, `poolLeaves`, `poolNextIndex`,
`poolRoots`, `poolDepositCount`, `poolDeliveries`, `poolDeliveryCount`, `poolNullifier`, `poolCredit`,
`poolAuditorLink`, `poolAspRoots`, `poolAssocRoots`, `poolDeposits`, `poolSpends`, `poolConfig`, `poolOn`, `poolId`,
`poolSink`) is read on each token and compared with what the group wrote: every record read back from state, never
from an event. The `ZETHER` leg, the hidden credits and the hidden ragequit are checked by decryption after the
recipient's roll-over (`zether-cli decrypt`, as the zether group checks its transfers). The `views` group then reads
the static-argument views of every booked pool token. `verifiers.py` runs the pool verifier set's `verify` over the 19
rows of `proofs-release.json` by `eth_call`, and its `keyBytes` and `POOL_KEY_DIGESTS` against `keys-release.json`.

**Negatives**, by `eth_call` on the final state (`coverage.py neg`), each beside the accepted call it changes in one
thing. The refusal classes the on-chain run already checks for other groups: a sibling chain word (`_wordRefused`,
`IAdmin.ChainUidMismatch`) on a withdraw and on `poolExclude`; a signature by another key on a public deposit (the
registry's `UAUnauthorized`); `poolExclude` by a stranger (`MissingRole`) and on a token without bit 5
(`FeatureNotSet`); the one-use grant's second exclusion (`GrantExhausted`); a replay (`PoolNonce` on a public
deposit, `NullifierSpent` on a spent note); an expired deadline (`Expired`); on kind 10 a frozen depositor's deposit
(the kind's `Frozen`, its ragequit accepted) and `PAUSE` (deposits and withdraws refused, ragequit and exclusion
open), as the gov group freezes and pauses its regulated tokens. The pool's own: `PoolDisabled` (a pool-off token, the
form every other group creates), `PoolPayee` (a recipient `SHIELD_POOL`), `UnknownRoot`, `AuditorLinkRequired` on
`L`, `AspSeq` on `A`, `LabelExcluded` (an excluded label again), `BadProof` (one byte of an accepted proof changed).

**Coverage:** every pool selector of the four faces (the group `O` rows of `entries.json`), `mtxZetherPoolExclude` on
the router and the pool verifier set's entries is called by a transaction of the group (state-changing) or answered
(view), or is listed in `notrun.json` with what stops the call. None is expected on `local`; a row added is named in
the report, one signature per row, never a glob over `mtxPool*`. The check is `coverage.py note --net local`'s count
of state-changing entries `NO REASON RECORDED`, read over the pool rows.

- [ ] **Step 1: tests:** `sched.py self-test` gains `zetherpool` (its own key set in its wave, `views` after it, a
  list naming `views` before it refused `GROUP_ORDER`); `zetherpool.sh`'s refusals of a missing, stale or
  non-`hazmat` `zether-cli` and of a missing or stale pool prover, each run once by hand (the lines in the commit);
  the seed list holds every group-`O` row of the four kinds (the count read from `entries.json`, not written as a
  number).
- [ ] **Step 2: red:** `sched.py self-test` fails `GROUP_UNKNOWN zetherpool`; on the new seed list, `MATRIX_GROUPS="zether
  views"` of `matrix.sh local` leaves every pool entry the zether group (Task 31's three) does not call
  `NO REASON RECORDED` in the note: the count in the commit.
- [ ] **Step 3: implement:** the script, its driver, the group's rows in `groups.json`, `sched.py`, `matrix.sh`,
  `verifiers.py`, the seed list, `README.md`.
- [ ] **Step 4: green**, from `smartcontracts/evm`, foreground, outside `capped` (`matrix.sh` puts a local target
  under it; no `anvil` left): `RPC_SCAAS_TESTNET=http://127.0.0.1:9 MATRIX_GROUPS="zether zetherpool verifiers views"
  sh script/onchain/matrix.sh local`: the group's line `ok`, its negatives all refused as expected, no pool row
  without a reason; then the whole on-chain run on `local` once (every group; the PQ groups with `COPY`, else listed
  not run), so that no other group's row moved. The build is the compile step; G-size (no `src/` change: unchanged);
  G-docs. The runs note committed (`step | commit | rc | counts`, no machine path).
- [ ] **Step 5: Mutants** (`ZPL2_TASK=36`; each mutant one `MATRIX_GROUPS=zetherpool` run of `matrix.sh local`
  under the guard's deadline): `op-relayed-exclude-dropped` (the router call removed) killed by the note
  (`mtxZetherPoolExclude` `NO REASON RECORDED`); `op-neg-expects-other` (the `PoolPayee` negative expecting
  `UnknownRoot`) killed by `coverage.py neg` (`BAD`); `op-fixture-other-token` (`P`'s withdraw fixture written with
  `L`'s address) killed by the group's failing withdraw (`BadProof`); `op-group-not-scheduled` (`zetherpool` dropped
  from `sched.py`'s `ALL`) killed by `sched.py self-test`.
- [ ] **Step 6: Commit** `zether-pool L2 T36: the pool group of the on-chain run`; the record in
  `zether-pool L2 T36: mutants`.

**Outside this round:** `matrix.sh scaas-testnet` with the group, after the next reset and deploy of the SCaaS testnet
(the owner's call): compiled under `capped`, broadcast under the remote scope as every remote group, its `FUND` row
in `sched.py` set from that run's measured spend (until then `FUND_MIN`). A pool release of kind 3 is not published to
a shared chain before the public-wraps plan's B3 (Task 31), so that run lists kind 3's pool rows as not run with that
reason.

**Open items** (named here, not designed around):
1. **Closed (owner 2026-12-09, controller call 31): Task 31 builds the release-key entry proofs.** Every entry-bound
   generator proved only over the insecure test string, and the one release-key path (`zether-pool-vectors release`,
   the 19 fixed rows) was bound to no entry. Task 31 Step 0 adds `zether-pool-vectors release <entry>` for every key
   this group calls: 18 (deposit), 0, 1, 2, 8, 9 and 6 (the withdraws of `P`, `L`, `A` and `D`), 16 and 17
   (ragequit), with 4 beside them; this group's script writes the fixture forms from chain state and calls it.
2. **One note owner.** The generators prove for the pool crate's test owner (`kat::withdraw_wit`'s `ask`, `nk`, `d`),
   so every note of the group is that owner's; proving for another owner's keys is L3's wallet. Enough for a test
   chain; recorded, not built.

**Closes:** the on-chain run's coverage of the pool entries and views (owner 2026-12-09); no ZAP row.

---

## Execution notes

- **Order.** 1 → 2. Then Part B (3 → 4 → 5) and Part C (6 → 7 → 8 → 9 Steps 1–6 → 10; 11 any time after 7) may run
  side by side; none of Tasks 1–12 waits for Part S. **Part S merged**, then 13 → 14 (14 also after 5, 9, 11).
  Entries: 15, 16 → 17 → 18 → 19 → 20; 21 and 22 after 19; 23 and 24 after 19; 25 after 24; 26 after 22 and 24; 27
  after 26. 28–30 (the check) any time after Part S. 9 Step 7 and 31 after Prerequisite 4; 35 any time after 2 and before 31; 32 after 31; 33; 36 after 31 (and so after 35), before 34; 34 last.
  Task 12 has no work.
- **Gate once on the final tree:** the full matrix runs at Task 34 only; each task runs the gates its Step 4 names
  ("Gate recipes"), its mutants and every pin it moves, in its own commit.
- **L0 edits from this layer:** Tasks 9, 18 and 31 extend the L0 crate's generators (`keys --solidity`, `entries`,
  `release <entry>`). They touch no circuit, transcript or relation; each runs G-pool and `zether-pool-vectors --check`, and no existing L0
  row moves.

## Chains and families

- **A chain without EIP-2537 (what the spec states).** EIP-2537 is required on every EVM target and there is no
  software Zether verify on EVM (the overview's ruling 12; ZAP-0072; ZAP-0080). The Zether token itself exists only where
  the curve's precompiles answer (CTR-ZTH-0052). For the pool, the verifier set's probe adds the pairing precompile
  `0x0f` (ZAP-0037): where it answers `false`, a `CUSTOM` pool reverts `VerifierUnsupportedOnThisChain` and a `DEFAULT`
  one resolves to off with no revert (ZAP-0002, ARCH-POS-0038); a starved probe is `ProbeGasLow`, never "off". No kind is
  disabled by this: the plain token keeps whatever path it has ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)
  concerns the plain token there, review B-16). This plan builds exactly that (Tasks 11, 14) and no software pairing.
- **Other chain families (what the spec states).** ZAP-0072: one rule on every chain, each family in its own round;
  every non-EVM family is PLANNED. Soroban comes with classical Zether's `zether-soroban` round, which then states
  this design's verifiers on Soroban's BLS12-381 host functions; Solana, NEAR, Algorand, Move, TON and Cosmos have no
  classical Zether kind yet and are not surveyed ([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)). On a non-EVM family a missing host function runs in software where the family can
  (ARCH-POS-0018); a limit a family cannot fit goes to the owner with numbers. **This plan holds no non-EVM work.**

## Questions (spec rows found ambiguous, silent or contradictory)

**Each question is answered (2026-12-06)** in the table under the list, by its number. Kinds: **(a)** a clarification
written into the spec at the rule named, marked "clarification 2026-12-06, from the L2 plan" (those that move a rule's
text are listed in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-06; controller, the owner may
override); **(b)** the owner's, still open, the spec unchanged; **(c)** answered by a ruling made after this plan was
written. The spec commit is on this branch as `17ab3d405`, a cherry-pick of `137e8cff1` of branch `pqz-pool-l2-plan`
(the same change, so the two branches merge without a conflict); the specs and `decisions.md` after the plans' review are `d684b7581`, a cherry-pick of `3119c1d26`. A task follows the spec as it now reads.

1. **ZAP-0009 against `ChainEnvCode.MAX_DEPS = 4`.** The pool verifiers are reached "through the implementation's
   verifier references", but the Zether kinds already use all four env dependencies. Controller call 3 raises the cap
   to 5 (a change to the factory's env check and every clone's appended env). Confirm, or name another reference.
2. **ZAP-0080 against ZAP-0002.** ZAP-0080 still says that on a chain without EIP-2537 "the pool property is refused at
   creation (`VerifierUnsupportedOnThisChain`)"; ZAP-0002 as changed by ARCH-POS-0038 refuses only `CUSTOM` and resolves
   `DEFAULT` to off. The plan follows ZAP-0002 (the later ruling); ZAP-0080's sentence needs the edit.
3. **The LegoGroth16 deposit option on a release that does not build it.** L0 Task 16 left LegoGroth16 to the owner
   and ZAP-0009 called its serializer pending, yet ZAP-0002 accepted the option, with no error named for a `CUSTOM` config
   that chooses it.
4. **ZAP-0009, the key interface.** The spec fixes that the token recomputes `sha256` over "the key words the library
   serves" and that the libraries are linked, but not which contract they are linked into nor the call that serves
   the words. Controller call 2 is the plan's reading.
5. **The pieces shared with the PQZ design have no owner between the two contract-layer plans:** the two fields of
   `ConfidentialConfig` (ZAP-0001: "both present from the first release that carries either"), the router release with
   both exclusion ops (CTR-GOV-0034), and the registry's payment KEM release (ZAP-0054, six registration selectors moving
   in every layer). Which plan builds each, and in which order do the two layers merge?
6. **ZAP-0054 against the registry's size.** ZAP-0054 estimates + 1–2 KB and + 0.5–1 KB on the registry's runtime;
   `UARegistry` is 35,049 B against its 35,286 B line and `UARegistryAuxLib` 35,152 B against 35,694 B. It cannot
   fit as written; the lever is the owner's.
7. **ZAP-0066's page bound.** "`n ≤ 100`" does not say whether a larger `n` reverts (and by which error) or is
   clamped.
8. **ZAP-0015, the order of the cheap transfer checks.** The lead sentence moves `accSeq`, `sendCounter` and
   `t.validUntilBlock` "before the signature check of (6)", but not relative to (4) and (5); since the label of (5) is
   computed from the transfer's `sendCounter`, a stale counter with a taken label can answer `LabelTaken` or the
   counter's error. Task 18 places them directly before (6) unless told otherwise.
9. **ZAP-0002, the order among `CUSTOM` refusals.** `CHAIN_DERIVED` with `LINEAGE` is "reported as field 3" but listed
   after field 5's checks; the plan checks in the list's order and pins it by two-fault rows. Confirm the list order
   is the check order.
10. **Ruling 12 and ARCH-POS-0018 on EVM chains without EIP-2537.** Ruling 12 (no software Zether verify on EVM) is read
    as the owner's standing answer for the pool property on such a chain; the plan asks for no per-chain confirmation.
11. **The `UARegistry` size against the payment KEM record** (the PQZ plan's question 15, the same registry: 237 B
    to its line, 542 B in `UARegistryAuxLib`; the sketch measured 1,721 B over on the face with every entry
    declared, in a fourth library). Which lever?

### Answers

| # | Kind | Answer | Where | Tasks |
|---|---|---|---|---|
| 1 | (c) | Ruled (owner 2026-12-06): `MAX_DEPS` 4 → 5; the pool verifier set is `deps[ENV_ZETHER_POOL]`, index 4; only a Zether release with the pool carries the fifth dependency. Controller call 3 stands; Task 13's Step 3 builds it | [CTR-TOK-0029](../../contracts/token-wrappers.md#CTR-TOK-0029) Change of 2026-12-06; [ZAP-0009](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009) | 13 |
| 2 | (c) | ZAP-0002 stands: `CUSTOM` reverts `VerifierUnsupportedOnThisChain`, `DEFAULT` resolves to off. ZAP-0080's sentence is corrected; a chain without EIP-2537 is not a deployment target | [ARCH-POS-0038](../../decisions/ARCH-POS-0038.md); [NET-EVM-0006](../../networks/evm.md#NET-EVM-0006) Changes of 2026-11-30 and 2026-12-05; [ZAP-0080](../specs/2026-11-30-zether-anonymity.md#ZAP-0080) | 11, 14 |
| 3 | (c) | Ruled (owner 2026-12-06, the last Change of the day): CP-PLONK (circuit 18) is built now; LegoGroth16 (circuit 19) stays specified and PLANNED. The pool config keeps seven fields; `depositProofSystem = 1` on a release without circuit 19's key reverts the named `DepositProofSystemNotBuilt()`, nothing deployed; `= 2` is `PoolConfigInvalid(7)`. ZAP-0009 counts 19 keys (16 withdraw, 2 ragequit, 1 deposit), `POOL_KEY_DIGESTS` covers 0–18. Task 12 builds nothing; Task 14 tests the refusal | [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) Changes of 2026-12-06 (owner), [`zether-deposit-lego-planned`](../../decisions/ARCH-POS-0031.md#zether-deposit-lego-planned); [ZAP-0002](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0002), [ZAP-0009](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009) | 9, 12, 14 |
| 4 | (a) | Controller call 2 stands: the key libraries are linked into the pool verifier set, which serves each circuit's digest preimage bytes and `POOL_KEY_DIGESTS` by declared views; the names and signatures are the build's, pinned by its ABI test | [ZAP-0009](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009) | 9, 14 |
| 5 | (c) | The PQZ pool's contract layer builds all three: both pool fields of `ConfidentialConfig` (its Task 3), the router release with both exclusion ops (its Task 2), and the payment KEM record (its Task 25). They are its Part S, on branch `pool-shared`, with their own gate and merge ahead of the PQZ L0 / L1 chain; that merge is Prerequisite 3 here (review X-1). This plan builds none of them: Task 13 is the env cap, Task 25 pins this layer's token against the merged router, Tasks 28–30 are one check that the registry release is in `dev` | [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) Change of 2026-12-05 | 13, 25, 28–30 |
| 6 | (c) | Ruled on the sketch's numbers (owner 2026-12-06): answer 11. The stop that remains is the PQZ L2 plan's Task 25, which builds ZAP-0054 (answer 5); Task 1 here no longer measures the registry | [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) Change of 2026-12-06 (owner); [ZAP-0054](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054), unchanged | 1, 28 |
| 7 | (a) | `n > 100` reverts `PageTooLarge(uint256 n)`, the factory's error; no clamp; a `from` at or past the end answers an empty page | [ZAP-0066](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0066) | 26 |
| 8 | (a) | As Task 18 places them: directly before (6), after (5); a stale counter whose label is taken answers `LabelTaken` | [ZAP-0015](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0015) | 18 |
| 9 | (a) | Confirmed: the list's order is the checks' order; the numbers are the fields' positions (1 `mode` … 6 `aspUA`), `CHAIN_DERIVED` with `LINEAGE` stays 3 | [ZAP-0002](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0002) | 14 |
| 10 | (c) | Confirmed: an EVM chain without EIP-2537 is not a deployment target, and ARCH-POS-0018 is met by the requirement, so no per-chain confirmation is asked | [NET-EVM-0006](../../networks/evm.md#NET-EVM-0006) Changes of 2026-11-30 and 2026-12-05 | 11 |
| 11 | (c) | Ruled (owner 2026-12-06, after the sketch on branch `registry-size-sketch`): a fourth registry library is allowed (a Change to the trio ruling); the registry code is rearranged and optimised so that `UARegistry` and its libraries fit their current lines, no line raised; `paymentKems` stays at registration, the full set, no field dropped. The views are not merged (a spec change ZAP-0054 does not allow). Built by the PQZ plan's Task 25 | `decisions.md`, the Change of 2026-12-06 under the registry-trio ruling (CTR-TOK-0024's entry); [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) | 28–30 (the check) |

Also written with these answers, one rule with the PQZ design: every `ConfigFieldForOtherKind` of ZAP-0001 carries 4, the
`conf` group ([ZAP-0001](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-0001); Tasks 13, 14).

## Appendix — ZAP row → task

| Row | Covered by | Note |
|---|---|---|
| ZAP-0001 | Part S (PQZ plan Task 3); 14 | the field, its order and the other design's field are Part S's, re-run in Task 13; resolution and `poolOn()` are Task 14's |
| ZAP-0002 | 11, 14 | the probe rule; the creation checks |
| ZAP-0003 | 14 | |
| ZAP-0004 | 4 | layout pin |
| ZAP-0005 | 2, 5, 18 | the derivation; both guards of the invariant |
| ZAP-0006 | 5 | |
| ZAP-0007 | 3, 4 | |
| ZAP-0008 | 19, 20, 22, 26 | records per kind; the spend log's pages |
| ZAP-0009 | 6, 9, 13, 14, 31 | 19 keys (circuits 0–18); the slot is Task 13 |
| ZAP-0010 | 17, 18 | |
| ZAP-0011 | 15 | |
| ZAP-0012 | 4, 17, 23, 24, 26 | |
| ZAP-0013 | 21, 22 | on-chain opening keyed by `nf`: out of scope, the spec defers it (controller call 25) |
| ZAP-0014 | 17–20, 22, 27 | |
| ZAP-0015, ZAP-0016 | 2, 18 | |
| ZAP-0017, ZAP-0018 | 17 | |
| ZAP-0019 | 16, 19 | |
| ZAP-0020, ZAP-0021 | 19, 21, 23, 24 | |
| ZAP-0022, ZAP-0023 | 20 | |
| ZAP-0024 | 5 | |
| ZAP-0025 | 24, 25 | the router op and both `gov_router` node rows: Part S (PQZ plan Task 2; CTR-GOV-0034's Change of 2026-12-06); the job kinds: the node's round (ZAP-0057) |
| ZAP-0026 | 23 | the ASP's witness lists and the wallet's states: out of scope, L4 (ZAP-0056) |
| ZAP-0044 | 14, 23, 24 | |
| ZAP-0045 | 17, 18, 24, 27 | |
| ZAP-0046 | 20, 24 | the private submission path: out of scope, the node (ZAP-0058); the wallet warnings: L4 |
| ZAP-0047 | 19, 22, 27 | |
| ZAP-0048 | 32 | prover time and memory: out of scope, the owner's run |
| ZAP-0054 | Part S (PQZ plan Task 25); 28–30 check it | the seed path, the payer by UA, the wallet rule, the auto-split, the opening import: out of scope, L3 and L4 |
| ZAP-0055 | 15 | the request, the KEM and the sealing: out of scope, L3 (ZAP-0053, ZAP-0076) |
| ZAP-0061, ZAP-0062, ZAP-0063 | 16, 22 | |
| ZAP-0066 | 14, 15, 17, 19, 21–24, 26 | |
| ZAP-0069 | 4, 19, 20 | the wallet's display at a full tree: out of scope, L4 |
| ZAP-0072 | — | out of scope: every non-EVM family is PLANNED in its own round (§ Chains and families) |
| ZAP-0084 | 17–24, 26 | each entry's audit row and the node rows the equality tests read land with the entry (the clarification of 2026-12-06); the job kinds, the relayer's checks and reads: the node's round |
| ZAP-0085 | 16 | |
| Core rows this layer verifies (ZAP-0027, ZAP-0035 … ZAP-0040, ZAP-0064, ZAP-0065, ZAP-0067, ZAP-0070) | 3, 7, 8, 10 | the Solidity side only; the Rust side is L0 |
| ZAP-0079 (this layer's rows) | 14, 15, 16, 18–22 | `typed`, `create`, `entries`, `delivery`; the router op's and the registry's rows: Part S; the derivation and wallet rows: L3, L4 |
| ZAP-0080 | 31, 32 | the setup: keys generated from the published EIP-4844 transcript, pinned by `POOL_TRANSCRIPT_SHA256` (owner 2026-12-06, ARCH-POS-0031's Change, no contribution of ours); the generation is L0 Task 17 Step 3, the controller's |
| Overview §2 shared code | 2 | |
| CTR-ZTH-0005's Change of 2026-12-08 (the fee's beneficiary) | 35 | owner ruling; no ZAP row |
