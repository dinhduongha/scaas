# Zether anonymity, L2 (contract) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-05). The spec is SPECIFIED; nothing here is built. Every verifier, Σ link,
library and entry this plan builds is **UNAUDITED** until an AI audit round covers it at its commit
([ARCH-POS-14](../../decisions.md#ARCH-POS-14)). Zether ≠ PQZ: this is the classical Zether pool on BLS12-381
(EIP-2537); no PQZ rule, set or gate applies, and the PQZ pool's contract layer has its own plan.

**Goal:** build layer L2 of the Zether anonymity design on EVM: the token property `zetherPool` on kinds 2, 3, 10 and
11, its state, its seven entries and views, the Solidity verifiers (PLONK / KZG with the commit-and-prove column, the Σ
links, the opening proofs of knowledge), the verifying-key libraries, the shared Zether code changes, the router op of
CTR-GOV-34, the payment KEM record in the registry, the deploy, and the gas rows.

**Architecture:** the pool state lives in the token, in the ERC-7201 namespace `scaas.zether.pool`; every entry and
view is declared on the token's face ([ARCH-POS-29](../../decisions.md#ARCH-POS-29)) and forwards by DELEGATECALL into
a linked external library `ZetherPoolLib` (the bodies, the trees, the Σ links), which calls a second linked library
`PoseidonBls` once per tree update (the overview's §17 Q1, answered by the owner). The PLONK verifier and the linked
key libraries form the release's **pool verifier set**, one contract the token reaches through its env's verifier
references, as it reaches the transfer and burn verifiers (ZAP-9). L1 has no file and no build: verification is
EIP-2537 on the chain, so the Solidity verifiers and key libraries are this layer's (ZAP-71).

**Tech stack:** Foundry 1.9.0, solc 0.8.38, Amsterdam, `isolate = true`; the face generator
`smartcontracts/evm/script/modules/gen_faces.py`; Rust 1.100.1 for the two generator extensions in
`clients/zether-prover/pool/`; Node 26 for the `clientkeys` vector rows; Python 3 stdlib for the mutant runner.

**Spec (the authority):** [L2 contract](../specs/2026-11-30-zether-anonymity-contract.md) (ZAP-1 … ZAP-26, ZAP-44 …
ZAP-48, ZAP-54, ZAP-55, ZAP-61 … ZAP-63, ZAP-66, ZAP-69, ZAP-72, ZAP-84, ZAP-85). Read with it: the
[overview](../specs/2026-11-30-zether-anonymity.md) (§0 ZAP-71 build order (b), §1 rulings, §2 shared code, §14
ZAP-79, §18 ZAP-80), the [core](../specs/2026-11-30-zether-anonymity-core.md) for what the verifiers check (ZAP-35 …
ZAP-40, ZAP-64, ZAP-65, ZAP-67, ZAP-70, ZAP-73), the [L0 plan](2026-12-02-zether-anonymity-l0.md),
[zether.md](../../contracts/zether.md), [ARCH-POS-38](../../decisions.md#ARCH-POS-38),
[CTR-GOV-34](../../decisions.md#CTR-GOV-34) and the [public-wraps spec](../specs/2026-12-04-public-wraps.md) (PWR-2,
PWR-11). The spec is not reopened here: a task cites a rule by id and does not restate it. Where the spec is silent the
plan lists a question (§ Questions) and invents no design.

**Branch:** `zether-pool-l2`, its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`,
then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after `git diff --cached
--name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner says so.

## Prerequisites

Nothing in this plan starts before the first two hold.

1. **Branch `core-l0-spec` is merged into `dev`.** Every pool build waits for it (owner 2026-12-02). It is not in `dev`
   on 2026-12-05.
2. **L0 is merged into `dev` and reviewed clean** (build order (b), ZAP-71). State on 2026-12-05: L0 Tasks 1–9 are
   built on branch `zether-anonymity-build` (head `61e736a25`), Task 10 is uncommitted in its work tree, the withdraw
   tasks are stopped for the O4 watch-only revision (the L0 plan's "Rework of the tasks built before O4"), and nothing
   is merged. This plan consumes the reworked L0 only: the key chain moves every withdraw circuit, key and proof row.
3. **The release keys exist** (L0 Task 17 Step 3, after the two operators' contribution): `POOL_TRANSCRIPT_SHA256`,
   the key rows with `"srs": "release"`, `POOL_KEY_DIGESTS[0..18]` and the 19 release proof rows. Only Task 9 Step 7
   (the key libraries under `src/`) and Tasks 30–33 wait for it; every other task runs on the test-SRS harness under
   `test/`, as ZAP-9 allows.
4. **The owner's answer to L0 Task 16** (LegoGroth16, circuit 19). Task 12 waits for it; until then
   `depositProofSystem = 1` is Question 3.
5. **The router op of CTR-GOV-34** lands before or with this layer: Task 25 builds it here unless the PQZ pool's
   contract layer has already merged the router release with both ops (Question 5).

**Build order (b), as it binds this layer:** the contract is built after L0, and the verifying-key libraries and
every proof-carrying test are in from its first merge. No task below merges a pool entry tested only on stubs: each
entry task names the L0 proof rows it verifies.

## Global Constraints

- AGENTS.md in full, "Smart contracts (EVM)", "Security", "Machine" and "Verify" above all.
- Heavy commands (`forge`, `cargo`, `anvil`, `npm`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop.
- **No timing and no gas calibration by an agent.** Forge gas under `isolate = true` and receipt gas only; the prover
  figures of ZAP-48 are the owner's run.
- **Gas pins move only with old → new figures in the commit body.** `size-baseline.json` is a ratchet; a moved row
  names its reason.
- **Size: measure, then stop.** The split the owner approved is the overview's §17 Q1: state in the token, the bodies
  in one linked library, Poseidon in a second, the keys in linked key libraries. **Any other split or size lever is
  the owner's**: a task whose contract crosses its form's T-1 line (`scripts/size_gate.py`: release 35,386 B, module
  35,570 B, library 35,694 B, plain 35,286 B) stops, reports the measured sizes and the candidate lever from
  `docs/research/evm-size-levers.md`, and waits. The plan decides no split.
- **No `fallback()` routing** (ARCH-POS-29): every pool entry and view is in `IZetherToken`'s ABI and on each of the
  four faces as a declared forwarder; a linked external library first.
- **Storage layout and typehashes are pinned**: `test/v2/layout/namespaces.json` for `scaas.zether.pool`; a
  `*TypehashIsPinned` test for every typed struct.
- **EIP-8037:** a transaction fits only if regular ≤ 2^24 where EIP-7825 applies and regular + state ≤ the block
  limit. No conclusion from `gas_used`.
- **No assumption about a chain:** the verifiers forward `gas()` (ZAP-37); no fixed bound of one chain's EIP-2537
  prices.
- **Never lose ciphertext:** `R`, `R_w`, the auditor link and every delivery record stay in contract state (ZAP-5,
  ZAP-11, ZAP-13); a test of each entry reads them back from state, never from an event.
- **No decryption oracle** (ARCH-POS-13): no entry decrypts; the contract checks lengths, points and proofs only.
- **Explicit parameters:** named, typed parameters and typed EIP-712 as §5 writes them; the only `bytes` are a proof, a
  ciphertext, a key, a signature.
- Test keys from the insecure SRS live only under `test/`, never under `src/` (ZAP-9). Every vector row made over it
  says `"srs": "test-insecure"`.
- Zether ≠ PQZ in code, tests and prose. Chain names `scaas-testnet` / "SCaaS testnet".
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files say "GENERATED by
  …, do not edit". No machine or temp path in a committed file (`mktemp -d` at run time, `<tmp>` in notes). Full
  output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `runs/2026-12-05-zether-pool-l2-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`, [ARCH-POS-23](../../decisions.md#ARCH-POS-23)), a list per task chosen by
  `ZPL2_TASK=<n>`, record `runs/2026-12-05-zether-pool-l2-<n>-mutants.txt`. Each mutant names its killing test and that
  test's failure text; "killed elsewhere" is a survivor.
- **Order of Steps 5 and 6 in every task** (the guard refuses a target that differs from `HEAD`): Step 6's commit (the
  code, its passing tests, the task's mutant list) is made first; Step 5's mutants run against that SHA; a survivor's
  fix is committed, then the mutants run again; the last commit, `<title>: mutants`, holds the record only.
- Every report on this code says **UNAUDITED**.

### Gate recipes

- **G-evm** (this layer changes shared Zether code and bases the Zether kinds inherit; nothing under `src/pqz/`):
  every forge directory at the default set, one directory per call
  (`cd smartcontracts/evm && ../../scripts/capped forge test --match-path 'test/<dir>/**'`), then
  `script/pqz/at-set.sh others sensitive` and `script/pqz/at-set.sh others modules` (no outer `capped`). A task-level
  run is the task's own test files plus `test/zether/**`; the whole of G-evm runs at Tasks 2, 13, 14, 25, 28 and at
  the round's end (`--clean`).
- **G-size:** `T=$(mktemp -d); forge build src --sizes --json > "$T"/sizes.json; python3 ../../scripts/size_gate.py
  "$T"/sizes.json size-baseline.json`.
- **G-pool** (the L0 crate, for the two generator extensions): the L0 plan's R-pool and R-pool-lint.
- **G-ck:** `cd clients/clientkeys && node --test` on the touched test files.
- **G-node:** `cd scaas-node && ../scripts/capped cargo test && ../scripts/capped cargo clippy --all-targets -- -D
  warnings` (the whole suite needs 6 GB, alone).
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`; `scripts/format.sh --check`
  over every language before any push.

## Review Focus

1. **A public input, evaluation or Σ scalar `≥ r` accepted** (the transcript hashes raw bytes, the linearisation
   reduces): `nullifiers[nf + r]` is a fresh slot and the note is spent twice. Tasks 7, 8, 10 verify L0's live forged
   rows (`aliasNullifier`, `aliasPermNext`, `aliasCpEval`) through the real verifiers; Task 19 adds the double spend
   through the entry.
2. **A precompile answer of the wrong length read as zeros** ("success, empty" makes every G1MSM the identity and
   passes the pairing): Task 7's `PrecompileMissing` tests on a twin whose precompile addresses are empty accounts.
3. **A starved support probe turning the pool off for the token's life** (ZAP-2, PWR-2): Task 11's sweep over every
   gas limit, direct and relayed, and Task 14's creation sweep.
4. **A deposit's `(t, transferProof)` reused by a plain transfer entry, or a plain transfer credited to `H_pool`**
   (ZAP-5's invariant): Task 2's and Task 18's copied-pair negatives, both transfer entries.
5. **A payout that breaks `balanceOf(SHIELD_POOL) == totalShielded · shieldScale`** (a relayer or recipient equal to
   `SHIELD_POOL`, `UA_POOL` or the token; a fee paid without the subtraction): Task 19's `PoolPayee` vectors and Task
   27's invariant handler over every entry and both ragequit sources.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `smartcontracts/evm/src/zether/{ZetherVerifier,ZetherLib,ZetherStatements}.sol` | the pool `opTag`s, the pool statement builder, the decoy-floor exemption, the sink as receiver key (overview §2) | 2 |
| `smartcontracts/evm/src/zether/pool/PoseidonBls.sol` | linked library: `hash2` and the per-update tree calls (ZAP-27's Solidity side) | 3 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolStore.sol` | the `scaas.zether.pool` namespace: one struct, one accessor | 4 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolTypes.sol` | constants: tags, purposes, type strings, typehashes, lengths, errors' home is the interface | 5, 16 |
| `smartcontracts/evm/src/zether/pool/IZetherPool.sol` (inherited by `IZetherToken`) | structs, entries, views, events, errors | 5 onward |
| `smartcontracts/evm/src/zether/pool/ZetherPoolLib.sol` | linked library: trees, derivations, Σ links and PoKs, the entry bodies, the views | 4–6, 10, 14–26 |
| `smartcontracts/evm/src/zether/pool/ZetherPoolVerifier.sol`, `IZetherPoolVerifier.sol` | the pool verifier set: PLONK verify, the per-element checks, the support probe, `probeGas()`, the digests | 7, 8, 9, 11 |
| `smartcontracts/evm/src/zether/pool/keys/ZetherPoolKeys*.sol` (generated) | the release key libraries | 9 |
| `clients/zether-prover/pool/src/{keys.rs,bin/zether-pool-setup.rs,bin/zether-pool-vectors.rs}` | the Solidity key-library writer; the entry-bound rows | 9, 18–22 |
| `smartcontracts/evm/src/factory/{IFactoryToken,ChainEnvCode}.sol` | `ZetherPoolConfig`, the two pool fields, `ENV_ZETHER_POOL` | 13 |
| `smartcontracts/evm/script/modules/{entries.json,gen_faces.py}`, the generated `*ZetherToken*.sol` and `src/regulated/*Zether*` faces and modules | the declared forwarders of kinds 2, 3, 10, 11 | 13–26 |
| `scaas-node/src/typed.rs`, `clients/ua-rs`, `clients/clientkeys/src/factory.js`, `clients/scaas-sdk`, `smartcontracts/vectors/factory/create_config.json` | the `TokenConfig` encoding with the two fields, written zero | 13 |
| `smartcontracts/evm/src/governance/GovernanceRouter.sol`, `smartcontracts/vectors/typed/typed_ops.json` | `mtxZetherPoolExclude` (CTR-GOV-34) | 25 |
| `smartcontracts/evm/src/ua/UARegistry*.sol`, `IUARegistry.sol` | the payment KEM record, the published request, the registration attribute (ZAP-54) | 28–30 |
| `smartcontracts/evm/test/zether/pool/*.t.sol`, `test/zether/pool/harness/` | the tests; the test-SRS key libraries, the verifier-set twin, the fixture | every task |
| `smartcontracts/vectors/zether-pool/{typed,create,entries,delivery}.json` | ZAP-79's rows this layer adds | 14, 16, 18–22 |
| `smartcontracts/evm/test/v2/layout/namespaces.json`, `test/v2/LinkClosure.t.sol`, `test/vectors/selector_audit.json`, `size-baseline.json` | pins | 4, 9, 26, every task |
| `smartcontracts/evm/script/{DeployBase.sol,KindModules.sol,ZetherE2E.s.sol,verify-blockscout.sh}`, `test/helpers/Catalogue.sol` | deploy, link, the digest refusal, the fit check | 31 |
| `smartcontracts/evm/test/gas/SdkGasConfZetherPool.t.sol`, `clients/scaas-sdk/gas/{inputs.json,reference.json}`, `smartcontracts/evm/test/vectors/sdk_gas.json` | the gas rows of ZAP-80 | 32 |
| `docs/contracts/{zether,accounts,token-wrappers}.md`, `docs/decisions.md` | the rules written in, status tags | 33 |

## Controller calls (the owner may override each)

1. **Names and homes.** `ZetherPoolLib`, `PoseidonBls`, `ZetherPoolVerifier`, `ZetherPoolKeys<letter>`, the directory
   `src/zether/pool/`, the interface `IZetherPool` inherited by `IZetherToken`. The spec names the roles, not the files.
2. **The pool verifier set is one contract with the key libraries linked into it.** It answers
   `verify(uint8 circuitId, uint256[] calldata publicInputs, IZetherToken.G1[] calldata cCp, bytes calldata proof)`
   (reverting `BadProof` or `PrecompileMissing`), `keyBytes(uint8 circuitId) returns (bytes memory)` (ZAP-9's digest
   preimage, served from the key library's own words), `POOL_KEY_DIGESTS(uint8) returns (bytes32)`,
   `POOL_TRANSCRIPT_SHA256()`, `isSupportedOnThisChain()` and `probeGas()`. The token's `initialize` computes
   `sha256(keyBytes(id))` for its four keys and compares with `POOL_KEY_DIGESTS(id)` (`PoolKeyDigest`), so the token,
   not the library's report, is the check (ZAP-9). The spec fixes this behaviour and not the signatures (Question 4).
3. **The fifth env dependency.** `ChainEnvCode.MAX_DEPS` is 4 and the Zether kinds use all four positions
   (`ENV_ZETHER_TRANSFER` … `ENV_ZETHER_DISCLOSURE`). ZAP-9 says the pool body reaches its verifiers "through the
   implementation's verifier references", so Task 13 raises `MAX_DEPS` to 5 and adds `ENV_ZETHER_POOL = 4`; "the
   release publishes its pool verifier set" (ZAP-2) is `deps.length == 5` with a non-zero fifth entry. This touches
   the factory's env check and every clone's appended env. Confirmed by the owner 2026-12-06 (Question 1's answer).
4. **Both pool fields land with the first pool release** (ZAP-1's field order): Task 13 appends `pqzPool` (the PQZ
   design's struct, its PQP-1, cited and not restated) and `zetherPool`. If the PQZ pool's contract layer lands first,
   Task 13 shrinks to the Zether checks; if this layer lands first, the PQZ kinds take PQP-1's rule for "a release
   that does not build the pool" and nothing else of that design (Question 5).
5. **The Σ links and opening PoKs are verified in `ZetherPoolLib`** (ZAP-73's table). If the library crosses its line,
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
8. **ZAP-54 is built here as Part F** because the contract spec holds it; it is a registry release both pool designs
   share. If the owner gives it a plan of its own or the PQZ layer builds it first, Tasks 28–30 drop to a check that
   the release is in `dev` (Question 5).
9. **This layer builds ZAP-1 and ZAP-2 itself** (the public-wraps plan's open point 2), so that plan's Task B1
   shrinks, for the Zether half, to its spec's test 21 run on the real release; its Task B2 keeps the SDK's `pool:
   "default" | "custom" | "off"` request, the `AUDITOR_BLIND_TO_POOL` warning and the node's `mode: missing` refusal.

---

## Part A — shared Zether code

### Task 1: Baseline and headroom (no source change)

**Files:** Create `runs/2026-12-05-zether-pool-l2-baseline.txt`

**Consumes (L0):** nothing. **Closes:** the "measure first" of §10's caution (review B-15); no ZAP row.

- [ ] **Step 1:** on the branch, run G-size and record the runtime size and the distance to its T-1 line of:
  `ZetherLib` (31,727 B today, library line 35,694), the four faces `NormalZetherToken`, `WrappedZetherToken`,
  `NormalZetherRegulatedToken`, `WrappedZetherRegulatedToken` and each of their body modules (the fullest today:
  `WrappedZetherRegulatedTokenZ` 31,167 B), `GovernanceRouter` (31,285 B, plain line 35,286), `UARegistry` (35,049 B,
  plain line 35,286) and its three libraries (`UARegistryAuxLib` 35,152 B).
- [ ] **Step 2:** build the spike's `test/research/zether-anonymity/{PoseidonBls,PlonkVerifierBls}.sol` as they stand
  and record both sizes (the spec's 33 KB Poseidon figure, against the library T-2 line 33,903 and T-1 line 35,694).
- [ ] **Step 3:** record the gas pins the round will move, with today's figures: the creation pins of kinds 2, 3, 10,
  11, the `ZetherMulti` transfer pins, the `GovernanceRouter` op pins, the six `register*` pins.
- [ ] **Step 4:** **stop conditions, reported to the owner before Task 2 with the numbers:** `UARegistry` has 237 B
  left and ZAP-54 estimates + 1.5–3 KB for it (Question 6); any face with less than 2 KB left for about thirty
  forwarders; `ZetherLib` with less than 2 KB left for Task 2. Commit the record: `zether-pool L2 T1: size and gas
  baseline`.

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
  applied, the memo's `toUA_1 = bytes32(0)`, and no `pending` is credited (the credit stays in `R` only, ZAP-16).

- [ ] **Step 1: Write the failing tests:** `test_poolStatementEqualsVector` (the Solidity builder's bytes equal each
  `transfer_pool.json` row, HASH and BUNDLE); `test_verifierAcceptsPoolTags` (a row's proof verifies);
  `test_proofSystemIdMultiUnchanged` (the pinned id of today); `test_plainEntriesRefusePoolStatement` (the row's
  `(t, proof)` sent to `mtxConfidentialTransfer` and to `mtxConfidentialTransferCompact` reverts, both: no `pending`
  moves; ZAP-5's negative vector, first half); `test_transferToSinkKeyRefused` (a plain transfer whose leg key is
  `H_pool`: `AccountNotRegistered`); `test_decoyFloorStillAppliesToTransfers` (a token with `minDecoyFee > 0`: a plain
  transfer under the floor still `DecoyFeeOutOfRange`); `test_existingTransferPinsUnchanged` (today's `ZetherMulti`
  vectors and statement differential byte-identical).
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/zether/pool/ZetherPoolStatement.t.sol'`. Expected
  red: `OP_POOL_DEPOSIT_HASH` undeclared.
- [ ] **Step 3: Implement.** The exemption is a parameter of the library's floor check, never a token-side skip (§2).
- [ ] **Step 4: Run** the file, then G-evm in full and G-size. `ZetherLib` over its T-1 line: stop for the owner
  (the lever candidates are §10's caution and `evm-size-levers.md`); do not move code on your own.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=2`): `z2-tag-any-entry` (the verifier's pool tags accepted on the plain
  entries) killed by `test_plainEntriesRefusePoolStatement`; `z2-binding-zero` killed by
  `test_poolStatementEqualsVector`; `z2-floor-skip-always` (the exemption taken without `on`) killed by
  `test_decoyFloorStillAppliesToTransfers`; `z2-sink-credits-pending` killed by Task 18's `test_sinkNeverCredited`
  (listed there).
- [ ] **Step 6: Commit** `zether-pool L2 T2: transfer verifier and ZetherLib under the pool opTags`, the transfer gas
  pins old → new in the body.

**Closes:** overview §2's shared-code list; ZAP-15 (7)'s four pool rules (the library side); ZAP-5's first guard.

## Part B — libraries and state

### Task 3: `PoseidonBls` (ZAP-27, Solidity side)

**Files:** Create `src/zether/pool/PoseidonBls.sol` (from the spike's, constants regenerated by L0's
`gen_poseidon.py`); Test `test/zether/pool/PoseidonBls.t.sol`

**Interfaces:**
- Consumes (L0 Tasks 2, 15): `smartcontracts/vectors/zether-pool/{poseidon,hash2}.json`.
- Produces: `library PoseidonBls { function hash2(uint256 tag, uint256 a, uint256 b) external pure returns (uint256);
  function insert(uint256 leaf, uint256 index, uint256[32] memory frontier) external pure returns (uint256 root,
  uint256[32] memory next); function rootOf(uint256 leaf, uint256 index, uint256[32] calldata siblings) external pure
  returns (uint256); }` and the tag constants (`NODE`, `LEAF`, `PAIR`, `ASSOC`, the rest by L0's numbering); the empty
  subtrees `z_0 … z_32` as code constants (ZAP-7).

- [ ] **Step 1: Write the failing tests:** `test_hash2EqualsVectors` (every `hash2.json` row, every tag);
  `test_permutationKat` (`poseidon.json`'s KAT); `test_zerosEqualVector` (`z_i` and the empty root from L0's
  `trees.json`); `test_inputAboveRRefused` (`a ≥ r`: `NotAField`); `test_gas_hash2` (a pin, the spike's 84,978 as old).
- [ ] **Step 2: Run** the file. Expected red: file not found.
- [ ] **Step 3: Implement.** Levers of ZAP-48 (optimized partial rounds with a KAT) only if Step 4 needs them.
- [ ] **Step 4: Run** the file and G-size. Over the library T-1 line: stop for the owner with the size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=3`): `pos-round-const-swap` (two round constants swapped) killed by
  `test_permutationKat`; `pos-tag-dropped` (`hash2` ignores the tag) killed by `test_hash2EqualsVectors`.
- [ ] **Step 6: Commit** `zether-pool L2 T3: PoseidonBls linked library with its KAT`.

**Closes:** ZAP-27 (Solidity side); ZAP-7's constants.

### Task 4: The namespace and the trees (ZAP-4, ZAP-7, ZAP-12, ZAP-69)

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
  `_assocRootKnown(bytes32)`, `_assocZero(uint32 i, bytes32 label, bytes32[32] calldata siblings)` (ZAP-25's rewrite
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

**Closes:** ZAP-4, ZAP-7, ZAP-12 (state and known roots), ZAP-69 (the contract's `TreeFull`).

### Task 5: `H_pool`, `poolId`, labels (ZAP-5, ZAP-6, ZAP-24)

**Files:** Create `src/zether/pool/ZetherPoolTypes.sol`, `src/zether/pool/IZetherPool.sol`; Modify
`ZetherPoolLib.sol`; Test `test/zether/pool/ZetherPoolDerive.t.sol`

**Interfaces:**
- Consumes (L0 Task 4): `derive.json` (`poolId`, `H_pool`, one hidden and one public label).
- Produces: `_sinkKey(bytes32 chainUid, address token) returns (bytes memory)` (`HashToCurve.hashToG1`, `msg =
  chainUid ‖ token(20)`, the DST of ZAP-5); `_poolId(bytes32 chainUid, address token) returns (uint256)` (`>> 34`);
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

**Closes:** ZAP-6, ZAP-24, ZAP-5 (the derivation).

## Part C — verifiers and keys

### Task 6: The test-SRS harness (keys and a verifier-set twin under `test/`)

**Files:** Create `test/zether/pool/harness/{PoolTestKeys.sol,PoolFixture.sol}` (generated from L0's key rows by a
script the task adds under `test/zether/pool/harness/gen_test_keys.py`, with `--check`); Test
`test/zether/pool/PoolHarness.t.sol`

**Interfaces:**
- Consumes (L0 Tasks 14, 15): `keys.json` rows with `"srs": "test-insecure"` for circuits 0–18.
- Produces: `PoolTestKeys` (the same interface the release key libraries have, Task 9), `PoolFixture` (deploys a
  token of a chosen kind and pool config over the test-key verifier set at the fixed CREATE3 salt of controller call
  6).

- [ ] **Step 1: Write the failing test** `test_testKeysCarryInsecureMarker` (the harness library's
  `srs()` answers `"test-insecure"`) and `test_noTestKeyUnderSrc` (a file scan of `src/` finds no digest of a
  test-SRS key row).
- [ ] **Step 2–4:** red (`PoolTestKeys` not found), generate, green; `gen_test_keys.py --check` in the test.
- [ ] **Step 5: Mutants:** none (no logic); the marker test is the control.
- [ ] **Step 6: Commit** `zether-pool L2 T6: forge-only test-SRS key harness`.

**Closes:** ZAP-9's "test keys only under `test/`".

### Task 7: The PLONK verifier, circuits without a committed value (ZAP-35, ZAP-36, ZAP-37, ZAP-70)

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

**Closes:** ZAP-36 and ZAP-37's verify rules (PLONK part); ZAP-35 and ZAP-70's contract side.

### Task 8: The commit-and-prove column in the verifier (ZAP-38, ZAP-64's order)

**Files:** Modify `ZetherPoolVerifier.sol`; Test `test/zether/pool/PoolPlonkCp.t.sol`

**Interfaces:**
- Consumes (L0): Tasks 6, 7, 10 proof rows for circuits 18, 1, 3, 5, 7 (one column) and 8–15 (one or two);
  Task 13's `aliasCpEval`; Task 12's `forgedCpOnPublicRow`; Task 15's `β` preimage rows (circuit 18, one two-column
  hidden circuit) and the `cCp` point fixtures.
- Produces: `verify` with `cCp.length ∈ {1, 2}` in ZAP-64's order (`cCpW`, then `link.cCp`); proof lengths 2,016 and
  2,048 by `circuitId` (§10's table).

- [ ] **Step 1: Write the failing tests:** `test_acceptsColumnRows` (all thirteen circuits);
  `test_betaPreimageEqualsVector`; `test_refusesAliasCpEval`; `test_refusesCpOnPublicRow`;
  `test_columnOrderMatters` (the two points swapped on circuit 15: `BadProof`); `test_wrongColumnCount` (a point
  supplied to circuit 0, none to circuit 18: `BadProof`); `test_cCpPointFixtures`; `test_lengthsPerCircuit`.
- [ ] **Step 2: Run.** Expected red: the column rows revert `BadProof` (length).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file and Task 7's.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=8`): `cp-skip-absorb` killed by `test_betaPreimageEqualsVector`;
  `cp-skip-eval-range` killed by `test_refusesAliasCpEval`; `cp-order-swapped` killed by `test_columnOrderMatters`;
  `cp-count-unchecked` killed by `test_wrongColumnCount`.
- [ ] **Step 6: Commit** `zether-pool L2 T8: CP column in the PLONK verifier`.

**Closes:** ZAP-38's verifier side; §10's proof-length table.

### Task 9: Key libraries, digests and the `initialize` check (ZAP-9)

**Files:** Modify `clients/zether-prover/pool/src/keys.rs`, `src/bin/zether-pool-setup.rs` (`keys --solidity <dir>`,
`keys --check` extended to the written libraries); Modify `ZetherPoolVerifier.sol`; Create (generated, Step 7 only)
`src/zether/pool/keys/ZetherPoolKeys*.sol`; Modify `test/v2/LinkClosure.t.sol`; Test
`test/zether/pool/PoolKeys.t.sol`, `clients/zether-prover/pool/tests/setup.rs`

**Interfaces:**
- Consumes (L0 Task 14): `keys()`, `preimage_plonk`, the key rows and digests; (L0 Task 17 Step 3, Step 7 only) the
  release rows and `POOL_TRANSCRIPT_SHA256`.
- Produces: controller call 2's `keyBytes`, `POOL_KEY_DIGESTS`, `POOL_TRANSCRIPT_SHA256`; per key library
  `keyDigest(uint8 circuitId)` (its own report); in `ZetherPoolLib`, `_checkKeys(uint8[4] memory ids)` reverting
  `PoolKeyDigest(uint8 circuitId)`; `circuitId` by ZAP-9's formula as `_withdrawId(bool hidden)`, `_ragequitId()`,
  `_depositId()` from the stored config.

- [ ] **Step 1: Write the failing tests:** Rust `solidity_writer_roundtrip` (the written library's key words equal
  the key row); forge `test_keyBytesEqualPreimageVector` (every circuit 0–18, byte-equal to L0's preimage rows);
  `test_digestEqualsSha256` ; `test_circuitIdFormula` (the 16 withdraw ids, 16 / 17, 18 / 19);
  `test_oneTestLibraryInReleaseDigestSetRefused` (`PoolKeyDigest` at `_checkKeys`);
  `test_keyOfAnotherVariantRefused` (the key of circuit 0 served for circuit 2); `test_linkClosurePinned`.
- [ ] **Step 2: Run** G-pool `--test setup`, then the forge file. Expected red: no `--solidity` flag.
- [ ] **Step 3: Implement.** The grouping into libraries is measured, each under the library line, and pinned by
  `LinkClosure` pins (ZAP-9: at least two); the grouping is ZAP-9's own, not a new split.
- [ ] **Step 4: Run** both, G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=9`): `key-trust-report` (`_checkKeys` compares the library's own
  `keyDigest`, no `sha256`) killed by `test_oneTestLibraryInReleaseDigestSetRefused`; `key-id-no-assoc-bit` killed by
  `test_circuitIdFormula`; `key-check-three` (the deposit key skipped) killed by a `_checkKeys` row per key.
- [ ] **Step 6: Commit** `zether-pool L2 T9: key library writer, digests, the token's own key check`.
- [ ] **Step 7 (after Prerequisite 3):** generate the libraries under `src/` from the release rows, run
  `zether-pool-setup keys --check` against the pinned transcript, verify the 19 release proof rows through
  `ZetherPoolVerifier` (`test_releaseProofRows`, counted, a missing id fails), G-size, and commit `zether-pool L2 T9:
  release key libraries` with the `size-baseline.json` rows (new).

**Closes:** ZAP-9, circuit 19 excepted (Task 12).

### Task 10: Σ links and opening PoKs (ZAP-39, ZAP-40, ZAP-65, ZAP-67, ZAP-70)

**Files:** Modify `ZetherPoolLib.sol`; Test `test/zether/pool/PoolSigma.t.sol`

**Interfaces:**
- Consumes (L0 Task 12, 15): `transcripts.json` (`st` after every absorb and the challenge of the four transcripts),
  `sigma.json` and `pok.json` (per role, one negative per equation), the Σ / PoK point fixtures of `points.json`,
  the `cp_value_mismatch_<link>` and `cp_out_of_span` rows.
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
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the file, G-size. `ZetherPoolLib` over its line now or later: stop for the owner.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=10`): one `sig-drop-eq-<t>-<k>` per equation, each killed by its row of
  `test_<t>RefusesEachEquation`; `sig-stmt-reduced` (the digest absorbed `mod r`) killed by
  `test_<t>TranscriptEqualsVector`; `sig-skip-scalar-range`; `pok-no-role`; `sig-identity-anywhere`.
- [ ] **Step 6: Commit** `zether-pool L2 T10: Σ links and opening PoKs with their transcripts`.

**Closes:** the Solidity side of ZAP-39, ZAP-40, ZAP-65, ZAP-67, ZAP-70; ZAP-36's Σ rows.

### Task 11: The support probe, `probeGas()` and `ProbeGasLow` (ZAP-37, ZAP-2, PWR-2)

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

**Closes:** ZAP-37's support check; ZAP-2's probe rule (the verifier-set side).

### Task 12: LegoGroth16, circuit 19 (ZAP-29's option, ZAP-43) — **waits for the owner**

**Unblocked by:** the owner's answer to L0 Task 16 and the published serializer ZAP-9 calls pending. Not built
before both. If the answer is "CP-PLONK alone", this task becomes the refusal of Question 3 and its test, nothing
else.

**If built:** Files `ZetherPoolVerifier.sol` (the 512-byte `A ‖ B ‖ C` verify taking `sigma.cCp` as `D`), a key
library for circuit 19, `LEGO_PHASE1_SHA256`, `LEGO_PHASE2_SHA256`; tests on ZAP-36's G2 fixtures (four defects), a
key from another valid phase-2 output refused by the digest; mutants `lego-skip-g2-check`, `lego-d-from-proof`.
**Closes:** ZAP-9's circuit 19 and the LegoGroth16 rows of ZAP-36.

## Part D — the token property

### Task 13: The two pool fields in `ConfidentialConfig`, every reader moved (ZAP-1, format only)

**Files:** Modify `src/factory/IFactoryToken.sol` (`ZetherPoolConfig`, `pqzPool`, `zetherPool` appended after
`pqzOpening`; `ENV_ZETHER_POOL = 4`), `src/factory/ChainEnvCode.sol` (`MAX_DEPS = 5`, the comment of
`requirePresent`), `src/factory/OpenFactory.sol` (no source edit: `publishTokenEnv` reads the constant; its bytecode,
size row and release pins move), `IOpenFactory.sol` (the comment), `clients/ua-rs/src/factory.rs` (`MAX_DEPS`),
`scaas-node/src/typed.rs` (`ENV_MAX_DEPS`), `smartcontracts/vectors/factory/create3_kat.json` (one five-dependency
env row added, the existing rows byte-identical), `ZetherLib.sol` and the PQZ kinds' init (the "release that does not build the pool" rule only);
`scaas-node/src/typed.rs` (the `TokenConfig` STRUCTS row), `clients/ua-rs` (the create-token `initArgs` builder),
`clients/clientkeys/src/factory.js` (`CONFIG`, `creationInitArgs`), `clients/scaas-sdk` (the builder),
`smartcontracts/vectors/factory/create_config.json` (regenerated); Test `test/zether/pool/PoolConfigShape.t.sol`

**Unblocked by:** nothing of the owner's: Question 1 is ruled (2026-12-06, `MAX_DEPS` 5,
[CTR-TOK-29](../../contracts/token-wrappers.md#CTR-TOK-29)'s Change) and Question 5 is answered (the PQZ layer lands the two fields;
this task then holds the Zether checks and the cap step below).

**Interfaces:**
- Consumes (L0): nothing.
- Produces: the struct of ZAP-1, byte for byte; on this commit **no pool is built**: on every kind `DEFAULT` and
  `OFF` in the kind's own field are accepted and resolve to off, `CUSTOM` reverts `ConfigFieldForOtherKind`, a
  non-empty field of the other design reverts `ConfigFieldForOtherKind` (ZAP-1's "release that carries `zetherPool`
  without building the Zether pool").

- [ ] **Step 1: Write the failing tests:** `test_fieldOrder` (the ABI encoding of a config with each field set
  equals the regenerated `create_config.json` rows); `test_defaultAndOffAcceptedOff` (kinds 2, 3, 10, 11);
  `test_customRefusedBeforePool`; `test_offInOtherDesignsFieldRefused` (`mode = 2` in `pqzPool` on a Zether kind);
  `test_envTakesFiveDeps` and `test_envRefusesSix` (`EnvInvalid`); the readers' own tests, each producing the same
  `initArgs` bytes as the vector (node, `ua-rs`, `clientkeys`, SDK).
- [ ] **Step 2: Run.** Expected red: `zetherPool` is not a member.
- [ ] **Step 3: The cap 4 → 5** (owner 2026-12-06; ZAP-9 "The slot"), one commit with every copy of the cap.
  Red first, each seen failing on the old cap: forge `test_envTakesFiveDeps` (`publishTokenEnv` of a Zether env with
  five dependencies: `EnvInvalid` today) with its positive control (four dependencies accepted) and
  `test_envRefusesSix` (green before and after: the bound still binds); `test_cloneOfFiveDepsInitializes`
  (`requirePresent`: `EnvMissing` today); `test_validateEnvFourOrFive` (three and six `BadInit`, a fifth without code
  `BadInit`); `ua-rs` `chain_env_kat_rows` on the new KAT row (`clone_env` answers `None` today) and its
  six-dependency negative; `clientkeys` `create3.test.js` building the same row (throws "at most 4 deps" today);
  the node's env-bounds test with five (`BAD_PAYLOAD` today) and six (refused). Then `ChainEnvCode.MAX_DEPS = 5`,
  `ENV_ZETHER_POOL = 4`, `ZetherLib.validateEnv` (four or five), `factory.rs`, `factory.js`, `typed.rs`, and the KAT
  file regenerated by `clientkeys` with the one new row; `git diff` shows the old rows untouched. `OpenFactory`'s
  and every kind's runtime move with the constant: size rows and release pins old → new.
  Mutants (`ZPL2_TASK=13`): `env-cap-six` (`MAX_DEPS = 6`) killed by `test_envRefusesSix`; `env-cap-init-four`
  (`requirePresent` kept at 4) killed by `test_cloneOfFiveDepsInitializes`; `env-zether-any-count` (`validateEnv`
  without the count check) killed by `test_validateEnvFourOrFive`; `env-uars-cap-four` (`factory.rs` left at 4)
  killed by `chain_env_kat_rows`.
- [ ] **Step 3b: Implement the rest**, every reader in the same commit (AGENTS.md: byte formats change everywhere at once).
  The node job's `config` gains the two objects as named fields; a note for operators on the job shape change goes
  into `docs/node/ops.md`.
- [ ] **Step 4: Run** G-evm in full (every kind's creation bytes moved), G-size, G-node, G-ck, the `ua-rs` and SDK
  test commands of `ci.yml`'s header.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=13`): `cfg-fields-swapped` (`zetherPool` before `pqzPool`) killed by
  `test_fieldOrder`; `cfg-custom-accepted-off` killed by `test_customRefusedBeforePool`; `cfg-other-field-ignored`
  killed by `test_offInOtherDesignsFieldRefused`.
- [ ] **Step 6: Commit** `zether-pool L2 T13: pqzPool and zetherPool in ConfidentialConfig, every reader moved`, every
  creation gas pin old → new. **This commit is the "struct's final shape" the public-wraps plan's Task B2 waits for.**

**Closes:** ZAP-1 (the field, its order, the other design's field).

### Task 14: Creation checks, resolution and what `initialize` fixes (ZAP-2, ZAP-3, ZAP-1's `poolOn()`)

**Files:** Modify `ZetherPoolLib.sol` (`init`), `ZetherLib.sol` (the call from `init`, the probe no longer folded
into "unsupported"), `IZetherPool.sol`, `script/modules/entries.json` and the regenerated faces (`poolOn`,
`poolConfig`, `poolSink`, `poolId`); Create `smartcontracts/vectors/zether-pool/create.json` (written by the test);
Test `test/zether/pool/PoolCreate.t.sol`

**Interfaces:**
- Consumes (L0 Task 14, through Task 6's harness): the four key digests of the token's options; Tasks 5, 9, 11 here.
- Produces: `ZetherPoolLib.init(IFactoryToken.ZetherPoolConfig calldata c, uint8 kind, ...)`; views `poolOn()
  returns (bool)`, `poolConfig() returns (ZetherPoolConfig memory)`, `poolSink() returns (G1 memory)`, `poolId()
  returns (uint256)`; errors `PoolConfigInvalid(uint8 field)`, `PoolDisabled()`, `PoolKeyDigest(uint8)`.

- [ ] **Step 1: Write the failing tests**, one per creation vector of ZAP-2, each written to `create.json`:
  `DEFAULT` on kinds 2 / 3 eligible (pool on, the all-zero defaults stored); `DEFAULT` with no pool verifier set
  published (accepted, `poolOn()` false); `DEFAULT` on kinds 10 / 11 (off); `OFF` on kinds 2, 3, 10, 11; `DEFAULT`
  or `OFF` with one non-zero field (each field in turn, its position in `PoolConfigInvalid`); `mode = 3`
  (`PoolConfigInvalid(1)`); every `CUSTOM` refusal of ZAP-2 one at a time against an accepted config, in the list's
  order, with a two-fault row per neighbouring pair pinning the order; `CUSTOM` where the probe answers `false`
  (`VerifierUnsupportedOnThisChain`); `DEFAULT` there (off, no revert); the probe starved or its call failing, in
  both modes (`ProbeGasLow`, never off); `test_defaultCreationOverEveryGasLimit` (direct and through
  `mtxCreateToken`: the creation reverts or gives `poolOn() = true`, never false); `test_auditorDoesNotChangeDefault`
  (`auditorMode = FULL`: on, link off); `test_initFixes` (`H_pool`, `poolId`, the empty root in the window, the empty
  association root under `CHAIN_DERIVED`); `test_defaultBuildsAsCustom` (a release whose key digests do not match:
  `PoolKeyDigest` under `DEFAULT` too); `test_tokenWithoutPoolEntriesRevert` (each entry on a pool-off token:
  `PoolDisabled`, added as the entries land).
- [ ] **Step 2: Run.** Expected red: a `DEFAULT` creation gives `poolOn() = false` (Task 13's behaviour).
- [ ] **Step 3: Implement.** The token reads `probeGas()` by an ordinary call and calls the probe only with that gas
  present, forwarding all (PWR-2).
- [ ] **Step 4: Run** the file, G-evm in full (kinds 2 / 3 now create a pool by default: their creation pins move
  again), G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=14`): `init-default-on-regulated`; `init-probe-false-on-failed-call` (the
  public-wraps spec's M33 class); `init-custom-probe-false-as-off`; `init-skip-key-check-on-default`;
  `init-chain-derived-plain-kind`; `init-chain-derived-lineage-accepted`; `init-denominations-nine`; each killed by
  its creation vector.
- [ ] **Step 6: Commit** `zether-pool L2 T14: zetherPool creation checks, resolution, poolOn`, the creation gas pins
  of kinds 2 / 3 old → new. **This commit fixes the interface the public-wraps plan's Task B1 (Zether half) reads.**

**Closes:** ZAP-2, ZAP-3, ZAP-1 (resolution), ZAP-66 (`poolOn`, `poolConfig`, `poolSink`, `poolId`), ZAP-44's
creation half.

## Part E — entries

Every entry task: the entry is declared in `IZetherPool` and on the four faces through `entries.json` /
`gen_faces.py`, is `nonReentrant`, runs the common checks first (`PoolDisabled`, `Expired`, a withdraw's
`IAdmin.ChainUidMismatch`), has one test per check in the spec's order (each negative against the accepted call, one
change, and a two-fault row per neighbouring pair of checks pinning the order), reads every stored record back from
state, and re-runs G-size. A face or module over its line: stop for the owner.

### Task 15: Delivery records and their hash (ZAP-11, ZAP-55 contract side)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`; Create `smartcontracts/vectors/zether-pool/delivery.json`
(by `clientkeys`, the lengths and hashes only at this layer); Test `test/zether/pool/PoolDelivery.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces: `struct ZetherPoolDelivery { uint8 kemScheme; bytes kemCt; bytes
sealed; bytes creatorMemo; }`; `_deliveryHash(ZetherPoolDelivery calldata) returns (bytes32)` (`bytes32(0)` for the
one empty form, else `keccak256(abi.encode(delivery))`); `_checkDelivery(d, bool creator)` (`DeliveryMalformed`:
`kemScheme == 1`, 1,600 / 93 / 49-or-0); `_storeDelivery(uint32 leafIndex, d)` (SSTORE2, `deliveries[i]`,
`deliveryCount`); views `poolDeliveries(uint32 from, uint32 n)`, `poolDeliveryCount()`.

- [ ] **Step 1: tests:** `test_emptyFormHashIsZero`; `test_populatedHashEqualsVector`; `test_malformedForms`
  (`kemScheme = 0` with one non-empty field, each length off by one, a `creatorMemo` under `LINEAGE`, none under
  `CREATOR`, `kemScheme = 2`); `test_recordReadBackFromState`.
- [ ] **Steps 2–4:** red (`_deliveryHash` undeclared), implement, green.
- [ ] **Step 5: Mutants:** `del-empty-with-field-ok`; `del-length-unchecked`; `del-hash-of-empty-nonzero`.
- [ ] **Step 6: Commit** `zether-pool L2 T15: delivery records and deliveryHash`.

**Closes:** ZAP-11; ZAP-55's contract checks (the sealing and the request are L3's).

### Task 16: Typed structs, type strings and their pins (§5, ZAP-85)

**Files:** Modify `ZetherPoolTypes.sol`, `ZetherPoolLib.sol`; Modify `clients/clientkeys` (a generator
`scripts/zether-pool-typed-vectors.mjs` and its test); Create `smartcontracts/vectors/zether-pool/typed.json`; Test
`test/zether/pool/PoolTyped.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces the typehash constants and digest builders for
`ZetherPoolDepositHiddenStatement`, `ZetherPoolDepositHidden`, `ZetherPoolDepositPublic`, `ZetherPoolWithdrawCtx`,
`ZetherPoolWithdrawHiddenCtx`, `ZetherPoolRagequitStatement`, `ZetherPoolRagequit`, `ZetherPoolAspRoot`, under the
token's `SaltedEIP712` domain; `sigmaHash`, `auditorLinkHash`, `creditHash` as §5 writes them; `ctx = digest mod r`.

- [ ] **Step 1: tests:** one `test_<Struct>TypehashIsPinned` per struct (the string of §5 / ZAP-85, referenced types
  sorted by name); `test_digestsEqualVector` (both digests of every entry from `typed.json`, with a non-zero relayer
  and recipient); `test_nestedTransferIsUAZetherTransferHash` (the nested `ZetherMulti` hashed as the transfer
  entries hash it); `test_auditorLinkHashZeroWhenOff`; `test_ctxIsDigestModR`; `test_noCallerSuppliedHash` (the
  builders take the bytes, never a hash).
- [ ] **Steps 2–4:** red (constants undeclared), implement, green; G-ck.
- [ ] **Step 5: Mutants:** `typ-ctx-unreduced`; `typ-link-hash-includes-responses`; `typ-chainuid-from-calldata` (a
  signed struct's `chainUid` taken from an argument), killed by `test_digestsEqualVector`'s row with a foreign word.
- [ ] **Step 6: Commit** `zether-pool L2 T16: pool typed structs and pinned typehashes`.

**Closes:** ZAP-85, ZAP-19 and ZAP-61 (the digests), the statement / signed split of §5.

### Task 17: `mtxPoolDepositPublic` (ZAP-17, ZAP-18, ZAP-10)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolDepositPublic.t.sol`

**Interfaces:** Consumes (L0 Tasks 3, 15): the leaf rows of `notes.json` (`hash2(LEAF, hash2(PAIR, denomination,
label), rightPair)`). Produces: the entry of §5.2; views `poolDeposit(bytes32 label)`, `poolNonce(bytes32 ua)`,
`poolLeaves(uint32 from, uint32 n)`, `poolNextIndex()`, `poolRoots()`, `poolDepositCount()`; event `PoolDeposited`;
errors `PublicDepositsOff`, `DenominationUnknown`, `PoolNonce`, `LabelTaken`.

- [ ] **Step 1: tests:** the accepted deposit (leaf equal to the vector, record three slots with `source = 2`, `ref`
  as `denomination ‖ salt`, `depositLabels` appended, `totalShielded` and `SHIELD_POOL` moved, nonce + 1); each check
  of ZAP-17 in order; `test_roomExactAndOneOver` (`AmountOutOfRange(denomination, room)`, nonce, balances and tree
  unchanged); on kinds 10 / 11 `_regSender` then `_regReceiver` with each error and under `PAUSE`; a native id and an
  `msig` depositor; `test_leafComputedOnChain` (no leaf argument exists).
- [ ] **Steps 2–4:** red (selector missing), implement, green, G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=17`): `dp-nonce-not-bumped`; `dp-no-room-check`; `dp-total-not-raised`;
  `dp-admission-after-signature`; `dp-receiver-hook-skipped`.
- [ ] **Step 6: Commit** `zether-pool L2 T17: mtxPoolDepositPublic`.

**Closes:** ZAP-17, ZAP-18, ZAP-10, ZAP-12 (`depositLabels`), ZAP-45 (the public payer), part of ZAP-14.

### Task 18: `mtxPoolDepositHidden` (ZAP-15, ZAP-16, ZAP-5's invariant)

**Files:** Modify `ZetherPoolLib.sol`, `ZetherLayer.sol` (the forward into `ZetherLib` with Task 2's `PoolLeg`), the
faces; Modify `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs` (`entries`, controller call 6); Create
`smartcontracts/vectors/zether-pool/{entries-fixture,entries}.json`; Test
`test/zether/pool/PoolDepositHidden.t.sol`, `harness/PoolEntryFixture.t.sol`

**Interfaces:**
- Consumes (L0): Task 4's transfer prover under the pool `opTag`; Tasks 7, 12 (the deposit circuit 18, its Σ link and
  PoK, the P1 call taking `D`); Task 15's generator; the `cp_value_mismatch_deposit` row made entry-bound here.
- Produces: the entry of §5.1 returning `label`; errors `PoolDepositLegs`, `PoolSinkKey`, `PoolDecoyFee`,
  `BadSigma`, `BadOpeningPok`.

- [ ] **Step 1: tests:** the accepted deposit on a BUNDLE and on a commit-reveal token, with and without a
  beneficiary fee, self and with a delivery (the record `R` read back from state with `Y_t1 = H_pool`, the memo's
  `toUA_1 = 0`, the transfer event's recipient word 0, `acc` debited, `sendCounter + 1`, one leaf, one record, one
  label); each check of ZAP-15 in order, the stale `accSeq` / `sendCounter` / `t.validUntilBlock` before any verify
  (asserted by gas: no precompile call made); `test_sinkNeverCredited` (no `pending` slot of any id changes);
  `test_copiedPairRefusedByBothTransferEntries` (ZAP-5's negative vector, second half);
  `test_valueMismatchRefusedBySigma` (`BadSigma` alone); `test_labelFromOwnCounter` (two depositors' concurrent
  deposits both land); `test_signedAfterProving` (a changed proof byte: the registry's `UAUnauthorized`); kinds
  10 / 11 admission in ZAP-15 (3)'s order; under `CHAIN_DERIVED` the association leaf inserted (after Task 24).
- [ ] **Steps 2–4:** red, implement, generate `entries.json`, green; G-pool; G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=18`): `dh-skip-sigma`; `dh-skip-pok`; `dh-pok-on-other-point`;
  `dh-ctx-from-signed-digest`; `dh-sink-key-unchecked`; `dh-legs-two`; `dh-decoy-fee-allowed`;
  `dh-verify-before-counters`; Task 2's `z2-sink-credits-pending`.
- [ ] **Step 6: Commit** `zether-pool L2 T18: mtxPoolDepositHidden`, its gas pin (new) with §10's estimate beside it.

**Closes:** ZAP-15, ZAP-16, ZAP-5 (both guards), ZAP-45 (the hidden sender), part of ZAP-14.

### Task 19: `mtxPoolWithdraw`, public amount (ZAP-19, ZAP-20, ZAP-21, ZAP-8, ZAP-47)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolWithdraw.t.sol`

**Interfaces:**
- Consumes (L0): Tasks 8, 9 (circuits 0 and 4, their public-input order, ZAP-30 / ZAP-33); entry-bound proof rows by
  Task 18's generator; `aliasNullifier` made entry-bound.
- Produces: the entry of §5.3 for `associationMode = ALL` and `auditorLink` off; `poolNullifier(bytes32 nf)` (named
  fields `kind`, `changeIndex`, `amount`, `fee`, and `withdrawMemos[nf]`); `spends`, `spendCount`; event
  `PoolWithdrawn`; errors `PoolLeg`, `PoolPayee`, `FeeWithoutRelayer`, `UnknownRoot`, `AspRootForbidden`,
  `NullifierSpent`, `DeliveryForbidden`, `AuditorLinkForbidden`.

- [ ] **Step 1: tests:** both legs accepted (`PUBLIC`: units out of `SHIELD_POOL`, `totalShielded` down by `amount +
  fee`; `ZETHER`: `pending += [amount]G`, `pendingSeq + 1`, `totalShielded` down by `fee` only); the change leaf
  inserted, a zero change too; a zero-value withdraw; each check of ZAP-20 in order, the root scan and the nullifier
  read before any precompile call; `test_payeeVectors` (recipient or relayer equal to `SHIELD_POOL`, `UA_POOL`, the
  token: `PoolPayee`, `totalShielded` unchanged); `test_aliasNullifierCannotDoubleSpend`; `test_relayerDoesNotBindSender`
  (any sender); `test_noSignatureNeeded`; kinds 10 / 11: `_regReceiver` on a `PUBLIC` recipient, `_regFeeTo` on a
  paid relayer, a frozen recipient still credited, the `ZETHER` leg unchecked, `PAUSE`; under `CREATOR` a delivery
  accepted and stored, under `LINEAGE` `DeliveryForbidden`; a root from 30 inserts ago accepted, 31 refused.
- [ ] **Steps 2–4:** red, implement, green, G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=19`): `wd-nullifier-not-written`; `wd-nf-range-skipped`;
  `wd-fee-not-subtracted`; `wd-payee-shield-pool-ok`; `wd-zero-change-not-inserted`; `wd-ctx-without-chainuid`;
  `wd-verify-before-root-scan`; `wd-regfeeto-skipped`.
- [ ] **Step 6: Commit** `zether-pool L2 T19: mtxPoolWithdraw (public amount)`, gas pins new.

**Closes:** ZAP-19, ZAP-20 and ZAP-21 (less the auditor link and the association window), ZAP-8, ZAP-47, ZAP-69.

### Task 20: `mtxPoolRagequit` (ZAP-22, ZAP-23)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolRagequit.t.sol`

**Interfaces:** Consumes (L0 Task 11): circuits 16 and 17, public inputs `(leaves[leafIndex], leafIndex, label,
amount, nullifier, poolId, ctx)`; entry-bound rows. Produces: the entry of §5.4; event `PoolRagequit`; errors
`LabelUnknown`, `LeafUnknown`.

- [ ] **Step 1: tests:** both sources (hidden: `pending[depositor] += [amount]G`; public: `totalShielded -= amount`,
  units to the depositor); a change note ragequit at its spend's `changeIndex`; each check of ZAP-22 in order;
  `test_openUnderPause`; `test_frozenDepositorRagequits` (paid, still frozen); `test_noReceiverCheck` (a denied
  depositor paid); `test_excludedLabelAccepted` (after Task 24); `test_cooperativeRagequit` (the owner's proof, the
  depositor's signature, the payout to the depositor); `test_onlyRecordedDepositorSigns`;
  `test_sameNullifierAsWithdrawUnderCreator` (a ragequit after a withdraw of one note: `NullifierSpent`);
  `test_nothingInserted`; `test_openAtFullTree` (`nextIndex = 2^32` by `vm.store`).
- [ ] **Steps 2–4:** red, implement, green, G-size.
- [ ] **Step 5: Mutants** (`ZPL2_TASK=20`): `rq-pause-checked`; `rq-freeze-hook-applied`; `rq-leaf-from-calldata`;
  `rq-payout-to-sender`; `rq-public-total-not-lowered`; `rq-any-signer`.
- [ ] **Step 6: Commit** `zether-pool L2 T20: mtxPoolRagequit`, gas pins new.

**Closes:** ZAP-22, ZAP-23, ZAP-46's exit, ZAP-69 (ragequit open at a full tree).

### Task 21: The auditor link on the withdraws (ZAP-13 link, ZAP-20 (6) and (8))

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolAuditorLink.t.sol`

**Interfaces:** Consumes (L0 Tasks 10, 12): circuits 1, 3, 5, 7 with the `label` column, the auditor-link Σ and its
PoK, `cp_value_mismatch_auditor`. Produces: the link path of `mtxPoolWithdraw`; `auditorLinks[nf]` (384 B by
SSTORE2, `keyEpoch`); `poolAuditorLink(bytes32 nf)`; errors `AuditorLinkRequired`, `BadAuditorLink`.

- [ ] **Step 1: tests:** an accepted linked withdraw (the record read back, `keyEpoch` the token's `auditorEpoch`);
  absent link on a linked token (`AuditorLinkRequired`); one non-zero field on an unlinked token
  (`AuditorLinkForbidden`, each field in turn); `test_linkUnderCurrentKeyOnly` (after an auditor key change the old
  link refused: `BadAuditorLink`); the value-mismatch row (`BadAuditorLink` alone); the PoK of `link.cCp` in the same
  call.
- [ ] **Steps 2–4:** red, implement, green, G-size.
- [ ] **Step 5: Mutants:** `al-skip-sigma`; `al-skip-pok`; `al-epoch-not-absorbed`; `al-record-not-stored`.
- [ ] **Step 6: Commit** `zether-pool L2 T21: auditor link on the withdraw`.

**Closes:** ZAP-13 (the link record), the rest of ZAP-20 / ZAP-21.

### Task 22: `mtxPoolWithdrawHidden` (ZAP-61, ZAP-62, ZAP-63, ZAP-13 credit)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolWithdrawHidden.t.sol`

**Interfaces:** Consumes (L0 Tasks 10, 12): circuits 8–15 (ZAP-64's public inputs and column order), the credit Σ,
both PoKs, `cp_value_mismatch_credit`, `cp_out_of_span`, the `wMemo` rows. Produces: the entry of §5.7;
`poolCredits[nf]` (`R_w`, 640 B, inline under BUNDLE, by SSTORE2 under commit-reveal; `keyEpoch`);
`poolCredit(bytes32 nf)` (`R_w`, `keyEpoch`, that epoch's auditor key); event `PoolWithdrawnHidden`; errors
`PoolAuditorCopy`, `BadCredit`, `BadCreditSigma`.

- [ ] **Step 1: tests:** an accepted hidden withdraw per auditor mode (`FULL` with the copy, `NONE` without,
  `OPTIONAL` both ways), record `(3, changeIndex, 0, fee)`, `withdrawMemos`, `pending += (cW, dW)`, `totalShielded`
  down by `fee` only; `R_w` read back in both disclosure modes; each check of ZAP-62 in order;
  `test_recipientKeyFromRegistry` (a credit under another key: `BadCreditSigma`); `test_auditorCopyRules`;
  `test_dWAndCcpWNotIdentity`; with the auditor link, both columns and both PoKs; the two mismatch rows.
- [ ] **Steps 2–4:** red, implement, green, G-size.
- [ ] **Step 5: Mutants:** `wh-skip-credit-sigma`; `wh-key-from-calldata`; `wh-copy-rule-optional-half`;
  `wh-credit-record-not-stored`; `wh-total-lowered-by-credit`; `wh-memo-not-stored`.
- [ ] **Step 6: Commit** `zether-pool L2 T22: mtxPoolWithdrawHidden`, gas pins new.

**Closes:** ZAP-61, ZAP-62, ZAP-63, ZAP-13 (the credit record).

### Task 23: `NAMED_ASP`: `mtxPoolSetAspRoot` and the ASP window (ZAP-26, ZAP-12, ZAP-44)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces; Test `test/zether/pool/PoolAsp.t.sol`

**Interfaces:** Consumes (L0 Tasks 8, 10): circuits with the association bit (2, 3, 6, 7, 10, 11, 14, 15) and the
association rows of `trees.json`. Produces: the entry of §5.6; `poolAspRoots()` with `aspSeq`; the `aspRoot` check of
both withdraws under `NAMED_ASP`; event `PoolAspRoot`; errors `PoolFieldForMode`, `AspSeq`, `UnknownAspRoot`.

- [ ] **Step 1: tests:** a root posted by `aspUA` and read back; each check of ZAP-26 (`seq`, a zero root, `≥ r`,
  another signer, another mode); a withdraw against a root with the label accepted, then refused once 30 newer roots
  pushed it out; a root without the label: the proof row for it refused (`BadProof`); a slot never written never
  known; under `ALL` any non-zero `aspRoot` `AspRootForbidden`.
- [ ] **Steps 2–4:** red, implement, green.
- [ ] **Step 5: Mutants:** `asp-seq-unchecked`; `asp-zero-root-ok`; `asp-window-unbounded`; `asp-unwritten-known`.
- [ ] **Step 6: Commit** `zether-pool L2 T23: NAMED_ASP roots and the association check`.

**Closes:** ZAP-26 (the contract's part; the witness lists are the wallet's), ZAP-12 (ASP), ZAP-44 (`NAMED_ASP`).

### Task 24: `CHAIN_DERIVED`: admission and `poolExclude` (ZAP-25, ZAP-12, ZAP-45, ZAP-46)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the regulated faces (`src/regulated/*Zether*`); Test
`test/zether/pool/PoolExclude.t.sol`

**Interfaces:** Consumes (L0): the association-path proof rows and Task 4's `_assocInsert` / `_assocZero`. Produces:
`poolExclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings, bytes32 chainUid_)`; `poolAssocRoots()` with
`assocEpoch`; the association insert in both deposits; event `PoolLabelExcluded`; error `LabelExcluded`.

- [ ] **Step 1: tests:** CTR-GOV-34's authority set, direct, each negative beside its control (bit 5 disabled
  `FeatureNotSet`; a stranger `MissingRole` whatever its word; a holder with a sibling chain's word
  `ChainUidMismatch`, nothing written, no grant debited; `GrantExpired`; a one-use grant refused on a second deposit
  `GrantExhausted`; `ref = 0` `RefRequired()`); `PoolDisabled` and `PoolFieldForMode` after `freeze`'s two checks;
  `LabelUnknown`, `LabelExcluded`; a stale path leaving the use count, the tree and the records unchanged; after an
  exclusion the label's withdraw proof refused under every later root and its ragequit accepted;
  `test_reExclusionImpossible`; `test_openUnderPause`; `test_readerRebuildsTreeFromPages` (the contract's root from
  `poolDeposits` pages with `excluded`); `test_noFreezeNoExclusion` (a token without bit 5).
- [ ] **Steps 2–4:** red, implement, green, G-size.
- [ ] **Step 5: Mutants:** `ex-holder-check-only`; `ex-use-check-only`; `ex-window-not-restarted`;
  `ex-label-removed-from-list`; `ex-debit-kept-on-revert` (not expressible in the EVM: recorded as such, not
  counted); `ex-pause-checked`.
- [ ] **Step 6: Commit** `zether-pool L2 T24: CHAIN_DERIVED admission and poolExclude`, gas pin new (§10: ≈ 4.7 M
  estimate).

**Closes:** ZAP-25 (the token's entry), ZAP-12 (`CHAIN_DERIVED`), ZAP-44, ZAP-45, ZAP-46.

### Task 25: The router op `mtxZetherPoolExclude` (CTR-GOV-34)

**Files:** Modify `src/governance/GovernanceRouter.sol`, its interface; `clients/clientkeys` (the `typed_ops.json`
generator rows), `smartcontracts/vectors/typed/typed_ops.json`; Test `test/governance/GovRouterZetherPool.t.sol`,
`test/governance/GovRouterTypehash.t.sol`

**Unblocked by:** Question 5 (one router release carries both designs' ops; if the PQZ layer merged it, this task is
its relayed vectors against the real Zether token and the selector pin only).

**Interfaces:** Consumes (L0): nothing. Produces: the op, `UA_ZETHER_POOL_EXCLUDE` and its type string exactly as
CTR-GOV-34's table; the pin `poolExclude.selector` of `poolExclude(bytes32,bytes32,bytes32[32],bytes32)` equal to the
router's constant for the Zether family.

- [ ] **Step 1: tests:** `test_UA_ZETHER_POOL_EXCLUDETypehashIsPinned`; the full digest of an op with 32 distinct
  siblings equal to the vector; the authority set of Task 24 relayed; a relayed digest with a non-zero `relayer` and
  `feeRecipient` equal to the zeroed form (`MetaTxLib.canon`); relayed at fee 0; `test_selectorPinAgainstToken` (the
  forwarded call decodes on the real token); the router's `mtxSelectors()` still empty.
- [ ] **Steps 2–4:** red, implement, green; G-evm in full; G-size (`GovernanceRouter` 31,285 B → built; over the
  plain line: stop for the owner); G-ck.
- [ ] **Step 5: Mutants:** `ro-chainuid-not-signed`; `ro-siblings-hash-of-packed-31`; `ro-forwards-wrong-selector`.
- [ ] **Step 6: Commit** `zether-pool L2 T25: GovernanceRouter mtxZetherPoolExclude`, the size row and the op's gas
  pin old → new. The node's `gov_router` row and guard are the node's round (ZAP-57).

**Closes:** ZAP-25's relay; CTR-GOV-34's Zether half (contract and vectors).

### Task 26: The ordered pages, the relay table and the ABI (ZAP-66, ZAP-84)

**Files:** Modify `ZetherPoolLib.sol`, `IZetherPool.sol`, the faces, `test/vectors/selector_audit.json`; Test
`test/zether/pool/PoolViews.t.sol`, `test/governance/SelectorAudit.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces: `poolDeposits(uint32 from, uint32 n)`, `poolSpends(uint32 from,
uint32 n)` (per position `nf`, its record, the memo, for kind 3 `R_w` and its `keyEpoch`, with the link `(cA, dA,
cCp)` and its `keyEpoch`; `spendCount`), every other view of ZAP-66 not yet declared; named fields only.

- [ ] **Step 1: tests:** `test_everyViewOfZap66Declared` (the ABI of each of the four faces against the list);
  `test_everyEntryDeclaredOnEveryFace` and `test_noFallbackReachesPool` (an undeclared selector reverts);
  `test_pagesInOrder` after a mixed history; `test_pageBound` (`n = 100` served; `n = 101`: Question 7's answer);
  `test_recoveryNeedsNoKeyedRead` (a reader rebuilds every deposit, spend, memo, credit and link from the pages
  alone); `test_noPoolSelectorOnAllowLists` (`mtxSelectors()` and `_uaAllowed` unchanged from the pre-pool release,
  R2-X-7); the `selector_audit.json` rows of ZAP-84's table, each class as written.
- [ ] **Steps 2–4:** red, implement, green, G-size on all four faces and their modules.
- [ ] **Step 5: Mutants:** `vw-page-skips-excluded`; `vw-spends-without-credit`; `sel-pool-entry-on-mtx-list`.
- [ ] **Step 6: Commit** `zether-pool L2 T26: pool views, ordered pages, relay classes`.

**Closes:** ZAP-66, ZAP-84, ZAP-56's contract precondition (ordered pages).

### Task 27: The ledger invariant and the regulated matrix (ZAP-14, ZAP-45 … ZAP-47)

**Files:** Test `test/zether/pool/PoolInvariant.t.sol`, `test/zether/pool/PoolRegulatedMatrix.t.sol`; Modify
`test/zether/ZetherInvariant.t.sol` (the sink excepted from "every balance ≤ `totalShielded`")

**Interfaces:** Consumes (L0): a set of entry-bound proof rows large enough for the handler (generated by Task 18's
generator with a seed list). Produces: nothing.

- [ ] **Step 1: tests:** the invariant handler calling both deposits, both withdraws on both legs and both ragequit
  sources: `Σ deposits = Σ (w + fee) + Σ ragequits + Σ live note values` and `balanceOf(SHIELD_POOL) ==
  totalShielded · shieldScale`; `test_payoutAboveShieldPoolReverts` (`_poolMove`); the matrix kind × `PAUSE` ×
  `FREEZE` × lists × entry with each cell's expected error or success (deposits and withdraws stop under `PAUSE`,
  ragequit and exclusion stay open; a token without `PAUSE` or without `FREEZE` as ZAP-25 states).
- [ ] **Step 2: Run.** Expected red before the `ZetherInvariant` exception: the sink trips the old bound.
- [ ] **Step 3–4:** the exception; green.
- [ ] **Step 5: Mutants:** re-run `wd-fee-not-subtracted`, `rq-public-total-not-lowered`, `dp-total-not-raised`
  against the invariant (each must also die here).
- [ ] **Step 6: Commit** `zether-pool L2 T27: pool ledger invariant and regulated matrix`.

**Closes:** ZAP-14, ZAP-45, ZAP-47 (the matrix), CTR-ZTH-26's exception.

## Part F — the payment KEM record in the registry (ZAP-54)

Shared with the PQZ design (one registry release for both; controller call 8, Question 5). **Before Task 28: Task 1's
`UARegistry` figure goes to the owner** (Question 6); no task here moves registry code between the face and its
libraries on its own.

### Task 28: `setPaymentKemKey` and its views

**Files:** Modify `src/ua/IUARegistry.sol`, `UARegistry.sol` and the library the owner names, `test/v2/layout/`
(the pointer list's row); Test `test/ua/PaymentKem.t.sol`

**Interfaces:** Consumes (L0): nothing. Produces: `enum PaymentKemFamily`, `UAPaymentKemRecord` and its typehash,
`PURPOSE_PAYMENT_KEM`, `setPaymentKemKey(bytes32 ua, uint8 family, uint64 version, IUARegistry.KemKey kem,
IUARegistry.UASig sig)`, `paymentKemAt`, `paymentKemCount`, `paymentKemVersions` (n ≤ 100), `paymentKemLatest`,
`paymentKemFamilies()`; event `UAPaymentKemSet`; error `PaymentKemFamily`.

- [ ] **Step 1: tests:** `test_UAPaymentKemRecordTypehashIsPinned`; each check of ZAP-54's write entry in order
  against an accepted record; a Zether UA (Schnorr) and a non-PQ kind publishing (the `KemHolder` lift is for this
  record only: `setKemKey` still refuses them); versions out of order and sparse, write-once; a 40 KB `msig`
  signature stored by `writeChunks` and read back whole; `paymentKemLatest` the last published, not the highest; the
  chat KEM record space untouched.
- [ ] **Steps 2–4:** red, implement, green; G-evm in full; G-size.
- [ ] **Step 5: Mutants:** `pk-version-reusable`; `pk-family-zero-ok`; `pk-sig-not-stored`; `pk-latest-is-highest`;
  `pk-purpose-chat` (signed under the chat purpose).
- [ ] **Step 6: Commit** `zether-pool L2 T28: registry payment KEM record`, the size row old → new.

### Task 29: `setPaymentRequest` and its views

**Files:** as Task 28; Test `test/ua/PaymentRequest.t.sol`

**Interfaces:** Produces: `UAPaymentRequestRecord` and its typehash, `setPaymentRequest(...)` (selector
`0x55904983`, pinned), `paymentRequestCount`, `paymentRequests` (n ≤ 100), `paymentRequestLatest`; event
`UAPaymentRequestSet`; the `UAPaymentRequest*` errors; the pinned layout the payer reads as storage words.

- [ ] **Step 1: tests:** the selector and typehash pins; each check in order, a stale `seq` among them; `aK` 32 B
  for family 1 and 64 B for family 2; `paymentRequestLatest` at count 0 (`(0, 0, "", "")`); a signature over 65,534
  B (`SSTORE2WriteFailed`) beside one member signature fewer, accepted; the layout rows.
- [ ] **Steps 2–6:** red, implement, green, G-size; mutants `pr-seq-unchecked`, `pr-chain-unchecked`,
  `pr-length-any`; commit `zether-pool L2 T29: registry published payment requests`.

### Task 30: `paymentKems` at registration (six selectors and one topic move)

**Files:** `IUARegistry.sol` (`UAPaymentKemAttr`, `UAAttrs.paymentKems`), `UARegistry*.sol`; every reader in one
commit: `scaas-node/src/{typed,guard,abi,indexer}.rs`, `test/vectors/selector_audit.json`, `clients/clientkeys`
(`scripts/ua-portable-vectors.mjs`), `clients/ua-rs` and every `ua-*` registration builder, `clients/scaas-sdk`,
`smartcontracts/vectors/ua/{portable,nested}.json`; Test `test/ua/PaymentKemRegister.t.sol`

**Interfaces:** Produces: the six selectors and `UARegistered`'s topic 0 exactly as ZAP-54 lists them (each old
value reproduced first); `registrationOf` returning `attrs.paymentKems` empty.

- [ ] **Step 1: tests:** the six selector pins and the topic pin, old → new; zero, one and two entries; the split
  form (`register`, then two `setPaymentKemKey`) giving the same state word for word and equal `UARegistered` data; a
  bad entry signature, a second entry for one family, an entry on a registry that lists no family, each reverting
  the whole registration; a classical-dominant `msig` refused and a PQ-eligible one accepted; a `bls12381-multi`
  registration with an entry; a front-run without the entries, repaired by `setPaymentKemKey`; the node's `PLAIN`
  (`REG`) rows and `guard.rs` rule equal to the contract both ways; `registrationDigest` and `popMessage` of every
  existing vector row unchanged.
- [ ] **Steps 2–4:** red, implement, green; G-evm in full, G-node, G-ck, every `ua-*` job's command, the SDK's.
- [ ] **Step 5: Mutants:** `rk-entries-inside-pop`; `rk-registrationof-returns-entries`; `rk-two-per-family`;
  `rk-refusal-does-not-revert-registration`.
- [ ] **Step 6: Commit** `zether-pool L2 T30: payment KEM entries at registration, every reader moved`, the six
  registration gas pins old → new, a note for operators on the job shape change.

**Closes (Tasks 28–30):** ZAP-54's contract part. Its seed path, the payer by UA, the wallet rule and the auto-split
are L3 and L4 (Appendix).

## Part G — release

### Task 31: Deploy, link and the digest refusal (ZAP-80)

**Files:** Modify `script/DeployBase.sol`, `script/KindModules.sol`, `script/ZetherE2E.s.sol`,
`script/verify-blockscout.sh`, `test/helpers/Catalogue.sol`, `test/v2/LinkClosure.t.sol`; Test
`test/zether/ZetherDeploy.t.sol`, `script/test_deploybook.py`

**Interfaces:** Consumes (L0 Task 17 Step 3): the release key rows and digests (Prerequisite 3). Produces: the
release of kinds 2, 3, 10 and 11 with `PoseidonBls`, `ZetherPoolLib`, the key libraries and the pool verifier set as
the fifth env dependency; the new transfer verifier and `ZetherLib` release.

- [ ] **Step 1: tests:** the deploy refuses a key library whose digest is not the release's (`PoolKeyDigest`, a
  whole test-key set caught by the script's release pins); every library's `LinkClosure` pin; the deploy's fit check
  (the token's creation and the largest entry against the chain's limits by regular ≤ 2^24 and regular + state ≤
  block, from Task 32's figures; a release that does not fit is refused by name before sending); every deployed
  contract and library in the Blockscout-verify list; `mtxSelectors()` and `_uaAllowed` of the deployed release
  equal to the pre-pool lists.
- [ ] **Steps 2–4:** red, implement, green; the anvil deploy e2e (`cd scaas-node && ../scripts/capped cargo test
  --test e2e -- --ignored`) and `ZetherE2E.s.sol` extended with one hidden deposit, one withdraw and one ragequit on
  anvil (no `anvil` left running).
- [ ] **Step 5: Mutants:** `dep-skip-digest-pin`; `dep-skip-fit-check`.
- [ ] **Step 6: Commit** `zether-pool L2 T31: deploy and link the pool release`.

**Closes:** ZAP-80 (catalogue release, deploy scripts), ZAP-9's deploy-side refusal.

### Task 32: Gas rows (ZAP-48, ZAP-80's table)

**Files:** Create `test/gas/SdkGasConfZetherPool.t.sol`; Modify `clients/scaas-sdk/gas/inputs.json`, regenerate
`clients/scaas-sdk/gas/reference.json` and `test/vectors/sdk_gas.json`; Create
`runs/2026-12-05-zether-pool-l2-gas.txt`

- [ ] **Step 1:** one measured row, regular and state apart, per entry and per variant of ZAP-80's table, and the
  rows ZAP-48 names: the integrated maximum (a first credit, deliveries, the auditor link, BUNDLE), the token's first
  hidden deposit with a delivery, a hidden credit to a `pendC`-only and to a fully populated `pending`, a worst-case
  root scan, the token's creation with the property, the family-1 payment KEM record, `poolExclude` direct and
  relayed.
- [ ] **Step 2:** each chain profile's verdict (regular ≤ 2^24 where EIP-7825 applies, regular + state ≤ the block
  limit); the pool's minimum block limit from the integrated maximum.
- [ ] **Step 3: stop rule** (ZAP-48): a measured entry within ≈ 1 M of 2^24 stops the build and goes to the owner
  with its numbers and ZAP-48's levers (frontier written only where needed, optimized partial rounds with a KAT, a
  root mapping beside the ring); the plan applies none on its own.
- [ ] **Step 4:** regenerate the two gas files (`generate.py`, its test), pin each row with old → new (old = §10's
  estimate, tagged so) in the commit body; correct §10's two cautions (B-15) with the measured split.
- [ ] **Step 5:** commit `zether-pool L2 T32: measured pool gas rows`. No wall-clock figure; the prover figures of
  ZAP-48 are the owner's.

**Closes:** ZAP-48, ZAP-80's gas rows.

### Task 33: Component docs and status tags

**Files:** `docs/contracts/zether.md` (a pool section, BUILT only where code and tests exist; CTR-ZTH-06, -20, -26,
-34, -45, -46, -47 and §7's header table as overview §2 lists), `docs/contracts/token-wrappers.md` (CTR-TOK-25),
`docs/contracts/accounts.md` (ZAP-54's rule moves here, beside CTR-UA-32), `docs/decisions.md` (an entry for each
changed rule and for each controller call the owner confirmed), the spec files' status lines, `TODO.md` with the
next commit.

- [ ] G-docs green; `python3 scripts/test_docs_check.py`. Commit `zether-pool L2 T33: component docs for the pool`.

### Task 34: The round end (ARCH-POS-32)

- [ ] **Step 1:** on the final tree, `--clean` runs: `script/pqz/at-set.sh --clean others sensitive` and `…
  modules`; G-size; the whole mutant list once more (`ZPL2_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, read the hits, then push by explicit SHA): `gh workflow run ci.yml --ref
  zether-pool-l2 -f full=ci-full` (every forge directory, the set-sensitive tests at the four sets, node and e2e,
  clients, vectors, `zether-prover` with `zether-pool-vectors --check` and `keys --check`).
- [ ] **Step 3:** what CI does not run, on the machine: the anvil deploy e2e and `ZetherE2E.s.sol` of Task 31; the
  node's Docker + Synapse e2e only if a node file moved in Tasks 13 or 30 (Docker capped with `--memory`).
- [ ] **Step 4:** record `runs/2026-12-05-zether-pool-l2-summary.txt` (`step | commit | rc | counts`, the CI run's
  URL, the gas rows' file). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`, one area for
  the contract layer, a cross-layer, a cryptography and an adversarial area), looped until no P0, P1 or P2 is open.
  The verifiers, the links and the shared Zether code are audit units of the release's AI audit round; until then
  **UNAUDITED**.
- [ ] **Step 6:** hand-off, no merge by an agent: the owner merges into `dev`. The public-wraps branch takes this
  branch at Task 14's commit (its B1) and at Task 31's (its B3: the kind 3 creation and first writes measured); L3
  (`ua-rs`) starts once this layer is merged and reviewed clean (ZAP-71).

---

## Execution notes

- **Order.** 1 → 2. Then Part B (3 → 4 → 5) and Part C (6 → 7 → 8 → 9 Steps 1–6 → 10; 11 any time after 7) may run
  side by side, as may 13 (after Questions 1 and 5). 14 after 5, 9, 11, 13. Entries: 15, 16 → 17 → 18 → 19 → 20; 21
  and 22 after 19; 23 and 24 after 19; 25 after 24; 26 after 22 and 24; 27 after 26. Part F (28 → 29 → 30) is
  independent of Parts B–E. 9 Step 7 and 31 after Prerequisite 3; 32 after 31; 33; 34 last. 12 when the owner
  answers.
- **Gate once on the final tree:** the full matrix runs at Task 34 only; each task runs its own files, `test/zether`,
  its mutants and every pin it moves, and the tasks named in G-evm run that recipe in full.
- **L0 edits from this layer:** Tasks 9 and 18 extend the L0 crate's generators (`keys --solidity`, `entries`). They
  touch no circuit, transcript or relation; each runs G-pool and `zether-pool-vectors --check`, and no existing L0
  row moves.

## Chains and families

- **A chain without EIP-2537 (what the spec states).** EIP-2537 is required on every EVM target and there is no
  software Zether verify on EVM (the overview's ruling 12; ZAP-72; ZAP-80). The Zether token itself exists only where
  the curve's precompiles answer (CTR-ZTH-52). For the pool, the verifier set's probe adds the pairing precompile
  `0x0f` (ZAP-37): where it answers `false`, a `CUSTOM` pool reverts `VerifierUnsupportedOnThisChain` and a `DEFAULT`
  one resolves to off with no revert (ZAP-2, ARCH-POS-38); a starved probe is `ProbeGasLow`, never "off". No kind is
  disabled by this: the plain token keeps whatever path it has ([ARCH-POS-18](../../decisions.md#ARCH-POS-18)
  concerns the plain token there, review B-16). This plan builds exactly that (Tasks 11, 14) and no software pairing.
- **Other chain families (what the spec states).** ZAP-72: one rule on every chain, each family in its own round;
  every non-EVM family is PLANNED. Soroban comes with classical Zether's `zether-soroban` round, which then states
  this design's verifiers on Soroban's BLS12-381 host functions; Solana, NEAR, Algorand, Move, TON and Cosmos have no
  classical Zether kind yet and are not surveyed ([ARCH-POS-40](../../decisions.md#ARCH-POS-40)). On a non-EVM family a missing host function runs in software where the family can
  (ARCH-POS-18); a limit a family cannot fit goes to the owner with numbers. **This plan holds no non-EVM work.**

## Questions (spec rows found ambiguous, silent or contradictory)

**Each question is answered (2026-12-06)** in the table under the list, by its number. Kinds: **(a)** a clarification
written into the spec at the rule named, marked "clarification 2026-12-06, from the L2 plan" (those that move a rule's
text are listed in [ARCH-POS-31](../../decisions.md#ARCH-POS-31)'s Change of 2026-12-06; controller, the owner may
override); **(b)** the owner's, still open, the spec unchanged; **(c)** answered by a ruling made after this plan was
written. The spec commit is on this branch as `17ab3d405`, a cherry-pick of `137e8cff1` of branch `pqz-pool-l2-plan`
(the same change, so the two branches merge without a conflict). A task follows the spec as it now reads.

1. **ZAP-9 against `ChainEnvCode.MAX_DEPS = 4`.** The pool verifiers are reached "through the implementation's
   verifier references", but the Zether kinds already use all four env dependencies. Controller call 3 raises the cap
   to 5 (a change to the factory's env check and every clone's appended env). Confirm, or name another reference.
2. **ZAP-80 against ZAP-2.** ZAP-80 still says that on a chain without EIP-2537 "the pool property is refused at
   creation (`VerifierUnsupportedOnThisChain`)"; ZAP-2 as changed by ARCH-POS-38 refuses only `CUSTOM` and resolves
   `DEFAULT` to off. The plan follows ZAP-2 (the later ruling); ZAP-80's sentence needs the edit.
3. **`depositProofSystem = 1` on a release without circuit 19.** L0 Task 16 leaves LegoGroth16 to the owner and ZAP-9
   calls its serializer pending, yet ZAP-2 accepts the value. The spec names no error for a `CUSTOM` config that
   chooses an option the release's verifier set does not carry (`PoolConfigInvalid(7)`,
   `VerifierUnsupportedOnThisChain` or `PoolKeyDigest(19)`), and ZAP-9 counts 20 keys where 19 are built.
4. **ZAP-9, the key interface.** The spec fixes that the token recomputes `sha256` over "the key words the library
   serves" and that the libraries are linked, but not which contract they are linked into nor the call that serves
   the words. Controller call 2 is the plan's reading.
5. **The pieces shared with the PQZ design have no owner between the two contract-layer plans:** the two fields of
   `ConfidentialConfig` (ZAP-1: "both present from the first release that carries either"), the router release with
   both exclusion ops (CTR-GOV-34), and the registry's payment KEM release (ZAP-54, six registration selectors moving
   in every layer). Which plan builds each, and in which order do the two layers merge?
6. **ZAP-54 against the registry's size.** ZAP-54 estimates + 1–2 KB and + 0.5–1 KB on the registry's runtime;
   `UARegistry` is 35,049 B against its 35,286 B line and `UARegistryAuxLib` 35,152 B against 35,694 B. It cannot
   fit as written; the lever is the owner's.
7. **ZAP-66's page bound.** "`n ≤ 100`" does not say whether a larger `n` reverts (and by which error) or is
   clamped.
8. **ZAP-15, the order of the cheap transfer checks.** The lead sentence moves `accSeq`, `sendCounter` and
   `t.validUntilBlock` "before the signature check of (6)", but not relative to (4) and (5); since the label of (5) is
   computed from the transfer's `sendCounter`, a stale counter with a taken label can answer `LabelTaken` or the
   counter's error. Task 18 places them directly before (6) unless told otherwise.
9. **ZAP-2, the order among `CUSTOM` refusals.** `CHAIN_DERIVED` with `LINEAGE` is "reported as field 3" but listed
   after field 5's checks; the plan checks in the list's order and pins it by two-fault rows. Confirm the list order
   is the check order.
10. **Ruling 12 and ARCH-POS-18 on EVM chains without EIP-2537.** Ruling 12 (no software Zether verify on EVM) is read
    as the owner's standing answer for the pool property on such a chain; the plan asks for no per-chain confirmation.

### Answers

| # | Kind | Answer | Where | Tasks |
|---|---|---|---|---|
| 1 | (c) | Ruled (owner 2026-12-06): `MAX_DEPS` 4 → 5; the pool verifier set is `deps[ENV_ZETHER_POOL]`, index 4; only a Zether release with the pool carries the fifth dependency. Controller call 3 stands; Task 13's Step 3 builds it | [CTR-TOK-29](../../contracts/token-wrappers.md#CTR-TOK-29) Change of 2026-12-06; [ZAP-9](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-9) | 13 |
| 2 | (c) | ZAP-2 stands: `CUSTOM` reverts `VerifierUnsupportedOnThisChain`, `DEFAULT` resolves to off. ZAP-80's sentence is corrected; a chain without EIP-2537 is not a deployment target | [ARCH-POS-38](../../decisions.md#ARCH-POS-38); [NET-EVM-06](../../networks/evm.md#NET-EVM-06) Changes of 2026-11-30 and 2026-12-05; [ZAP-80](../specs/2026-11-30-zether-anonymity.md#ZAP-80) | 11, 14 |
| 3 | (a) | `PoolConfigInvalid(7)` for `depositProofSystem = 1` on a release whose pool verifier set has no key for circuit 19 (its digest is zero), read from the release, never from the chain; such a release has 19 keys. Whether LegoGroth16 is built stays the owner's answer to L0 Task 16 (prerequisite 4) | [ZAP-2](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-2), [ZAP-9](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-9) | 9, 12, 14 |
| 4 | (a) | Controller call 2 stands: the key libraries are linked into the pool verifier set, which serves each circuit's digest preimage bytes and `POOL_KEY_DIGESTS` by declared views; the names and signatures are the build's, pinned by its ABI test | [ZAP-9](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-9) | 9, 14 |
| 5 | (c) | The PQZ pool's contract layer builds all three first: both pool fields of `ConfidentialConfig`, the router release with both exclusion ops, and the payment KEM record. This plan consumes them: Task 13 is the Zether checks only, Task 25 tests `mtxZetherPoolExclude` of the merged router against this layer's token, Tasks 28–30 are a check that the registry release is in `dev`. The PQZ layer's three pieces merge before this layer's tasks that read them | [ARCH-POS-31](../../decisions.md#ARCH-POS-31) Change of 2026-12-05 | 13, 25, 28–30 |
| 6 | (b) | **Sketch running, the owner decides on the numbers** (owner 2026-12-06): the `UARegistry` size (237 B to its line, 542 B in `UARegistryAuxLib`, against about 1.5–3 KB) is measured first by a sketch on branch `registry-size-sketch`; no lever is chosen before. The stop is the PQZ L2 plan's Task 25, which builds ZAP-54 (answer 5); Task 1's figure here is no longer this plan's stop | [ARCH-POS-31](../../decisions.md#ARCH-POS-31) Change of 2026-12-06 (owner); [ZAP-54](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-54), unchanged | 1, 28 |
| 7 | (a) | `n > 100` reverts `PageTooLarge(uint256 n)`, the factory's error; no clamp; a `from` at or past the end answers an empty page | [ZAP-66](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-66) | 26 |
| 8 | (a) | As Task 18 places them: directly before (6), after (5); a stale counter whose label is taken answers `LabelTaken` | [ZAP-15](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-15) | 18 |
| 9 | (a) | Confirmed: the list's order is the checks' order; the numbers are the fields' positions (1 `mode` … 7 `depositProofSystem`), `CHAIN_DERIVED` with `LINEAGE` stays 3 | [ZAP-2](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-2) | 14 |
| 10 | (c) | Confirmed: an EVM chain without EIP-2537 is not a deployment target, and ARCH-POS-18 is met by the requirement, so no per-chain confirmation is asked | [NET-EVM-06](../../networks/evm.md#NET-EVM-06) Changes of 2026-11-30 and 2026-12-05 | 11 |

Also written with these answers, one rule with the PQZ design: every `ConfigFieldForOtherKind` of ZAP-1 carries 4, the
`conf` group ([ZAP-1](../specs/2026-11-30-zether-anonymity-contract.md#ZAP-1); Tasks 13, 14).

## Appendix — ZAP row → task

| Row | Covered by | Note |
|---|---|---|
| ZAP-1 | 13, 14 | field and order; resolution and `poolOn()` |
| ZAP-2 | 11, 14 | the probe rule; the creation checks |
| ZAP-3 | 14 | |
| ZAP-4 | 4 | layout pin |
| ZAP-5 | 2, 5, 18 | the derivation; both guards of the invariant |
| ZAP-6 | 5 | |
| ZAP-7 | 3, 4 | |
| ZAP-8 | 19, 20, 22, 26 | records per kind; the spend log's pages |
| ZAP-9 | 6, 9, 31; 12 | circuit 19 waits for the owner |
| ZAP-10 | 17, 18 | |
| ZAP-11 | 15 | |
| ZAP-12 | 4, 17, 23, 24, 26 | |
| ZAP-13 | 21, 22 | on-chain opening keyed by `nf`: out of scope, the spec defers it (controller call 25) |
| ZAP-14 | 17–20, 22, 27 | |
| ZAP-15, ZAP-16 | 2, 18 | |
| ZAP-17, ZAP-18 | 17 | |
| ZAP-19 | 16, 19 | |
| ZAP-20, ZAP-21 | 19, 21, 23, 24 | |
| ZAP-22, ZAP-23 | 20 | |
| ZAP-24 | 5 | |
| ZAP-25 | 24, 25 | the node rows: out of scope, the node's round (ZAP-57) |
| ZAP-26 | 23 | the ASP's witness lists and the wallet's states: out of scope, L4 (ZAP-56) |
| ZAP-44 | 14, 23, 24 | |
| ZAP-45 | 17, 18, 24, 27 | |
| ZAP-46 | 20, 24 | the private submission path: out of scope, the node (ZAP-58); the wallet warnings: L4 |
| ZAP-47 | 19, 22, 27 | |
| ZAP-48 | 32 | prover time and memory: out of scope, the owner's run |
| ZAP-54 | 28, 29, 30 | the seed path, the payer by UA, the wallet rule, the auto-split, the opening import: out of scope, L3 and L4 |
| ZAP-55 | 15 | the request, the KEM and the sealing: out of scope, L3 (ZAP-53, ZAP-76) |
| ZAP-61, ZAP-62, ZAP-63 | 16, 22 | |
| ZAP-66 | 14, 15, 17, 19, 21–24, 26 | |
| ZAP-69 | 4, 19, 20 | the wallet's display at a full tree: out of scope, L4 |
| ZAP-72 | — | out of scope: every non-EVM family is PLANNED in its own round (§ Chains and families) |
| ZAP-84 | 26 | the node's rows: out of scope, the node's round |
| ZAP-85 | 16 | |
| Core rows this layer verifies (ZAP-27, ZAP-35 … ZAP-40, ZAP-64, ZAP-65, ZAP-67, ZAP-70) | 3, 7, 8, 10 | the Solidity side only; the Rust side is L0 |
| ZAP-79 (this layer's rows) | 14, 15, 16, 18–22, 25 | `typed`, `create`, `entries`, `delivery`; the derivation and wallet rows: L3, L4 |
| ZAP-80 | 31, 32 | the setup publication: L0 Task 17 (operators) |
| Overview §2 shared code | 2 | |
