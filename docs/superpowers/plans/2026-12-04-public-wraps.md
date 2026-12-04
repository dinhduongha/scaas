# Public wraps and the pool on by default: build plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLANNED (2026-12-04). Nothing built. Spec: [public wraps](../specs/2026-12-04-public-wraps.md) (SPECIFIED,
owner-approved, PWR-1 … PWR-19; eight Fable review rounds, §11); rulings [CTR-TOK-32](../../decisions.md#CTR-TOK-32) and
[ARCH-POS-38](../../decisions.md#ARCH-POS-38); the pool contract specs as edited with it
([PQZ](../specs/2026-11-30-pqz-anonymity-contract.md) PQP-1, PQP-2, PQP-5, PQP-42, PQP-51, PQP-53;
[Zether](../specs/2026-11-30-zether-anonymity-contract.md) ZAP-1, ZAP-2, ZAP-9, ZAP-37, ZAP-66). The spec is not
reopened here: every property below is cited by its PWR id and not restated. Every line this plan builds is
**UNAUDITED**; the first pool release of kinds 3 and 5 is an audit unit ([ARCH-POS-14](../../decisions.md#ARCH-POS-14)).

**Owner ruling 2026-12-04:** PWR-11 stays and the public wrap waits for the pool, but its code is built ahead on its own
branch, `public-wraps-build`, which merges into `dev` only after the anonymity pool is in `dev` (§ Branch strategy).

**Goal:** `OpenFactory.createPublicWraps` / `publicWraps` (PWR-3 … PWR-7, PWR-13, PWR-17, PWR-18), the token-side hook
of kinds 3 and 5 (PWR-8 … PWR-12), the pool field's three states (PWR-1, PWR-2), and the node, `ua-rs`, `clientkeys`
and SDK parts this round holds (PWR-14 … PWR-16).

**Owner's word on order (2026-12-02, kept 2026-12-04):** the public wrap waits for the anonymity pool. So the plan is split:

- **Part A — buildable now, on `public-wraps-build`, without a pool.** The factory build (entry, view, notice, size lever), the
  vectors of the address rule, the `ua-rs` / `clientkeys` helpers, the node row and lane, the SDK read and action.
  Everything is tested against **stub releases** (spec §10's "stub release with a known reserve `R`") and, for kind 5
  gas, the **priced PQZ stand-in** of spec §10. Today's real kind 3 / 5 releases have no hook, so on them the entry
  reverts `PublicWrapUnsupported` (PWR-5 step 2) and `publicWraps` answers six zeros: that is the shipped behaviour
  until Part B, and it is tested as such.
- **Part B — needs the pool release interface** of each design (its contract layer, L2). The pool field (PWR-1,
  PWR-2) and its `mode` in every layer, the hook and the public default config (PWR-8 … PWR-11), the per-set reserve
  `PUBLIC_WRAP_GAS` measured on the real creation (PWR-13), the release vectors, the publish order (PWR-16), the e2e.
  Built on `public-wraps-build` once the pool branches are merged into it (§ Branch strategy).

**Where the pool stands (read 2026-12-04).** PQZ: plan
[2026-12-02-pqz-anonymity-l0-l1.md](2026-12-02-pqz-anonymity-l0-l1.md), built on branch `pqz-anonymity-build` through
Task 5 (not merged); its L2 (the contract) "starts after L1 is merged and the calibration (Task 30) has passed". Zether:
plan [2026-12-02-zether-anonymity-l0.md](2026-12-02-zether-anonymity-l0.md), built on `zether-anonymity-build` through
Task 9 (not merged); its L1 has no build and the Solidity verifiers, `isSupportedOnThisChain` and ZAP-37 are L2's.
**No L2 plan exists for either design.** Part B therefore names what each B task needs from L2 by the pool spec's ids
only; where the pool spec does not pin an interface, the task says it waits, and invents none.

**Core-l0** (branch `core-l0-spec`, holding `core-l0-t2` … `core-l0-t5`; **not in `dev` on 2026-12-04**) changes
`src/pqz/PqzSet.sol`, `UARegistry` (T2a: the `0x0142` verifier's PQZL id, CTR-UA-43) and the wrap remainder (T2d,
`WrappedLib`, PWR-12). Tasks marked **[core-l0]** count their gates only on a tree that holds core-l0.

## Branch strategy (owner 2026-12-04)

1. **Start.** `public-wraps-build`, worktree `.claude/worktrees/public-wraps-build` (`scripts/vendor.sh link <main
   checkout> core kat research`, then `check`). Core-l0 is not merged today, so the branch **starts from `dev` and is
   rebased onto `dev` when core-l0 lands** (it is unpushed, so a rebase rewrites nothing public); if core-l0 is in `dev`
   at the start, it starts from that `dev` and no rebase follows. The **[core-l0]** gates re-run after the rebase.
2. **Part A** is built and tested there now (factory side, the stub release, the priced stand-in, `ua-rs`,
   `clientkeys`, node, SDK).
3. **Part B** is built there after `pqz-anonymity-build` and `zether-anonymity-build` are merged into it, each at the
   commit where its pool release interface is fixed (the pool tasks named per B task below; a merge commit records the
   pool commit it takes). A merge of a later pool commit follows the same rule.
4. **Into `dev`:** once the anonymity pool is in `dev`, merge `dev` into `public-wraps-build`; then the round's full gate
   **once** on that final tree (AGENTS.md: round gate at the end, CI `ci-full` plus the local-only e2e); then a Fable
   review per `scaas-review`, looped until clean; then a PR into `dev`. Never earlier, whatever Part A's state.
5. **Risk, stated:** if the pool interface moves during the pool's own review, the B tasks that read it are redone. Their
   tests are written against the pool spec's pinned names (PQP / ZAP ids: `poolOn()`, `poolConfig()`, `HAS_POOL`,
   `POOL_SELFTEST`, `poolSelftestGas`, `probeGas()`, `isSupportedOnThisChain()`, the `mode` field), so a rename or a
   moved signature fails to compile or fails a named assertion: the break is loud, never silent.

Commits local, `public-wraps <task>: …`, staged by explicit path, `git commit --only -- <paths>` (through `rtk proxy
git` where the hook rewrites), the session's attribution lines, no `Signed-off-by`. **No push, no merge into `dev`
without the owner's word.**

## Global constraints

- AGENTS.md in full, "Smart contracts (EVM)", "Machine" and "Verify" above all. Heavy commands through
  `scripts/capped`, foreground; never inside `timeout`; no background shell, no `sleep` loop.
- **No timing and no gas calibration by an agent.** Forge gas under `isolate = true` and receipt gas only. `poolSelftestGas`
  (op 13's price, PQP-53) is pinned by the PQZ pool release from the owner's calibration (PQZ plan Task 30); Part B reads it.
- Gas pins move only with old → new in the commit. `size-baseline.json` is a ratchet; `OpenFactory` may move code into,
  or split, `OpenFactoryLib` (owner 2026-12-02, PWR-18); **any other split or size lever goes to the owner** with sizes.
- No `fallback()` routing (ARCH-POS-29): every entry declared in `IOpenFactory`, the hook declared on each release's face
  behind a forwarder into its linked library (PWR-8).
- Relay mechanics are the relay's, not the contract's (owner): no contract task holds a relay rule. The node's and SDK's
  generic relay-fee rules (the exact-`gas_limit` `eth_call`, the fee quote) are the node and SDK relay plans' (PLANNED,
  spec §1 item 11); this plan builds only what PWR-14 / PWR-15 give the public-wrap row itself.
- Names: `wrapKind` / `wrap_kind` (`zether` / `pqz`, ABI 0 / 1) apart from `tokenKind` / `token_kind` (3 / 5) everywhere
  outside the ABI (PWR-3). No string says "official", "safe", "verified" (spec §1 item 5, PWR-15).
- Zether ≠ PQZ in code, tests and prose. Set names `n2304-kmax4096` etc.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file; full logs in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- **Mutants:** one runner, `runs/2026-12-04-public-wraps-mutants.py` on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`), a list per task chosen by `PW_TASK=<id>`, record `runs/2026-12-04-public-wraps-<id>-mutants.txt`.
  Each mutant names the test that must kill it and its failure text; "killed elsewhere" is a survivor. Mutant ids are
  the spec's (§10, M1 … M45) where it has one; a plan-only mutant is `PW-<task>-<n>`.
- **Red first:** each test is written and run against the code before its change and must fail there, with the failure
  named in the task; each negative has a positive control beside it.

### Gate recipes

- **G-evm** (a contract change outside `src/pqz/`): every forge directory at the default set
  (`cd smartcontracts/evm && scripts/capped forge test --match-path '<dir>/**'`, one directory per call), then
  `script/pqz/at-set.sh others sensitive` and `script/pqz/at-set.sh others modules` (no outer `capped`); `--clean` at the
  round's end. Then **G-size**: `T=$(mktemp -d); forge build src --sizes --json > "$T"/sizes.json; python3
  ../../scripts/size_gate.py "$T"/sizes.json size-baseline.json`.
- **G-pqz** (a change in `src/pqz/` or a kind 5 release): every forge directory at the four sets,
  `script/pqz/at-set.sh n2304-kmax4096 test` and `script/pqz/at-set.sh others test`; a directory that exceeds `capped`
  locally runs in CI's `ci-full` dispatch (the PQZ plan's controller call 24), recorded as such.
- **G-node**: `cd scaas-node && scripts/capped cargo test && scripts/capped cargo clippy --all-targets -- -D warnings`
  (the whole suite needs 6 GB, alone); `cargo test --test e2e -- --ignored` where the task says.
- **G-ua**: `scripts/capped cargo test --manifest-path clients/ua-rs/Cargo.toml` and each touched binding's own test
  command (the header of `.github/workflows/ci.yml`).
- **G-ck**: `cd clients/clientkeys && node --test test/create3.test.js test/public-wraps.test.js`.
- **G-sdk**: `scripts/capped cargo test --manifest-path clients/scaas-sdk/Cargo.toml` (and its clippy), plus the wasm and
  binding checks of `ci.yml`.
- **G-docs**: `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`; before any push
  `scripts/format.sh --check` over every language.

## Review focus

1. **The struct move of PWR-18 (a)**: a library writing the wrong member of the index struct, or a slot that moved.
   The layout pin (`_rec` at slot 8) and the differential test against the pre-move factory (A1).
2. **A call that creates nothing returning instead of reverting** (M41, M23): the relay replay would pay a fee (A3, A4).
3. **An address the factory did not compute** reaching a wallet or a lane `done` (PWR-4 cross-checks in A5, A7, A8).
4. **The gas stop**: a `d` created after one skipped for gas; an out-of-gas revert in the sweep (10f, M21, M24).
5. **A starved probe turning the pool off** (PWR-2's `ProbeGasLow`, M33, M44) and a public wrap without a pool or key
   kind (PWR-11, M14, M31): Part B.

## File structure

| Path | Responsibility | Task |
|---|---|---|
| `smartcontracts/evm/src/factory/OpenFactory.sol` | the index struct; `_create` from memory; `_firstVersion`; the entry, the view, the notice, the gas rule | A1–A3 |
| `smartcontracts/evm/src/factory/OpenFactoryLib.sol` | the creation engine (a) and the three view-only checks (b); header rewritten | A1 |
| `smartcontracts/evm/src/factory/IOpenFactory.sol` | `PublicWrapKind`, the entry, the view, four errors (PWR-3) | A3 |
| `smartcontracts/evm/test/v2/PublicWraps*.t.sol`, `test/v2/mocks/PublicWrapStub.sol` | spec §10 factory tests 1–12 on stub releases | A2, A3 |
| `smartcontracts/evm/test/v2/FactoryPreMove.t.sol`, `script/factory/premove-build.sh` | the differential test against the factory built from git | A1 |
| `smartcontracts/evm/test/v2/layout/OpenFactory.json` | new layout pin | A1, A2 |
| `smartcontracts/evm/test/pqz/PqzPricedPrecompile.sol` | the priced PQZ stand-in of spec §10 (not `RowBurner`) | A3 |
| `smartcontracts/evm/test/v2/PublicWrapsKat.t.sol`, `smartcontracts/vectors/factory/public_wraps.json` | the address vector (PWR-16) | A4 |
| `smartcontracts/evm/test/metatx/PublicWrapsRelay.t.sol` | the relay rows of spec §10 | A4 |
| `smartcontracts/evm/size-baseline.json` | `OpenFactory` row moves, `OpenFactoryLib` row created | A1, A3 |
| `clients/ua-rs/src/factory.rs`, `clients/ua-rs/tests/factory.rs`; `ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb` | the three helpers of PWR-15 and their bindings | A5 |
| `clients/clientkeys/src/factory.js`, `clients/clientkeys/test/public-wraps.test.js` | the same three in JS | A6 |
| `scaas-node/src/{typed,guard,submit,config}.rs`, `selector_audit.json`, `node.example.toml` | the row, `open_factory`, the flag, the lane | A7 |
| `clients/scaas-sdk/src/wallet/public_wraps.rs` (new), `binding.rs`, `wasm/js.rs`; `clients/scaas-cli` | read, action, defaults, warnings, label | A8 |
| `smartcontracts/evm/script/DeployBase.sol` | `OpenFactoryLib` deploy and link, the six-zero self-check | A9 |
| `docs/contracts/token-wrappers.md`, `docs/node/{job-api,submit-lanes,ops}.md`, `docs/clients/scaas-sdk.md` | status tags; the node and SDK rules written in | A3, A7, A8, A9 |
| kind 3 / kind 5 release sources (`ZetherWrappedLib`, `PqzWrappedLib`, the two faces, `IZetherToken`, `IPqzToken`) | hook, config, PWR-11 checks, `PUBLIC_WRAP_GAS` | B3, B4 |
| `smartcontracts/vectors/factory/public_wrap_config.json` | release vectors (PWR-16) | B5 |

## Controller calls (the owner may override each)

1. **Part A is tested as a factory without a pool.** Until Part B, `createPublicWraps` reverts `PublicWrapUnsupported`
   on every real release, and A's tests pin that; nothing of A reaches `dev` before the pool (owner 2026-12-04).
2. **A1 is a pure refactor commit** before any new behaviour, so its differential test compares like with like.
3. **The stub release** `PublicWrapStub` is one test contract for kinds 3 and 5 (constructor: kind, reserve, a config
   table per `d`, and a mode: answer, empty, revert with data, revert without data, burn gas, write state, malformed
   bytes, no `publicWrapGas`, a non-word answer, re-enter the entry), passing `_checkImplementation` / `_checkModules`
   like the existing generic-kind helpers. Its `initialize` optionally calls op 6 on the priced stand-in, so A3's gas
   sweep on a kind-5-shaped stub sees a priced, starvable precompile call.
4. **The priced stand-in** takes each op's price and answer word in its constructor (op 6 `PqzSet.SELFTEST`; op 13's
   word a constructor value, so Part B sets `POOL_SELFTEST` without a new contract; 32 zero bytes for an op with no
   row). It is built in A3 and reused by B4.
5. **The node computes PWR-4's addresses with `ua-rs`** (the node links `scaas-ua` already): A5 before A7 and A8.
6. **SDK surface in this round:** the SDK, its bindings and the CLI. scaas-app and TUI screens follow in their own plans
   with the SDK's names; the wording check (PWR-15) runs over SDK and CLI text and over any client text in the repo.
7. **The pre-move factory for A1's differential test** is built by `script/factory/premove-build.sh` from `git show
   <sha>:…` (the commit before A1, named in the script) into a `mktemp -d` directory with its own library, outside `forge
   build src` and the size gate; the test reads its artifacts from the path the script prints (env `PREMOVE_OUT`) and is
   skipped with a named message without it. The `evm` job of `ci.yml` runs the script, then the test.

---

## Part A — buildable now (branch `public-wraps-build`)

### Task A1: the size lever, (a) + (b) into `OpenFactoryLib` (PWR-18)

**Starts from:** `public-wraps-build` at its start. **Waits for:** nothing.

**Required properties:** PWR-18 (a) and (b) as written; the five index maps declared as one struct at their present
position, its storage pointer and the release's `Env` pointer passed in, **no slot named in the library**; `_create`
takes the creator id and `initArgs` from memory (PWR-5 step 6 needs it); `_creatorId`, the kind switch, the release
checks and the notice stay in the factory; the library reads no `msg.sender`; errors and their order unchanged;
`TokenCreated` from the factory. The library header rewritten (PWR-18 obligation 2).

- [ ] **Step 1 (tests first; a refactor has no red of its own, so each test's ability to fail is shown by a
  control):** the new layout pin `test/v2/layout/OpenFactory.json` (`_rec` slot 8, the four maps after it) and its
  `Layout.t.sol` row, recorded on today's factory; control: two maps swapped in a scratch copy fail it. The opcode pin
  of `OpenFactoryLib` (no SELFDESTRUCT, CALLCODE, DELEGATECALL of its own); control: a planted `delegatecall` fails it.
  The differential test (controller call 7); control: a one-field change of `TokenCreated` in the new factory fails it.
- [ ] **Step 2:** the move. Measure sizes first (G-size): record `OpenFactory` and `OpenFactoryLib` runtime.
- [ ] **Step 3:** obligations 1 and 3 of PWR-18: every factory suite, `Create3Kat.t.sol` and the Zether and PQZ state
  vectors pass with **no expected value edited**; a direct call to a state-changing library function refused; `this`
  is the factory (CREATE3 deployer, `initialize` caller); return and revert data verbatim; the record before any token
  code (CTR-GOV-33 G-1).
- [ ] **Step 4 (pins):** `size-baseline.json` `OpenFactory` 34,712 → built figure (sketch 33,213) and a new
  `OpenFactoryLib` row (form `library`, 1,610 → built, sketch 9,344), each with its reason; every gas pin a creation moves
  (about +7,900 regular per `createToken`, spec §2) old → new; the layout pin stated as new.
- [ ] **Step 5:** G-evm, G-size, mutants: **M20**, `PW-A1-1` (the struct pointer to a copy in memory: writes lost),
  `PW-A1-2` (library emits `TokenCreated` before `initialize`). Commit `public-wraps A1: …`.

### Task A2: `_firstVersion` and the public notice (PWR-17)

**Starts from:** A1. **Waits for:** nothing.

**Required properties:** PWR-17 in full: `mapping(TokenKind => uint64) _firstVersion` appended after the last
sequential state variable, written in `deployTokenImplementation` only when `latestVersion(kind) == 0`;
`PUBLIC_NOTICE = 7 days`; `publicFrom` as PWR-17's formula; `VersionNotYetUsable(kind, version, publicFrom)`. No view
added; `createToken`, `createTokenUnregistered`, `createDex`, `createInstance` unchanged. The check is an internal
function used by A3 (no entry yet).

- [ ] **Step 1 (red):** spec §10 test 8 rows that need no entry: `_firstVersion` written once per kind (a third release
  leaves it), a first release numbered above a later one stays first, two live approvals with the higher deployed
  first. Read through a test harness exposing the internal check (`PublicWrapsNotice.t.sol`); red: the field does not
  exist. The layout pin: `_firstVersion` appended last, nothing else moved.
- [ ] **Step 2:** implement; G-evm, G-size. Mutants **M19** (three forms). Commit.

### Task A3: `createPublicWraps` and `publicWraps` (PWR-3 … PWR-7, PWR-13's contract half)

**Starts from:** A2. **Waits for:** nothing. **[core-l0]** for the rows that use today's real kind 5 release.

**Required properties:** PWR-3 declarations verbatim (enum, entry, view, `PublicWrapUnsupported`,
`PublicWrapConfigFailed`, `PublicWrapGasLow`, `PublicWrapsComplete`; `ProbeGasLow` reused); PWR-4 (creator id, salt,
`_s` unchanged); PWR-5 steps 1–6 in order with the per-`d` record read inside the loop, the reserve and the release
state once per call, step 4's exact acceptance rule, the revert table and the after-loop `PublicWrapsComplete`; not
`payable`; PWR-6 (the factory decodes nothing of `initArgs`); PWR-7 (six storage reads, no external call); PWR-13's
contract half only (the stop at `gasleft() < reserve`, the reserve read from the latest release, no factory gas figure).

- [ ] **Step 1:** `PublicWrapStub` and `PqzPricedPrecompile` (controller calls 3, 4), each with a self-test showing it
  can fail (the stand-in starved at `P − 1` fails and consumes its gas; at `P` it answers).
- [ ] **Step 2 (red):** spec §10 tests 1 (on the stub, both kinds; addresses against `predictAddress`), 2, 3, 4 (the
  stub's empty answers), 5, 6, 7, 8 (through the entry, with `createToken` on the same release as the control), 9, 10
  (a–h on the stub; 10f on the kind-5-shaped stub over the priced stand-in, gas limits under 2^24), 11. Plus: on
  today's real kind 3 and kind 5 releases, `createPublicWraps` reverts `PublicWrapUnsupported(kind, version)` and
  `publicWraps` answers six zeros (the shipped state until Part B). Red: run against a placeholder entry that declares
  the ABI and returns three zeros, so each property fails on its own assertion, not on a compile error.
- [ ] **Step 3:** implement. Measure G-size at once: **if the margin under the `plain` line is below 1 KB, stop and send
  the sizes to the owner** (PWR-18) before moving anything else; more into or a split of `OpenFactoryLib` is allowed.
- [ ] **Step 4 (pins):** `size-baseline.json` `OpenFactory` (and the library if it grew) old → new; test 10h's gas pin
  created; spec §2's figures are a sketch and not pins.
- [ ] **Step 5:** G-evm, G-size. Mutants **M1–M9, M18, M21–M29, M38, M39, M41, M42**, each by the test the spec's
  table names (M4–M9 and M29 on the stub). Docs: `docs/contracts/token-wrappers.md`, the CTR-TOK-32 section's factory
  half **BUILT** (entry, view, notice; "reverts `PublicWrapUnsupported` until the pool release" stated), the token half
  SPECIFIED. Commit.

### Task A4: the address vector and the relay rows

**Starts from:** A3. **Waits for:** nothing.

**Required properties:** `public_wraps.json` per PWR-16 (rows `(factory, underlying, wrap_kind, token_kind, d) → salt,
address`, both kinds, the three `d`, an ERC-20 and the native coin; written by a forge test in the CREATE3 KAT's form,
`--check` compares); the relay rows of spec §10 "Relay" on the built `RelayFeeRouter` with the stub release.

- [ ] **Step 1 (red):** `PublicWrapsKat.t.sol` against a missing file (red), then written; one row flipped by hand makes
  it fail. `PublicWrapsRelay.t.sol`: inner call with a fee creates and pays once; the same signed relay replayed and a
  new signature after completion revert (`PublicWrapsComplete` inside) and move no fee; gas under the reserve reverts
  (`PublicWrapGasLow` inside), no fee; fee 0 accepted. Positive control for M41: with the mutant the replay pays.
- [ ] **Step 2:** G-evm (only `test/v2` and `test/metatx` change: default set; no other set needed, the tests read no
  set). Commit.

### Task A5: `ua-rs` helpers and bindings (PWR-15)

**Starts from:** A4. **Waits for:** nothing.

**Required properties:** in `factory.rs`, beside `create3_salt` / `create3_address`: the calldata of
`createPublicWraps(address,uint8)` from `(underlying, wrap_kind)`; the decoder of `publicWraps(address)`'s six words
into six named places (each word an address or zero, any other length or a word with high bytes refused by name);
`public_wrap_address(factory, underlying, wrap_kind, d)` (PWR-4), `d ∈ {0, 2, 6}` else refused. `wrap_kind` an enum
`Zether` / `Pqz`; `token_kind` private to the formula. Nothing to sign. Bindings `ua-c`, `ua-cxx`, `ua-qt`,
`ua-dart-frb` carry the three; the four identity-layer ports stay PLANNED (PWR-15).

- [ ] **Step 1 (red):** every row of `public_wraps.json` reproduced (red: no function); the decoder refuses 191 and 193
  bytes and a word with a non-zero high byte; `d = 1` refused. Each binding's own test reads two rows.
- [ ] **Step 2:** G-ua. Mutants: `PW-A5-1` (`token_kind` 3 / 5 swapped), `PW-A5-2` (salt without `d`), `PW-A5-3`
  (decoder places permuted). Commit.

### Task A6: `clientkeys` (PWR-15)

**Starts from:** A4 (parallel to A5). **Waits for:** nothing.

**Required properties:** `publicWrapAddress`, the calldata and the decoder in `factory.js`, as A5, read against
`public_wraps.json`. The `mode` change of the creation config is Part B (B2).

- [ ] **Step 1 (red):** `public-wraps.test.js`: the vector rows, the decoder's refusals. **Step 2:** G-ck; the same
  three mutants as A5 in JS. Commit.

### Task A7: the node row and lane (PWR-14)

**Starts from:** A5. **Waits for:** nothing for the row and the lane logic; a real creation in e2e waits for B (B6).

**Required properties:** PWR-14 as written: the `PLAIN` row `("createPublicWraps", ["open_factory"], "address
underlying,uint8 wrapKind")`, named fields, `HEX_ARGS_REFUSED`; the new contract kind `open_factory` (target = the
chain's configured `token_factory`, else `CALL_TARGET_REFUSED`; `factory` stays the `SmartKeyAccountFactory`);
`selector_audit.json` class `PERMISSIONLESS(unsigned …)`, allow-list equal both directions (NODE-JOB-19);
`params.relay_unsigned_public_wraps` default `false` (`UNSIGNED_WRITE_NOT_PAID`); the lane's steps 1–3 (pre-read
through the node list and `ua-rs`'s addresses, `PUBLIC_WRAP_ADDRESS_MISMATCH` leaves the job `queued`; one `eth_call` at
the direct-send limit of PWR-13 with the return decoded, no `eth_estimateGas`, no step-down; a simulated
`PublicWrapsComplete` is `done`; send, receipt, start again; three sends at most; a failed send not resent; never
`dead` while a transaction may land; one job in flight per `(chain, underlying, wrapKind)`); the relay-fee form is an
ordinary relay job whose inner target passes the `open_factory` guard (step 4) — **nothing else of the relay is built
here**. The direct-send limit's inputs (the regime, `tx_gas_cap`) are the node's per-chain reading (NODE-LANE-23),
never a literal.

- [ ] **Step 1 (red):** spec §10's node list except the `mode` row (B2), on the node's mocked-RPC lane harness: calldata
  equals the vector's, hex refused; audit and guard agree both ways; `open_factory` only the configured target (and
  unset refused); flag off refused, on runs; as a relay inner call it runs with the flag off; a wrong pre-read address
  refused, nothing sent, job `queued`; 2-decimal underlying with two wraps `done`, nothing sent; ample cap and stub
  reserve `R`: three in one send at the direct-send limit (the test that fails under an `eth_estimateGas` limit);
  a lane cap holding one creation: three sends, `done`; a cap under one reserve: refused with the simulated
  `PublicWrapGasLow`, nothing sent; a race lost: `done` although the send reverted; another revert not resent; one in
  flight under concurrency.
- [ ] **Step 2:** G-node. Mutants **M17, M35, M40** (its estimate half). Docs: `job-api.md` call table row, the refusal
  `PUBLIC_WRAP_ADDRESS_MISMATCH`, the `open_factory` kind; `submit-lanes.md` the third exception to NODE-LANE-23's form;
  `ops.md` the operators' note of PWR-14 (flag, cap sizing, the relay-fee note); `node.example.toml` the flag (no secret).
  Each section BUILT only where code and tests exist. Commit.

### Task A8: the SDK, bindings and CLI (PWR-15)

**Starts from:** A5. **Waits for:** nothing for what is listed; `AUDITOR_BLIND_TO_POOL` and the `pool` request field are
B2; the relay flow beyond `not_now(relay_limit)` is the SDK relay plan's.

**Required properties:** PWR-15 as written for: `public_wraps(chain, underlying) -> PublicWraps` (named places; node list
per ARCH-POS-15; every non-zero answer checked against `public_wrap_address`, a mismatch refused);
`create_public_wraps(chain, underlying, wrap_kind)` (PWR-5's loop, three sends at most; the sends: the node's plain job,
or the transaction itself with a native account; the senders' rules 1 and 2 of PWR-13: the direct-send limit, the
balance lowering it, the step-down for a client's own direct transaction only, an empty revert counted as out of gas;
a relay-fee send only as far as "simulate the signed `relay` at its `gas_limit`; on failure hand nothing over and
return `not_now(relay_limit)`"); the per-`d` results table with each mapping, `no_precompile` and `no_key_kind`
confirmed at ample gas; the default `d`; the default `wrap_kind` with its reason; the facts a wallet shows; the
warnings `RELEASE_DEPRECATED`, `RATE_MISMATCH`; the label rule; the wording. No gas figure in SDK code (the reserve is
read from the release). The binding surface (`binding.rs`, `wasm/js.rs`, frb) and a CLI read and action with the
SDK's names.

- [ ] **Step 1 (red):** spec §10's SDK list except `AUDITOR_BLIND_TO_POOL` and `mode` (B2), on mocked RPC and the stub
  release's revert data; the wording check with a planted "official" string as its positive control.
- [ ] **Step 2:** G-sdk, the bindings' checks. Mutants **M36, M37** (without its `AUDITOR_BLIND_TO_POOL` form),
  **M40** (SDK half), **M45**. Docs: `docs/clients/scaas-sdk.md` the public-wraps section, BUILT for what is built.
  Commit.

### Task A9: deploy and the anvil e2e

**Starts from:** A8. **Waits for:** nothing. The deploy to a chain is the owner's reset.

**Required properties:** `OpenFactoryLib` deployed, linked and Blockscout-verified before the factory (the books'
`open_factory_lib`); the deploy self-check calls `publicWraps` and expects six zeros (PWR-16); no script creates a
public wrap; kinds 3 and 5 enabled as today's deploy does (`setTokenKindEnabled`), else stated.

- [ ] **Step 1:** the node-e2e / anvil deploy (deploy changes need e2e before merge): the factory deploys and links;
  `createPublicWraps` on today's releases reverts `PublicWrapUnsupported` through the node row (flag on), the job
  refused by name, nothing sent. **Step 2:** `test_deploybook.py` and the deploy tests green. Commit.

### Task A10: Part A's checkpoint (no round gate, no merge)

- [ ] Each A task has run its own suites at the default set, its mutants and every pin it moves. Record
  `runs/2026-12-04-public-wraps-a-summary.txt` (`step | commit | rc | counts`). An early Fable review of Part A is
  optional (controller call: none; the round's review is B7). The full matrix waits for B7 (branch strategy item 4).

---

## Part B — needs the pool release interface (branch `public-wraps-build`)

**Common wait:** Part A done; the pool branch merged into `public-wraps-build` at the commit where the named pool tasks
are done (branch strategy item 3). The pool plans end at L0 / L1 today: **the contract-layer (L2) tasks named below are
not planned yet** and are named by what they build, with the pool spec's id; a B task waits for them and assumes no
interface they have not fixed. One release of kinds 3 and 5 carries the pool and the hook together (spec "Build
when"); PWR-12's remainder rule ships in or before it (core-l0 T2d). Pool task numbers: PQZ plan
[2026-12-02-pqz-anonymity-l0-l1.md](2026-12-02-pqz-anonymity-l0-l1.md) ("PQZ T<n>"), Zether plan
[2026-12-02-zether-anonymity-l0.md](2026-12-02-zether-anonymity-l0.md) ("Zether T<n>").

### Task B1: the pool field's three states (PWR-1, PWR-2)

**Unblocked by:** PQZ: PQZ T4 (`HAS_POOL`, pool ids), PQZ T21 (`POOL_SELFTEST`), PQZ T27 (op 13 in the plugin's
schedule), PQZ T30 (owner: `poolSelftestGas` pinned, PQP-53), and the PQZ L2 tasks (unplanned) that build the pool's
`initialize`, `poolConfig()` / `poolOn()` (PQP-42) and the sink check (PQP-5). Zether: Zether T14 (key digests, ZAP-9)
and the Zether L2 tasks (unplanned) that build the pool verifier set with `isSupportedOnThisChain()` /
`probeGas()` (ZAP-37) and `poolOn()` (ZAP-66). Each design's half lands when its own inputs exist. **[core-l0]** for PQZ.

**Required properties:** PWR-1 (`uint8 mode` in place of `bool enabled`, the table, the other design's field rules) and
PWR-2 (eligibility resolved once; `ProbeGasLow` for a failed or starved probe in `DEFAULT` and `CUSTOM`; the Zether
floor as a presence check with all gas forwarded; no low-gas `return false`; must-succeed probe calls revert
`ProbeGasLow`); `poolOn()` stored and served (PQP-42, ZAP-66).

- [ ] Red first: spec §10 test 21 in full, with M33's and M44's positive controls; PQZ half at the four sets on the
  priced stand-in (A3, op 13's word and price set), Zether half on the verifier set's test twin. G-pqz for PQZ, G-evm
  for Zether. Mutants **M15, M32, M33, M44**. Pins: the kind 4 / 5 creation gas pins move (one op 13 call more,
  ARCH-POS-38), old → new.

### Task B2: `mode` in every other layer (spec §3 "What moves, by layer")

**Unblocked by:** B1 of either design (the struct's final shape, fixed by that design's L2 struct task).

**Required properties:** `ua-rs` and `clientkeys` (`CONFIG`, `creationInitArgs`; known answer `create_config.json`
regenerated) write `mode`; the SDK create-token request `pool: "default" | "custom" | "off"`, omitted = `mode = 0` in
one place, the pool read from `poolOn()`; `AUDITOR_BLIND_TO_POOL` decided on the request alone; the node's `typed.rs`
STRUCTS row with `mode` required, a missing one `BAD_PAYLOAD: … mode: missing` (NODE-JOB-26), with the operators'
note of the job shape change.

- [ ] Red first: the `mode` rows of spec §10 (node `BAD_PAYLOAD`; SDK omitted pool → 0; the warning's five negative
  cases with no chain read). G-ua, G-ck, G-sdk, G-node. Mutants **M37** (its `AUDITOR_BLIND_TO_POOL` form), **M40**
  (node `mode` default).

### Task B3: the kind 3 hook (PWR-8 … PWR-11)

**Unblocked by:** B1 (Zether half), Zether T14, and the Zether L2 task (unplanned) that builds the pool's `initialize`
and first writes in the kind 3 release (the dearest case PWR-13 measures).

**Required properties:** PWR-8 (`publicWrapConfig`, `publicWrapGas` declared on the face, bodies in
`ZetherWrappedLib`, no body module); PWR-9's kind 3 column, the symbol probe's stipend and acceptance rule; PWR-10's
order; PWR-11 `PublicWrapNeedsPool` for `creatorId == pad(factory())` only, the token-side errors in `IZetherToken`;
PWR-13's kind 3 constant: one literal `≥ measured × 1.25`, measured regular + state with no reservoir in the dearest
case of PWR-13 on the reference underlying, under the lower ceiling.

- [ ] Red first: spec §10 tests 13 (kind 3; `probeGas()` pinned on the twin), 14, 15, 16, 17, 18 (pool row), and tests 1
  and 10 again on the real release. G-evm, G-size (the release faces against their line; a release over its line goes
  to the owner). Mutants **M10–M14, M16, M30, M34** (kind 3). Pin created: `PUBLIC_WRAP_GAS` (kind 3), with its measured
  figure in the commit.

### Task B4: the kind 5 hook (PWR-8 … PWR-11, PWR-19)

**Unblocked by:** B1 (PQZ half); PQZ T30 (`poolSelftestGas`, the op 13 price the reserve needs); PQZ T28 (the full gate
on the final core tree: the set constants no longer move); the PQZ L2 task (unplanned) that builds the pool's
`initialize` in the kind 5 release; core-l0 in the branch (T2a's `0x0142` verifier answering the registry build's PQZL
id). **[core-l0]**.

**Required properties:** as B3 for kind 5 (`PqzWrappedLib`, `IPqzToken`), plus PWR-11's `PublicWrapNeedsKeyKind(0x0142)`
(home and the home's `verifierOf(0x0142)` answering `PqzSet.PQZL_ID`) and `PublicWrapNeedsPqzl()`, in the table's
order; `PUBLIC_WRAP_GAS` one literal per set by `PqzSet.NAME`, last arm `type(uint256).max`, the `n2816-kmax65536`
literal the gas that reaches `PublicWrapNeedsPool` × 1.25; measured on the priced stand-in at the set's costliest
recorded schedule. **If a reserve exceeds the lower ceiling of PWR-13, stop: the numbers go to the owner before the
release is published.**

- [ ] Red first: tests 13 (per set), 14–19 (19's every row with its exact error and the two-fault order; per-set
  expectations as written), 20 (PWR-19 on one factory), and tests 1 and 10 on the real release at the four sets.
  G-pqz, G-size. Mutants **M10–M14, M16, M30, M31, M34, M43** (M43 at `n2048-kmax1024`). Pins created: the four
  per-set literals.

### Task B5: the release vectors (PWR-16)

**Unblocked by:** B3 and B4 (each design's half may land on its own).

**Required properties:** `public_wrap_config.json` per PWR-16 (per release and kind: `publicWrapGas()`, kind 5 per set;
the config bytes for `D` = 18, 6, 2, 0 and each symbol-rule row; equal across sets), written by a forge test, read by
`ua-rs`, `clientkeys` and the SDK where they read configs. G-evm / G-pqz as the writer's directory needs; G-ua, G-ck.

### Task B6: publish order, deploy and e2e

**Unblocked by:** B3, B4; for PQZ, PQZ T27 (a local Nethermind copy whose schedule prices every pool row).

**Required properties:** PWR-16's publish order in the deploy script as the second guard (op 13 answered
`POOL_SELFTEST` in a mined block, the sink pointer's data equal to PQP-5's expansion; refuse otherwise); kinds 3 and 5
enabled; the approval of a kind 4 / 5 pool release created only after those checks (an owner operating step).
E2E: node and SDK create the public wraps through the direct row and as a relay inner call, on anvil (Zether) and on
the local PQZ Nethermind copy (`--memory` capped, removed after; receipts only, no timing). The per-chain gas rows of
release data are measured receipts on those chains (not a calibration); a real public chain's rows are the owner's.

### Task B7: the round end (branch strategy item 4)

**Unblocked by:** the anonymity pool (both designs' releases) in `dev`.

- [ ] Merge `dev` into `public-wraps-build`. The round's full gate **once** on that final tree: CI `gh workflow run
  ci.yml --ref public-wraps-build -f full=ci-full` (every forge directory, the set-sensitive tests at the four sets,
  node and e2e, clients, vectors), plus the local-only node e2e and the Nethermind copy; `--clean` set runs. Record
  `runs/<date>-public-wraps-summary.txt`. Any edit after it restarts it.
- [ ] Fable review per `scaas-review` (every area of ARCH-POS-22), looped until no P0 / P1 / P2.
- [ ] PR into `dev` (push and PR on the owner's word, after the secret scan). The release stays **UNAUDITED** until an
  AI audit round covers it at its commit (ARCH-POS-14).

## Mutants by task

| Task | Mutants |
|---|---|
| A1 | M20, PW-A1-1, PW-A1-2 |
| A2 | M19 |
| A3 | M1–M9, M18, M21–M29, M38, M39, M41, M42 |
| A4 | M41 (relay replay) |
| A5, A6 | PW-A5-1 … PW-A5-3 (and their JS twins) |
| A7 | M17, M35, M40 (estimate) |
| A8 | M36, M37 (less `AUDITOR_BLIND_TO_POOL`), M40 (SDK), M45 |
| B1 | M15, M32, M33, M44 |
| B2 | M37 (`AUDITOR_BLIND_TO_POOL`), M40 (`mode`) |
| B3 | M10–M14, M16, M30, M34 (kind 3) |
| B4 | M10–M14, M16, M30, M31, M34, M43 (kind 5) |

All 45 spec mutants are placed; none is dropped.

## Pins that move or are created

| Pin | Task | Old → new |
|---|---|---|
| `size-baseline.json` `OpenFactory` | A1, A3 | 34,712 → built (recorded) |
| `size-baseline.json` `OpenFactoryLib` | A1 | new row (1,610 today → built) |
| `test/v2/layout/OpenFactory.json` | A1, A2 | new (`_rec` slot 8 … `_firstVersion` last) |
| creation gas pins (`createToken`, every kind, every set's sensitive tests) | A1, A3 | old → new (about +7,900 regular) |
| `createPublicWraps` three-created gas (10h) | A3 | new |
| kind 4 / 5 creation gas pins (one op 13 call more) | B1 | old → new |
| `PUBLIC_WRAP_GAS` kind 3; kind 5 per set | B3, B4 | new, with the measured figure |
| `probeGas()` | B1 / B3 | new (Zether L2) |

## Open points for the owner

1. **No L2 (contract) plan exists for either pool design.** B1, B3 and B4 wait for L2 tasks that are not planned;
   their merge point into `public-wraps-build` ("the commit where the pool release interface is fixed") can only be
   named once those plans exist. Until then Part B cannot start.
2. **Where PWR-1 / PWR-2 are built.** The spec puts the pool field "in the pool releases (L2 of each pool design)";
   this plan builds it as B1 on `public-wraps-build`. If the L2 plans build it themselves, B1 shrinks to its tests.
3. **Conditional:** if `OpenFactory`'s margin falls below 1 KB after A3, or a release face exceeds its line in B3 / B4,
   or a kind 5 reserve exceeds PWR-13's lower ceiling, the sizes or numbers go to the owner (by the spec's rules).
4. **The node's generic exact-`gas_limit` relay rule and the SDK's fee-quote read** (spec PWR-14, PWR-15) have no plan
   yet; the relay-fee form of a public wrap is complete only when those relay plans are built.
