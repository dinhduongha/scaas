# Public wraps and the pool on by default: build plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLANNED (2026-12-04; reconciled 2026-12-06 with the two pool L2 plans, their Part S and the rulings since,
§ "Where the pool stands"). Nothing built. Spec: [public wraps](../specs/2026-12-04-public-wraps.md) (SPECIFIED,
owner-approved, PWR-1 … PWR-19; eight Fable review rounds, §11); rulings [CTR-TOK-32](../../decisions.md#CTR-TOK-32),
[ARCH-POS-38](../../decisions.md#ARCH-POS-38), [ARCH-POS-39](../../decisions.md#ARCH-POS-39),
[ARCH-POS-40](../../decisions.md#ARCH-POS-40) and [ARCH-POS-31](../../decisions.md#ARCH-POS-31) with its Changes of
2026-12-05 and 2026-12-06; the pool contract specs as edited with it
([PQZ](../specs/2026-11-30-pqz-anonymity-contract.md) PQP-1, PQP-2, PQP-5, PQP-42, PQP-51, PQP-53;
[Zether](../specs/2026-11-30-zether-anonymity-contract.md) ZAP-1, ZAP-2, ZAP-9, ZAP-37, ZAP-66). The spec is not
reopened here: every property below is cited by its PWR id and not restated. Every line this plan builds is
**UNAUDITED**; the first pool release of kinds 3 and 5 is an audit unit ([ARCH-POS-14](../../decisions.md#ARCH-POS-14)).

**Owner ruling 2026-12-04:** PWR-11 stays and the public wrap waits for the pool, but its code is built ahead on its own
branch, `public-wraps-build`, which merges into `dev` only after the anonymity pool is in `dev` (§ Branch strategy).

**Goal:** `OpenFactory.createPublicWraps` / `publicWraps` (PWR-3 … PWR-7, PWR-13, PWR-17, PWR-18), the token-side hook
of kinds 3 and 5 (PWR-8 … PWR-12), the spec's tests of the pool field (PWR-1, PWR-2), and the node, `ua-rs`, `clientkeys`
and SDK parts this round holds (PWR-14 … PWR-16).

**Owner's word on order (2026-12-02, kept 2026-12-04):** the public wrap waits for the anonymity pool. So the plan is split:

- **Part A — buildable now, on `public-wraps-build`, without a pool.** The factory build (entry, view, notice, size lever), the
  vectors of the address rule, the `ua-rs` / `clientkeys` helpers, the node row and lane, the SDK read and action.
  Everything is tested against **stub releases** (spec §10's "stub release with a known reserve `R`") and, for kind 5
  gas, the **priced PQZ stand-in** of spec §10. Today's real kind 3 / 5 releases have no hook, so on them the entry
  reverts `PublicWrapUnsupported` (PWR-5 step 2) and `publicWraps` answers six zeros: that is the shipped behaviour
  until Part B, and it is tested as such.
- **Part B — needs the pool release of each design** (its contract layer, L2, which now has a plan). The pool field
  (PWR-1, PWR-2) and its `mode` in every layer **are built by the pool L2 plans and their Part S, not here**; Part B
  keeps this spec's own tests on the built releases (B1), the SDK's request naming, warning and `poolOn()` read (B2),
  the hook and the public default config (PWR-8 … PWR-11; B3, B4), the per-set reserve `PUBLIC_WRAP_GAS` measured on
  the real creation (PWR-13), the release vectors (B5), the e2e (B6). Built on `public-wraps-build` once the named
  pool commits are merged into it (§ Branch strategy; § "Part B against the pool L2 plans").

**Where the pool stands (read 2026-12-06).** Both designs have an L2 (contract) plan, each written and reviewed
clean; neither is in `dev`, so this plan names them by branch and path and links nothing:

| | PQZ | Zether |
|---|---|---|
| L2 plan | `docs/superpowers/plans/2026-12-05-pqz-anonymity-l2.md` on branch `pqz-pool-l2-plan` (head `5a7018823`); "PQZ L2 Task <n>" below | `docs/superpowers/plans/2026-12-05-zether-anonymity-l2.md` on branch `zether-pool-l2-plan` (head `79f419a5d`); "Zether L2 Task <n>" below |
| L2 build branch | `pqz-pool-l2` (Tasks 0, 1, 4 … 28), not started | `zether-pool-l2` (Tasks 1 … 34), not started |
| L2 waits for | Part S in `dev`; L0 and L1 merged and reviewed clean, **with the owner's calibration** (L0 / L1 Task 30, PQP-53) | L0 merged and reviewed clean; Part S in `dev` from its Task 13 on (Tasks 1–12 may start before); the release keys for Tasks 9 Step 7 and 31–34 only |
| L0 / L1 today | plan [2026-12-02-pqz-anonymity-l0-l1.md](2026-12-02-pqz-anonymity-l0-l1.md) ("PQZ L0 Task <n>"), built on `pqz-anonymity-build` through L0 Task 14 (head `4cdd72b7d`); not merged; L1 (Tasks 22–30) not started | plan [2026-12-02-zether-anonymity-l0.md](2026-12-02-zether-anonymity-l0.md) ("Zether L0 Task <n>"), L0 Tasks 1–16 built on `zether-anonymity-build` (head `33433aab0`), in its review's fix round; not merged; L1 has no file and no build (ZAP-71) |

**Part S** (PQZ L2 Tasks 2, 3, 25 and S-end, branch `pool-shared`; [ARCH-POS-31](../../decisions.md#ARCH-POS-31)'s
Change of 2026-12-05: the pieces both designs share are built once, by the PQZ contract layer first) has its own gate
and merge into `dev`, ahead of both L2 builds. Task 2 is built there (`a259094a9`, mutants `d135322a7`; UNAUDITED);
Tasks 3 and 25 are not; nothing of it is in `dev`. What it holds, and what this plan therefore **does not build**:

| Part S task | What it lands | Effect on this plan |
|---|---|---|
| PQZ L2 Task 2 | the `GovernanceRouter` release with `mtxPqzPoolExclude` / `mtxZetherPoolExclude` ([CTR-GOV-34](../../decisions.md#CTR-GOV-34)), both `gov_router` node rows, `typed_ops.json`, `selector_audit.json` | no rule of this plan; A7 edits the same node files (`typed.rs`, `guard.rs`, `selector_audit.json`) for its own `open_factory` row only |
| PQZ L2 Task 3 | `IFactoryToken.PqzPoolConfig` / `ZetherPoolConfig`, `ConfidentialConfig.pqzPool` / `.zetherPool` with `uint8 mode` (PQP-1, ZAP-1; PWR-1's field), in one commit in every layer: `clientkeys` (`CONFIG`, `creationInitArgs`), the `ua-rs` and SDK create-token builders, the node's `TokenConfig` STRUCTS row with `mode` required (`BAD_PAYLOAD: … mode: missing`), `create_config.json`, the operators' note; the mutant `node-mode-defaults-to-zero` (the spec's M40, `mode` form) | **B2 builds none of it** and waits for this commit; A5, A6 and A7 leave `CONFIG`, `creationInitArgs` and the STRUCTS row alone |
| PQZ L2 Task 25 | the payment KEM record in the registry, both families, with a fourth registry library (CTR-TOK-24's Change of 2026-12-06 on the pool branches) | none: no public-wraps rule reads it; A9 links `OpenFactoryLib` beside whatever registry libraries the tree's deploy holds |

Not Part S, and also not this plan's: `ChainEnvCode.MAX_DEPS` 4 → 5 with `ENV_ZETHER_POOL = 4`
([CTR-TOK-29](../../contracts/token-wrappers.md#CTR-TOK-29)'s Change of 2026-12-06, on the pool branches) is Zether L2
Task 13. It moves `OpenFactory`'s bytecode and size row and the cap's copies in `ua-rs`'s `factory.rs`,
`clientkeys`'s `factory.js` and the node's `typed.rs`: files A1, A3, A5, A6 and A7 edit too, for other lines.

**Rulings since 2026-12-04 that bind this plan** (the Changes of ARCH-POS-31 and CTR-TOK-29 dated 2026-12-05 / 06 are
on the pool branches and reach `dev` with them; the plan follows them now):

- **Core-l0 is in `dev`** (PR #66, merge `a83ad7095`): `src/pqz/PqzSet.sol`, the registry's `0x0142` verifier with its
  PQZL id (CTR-UA-43) and the wrap remainder in `WrappedLib` (PWR-12; `test/v2/WrapRemainder.t.sol`). No task waits
  for it any more; the former "[core-l0]" marks are gone.
- **The verifier service is a side service beside the node, not L1** ([ARCH-POS-39](../../decisions.md#ARCH-POS-39)):
  no task here waits for it or builds against it. There is no `OFFCHAIN` public PQZ wrap (spec, "Not in scope").
- **EIP-2537 and the standard precompiles `0x01`–`0x08` are required of every EVM chain that runs these contracts**
  (NET-EVM-06's Changes of 2026-11-30 and 2026-12-05, [networks/evm.md](../../networks/evm.md)): a chain without them
  is no deployment target and no software path is built. So for kind 3 the answer `false` of the Zether support probe
  is tested on the verifier set's test twin only (B1, B3), never as a supported chain's normal state.
- **Zether pool** (ARCH-POS-31's Changes of 2026-12-06): the reference string is the EIP-4844 ceremony's 2^15
  sub-transcript as published, no ceremony or operator step is waited for; the deposit proof system is CP-PLONK only,
  the field `depositProofSystem` is gone from `ZetherPoolConfig` (six fields), a release has 19 keys (commit
  `444b8e09b` on `zether-anonymity-build`). This plan names no field of either pool struct but `mode`; B3 and B5 take
  the struct as Part S's commit declares it.
- **Other chain families** ([ARCH-POS-40](../../decisions.md#ARCH-POS-40)): PLANNED with each family's round, not
  surveyed; this plan is EVM only (spec §9).

## Branch strategy (owner 2026-12-04)

1. **Start.** `public-wraps-build`, worktree `.claude/worktrees/public-wraps-build` (`scripts/vendor.sh link <main
   checkout> core kat research`, then `check`), started from the `dev` of its day, which holds core-l0 (PR #66). No
   rebase: later `dev` is taken by merge commits.
2. **Part A** is built and tested there now (factory side, the stub release, the priced stand-in, `ua-rs`,
   `clientkeys`, node, SDK). **When Part S lands in `dev`, `dev` is merged into the branch** (a merge commit naming
   Part S's merge): PQZ L2 Task 3 widens `ConfidentialConfig` and moves every creation gas pin, and Zether L2 Task 13
   later moves `OpenFactory`'s bytecode, so each pin and size row an A task recorded is re-measured on the merged tree
   and moved old → new in one commit, A1's differential test re-run (controller call 7).
3. **Part B** is built there after the pool commits it reads are merged into the branch. Each B task names its
   commit by the L2 task that fixes its interface (§ "Part B against the pool L2 plans"): from `dev` once Part S is
   in it (B2); from `pqz-pool-l2` at PQZ L2 Task 7's commit (B1, PQZ half) and Task 27's (B4, B6); from
   `zether-pool-l2` at Zether L2 Task 14's commit (B1, Zether half), Task 27's (B3) and Task 31's (B6). A merge
   commit records the pool commit it takes; a merge of a later pool commit follows the same rule. The L0 branches
   (`pqz-anonymity-build`, `zether-anonymity-build`) are never merged here directly: they arrive through `dev`.
4. **Into `dev`:** once the anonymity pool is in `dev`, merge `dev` into `public-wraps-build`; then the round's full gate
   **once** on that final tree (AGENTS.md: round gate at the end, CI `ci-full` plus the local-only e2e); then a Fable
   review per `scaas-review`, looped until clean; then a PR into `dev`. Never earlier, whatever Part A's state.
5. **Risk, stated:** if the pool interface moves during the pool's own review, the B tasks that read it are redone. Their
   tests are written against the names the pool specs and L2 plans pin (`poolOn()`, `poolConfig()`, `HAS_POOL`,
   `POOL_SELFTEST`, `poolSelftestGas`, `probeGas()`, `isSupportedOnThisChain()`, `ProbeGasLow`, the `mode` field), so
   a rename or a moved signature fails to compile or fails a named assertion: the break is loud, never silent.
6. **Publication on a shared chain.** Both L2 plans make only local test releases of kinds 3 and 5 (anvil, the local
   Nethermind copy): the spec puts the hook in the first pool release of those kinds ("Build when"), so the kind 3
   pool release is published on a shared chain only with B3 in it, and kind 5's only with B4 (PQZ L2 Task 27, Zether
   L2 Task 31 say the same).

Commits local, `public-wraps <task>: …`, staged by explicit path, `git commit --only -- <paths>` (through `rtk proxy
git` where the hook rewrites), the session's attribution lines, no `Signed-off-by`. **No push, no merge into `dev`
without the owner's word.**

## Global constraints

- AGENTS.md in full, "Smart contracts (EVM)", "Machine" and "Verify" above all. Heavy commands through
  `scripts/capped`, foreground; never inside `timeout`; no background shell, no `sleep` loop.
- **No timing and no gas calibration by an agent.** Forge gas under `isolate = true` and receipt gas only. `poolSelftestGas`
  (op 13's price, PQP-53) is pinned by the PQZ pool release from the owner's calibration (PQZ L0 / L1 Task 30); Part B reads it.
- Gas pins move only with old → new in the commit. `size-baseline.json` is a ratchet; `OpenFactory` may move code into,
  or split, `OpenFactoryLib` (owner 2026-12-02, PWR-18); **any other split or size lever goes to the owner** with sizes.
- No `fallback()` routing (ARCH-POS-29): every entry declared in `IOpenFactory`, the hook declared on each release's face
  behind a forwarder into its linked library (PWR-8).
- **The shared pieces are Part S's and the pool field is the L2 plans'** (§ "Where the pool stands"). A task here that
  would write a pool struct, a `mode` encoder, the node's `TokenConfig` row, a router op, a registry record or
  `MAX_DEPS` is wrong: it waits for the named pool commit and reads it.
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
  locally runs in CI's `ci-full` dispatch (the PQZ L0 / L1 plan's controller call 24), recorded as such.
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
| `smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol` | the priced PQZ stand-in of spec §10 (not `RowBurner`): one file with the PQZ pool's forge stand-in (PQZ L2 controller call 4: whichever branch lands first writes it, the other reuses it) | A3; PQZ L2 Task 6 |
| `smartcontracts/evm/test/v2/PublicWrapsKat.t.sol`, `smartcontracts/vectors/factory/public_wraps.json` | the address vector (PWR-16) | A4 |
| `smartcontracts/evm/test/metatx/PublicWrapsRelay.t.sol` | the relay rows of spec §10 | A4 |
| `smartcontracts/evm/size-baseline.json` | `OpenFactory` row moves, `OpenFactoryLib` row created | A1, A3 |
| `clients/ua-rs/src/factory.rs`, `clients/ua-rs/tests/factory.rs`; `ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb` | the three helpers of PWR-15 and their bindings | A5 |
| `clients/clientkeys/src/factory.js`, `clients/clientkeys/test/public-wraps.test.js` | the same three in JS | A6 |
| `scaas-node/src/{typed,guard,submit,config}.rs`, `selector_audit.json`, `node.example.toml` | the row, `open_factory`, the flag, the lane | A7 |
| `clients/scaas-sdk/src/wallet/public_wraps.rs` (new), `binding.rs`, `wasm/js.rs`; `clients/scaas-cli` | read, action, defaults, warnings, label | A8 |
| `smartcontracts/evm/script/DeployBase.sol` | `OpenFactoryLib` deploy and link, the six-zero self-check | A9 |
| `docs/contracts/token-wrappers.md`, `docs/node/{job-api,submit-lanes,ops}.md`, `docs/clients/scaas-sdk.md` | status tags; the node and SDK rules written in | A3, A7, A8, A9 |
| kind 3 / kind 5 release sources (`ZetherWrappedLib`, `PqzWrappedLib`, `IZetherToken`, `IPqzToken`; the two faces through their rows of `script/modules/entries.json`, regenerated, never edited) | hook, config, PWR-11 checks, `PUBLIC_WRAP_GAS` | B3, B4 |
| `clients/scaas-sdk` create-token request (`pool`), warning, `poolOn()` read | what Part S's Task 3 leaves of PWR-1 in the SDK | B2 |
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
4. **The priced stand-in** is `test/pqz/pool/PqzPoolPrecompile.sol`, the file and name the PQZ L2 plan gives its forge
   stand-in (its controller call 4), etched at the precompile's address. A3 writes the part this plan needs: op 13
   answers the word and burns the price set by `setPoolSelftest(bytes32 word, uint256 price)` (the signature PQZ L2
   Task 6 pins), op 6 answers `PqzSet.SELFTEST` at a price set the same way (this plan's addition, used by A3's gas
   sweep), 32 zero bytes for an op with no row. PQZ L2 Task 6 adds the accept sets of ops 8–12 and 14 to the same
   file. If `pqz-pool-l2` reaches its Task 6 first, A3 or B4 takes the file from it and adds only the op 6 price.
5. **The node computes PWR-4's addresses with `ua-rs`** (the node links `scaas-ua` already): A5 before A7 and A8.
6. **SDK surface in this round:** the SDK, its bindings and the CLI. scaas-app and TUI screens follow in their own plans
   with the SDK's names; the wording check (PWR-15) runs over SDK and CLI text and over any client text in the repo.
7. **The pre-move factory for A1's differential test** is built by `script/factory/premove-build.sh` from `git show
   <sha>:…` (the commit before A1, named in the script) into a `mktemp -d` directory with its own library, outside `forge
   build src` and the size gate; the test reads its artifacts from the path the script prints (env `PREMOVE_OUT`) and is
   skipped with a named message without it. The `evm` job of `ci.yml` runs the script, then the test. **Only the
   factory's own sources** (`OpenFactory.sol`, `OpenFactoryLib.sol`) are taken at that commit; every other source is
   the work tree's, so a later merge of `dev` (Part S's wider `ConfidentialConfig`, Zether L2 Task 13's `MAX_DEPS`)
   moves both sides alike. A merge that edits one of those two files itself makes the test fail by name: stop, and
   the controller re-anchors the commit, recorded in the merge commit.
8. **Files shared with the pool builds** are edited for this plan's lines only, and conflicts are resolved keeping
   both sides: `OpenFactory.sol` and `size-baseline.json` (Zether L2 Task 13), `clients/ua-rs/src/factory.rs` and
   `clients/clientkeys/src/factory.js` (PQZ L2 Task 3, Zether L2 Task 13), `scaas-node/src/typed.rs`, `guard.rs`,
   `selector_audit.json` (PQZ L2 Tasks 2, 3), `script/DeployBase.sol` (PQZ L2 Tasks 2, 6, 7, 25, 27; Zether L2 Task
   31), `script/modules/entries.json` (every pool entry task).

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

**Starts from:** A2. **Waits for:** nothing (core-l0, which the rows on today's real kind 5 release need, is in `dev`).

**Required properties:** PWR-3 declarations verbatim (enum, entry, view, `PublicWrapUnsupported`,
`PublicWrapConfigFailed`, `PublicWrapGasLow`, `PublicWrapsComplete`; `ProbeGasLow` reused); PWR-4 (creator id, salt,
`_s` unchanged); PWR-5 steps 1–6 in order with the per-`d` record read inside the loop, the reserve and the release
state once per call, step 4's exact acceptance rule, the revert table and the after-loop `PublicWrapsComplete`; not
`payable`; PWR-6 (the factory decodes nothing of `initArgs`); PWR-7 (six storage reads, no external call); PWR-13's
contract half only (the stop at `gasleft() < reserve`, the reserve read from the latest release, no factory gas figure).

- [ ] **Step 1:** `PublicWrapStub` and the priced stand-in `PqzPoolPrecompile` (controller calls 3, 4), each with a self-test showing it
  can fail (the stand-in starved at `P − 1` fails and consumes its gas; at `P` it answers).
- [ ] **Step 2 (red):** spec §10 tests 1 (on the stub, both kinds; addresses against `predictAddress`), 2, 3, 4 (the
  stub's empty answers), 5, 6, 7, 8 (through the entry, with `createToken` on the same release as the control), 9, 10
  (a–h on the stub; 10f on the kind-5-shaped stub over the priced stand-in, gas limits under 2^24), 11. Plus: on
  today's real kind 3 and kind 5 releases, `createPublicWraps` reverts `PublicWrapUnsupported(kind, version)` and
  `publicWraps` answers six zeros (the shipped state until Part B; it stays true on a tree that holds Part S, whose
  releases carry the pool fields and no hook). Red: run against a placeholder entry that declares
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
`ua-dart-frb` carry the three; the four identity-layer ports stay PLANNED (PWR-15). The create-token `initArgs`
builder and `MAX_DEPS` in the same file are not touched (PQZ L2 Task 3, Zether L2 Task 13).

- [ ] **Step 1 (red):** every row of `public_wraps.json` reproduced (red: no function); the decoder refuses 191 and 193
  bytes and a word with a non-zero high byte; `d = 1` refused. Each binding's own test reads two rows.
- [ ] **Step 2:** G-ua. Mutants: `PW-A5-1` (`token_kind` 3 / 5 swapped), `PW-A5-2` (salt without `d`), `PW-A5-3`
  (decoder places permuted). Commit.

### Task A6: `clientkeys` (PWR-15)

**Starts from:** A4 (parallel to A5). **Waits for:** nothing.

**Required properties:** `publicWrapAddress`, the calldata and the decoder in `factory.js`, as A5, read against
`public_wraps.json`. The `mode` change of the creation config (`CONFIG`, `creationInitArgs`) is **Part S's** (PQZ L2
Task 3), not this plan's.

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

- [ ] **Step 1 (red):** spec §10's node list except the `mode` row (Part S: PQZ L2 Task 3's
  `token_config_without_mode_is_refused`), on the node's mocked-RPC lane harness: calldata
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

**Starts from:** A5. **Waits for:** nothing for what is listed; `AUDITOR_BLIND_TO_POOL`, the `pool` request field and
the read of `poolOn()` are B2; the `mode` bytes of the create-token builder are Part S's (PQZ L2 Task 3); the relay
flow beyond `not_now(relay_limit)` is the SDK relay plan's.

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
public wrap; kinds 3 and 5 enabled as today's deploy does (`setTokenKindEnabled`), else stated. The router release,
the fourth registry library, the pool libraries, the sink key and the kind 4 / 5 publish-order check in the same
script are the pool plans' (controller call 8); A9 adds `OpenFactoryLib` and the self-check only.

- [ ] **Step 1:** the node-e2e / anvil deploy (deploy changes need e2e before merge): the factory deploys and links;
  `createPublicWraps` on today's releases reverts `PublicWrapUnsupported` through the node row (flag on), the job
  refused by name, nothing sent. **Step 2:** `test_deploybook.py` and the deploy tests green. Commit.

### Task A10: Part A's checkpoint (no round gate, no merge)

- [ ] Each A task has run its own suites at the default set, its mutants and every pin it moves. Record
  `runs/2026-12-04-public-wraps-a-summary.txt` (`step | commit | rc | counts`). An early Fable review of Part A is
  optional (controller call: none; the round's review is B7). The full matrix waits for B7 (branch strategy item 4).

---

## Part B — needs the pool releases (branch `public-wraps-build`)

**Common wait:** Part A done; the named pool commit merged into `public-wraps-build` (branch strategy item 3). One
release of kinds 3 and 5 carries the pool and the hook together (spec "Build when"); PWR-12's remainder rule is in
`dev` (core-l0 T2d). A B task reads an interface only at the commit of the L2 task that fixes it and assumes nothing
that commit does not hold.

### Part B against the pool L2 plans

"PQZ L2" and "Zether L2" are the two plans of § "Where the pool stands"; Part S is PQZ L2 Tasks 2, 3, 25 on
`pool-shared`.

| Task | Built by the pool plans (not here) | What stays here | Takes (branch at the L2 task's commit) | Interface it reads, and the task that fixes it |
|---|---|---|---|---|
| B1, PQZ half | PWR-1 / PWR-2 as PQP-1 / PQP-2: the field (PQZ L2 Task 3), the resolution, the op 13 probe and `ProbeGasLow` (Task 6), the sink check (Task 7); their creation gas pins | spec §10 test 21's PQZ rows on the built release, with the spec's mutants | `pqz-pool-l2` at **PQZ L2 Task 7** | `poolOn() → bool`, `poolConfig() → PqzPoolConfig`, `PoolUnsupportedSet()`, `PoolUnsupportedOnThisChain()`, `IOpenFactory.ProbeGasLow(uint256)`, the stand-in's `setPoolSelftest(bytes32, uint256)`, `PqzMock._mockPoolSelftest(bytes32)` (Task 6); `poolSink()`, `PoolSinkKeyMismatch()`, `ENV_PQZ_POOL_SINK`, `script/pqz/PoolSinkKey.sol` (Task 7); `PqzSet.HAS_POOL`, `POOL_SELFTEST` (PQZ L0 Tasks 4, 21) |
| B1, Zether half | PWR-1 / PWR-2 as ZAP-1 / ZAP-2: the field (PQZ L2 Task 3), the probe and `probeGas()` (Zether L2 Task 11), the fifth env dependency (Task 13), the resolution and `poolOn()` (Task 14) | test 21's Zether rows on the built release, with the spec's mutants | `zether-pool-l2` at **Zether L2 Task 14** ("this commit fixes the interface the public-wraps plan's Task B1 (Zether half) reads") | `isSupportedOnThisChain() → bool`, `probeGas() → uint256`, `error ProbeGasLow(uint256 gasLeft)` in `IZetherPool`, `harness/PoolVerifierTwin.sol` (Task 11); `ENV_ZETHER_POOL = 4`, `MAX_DEPS = 5` (Task 13); `poolOn() → bool`, `poolConfig() → IFactoryToken.ZetherPoolConfig`, `PoolDisabled()`, `PoolKeyDigest(uint8)`, `harness/PoolFixture.sol` with its five-dependency env (Task 14) |
| B2 | the `mode` bytes in `clientkeys`, `ua-rs`, the SDK's create-token builder and the node's `TokenConfig` row, `create_config.json`, the node's `mode: missing` refusal and its mutant, the operators' note (PQZ L2 Task 3) | the SDK's request naming, `AUDITOR_BLIND_TO_POOL`, the SDK's read of `poolOn()` | `dev` holding Part S (**PQZ L2 Task 3**; no commit of the Zether plan) | `IFactoryToken.PqzPoolConfig` / `ZetherPoolConfig`, `ConfidentialConfig.pqzPool` / `.zetherPool` (Task 3); `poolOn()` of each design against a stub until that design's B1 commit is in the branch |
| B3 (kind 3) | the kind 3 release with the pool's `initialize` and first writes, on the test-SRS harness (Zether L2 Task 27's tree) | the hook, PWR-9 … PWR-11, `PUBLIC_WRAP_GAS` (kind 3) | `zether-pool-l2` at **Zether L2 Task 27** (its controller call 9; Task 31's release keys are not needed to build B3) | B1's Zether rows; how `initialize` learns the resolved pool state: Zether L2 Task 14 pins `ZetherPoolLib.init(IFactoryToken.ZetherPoolConfig calldata c, uint8 kind, ...)` and no return shape, so B3 reads what Task 14's commit has; the faces' rows in `script/modules/entries.json` (group `K`, Zether L2 controller call 10) |
| B4 (kind 5) | the kind 5 pool release: libraries, `LinkClosure` pins, deploy scripts (PQZ L2 Task 27) | the hook, PWR-9 … PWR-11, PWR-19, `PUBLIC_WRAP_GAS` per set | `pqz-pool-l2` at **PQZ L2 Task 27** | B1's PQZ rows; `PqzPoolInitLib.resolve(PqzPoolConfig, uint8 kind, ConfidentialConfig) → bool on` (PQZ L2 Task 6); `poolSelftestGas` and the priced rows of `chain/engine-pqz.json` (PQZ L0 / L1 Task 30, the owner's calibration); the group of the faces' rows: **waits for PQZ L2 Task 1's measured grouping** (its controller call 9; no group is chosen here) |
| B5 | — | `public_wrap_config.json` | B3's and B4's commits | `publicWrapGas()`, `publicWrapConfig` (this plan's) |
| B6 | the kind 4 / 5 publish-order check in the deploy script (`test_publishOrder_refusedBeforeSchedule`, PQZ L2 Task 27, its controller call 15: the one guard); the anvil e2e of the Zether release with the release keys (Zether L2 Task 31) | the public-wrap e2e on both; the measured gas rows | `pqz-pool-l2` at **PQZ L2 Task 27**; `zether-pool-l2` at **Zether L2 Task 31** | the deploy scripts as those tasks leave them; the local Nethermind copy with the calibrated pool schedule (PQZ L0 / L1 Tasks 27, 30) |
| B7 | both pool releases reviewed, gated and merged into `dev` by the owner (PQZ L2 Task 28, Zether L2 Task 34) | the round end | `dev` | — |

### Task B1: the pool field's three states, tests only (PWR-1, PWR-2)

**Unblocked by:** PQZ half: PQZ L2 Task 7's commit (which needs the PQZ L1 and the owner's calibration merged, PQZ L2
prerequisites 2–4). Zether half: Zether L2 Task 14's commit. Each half lands when its own commit is in the branch.

**Required properties:** none is built here. PWR-1 and PWR-2 are PQP-1 / PQP-2 and ZAP-1 / ZAP-2, closed by the L2
tasks of the table (PQZ L2 Task 6: "the public-wraps plan's Task B1 keeps only its own tests for PQZ"; Zether L2
controller call 9 the same for Zether). B1 shows that the built releases meet the spec's own test 21.

- [ ] Spec §10 test 21 in full, on the built releases, with M33's and M44's positive controls: PQZ half at the four
  sets on the stand-in (controller call 4; a test that wants the pool sets `POOL_SELFTEST`, every existing fixture
  is pool off by PQZ L2 controller call 11), Zether half on `PoolVerifierTwin` and `PoolFixture`. A row the L2
  task's own test already asserts under another name is still run here by the spec's number.
- [ ] A row that fails is a finding against the L2 task, fixed on the pool branch and re-merged; no pool source is
  edited on `public-wraps-build`.
- [ ] Gates: the new test files' directories at the four sets (PQZ) and at the default set (Zether); no source
  moves, so no size gate and no pin. Mutants **M15, M32, M33, M44** applied to the pool sources through this plan's
  runner, each killed by test 21 (the L2 runners hold the same classes under their own names, e.g.
  `init-failed-probe-read-as-off`, `probe-low-gas-return-false`; a kill there does not count here).

### Task B2: what Part S leaves of `mode` in the SDK (spec §3 "What moves, by layer")

**Unblocked by:** Part S in `dev` (PQZ L2 Task 3's commit: the struct's final shape and the node's row with `mode`
required). Not by a commit of the Zether plan.

**Required properties:** the SDK create-token request `pool: "default" | "custom" | "off"`, omitted = `mode = 0` in one
place, over the builder Part S moved; `AUDITOR_BLIND_TO_POOL` decided on the request alone; the pool read from
`poolOn()`, tested against a stub until the design's B1 commit is in the branch and against a token of that commit
after. **Nothing of the node, of `ua-rs`'s or `clientkeys`'s encoders, or of `create_config.json`.**

- [ ] Red first: the SDK `mode` rows of spec §10 (omitted pool → 0; the warning's five negative cases with no chain
  read). G-sdk. Mutants **M37** (its `AUDITOR_BLIND_TO_POOL` form). M40's `mode` form is PQZ L2 Task 3's
  `node-mode-defaults-to-zero`: B2 checks that Part S's mutant record lists it killed and re-runs nothing.

### Task B3: the kind 3 hook (PWR-8 … PWR-11)

**Unblocked by:** B1 (Zether half) and Zether L2 Task 27's commit (the kind 3 release with the pool's `initialize` and
first writes, the dearest case PWR-13 measures, on the test-SRS harness).

**Required properties:** PWR-8 (`publicWrapConfig`, `publicWrapGas` declared on the face through their
`entries.json` rows, bodies in `ZetherWrappedLib`, no body module); PWR-9's kind 3 column, the symbol probe's stipend
and acceptance rule; PWR-10's order; PWR-11 `PublicWrapNeedsPool` for `creatorId == pad(factory())` only, the
token-side errors in `IZetherToken`; PWR-13's kind 3 constant: one literal `≥ measured × 1.25`, measured regular +
state with no reservoir in the dearest case of PWR-13 on the reference underlying, under the lower ceiling. The
measured creation checks the four key digests of the token's options (ZAP-9) and reads no release key; the pool
struct is Part S's six-field `ZetherPoolConfig`, written here only as PWR-9's default (`mode = 0`).

- [ ] Red first: spec §10 tests 13 (kind 3; `probeGas()` as Zether L2 Task 11 pins it, on the twin), 14, 15, 16, 17,
  18 (pool row), and tests 1 and 10 again on the real release. G-evm, G-size (the release faces against their line;
  a release over its line goes to the owner). Mutants **M10–M14, M16, M30, M34** (kind 3). Pin created:
  `PUBLIC_WRAP_GAS` (kind 3), with its measured figure in the commit.

### Task B4: the kind 5 hook (PWR-8 … PWR-11, PWR-19)

**Unblocked by:** B1 (PQZ half) and PQZ L2 Task 27's commit. That commit already stands on what the reserve needs:
the calibration's `poolSelftestGas` and priced rows (PQZ L0 / L1 Task 30), the full pqz gate on the final core tree
(PQZ L0 / L1 Task 28: the set constants no longer move), and PQZ L2 Task 1's grouping of the faces' rows.

**Required properties:** as B3 for kind 5 (`PqzWrappedLib`, `IPqzToken`), plus PWR-11's `PublicWrapNeedsKeyKind(0x0142)`
(home and the home's `verifierOf(0x0142)` answering `PqzSet.PQZL_ID`, core-l0's check, in `dev`) and
`PublicWrapNeedsPqzl()`, in the table's order; `PUBLIC_WRAP_GAS` one literal per set by `PqzSet.NAME`, last arm
`type(uint256).max`, the `n2816-kmax65536` literal the gas that reaches `PublicWrapNeedsPool` × 1.25; measured on
the priced stand-in at the set's costliest recorded schedule, the pool on with its sink pointer stored
(`ENV_PQZ_POOL_SINK`, PQZ L2 Task 7). **If a reserve exceeds the lower ceiling of PWR-13, stop: the numbers go to the
owner before the release is published.**

- [ ] Red first: tests 13 (per set), 14–19 (19's every row with its exact error and the two-fault order; per-set
  expectations as written), 20 (PWR-19 on one factory), and tests 1 and 10 on the real release at the four sets.
  G-pqz, G-size. Mutants **M10–M14, M16, M30, M31, M34, M43** (M43 at `n2048-kmax1024`). Pins created: the four
  per-set literals.

### Task B5: the release vectors (PWR-16)

**Unblocked by:** B3 and B4 (each design's half may land on its own).

**Required properties:** `public_wrap_config.json` per PWR-16 (per release and kind: `publicWrapGas()`, kind 5 per set;
the config bytes for `D` = 18, 6, 2, 0 and each symbol-rule row; equal across sets), written by a forge test, read by
`ua-rs`, `clientkeys` and the SDK where they read configs. The pool `mode` rows are the pool plans' create-token
vectors (`create_config.json`, PQZ L2 Task 3) and are not written again. G-evm / G-pqz as the writer's directory
needs; G-ua, G-ck.

### Task B6: deploy and e2e

**Unblocked by:** B3 with Zether L2 Task 31's commit (the Zether release over the release keys, its anvil e2e); B4
with PQZ L2 Task 27's commit and a local Nethermind copy whose schedule prices every pool row (PQZ L0 / L1 Tasks 27,
30).

**Required properties:** **no second publish-order guard:** PWR-16's deploy-script check for kinds 4 / 5 (op 13
answered `POOL_SELFTEST` in a mined block, the sink pointer's data equal to PQP-5's expansion; refuse otherwise) is
PQZ L2 Task 27's, and B6 only shows that a kind 5 release with the hook passes through it and is refused without the
schedule. The approval of a kind 4 / 5 pool release is created only after those checks (an owner operating step).
Kinds 3 and 5 enabled. Test 13's reserve rule (`PUBLIC_WRAP_GAS ≥ measured × 1.25`) re-run on the Zether release
over the release keys: a figure above B3's is a stop, old → new with the owner's word.
E2E: node and SDK create the public wraps through the direct row and as a relay inner call, on anvil (Zether) and on
the local PQZ Nethermind copy (`--memory` capped, removed after; receipts only, no timing). The per-chain gas rows of
release data are measured receipts on those chains (not a calibration); a real public chain's rows are the owner's.

### Task B7: the round end (branch strategy item 4)

**Unblocked by:** the anonymity pool (both designs' L2 releases, PQZ L2 Task 28 and Zether L2 Task 34 done) in `dev`
by the owner's merges.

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
| B1 | M15, M32, M33, M44 (on the pool sources the L2 plans built) |
| B2 | M37 (`AUDITOR_BLIND_TO_POOL`) |
| Part S (PQZ L2 Task 3) | M40 (`mode`), as `node-mode-defaults-to-zero`; read from its record by B2 |
| B3 | M10–M14, M16, M30, M34 (kind 3) |
| B4 | M10–M14, M16, M30, M31, M34, M43 (kind 5) |

All 45 spec mutants are placed; none is dropped. One form of one (M40's `mode` default) is run by Part S, where its
code is built.

## Pins that move or are created

| Pin | Task | Old → new |
|---|---|---|
| `size-baseline.json` `OpenFactory` | A1, A3 | 34,712 → built (recorded) |
| `size-baseline.json` `OpenFactoryLib` | A1 | new row (1,610 today → built) |
| `test/v2/layout/OpenFactory.json` | A1, A2 | new (`_rec` slot 8 … `_firstVersion` last) |
| creation gas pins (`createToken`, every kind, every set's sensitive tests) | A1, A3 | old → new (about +7,900 regular) |
| `createPublicWraps` three-created gas (10h) | A3 | new |
| `PUBLIC_WRAP_GAS` kind 3; kind 5 per set | B3, B4 | new, with the measured figure |
| every pin and size row an A task recorded | branch strategy item 2 | old → new on the tree that holds Part S |

Moved by the pool plans, not here (listed so no B task moves them twice): every kind's creation gas pins with the
wider `ConfidentialConfig` (PQZ L2 Task 3); the kind 4 / 5 creation pins with one op 13 call more (PQZ L2 Task 6);
the Zether kinds' pins and `LinkClosure` rows (Zether L2 Task 14); `OpenFactory`'s size row with `MAX_DEPS` (Zether
L2 Task 13); `probeGas()` (Zether L2 Task 11).

## Open points for the owner

Closed since 2026-12-04: "no L2 plan exists" (both exist, § "Where the pool stands") and "where PWR-1 / PWR-2 are
built" (the pool L2 plans and Part S, ARCH-POS-31's Change of 2026-12-05; B1 is tests only, B2 the SDK's remainder).

1. **Conditional:** if `OpenFactory`'s margin falls below 1 KB after A3, or a release face exceeds its line in B3 / B4,
   or a kind 5 reserve exceeds PWR-13's lower ceiling, the sizes or numbers go to the owner (by the spec's rules).
   Zether L2 Task 13 also moves `OpenFactory`'s bytecode: the margin is read again on the tree that holds it.
2. **The node's generic exact-`gas_limit` relay rule and the SDK's fee-quote read** (spec PWR-14, PWR-15) have no plan
   yet; the relay-fee form of a public wrap is complete only when those relay plans are built.
3. **The kind 5 half is far behind the kind 3 half.** PQZ L2 Tasks 4 … 28 wait for the PQZ L1 and the owner's
   calibration; the Zether L2 waits only for its L0 and Part S. Branch strategy item 4 merges `public-wraps-build`
   into `dev` only after "the anonymity pool" is in `dev`, read here as both designs. Question: may the Zether half
   (Part A, B1 – B3 Zether, B5 / B6 Zether) go to `dev` once the Zether pool is in `dev`, with kind 5 reverting
   `PublicWrapUnsupported` until its release, or does the whole branch wait for both? This plan assumes both and
   decides nothing.
4. **The hook's group among the kind 5 face rows** follows PQZ L2 Task 1's measured grouping (the controller's choice
   by ARCH-POS-31's Change of 2026-12-06, limits: no new body module, no contract over its line). PWR-8 says "no
   body module" for the hook itself; if the measured grouping leaves the hook's two rows no room in the kind 5 face,
   the numbers go to the owner.
