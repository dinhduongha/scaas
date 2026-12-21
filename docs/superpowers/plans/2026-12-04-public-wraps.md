# Public wraps and the pool on by default: build plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** BUILT on branch `public-wraps-build`, UNAUDITED (planned 2026-12-04; reconciled 2026-12-06 with the two pool L2 plans, their Part S and the rulings since,
§ "Where the pool stands"; review round 1 of the reconciliation fixed the same day, and the Codex review of
2026-12-07 with the steps its spec rows need, § "Review of the reconciliation"). Part A and Part B BUILT on
`public-wraps-build` (A1 … A10, B1 … B7, the round-end review fixes R1 and R2), not merged, UNAUDITED; nothing of it is in `dev`. Spec: [public wraps](../specs/2026-12-04-public-wraps.md) (SPECIFIED,
owner-approved, PWR-0001 … PWR-0019; eight Fable review rounds, §11); rulings [CTR-TOK-0032](../../decisions/CTR-TOK-0032.md),
[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md), [ARCH-POS-0039](../../decisions/ARCH-POS-0039.md),
[ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) and [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) with its Changes of
2026-12-05 and 2026-12-06; the pool contract specs as edited with it
([PQZ](../specs/2026-11-30-pqz-anonymity-contract.md) PQP-0001, PQP-0002, PQP-0005, PQP-0042, with PQP-0051 and PQP-0053 of its
[verify layer](../specs/2026-11-30-pqz-anonymity-verify.md);
[Zether](../specs/2026-11-30-zether-anonymity-contract.md) ZAP-0001, ZAP-0002, ZAP-0009, ZAP-0037, ZAP-0066). The spec is not
reopened here: every property below is cited by its PWR id and not restated. Every line this plan builds is
**UNAUDITED**; the first pool release of kinds 3 and 5 is an audit unit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

**Owner ruling 2026-12-04:** PWR-0011 stays and the public wrap waits for the pool, but its code is built ahead on its own
branch, `public-wraps-build`, which merges into `dev` only after the anonymity pool is in `dev` (§ Branch strategy).

**Owner rulings 2026-12-06** (on the reconciliation's two questions):

1. **No split merge.** The whole `public-wraps-build` branch waits for **both** pools, PQZ and Zether, in `dev`. No
   Zether-only half is merged ahead, however far the kind 5 half is behind (branch strategy item 4, B7).
2. **The kind 5 hook rows stay as written:** declared on the face, no body module (PWR-0008), in the group PQZ L2 Task
   1's measured grouping leaves them. If that grouping leaves the hook no room in the kind 5 face, B4 stops and the
   numbers go to the owner; no lever is chosen here.

   Since then (CTR-TOK-0030's Change of 2026-12-06, owner, on the pool branches): every pool row is in a body module
   of its own, group `O`, on the eight confidential kinds, so no grouping of PQZ L2 Task 1 places the hook any more.
   The two hook rows are not pool rows. They are group `K` rows (kept in the token): a declared forwarder in the
   face into the linked library, on kind 3 and kind 5 alike, which is what this ruling asks. The stop is unchanged.

**Owner ruling 2026-12-20** (owner: yes): Part B runs now, in parallel with PQZ L2's last fixes, instead of after PQZ
L2 is in `dev`; this replaces the 2026-12-16 ruling. Branch-strategy item 1 is unchanged: `public-wraps-build` merges
into `dev` only once both pools are in `dev`. The Zether pool (L2 and L3) is in `dev` already. Under it, Part B merged
`dev` at `0a3fbe9b2` and the PQZ L2 head at `66e53bdaa` (local, not yet in `dev`); PQZ L2's final head is merged again
later.

**Goal:** `OpenFactory.createPublicWraps` / `publicWraps` (PWR-0003 … PWR-0007, PWR-0013, PWR-0017, PWR-0018), the token-side hook
of kinds 3 and 5 (PWR-0008 … PWR-0012), the spec's tests of the pool field (PWR-0001, PWR-0002), and the node, `ua-rs`, `clientkeys`
and SDK parts this round holds (PWR-0014 … PWR-0016).

**Owner's word on order (2026-12-02, kept 2026-12-04):** the public wrap waits for the anonymity pool. So the plan is split:

- **Part A — buildable now, on `public-wraps-build`, without a pool.** The factory build (entry, view, notice, size lever), the
  vectors of the address rule, the `ua-rs` / `clientkeys` helpers, the node row and lane, the SDK read and action.
  Everything is tested against **stub releases** (spec §10's "stub release with a known reserve `R`") and, for kind 5
  gas, the **priced PQZ stand-in** of spec §10. Today's real kind 3 / 5 releases have no hook, so on them the entry
  reverts `PublicWrapUnsupported` (PWR-0005 step 2) and `publicWraps` answers six zeros: that is the shipped behaviour
  until Part B, and it is tested as such.
- **Part B — needs the pool release of each design** (its contract layer, L2, which now has a plan). The pool field
  (PWR-0001, PWR-0002) and its `mode` in every layer **are built by the pool L2 plans and their Part S, not here**; Part B
  keeps this spec's own tests on the built releases (B1), the SDK's request naming, warning and `poolOn()` read (B2),
  the hook and the public default config (PWR-0008 … PWR-0011; B3, B4), the per-set reserve `PUBLIC_WRAP_GAS` measured on
  the real creation (PWR-0013), the release vectors (B5), the e2e (B6). Built on `public-wraps-build` once the named
  pool commits are merged into it (§ Branch strategy; § "Part B against the pool L2 plans").

**Where the pool stands (read 2026-12-06).** Both designs have an L2 (contract) plan, each written and reviewed
clean; neither is in `dev`, so this plan names them by branch and path and links nothing:

| | PQZ | Zether |
|---|---|---|
| L2 plan | `docs/superpowers/plans/2026-12-05-pqz-anonymity-l2.md` on branch `pqz-pool-l2-plan` (head `5a7018823`); "PQZ L2 Task <n>" below | `docs/superpowers/plans/2026-12-05-zether-anonymity-l2.md` on branch `zether-pool-l2-plan` (head `79f419a5d`); "Zether L2 Task <n>" below |
| L2 build branch | `pqz-pool-l2` (Tasks 0, 1, 4 … 28), not started | `zether-pool-l2` (Tasks 1 … 34), not started |
| L2 waits for | Part S in `dev`; L0 and L1 merged and reviewed clean, **with the owner's calibration** (L0 / L1 Task 30, PQP-0053) | L0 merged and reviewed clean; Part S in `dev` from its Task 13 on (Tasks 1–12 may start before); the release keys for Tasks 9 Step 7 and 31–34 only |
| L0 / L1 today | plan [2026-12-02-pqz-anonymity-l0-l1.md](2026-12-02-pqz-anonymity-l0-l1.md) ("PQZ L0 Task <n>"), built on `pqz-anonymity-build` through L0 Task 15 (read 2026-12-06; the branch moves daily, no head is pinned here); not merged; L1 (Tasks 22–30) not started | plan [2026-12-02-zether-anonymity-l0.md](2026-12-02-zether-anonymity-l0.md) ("Zether L0 Task <n>"), L0 Tasks 1–16 built on `zether-anonymity-build`, in its review's fix round (read 2026-12-06, no head pinned); not merged; L1 has no file and no build (ZAP-0071) |

**Part S** (PQZ L2 Tasks 2, 3, 25 and S-end, branch `pool-shared`; [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s
Change of 2026-12-05: the pieces both designs share are built once, by the PQZ contract layer first) has its own gate
and merge into `dev`, ahead of both L2 builds. Task 2 is built there (`a259094a9`, mutants `d135322a7`; UNAUDITED);
Tasks 3 and 25 are not; nothing of it is in `dev`. What it holds, and what this plan therefore **does not build**:

| Part S task | What it lands | Effect on this plan |
|---|---|---|
| PQZ L2 Task 2 | the `GovernanceRouter` release with `mtxPqzPoolExclude` / `mtxZetherPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), both `gov_router` node rows, `typed_ops.json`, `selector_audit.json` | no rule of this plan; A3 adds its own row to `selector_audit.json` and A7 edits the same node files (`typed.rs`, `guard.rs`) for its `open_factory` row only |
| PQZ L2 Task 3 | `IFactoryToken.PqzPoolConfig` / `ZetherPoolConfig`, `ConfidentialConfig.pqzPool` / `.zetherPool` with `uint8 mode` (PQP-0001, ZAP-0001; PWR-0001's field), in one commit in every layer: `clientkeys` (`CONFIG`, `creationInitArgs`), the `ua-rs` and SDK create-token builders, the node's `TokenConfig` STRUCTS row with `mode` required (`BAD_PAYLOAD: … mode: missing`), `create_config.json`, the operators' note; the mutant `node-mode-defaults-to-zero` (the spec's M40, `mode` form) | **B2 builds none of it** and waits for this commit; A5, A6 and A7 leave `CONFIG`, `creationInitArgs` and the STRUCTS row alone |
| PQZ L2 Task 25 | the payment KEM record in the registry, both families, with a fourth registry library (CTR-TOK-0024's Change of 2026-12-06 on the pool branches) | none: no public-wraps rule reads it; A9 links `OpenFactoryLib` beside whatever registry libraries the tree's deploy holds |

Not Part S, and also not this plan's: `ChainEnvCode.MAX_DEPS` 4 → 5 with `ENV_ZETHER_POOL = 4`
([CTR-TOK-0029](../../contracts/token-wrappers.md#CTR-TOK-0029)'s Change of 2026-12-06, on the pool branches) is Zether L2
Task 13. It moves `OpenFactory`'s bytecode and size row and the cap's copies in `ua-rs`'s `factory.rs`,
`clientkeys`'s `factory.js` and the node's `typed.rs`: files A1, A3, A5, A6 and A7 edit too, for other lines.

**Rulings since 2026-12-04 that bind this plan** (the Changes of ARCH-POS-0031 and CTR-TOK-0029 dated 2026-12-05 / 06 are
on the pool branches and reach `dev` with them; the plan follows them now):

- **Core-l0 is in `dev`** (PR #66, merge `a83ad7095`): `src/pqz/PqzSet.sol`, the registry's `0x0142` verifier with its
  PQZL id (CTR-UA-0043) and the wrap remainder in `WrappedLib` (PWR-0012; `test/v2/WrapRemainder.t.sol`). No task waits
  for it any more; the former "[core-l0]" marks are gone.
- **The verifier service is a side service beside the node, not L1** ([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)):
  no task here waits for it or builds against it. There is no `OFFCHAIN` public PQZ wrap (spec, "Not in scope").
- **EIP-2537 and the standard precompiles `0x01`–`0x08` are required of every EVM chain that runs these contracts**
  (NET-EVM-0006's Changes of 2026-11-30 and 2026-12-05, [networks/evm.md](../../networks/evm.md)): a chain without them
  is no deployment target and no software path is built. So for kind 3 the answer `false` of the Zether support probe
  is tested on the verifier set's test twin only (B1, B3), never as a supported chain's normal state.
- **Zether pool** (ARCH-POS-0031's Changes of 2026-12-06): the reference string is the EIP-4844 ceremony's 2^15
  sub-transcript as published, no ceremony or operator step is waited for. **The deposit proof system** (owner
  2026-12-06, the later ruling of that day): CP-PLONK is what is built now; LegoGroth16 (circuit 19) stays a
  specified, unbuilt option, PLANNED; **`depositProofSystem` stays and `ZetherPoolConfig` keeps its seven fields**,
  as `pool-shared` declares them, and a creation that names the unbuilt system fails closed until it is built. The
  earlier "CP-PLONK only, field removed" text (commit `444b8e09b` on `zether-anonymity-build`) is being rewritten
  to this on branch `zether-lego-kept`; Part S does **not** cherry-pick `444b8e09b`. This plan names no field of
  either pool struct but `mode`: B2, B3 and B5 take the seven-field struct as Part S's commit (PQZ L2 Task 3)
  declares it, and a public wrap's default leaves `depositProofSystem` zero with every other field (PWR-0009).
- **Other chain families** ([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)): PLANNED with each family's round, not
  surveyed; this plan is EVM only (spec §9).

## Branch strategy (owner 2026-12-04)

1. **Start.** `public-wraps-build`, worktree `.claude/worktrees/public-wraps-build` (`scripts/vendor.sh link <main
   checkout> core kat research`, then `check`), started from the `dev` of its day, which holds core-l0 (PR #66). No
   rebase: later `dev` is taken by merge commits.
2. **Part A** is built and tested there now (factory side, the stub release, the priced stand-in, `ua-rs`,
   `clientkeys`, node, SDK). **When Part S lands in `dev`, `dev` is merged into the branch** (a merge commit naming
   Part S's merge): PQZ L2 Task 3 widens `ConfidentialConfig` and moves every creation gas pin, and Zether L2 Task 13
   later moves `OpenFactory`'s bytecode, so the merge follows item 3's after-merge rule, and A1's differential test
   is re-run in its scope of that day (controller call 7).
3. **Part B** is built there after the pool commits it reads are merged into the branch. Each B task names its
   commit by the L2 task that fixes its interface (§ "Part B against the pool L2 plans"): from `dev` once Part S is
   in it (B2); from `pqz-pool-l2` at PQZ L2 Task 7's commit (B1, PQZ half) and Task 27's (B4, B6); from
   `zether-pool-l2` at Zether L2 Task 14's commit (B1, Zether half), Task 27's (B3) and Task 31's (B6). A merge
   commit records the pool commit it takes; a merge of a later pool commit follows the same rule. The L0 branches
   (`pqz-anonymity-build`, `zether-anonymity-build`) are never merged here directly: they arrive through `dev`.
   **After every merge of this item and of item 2, one follow-up commit:** (a) a hand-written file keeps both
   sides' lines (controller call 8). **`script/modules/face_abi.json` is one of them:** it is an input of
   `gen_faces.py`, not its output (each change appends its events and errors by a script of its own), so both
   sides' rows are kept and no generator rebuilds it; (b) a generated file is never merged by hand: it is
   regenerated on the merged tree by its generator (`script/modules/gen_faces.py` for the faces, from the merged
   `entries.json` and `face_abi.json`; `generate.py` for `clients/scaas-sdk/gas/reference/` from the measurement
   files of `test/vectors/sdk_gas/`; the vector writers with their `--check`). **After the faces are regenerated,
   one assertion per wrapped face:** its compiled ABI holds the two hook selectors and the token-side errors of
   PWR-0011 (`gen_faces.py --check` stays green on a `face_abi.json` that lost one side's rows, so it cannot be the
   test); (c) every measured figure is measured again there and moved old → new, the old figure being the merged-in
   side's: each creation gas pin (no pool branch has A1's +7,900), the rows of `size-baseline/`, the rows of
   `test/vectors/sdk_gas/`, `Catalogue.closureLibs` and `LinkClosure`'s names as the union both sides link; (d) the gates of
   the tasks the merge brings together are re-run (G-evm or G-pqz by the paths moved, G-size, G-node or G-sdk where
   their files moved). `public-wraps-build` may be the first tree that holds both pool builds; its figures are its
   own and are not carried to a pool branch.
4. **Into `dev`:** once the anonymity pool is in `dev`, **both designs (owner 2026-12-06, no split merge)**, merge
   `dev` into `public-wraps-build`. For a file the pool branches own, `dev`'s resolution wins over this branch's
   earlier one (the owner's merges of the pools resolved the same hunks there); this plan's own lines are re-applied
   on it, then (b) – (d) of item 3. Then the round's full gate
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
  (op 15's price, PQP-0053) is pinned by the PQZ pool release from the owner's calibration (PQZ L0 / L1 Task 30); Part B reads it.
- Gas pins move only with old → new in the commit. The size baseline (`size-baseline/`, one file per area) is a
  ratchet; `OpenFactory` may move code into,
  or split, `OpenFactoryLib` (owner 2026-12-02, PWR-0018); **any other split or size lever goes to the owner** with sizes.
- No `fallback()` routing (ARCH-POS-0029): every entry declared in `IOpenFactory`, the hook declared on each release's face
  behind a forwarder into its linked library (PWR-0008).
- **The shared pieces are Part S's and the pool field is the L2 plans'** (§ "Where the pool stands"). A task here that
  would write a pool struct, a `mode` encoder, the node's `TokenConfig` row, a router op, a registry record or
  `MAX_DEPS` is wrong: it waits for the named pool commit and reads it.
- Relay mechanics are the relay's, not the contract's (owner): no contract task holds a relay rule. The node's and SDK's
  generic relay-fee rules (the exact-`gas_limit` `eth_call`, the fee quote) are the node and SDK relay plans' (PLANNED,
  spec §1 item 11); this plan builds only what PWR-0014 / PWR-0015 give the public-wrap row itself.
- Names: `wrapKind` / `wrap_kind` (`zether` / `pqz`, ABI 0 / 1) apart from `tokenKind` / `token_kind` (3 / 5) everywhere
  outside the ABI (PWR-0003). No string says "official", "safe", "verified" (spec §1 item 5, PWR-0015).
- Zether ≠ PQZ in code, tests and prose. Set names `n2304-kmax4096` etc.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file; full logs in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- **Mutants:** one runner, `runs/2026-12-04-public-wraps-mutants.py` on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`), a list per task chosen by `PW_TASK=<id>`, record `runs/2026-12-04-public-wraps-<id>-mutants.txt`.
  Each mutant names the test that must kill it and its failure text; "killed elsewhere" is a survivor. Mutant ids are
  the spec's (§10, M1 … M45) where it has one; a plan-only mutant is `PW-<task>-<n>`. **Order in every task**
  (`mutant_guard` refuses a target that differs from `HEAD`, ARCH-POS-0023): the task's commit first (code, passing
  tests, the mutant list); the mutants then run against that SHA; a survivor's fix is a commit and the mutants run
  again; the task's last commit holds the mutant record only. Where a step below reads "gates, mutants, commit", it
  means this order.
- **Red first:** each test is written and run against the code before its change and must fail there, with the failure
  named in the task; each negative has a positive control beside it.

### Gate recipes

- **G-evm** (a contract change outside `src/pqz/`): every forge directory at the default set
  (`cd smartcontracts/evm && ../../scripts/capped forge test --match-path '<dir>/**'`, one directory per call), with
  `script/factory/premove-build.sh` run first in the work tree (controller call 7: the differential test fails
  without its build; inside a set lane `lanes.sh` runs it, so no `at-set.sh` call needs a step before it),
  then `script/pqz/at-set.sh others sensitive` and `script/pqz/at-set.sh others modules` (no outer `capped`);
  `--clean` at the round's end. Then **G-size**: `T=$(mktemp -d); forge build src --sizes --json > "$T"/sizes.json; python3
  ../../scripts/size_gate.py "$T"/sizes.json size-baseline` (the directory, as CI's gate reads it). **From the merge
  with the PQZ pool branch on** (Part B; review of 2026-12-14, C-2) the size gate reads the release build, the PQZ L2
  plan's G-size (its controller call 21: `script/release.sh forge build src --sizes --json`, then the gate with
  `FOUNDRY_OUT=out/release`): kinds 5 and 13 are deployed from via-IR bytecode, and a size taken from the default
  build is not the deployed face's.
- **G-pqz** (a change in `src/pqz/` or a kind 5 release): every forge directory at the four sets,
  `script/pqz/at-set.sh n2304-kmax4096 test` and `script/pqz/at-set.sh others test`; a directory that exceeds `capped`
  locally runs in CI's `ci-full` dispatch (the PQZ L0 / L1 plan's controller call 24), recorded as such.
- **G-node**: `cd scaas-node && CAPPED_MEM=6G ../scripts/capped cargo test`, then `../scripts/capped cargo clippy
  --all-targets -- -D warnings` (the whole suite needs 6 GB and runs alone: no other heavy job beside it, AGENTS.md
  "Machine"; a task-level run of the touched test targets stays under the default cap); `../scripts/capped cargo
  test --test e2e -- --ignored` where the task says.
- **G-ua**: `scripts/capped cargo test --manifest-path clients/ua-rs/Cargo.toml` and each touched binding's own test
  command (the header of `.github/workflows/ci.yml`).
- **G-ck**: `cd clients/clientkeys && ../../scripts/capped npm test` (every test file: `factory.js` is read by more
  than the two that name it).
- **G-sdk**: `scripts/capped cargo test --manifest-path clients/scaas-sdk/Cargo.toml` (and its clippy), plus the wasm and
  binding checks of `ci.yml`.
- **G-docs**: `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`; before any push
  `scripts/format.sh --check` over every language.

## Review focus

1. **The struct move of PWR-0018 (a)**: a library writing the wrong member of the index struct, or a slot that moved.
   The layout pin (`_rec` at slot 8) and the differential test against the pre-move factory (A1).
2. **A call that creates nothing returning instead of reverting** (M41, M23): the relay replay would pay a fee (A3, A4).
3. **An address the factory did not compute** reaching a wallet or a job's result (PWR-0004 cross-checks in A5, A7, A8);
   **places read before the completing block** answered as the result (the second read, A7, A8).
4. **The gas stop**: a `d` created after one skipped for gas; an out-of-gas revert in the sweep (10f, M21, M24).
5. **A starved probe turning the pool off** (PWR-0002's `ProbeGasLow`, M33, M44) and a public wrap without a pool or key
   kind (PWR-0011, M14, M31): Part B.

## File structure

| Path | Responsibility | Task |
|---|---|---|
| `smartcontracts/evm/src/factory/OpenFactory.sol` | the index struct; `_create` from memory; `_firstVersion`; the entry, the view, the notice, the gas rule | A1–A3 |
| `smartcontracts/evm/src/factory/OpenFactoryLib.sol` | the creation engine (a) and the three view-only checks (b); header rewritten | A1 |
| `smartcontracts/evm/src/factory/IOpenFactory.sol` | `PublicWrapKind`, the entry, the view, four errors (PWR-0003) | A3 |
| `smartcontracts/evm/test/v2/PublicWraps*.t.sol`, `test/v2/mocks/PublicWrapStub.sol` | spec §10 factory tests 1–12 on stub releases | A2, A3 |
| `smartcontracts/evm/test/v2/FactoryPreMove.t.sol`, `script/factory/premove-build.sh` (artifacts in the git-ignored `cache/test-fixtures/premove/`) | the differential test against the factory built from git | A1 |
| `smartcontracts/evm/script/pqz/lanes.sh` (and `.github/workflows/ci.yml` only if a cell runs `test/v2` outside a lane) | the pre-move build inside each set lane, after the clean step | A1 |
| `smartcontracts/evm/test/v2/layout/OpenFactory.json` | new layout pin | A1, A2 |
| `smartcontracts/evm/test/v2/mocks/PricedPqzStandIn.sol` | this plan's priced PQZ stand-in of spec §10 for the stub tests (not `RowBurner`; ops 6 and 15 only) | A3 |
| `smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol` | the PQZ pool's forge stand-in: **PQZ L2 Task 6's file, never written here**; read from the merged commit, extended by an op 6 price if it has none | B1, B4 |
| `smartcontracts/evm/test/v2/PublicWrapsKat.t.sol`, `smartcontracts/vectors/factory/public_wraps.json` | the address vector (PWR-0016), with the entry's calldata, one decoded `publicWraps` answer and one decoded return of the entry per `(underlying, wrap_kind)` | A4 |
| `smartcontracts/evm/test/metatx/PublicWrapsRelay.t.sol` | the relay rows of spec §10 | A4 |
| `smartcontracts/evm/size-baseline/factory.json` | `OpenFactory` row moves, `OpenFactoryLib` row created with its `_forms` entry | A1, A2, A3 |
| `smartcontracts/evm/test/vectors/selector_audit/OpenFactory.json` | the `OpenFactory.createPublicWraps` row, class `PERMISSIONLESS(unsigned …)` | A3 |
| `smartcontracts/evm/test/vectors/sdk_gas/` (the measured contract's file), `clients/scaas-sdk/gas/reference/` (by `generate.py`) | the `mtxCreateToken` rows a creation's gas moves | A1, A3 |
| `clients/ua-rs/src/factory.rs`, `clients/ua-rs/tests/factory.rs`; `ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb` | the three helpers of PWR-0015 and their bindings | A5 |
| `clients/clientkeys/src/factory.js`, `clients/clientkeys/test/public-wraps.test.js` | the same three in JS | A6 |
| `scaas-node/src/{typed,guard,submit,config}.rs`, `node.example.toml` | the row, `open_factory`, the flag, the lane | A7 |
| `clients/scaas-sdk/src/wallet/public_wraps.rs` (new), `binding_list.rs` (the list `binding.rs` and `wasm/js.rs` read), `tests/binding.rs`; `clients/scaas-cli` | read, action, defaults, warnings, label | A8 |
| `smartcontracts/evm/script/DeployBase.sol` | the larger `OpenFactoryLib` through the deploy and link that exist; the six-zero self-check | A9 |
| `docs/contracts/token-wrappers.md`, `docs/decisions.md` (status lines only), `docs/node/{job-api,submit-lanes,ops}.md`, `docs/clients/scaas-sdk.md` | status tags; the node and SDK rules written in | A3, A7, A8, A9, B7 |
| kind 3 / kind 5 release sources (`ZetherWrappedLib`, `PqzWrappedLib`, `IZetherToken`, `IPqzToken`; the two faces through their rows of `script/modules/entries.json` and their errors in `script/modules/face_abi.json`, regenerated, never edited) | hook, config, PWR-0011 checks, `PUBLIC_WRAP_GAS` | B3, B4 |
| `clients/scaas-sdk` create-token request (`pool`), warning, `poolOn()` read | what Part S's Task 3 leaves of PWR-0001 in the SDK | B2 |
| `smartcontracts/vectors/factory/public_wrap_config.json` | release vectors (PWR-0016) | B5 |

## Controller calls (the owner may override each)

1. **Part A is tested as a factory without a pool.** Until Part B, `createPublicWraps` reverts `PublicWrapUnsupported`
   on every real release, and A's tests pin that; nothing of A reaches `dev` before the pool (owner 2026-12-04).
2. **A1 is a pure refactor commit** before any new behaviour, so its differential test compares like with like.
3. **The stub release** `PublicWrapStub` is one test contract for kinds 3 and 5 (constructor: kind, reserve, a config
   table per `d`, and a mode: answer, empty, revert with data, revert without data, burn gas, write state, malformed
   bytes, no `publicWrapGas`, a non-word answer, re-enter the entry), passing `_checkImplementation` / `_checkModules`
   like the existing generic-kind helpers. Its `initialize` optionally calls op 6 on the priced stand-in, so A3's gas
   sweep on a kind-5-shaped stub sees a priced, starvable precompile call.
4. **Two stand-ins, one owner each** (review X-2). **This plan's**, for Part A: `test/v2/mocks/PricedPqzStandIn.sol`,
   etched at the precompile's address, ops 6 and 15 only, each set by `setOp(uint8 op, bytes32 word, uint256
   price)`: the call burns exactly `price` and answers `word`, fails and consumes its gas below `price`, and answers
   32 zero bytes for an op with no row. **Op 15 answers its word only for its exact input,** the five bytes `u8(15) ‖
   be32(0)`; any other input that opens with op 15 is charged the same and answered with 32 zero bytes (spec §10).
   **The built stand-in still has the old number** (review of 2026-12-14, A-1): on `public-wraps-build`
   (`24ac0d62e`) it takes ops 6 and 13 and its test sends `0d00000000`, the self-test's number before op 13 became
   the Merkle hash. The merge of that branch with `dev` moves both to op 15: the exact input `0f00000000` pinned,
   with two negatives beside it, a truncated op 15 input and the old `0d00000000`, each answered with 32 zero
   bytes; a green test on the old opcode is not carried over. Every Part A figure (10f on the stub, 10h's pin) is taken on it. **The
   pool's**, `test/pqz/pool/PqzPoolPrecompile.sol`, is PQZ L2 Task 6's file alone (charging by `RowBurner`'s formula,
   `setPoolSelftest(bytes32 word, uint256 price)`); A3 does not create that path, so no merge meets two versions of
   it. B1 (PQZ half) and B4 run on the pool's file as the merged commit has it: every gas sweep on a real kind 5
   release (test 21, 10f, the reserve's measurement) is taken under the pool's charging rule and none is carried
   over from A3's stand-in. If the pool's file prices no op 6 call, B4 adds that one setter to it on this branch
   and sends the same hunk to `pqz-pool-l2` as a request; it changes no pool row. It is the one exception to "no
   pool file is edited here" (review R2-4), and it is tracked: at every later merge of `pqz-pool-l2` and at B7 the
   pool's version of the file wins; if it carries the setter, this branch's hunk is dropped; if it does not, the
   hunk is one of "this plan's own lines re-applied" (branch strategy item 4), and **the kind 5 reserves and 10f
   are measured again on the resulting file**, a moved literal old → new with the owner's word if it rises.
5. **The node computes PWR-0004's addresses with `ua-rs`** (the node links `scaas-ua` already): A5 before A7 and A8.
6. **SDK surface in this round:** the SDK, its bindings and the CLI. scaas-app and TUI screens follow in their own plans
   with the SDK's names; the wording check (PWR-0015) runs over SDK and CLI text and over any client text in the repo.
   **App cores** (`pqvault-core`, `pqchat-core`; PWR-0015's last bullet): none is touched; their one read and one
   action are PLANNED with scaas-app's plan.
7. **The pre-move factory for A1's differential test** is built by `script/factory/premove-build.sh <project root>`
   (default: the work tree; an `at-set.sh` lane passes its own) from `git show <sha>:…` (the commit before A1, named
   in the script), with its own library, outside `forge build src` and the size gate, into
   `cache/test-fixtures/premove/` of that project root: git-ignored and inside `fs_permissions`, so the test reads
   the artifacts with `vm.readFile` / `vm.getCode`. **Fail closed:** the test fails by name when the artifacts are
   missing or were built from another commit than the script names; nothing skips it. **Where the build runs**
   (review R2-1): a lane is a copy made without `cache/`, and `--clean` removes the lane's `cache` in the same
   invocation that then runs forge, so no step before `at-set.sh` can put the artifacts there. A1 therefore adds
   one call to `smartcontracts/evm/script/pqz/lanes.sh`, after its clean step and before forge:
   `script/factory/premove-build.sh "$LE"`, skipped for a scope that does not reach `test/v2`: one rule for every
   scope, the `mutants` lane included (review R3-1): the build runs whenever the paths the command matches reach
   `test/v2`, whichever test of that directory is the target.
   The script reads the pre-move sources with `git -C <repository root> show` (a lane is not a checkout) and writes
   into the lane's `cache/test-fixtures/premove/`. Every `contract-evm` cell of CI, G-pqz, the `--clean` runs of
   the round's end and any later branch's set run then have the build without a workflow step; `ci.yml` is edited
   only if a cell proves to run `test/v2` outside `at-set.sh`. Outside a lane (G-evm's default-set calls in the work
   tree) the recipe runs the script itself. **Three sources are taken at
   the pre-move commit:** `OpenFactory.sol`, `OpenFactoryLib.sol` and `IOpenFactory.sol` (the pre-move factory must
   still implement its interface after A3 adds the entry and the view to it; the interface's later changes are
   additive); every other source is the work tree's, so a later merge of `dev` (Part S's wider `ConfidentialConfig`,
   Zether L2 Task 13's `MAX_DEPS`) moves both sides alike. **Scope after A1:** the test compares the pre-move
   entries only (`createToken`, `createTokenUnregistered`, `createDex`, `createInstance`, the publish and approval
   calls): events, return data, revert data and every slot written, with **one named expected difference from A2
   on**, the `_firstVersion` slot of the kind on its first `deployTokenImplementation`; `createPublicWraps` and
   `publicWraps` are outside it. **Re-anchoring** (review R2-2) is for `OpenFactory.sol` and `OpenFactoryLib.sol`
   only, and it is detected by the test, not by which commit touched a file: the pre-move sources no longer compile
   against the work tree, or a pre-move entry's result differs beyond the one named slot. Then stop: the controller
   re-anchors the pre-move commit and records it in the commit that does so. An additive change of `IOpenFactory.sol`
   (this plan's A3, a pool task's comment or new declaration) needs no re-anchor: the pre-move side keeps its own
   copy of the interface.
8. **Files shared with the pool builds** are edited for this plan's lines only. A hand-written one keeps both sides
   in a conflict; a generated or measured one is regenerated or re-measured after the merge (branch strategy item
   3). `IOpenFactory.sol` (Zether L2 Task 13 edits a comment; that task makes no source edit in `OpenFactory.sol`,
   whose bytecode and `size-baseline/factory.json` row it moves), `test/v2/Layout.t.sol` (PQZ L2 Task 5; A1, A2),
   `clients/ua-rs/src/factory.rs` and `clients/clientkeys/src/factory.js` (PQZ L2 Task 3, Zether L2 Task 13),
   `scaas-node/src/typed.rs`, `guard.rs` and the files of `test/vectors/selector_audit/` (PQZ L2 Tasks 2, 3 and
   every pool entry task), the files of `test/vectors/sdk_gas/` (every pool gas task), `script/DeployBase.sol` (PQZ
   L2 Tasks 2, 6, 7, 25, 27; Zether L2 Task 31), `script/modules/entries.json` and `script/modules/face_abi.json`
   (every pool entry task).
9. **Part A resumed (owner 2026-12-09; gates per ARCH-POS-0043, one group A3–A9).** It supersedes the per-task gate
   recipes above for Part A from A3 on. Per task: the task's test written first and seen red (the red line in the
   commit), its own tests green, its mutants right after its code commit (the record committed), the build, the size
   gate. Part A is one group ending at A9 (the last task that edits source): at the group's end every suite the change
   reaches at the default set, every pin moved (old → new, in the commit), and the other three sets as
   `script/pqz/at-set.sh others sensitive` and `others modules` (a non-PQZ change; a task that edits `src/pqz/` takes
   AGENTS.md's PQZ row). No full CI run (the round's end, after Part B). A10 records the group-end gates (no round
   gate, no merge).

---

## Part A — buildable now (branch `public-wraps-build`)

### Task A1: the size lever, (a) + (b) into `OpenFactoryLib` (PWR-0018)

**Starts from:** `public-wraps-build` at its start. **Waits for:** nothing.

**Required properties:** PWR-0018 (a) and (b) as written; the five index maps declared as one struct at their present
position, its storage pointer and the release's `Env` pointer passed in, **no slot named in the library**; `_create`
takes the creator id and `initArgs` from memory (PWR-0005 step 6 needs it); `_creatorId`, the kind switch, the release
checks and the notice stay in the factory; the library reads no `msg.sender`; errors and their order unchanged;
`TokenCreated` from the factory. The library header rewritten (PWR-0018 obligation 2).

- [ ] **Step 1 (tests first; a refactor has no red of its own, so each test's ability to fail is shown by a
  control):** the new layout pin `test/v2/layout/OpenFactory.json` (`_rec` slot 8, the four maps after it) and its
  `Layout.t.sol` row, recorded on today's factory; control: two maps swapped in a scratch copy fail it. The opcode pin
  of `OpenFactoryLib` (no SELFDESTRUCT, CALLCODE, DELEGATECALL of its own); control: a planted `delegatecall` fails it.
  The differential test (controller call 7), with the `premove-build.sh "$LE"` call in `script/pqz/lanes.sh`;
  controls: a one-field change of `TokenCreated` in the new factory fails it; with the lane's
  `cache/test-fixtures/premove/` removed after the script ran, the test fails by name (not skipped); and
  `script/pqz/at-set.sh --clean n2304-kmax4096 test --match-path 'test/v2/FactoryPreMove.t.sol'` is green, which
  shows the lane builds it for itself.
- [ ] **Step 2:** the move. Measure sizes first (G-size): record `OpenFactory` and `OpenFactoryLib` runtime.
- [ ] **Step 3:** obligations 1 and 3 of PWR-0018: every factory suite, `Create3Kat.t.sol` and the Zether and PQZ state
  vectors pass with **no expected value edited**; a direct call to a state-changing library function refused; `this`
  is the factory (CREATE3 deployer, `initialize` caller); return and revert data verbatim; the record before any token
  code (CTR-GOV-0033 G-1).
- [ ] **Step 4 (pins):** `size-baseline/factory.json` `OpenFactory` 34,712 → built figure (sketch 33,213) and a new
  `OpenFactoryLib` row (form `library`, 1,610 → built, sketch 9,344), each with its reason; every gas pin a creation moves
  (about +7,900 regular per `createToken`, spec §2) old → new, **the `gov_router_mtxCreateToken_*` rows of
  `test/vectors/sdk_gas/` among them**, with `clients/scaas-sdk/gas/reference/` regenerated by `generate.py`
  and the SDK's gas test run (G-sdk); the layout pin stated as new.
- [ ] **Step 5:** G-evm, G-size. Commit `public-wraps A1: …`. Then the mutants against that commit: **M20**,
  `PW-A1-1` (the struct pointer to a copy in memory: writes lost), `PW-A1-2` (library emits `TokenCreated` before
  `initialize`); the record in its own commit.

### Task A2: `_firstVersion` and the public notice (PWR-0017)

**Starts from:** A1. **Waits for:** nothing.

**Required properties:** PWR-0017 in full: `mapping(TokenKind => uint64) _firstVersion` appended after the last
sequential state variable, written in `deployTokenImplementation` only when `latestVersion(kind) == 0`;
`PUBLIC_NOTICE = 7 days`; `publicFrom` as PWR-0017's formula; `VersionNotYetUsable(kind, version, publicFrom)`. No view
added; `createToken`, `createTokenUnregistered`, `createDex`, `createInstance` unchanged. The check is an internal
function used by A3 (no entry yet).

- [ ] **Step 1 (red):** spec §10 test 8 rows that need no entry: `_firstVersion` written once per kind (a third release
  leaves it), a first release numbered above a later one stays first, two live approvals with the higher deployed
  first. **And the formula rows of test 8, on the same harness** (it exposes the internal check, so no entry is
  needed): a later release with a notice of 30 days, of 3 days and of 0, each at `publicFrom − 1` (refused,
  `VersionNotYetUsable` with the expected `publicFrom`) and at `publicFrom` (accepted), and a first release usable
  at once; these kill M19's forms "7 days counted from `usableFrom`" and "`max` for `min`" here, not in A3. Read
  through the test harness (`PublicWrapsNotice.t.sol`); red: the field does not exist. The layout pin:
  `_firstVersion` appended last, nothing else moved.
- [ ] **Step 2:** implement; G-evm, G-size (`OpenFactory`'s size row moves with the new write: old → new). Commit.
  Then mutants **M19**, its three forms each killed by a row of Step 1; the record in its own commit.

### Task A3: `createPublicWraps` and `publicWraps` (PWR-0003 … PWR-0007, PWR-0013's contract half)

**Starts from:** A2. **Waits for:** nothing (core-l0, which the rows on today's real kind 5 release need, is in `dev`).

**Required properties:** PWR-0003 declarations verbatim (enum, entry, view, `PublicWrapUnsupported`,
`PublicWrapConfigFailed`, `PublicWrapGasLow`, `PublicWrapsComplete`; `ProbeGasLow` reused); PWR-0004 (creator id, salt,
`_s` unchanged); PWR-0005 steps 1–6 in order with the per-`d` record read inside the loop, the reserve and the release
state once per call, step 4's exact acceptance rule, the revert table and the after-loop `PublicWrapsComplete`; not
`payable`; PWR-0006 (the factory decodes nothing of `initArgs`); PWR-0007 (six storage reads, no external call); PWR-0013's
contract half only (the stop at `gasleft() < reserve`, the reserve read from the latest release, no factory gas figure).

- [ ] **Step 1:** `PublicWrapStub` and this plan's priced stand-in `PricedPqzStandIn` (controller calls 3, 4), each
  with a self-test showing it can fail. The stand-in's: starved at `P − 1` it fails and consumes its gas, at `P` it
  answers; **the charge on success** (a stand-in that refused below `P` and answered free at `P` would pass those
  two): the same call at two prices, the difference of the gas used equal to the difference of the prices; **op 15's
  exact input** (spec §10): the five bytes answer the word, a truncated input at the same price answers 32 zero
  bytes.
- [ ] **Step 2 (red):** spec §10 tests 1 (on the stub, both kinds; addresses against `predictAddress`), 2, 3, 4 (the
  stub's empty answers), 5, 6, 7, 8 (through the entry, with `createToken` on the same release as the control), 9, 10
  (a–h on the stub; 10f on the kind-5-shaped stub over the priced stand-in, gas limits under 2^24), 11. Plus: on
  today's real kind 3 and kind 5 releases, `createPublicWraps` reverts `PublicWrapUnsupported(kind, version)` and
  `publicWraps` answers six zeros (the shipped state until Part B; it stays true on a tree that holds Part S, whose
  releases carry the pool fields and no hook). **These rows on the real releases are Part A's only:** B3 and B4 put
  the hook into those sources, and from then on the lasting fixture of a hookless release is the stub's "no
  `publicWrapGas`" mode (test 7), which keeps the refusal runnable. Red: run against a placeholder entry that declares
  the ABI and returns three zeros, so each property fails on its own assertion, not on a compile error. **The
  placeholder's commit already carries the `OpenFactory.createPublicWraps` row of
  `test/vectors/selector_audit/OpenFactory.json`** (class `PERMISSIONLESS(unsigned …)`, PWR-0014): `test/governance/
  SelectorAudit.t.sol` asserts one row per non-view external of `OpenFactory` and is red without it.
- [ ] **Step 3:** implement. Measure G-size at once: **if the margin under the `plain` line is below 1 KB, stop and send
  the sizes to the owner** (PWR-0018) before moving anything else; more into or a split of `OpenFactoryLib` is allowed.
- [ ] **Step 4 (pins):** `size-baseline/factory.json` `OpenFactory` (and the library if it grew) old → new; test 10h's
  gas pin created; any row of `test/vectors/sdk_gas/` the entry's code moves old → new, `clients/scaas-sdk/gas/reference/`
  regenerated, the SDK's gas test
  run; spec §2's figures are a sketch and not pins.
- [ ] **Step 5:** G-evm (its `test/governance` run holds the audit row's test), G-size. Docs:
  `docs/contracts/token-wrappers.md`, the CTR-TOK-0032 section's factory half **BUILT** (entry, view, notice; "reverts
  `PublicWrapUnsupported` until the pool release" stated), the token half SPECIFIED; **the status lines of
  [CTR-TOK-0032](../../decisions/CTR-TOK-0032.md) and of CTR-TOK-0016's Change in `docs/decisions.md`** say the same split
  (factory half BUILT on `public-wraps-build` with its commit, UNAUDITED; token half SPECIFIED). Commit. Then
  mutants **M1–M9, M18, M21–M29, M38, M39, M41, M42**, each by the test the spec's table names (M4–M9 and M29 on the
  stub); the record in its own commit.

### Task A4: the address vector and the relay rows

**Starts from:** A3. **Waits for:** nothing.

**Required properties:** `public_wraps.json` per PWR-0016 (rows `(factory, underlying, wrap_kind, token_kind, d) → salt,
address`, both kinds, the three `d`, an ERC-20 and the native coin; written by a forge test in the CREATE3 KAT's form,
`--check` compares). **The same writer adds, per `(underlying, wrap_kind)`, two known answers every reproducer
reads** (review X-5; additions to PWR-0016's rows, no rule changed): `calldata`, the bytes of
`abi.encodeCall(IOpenFactory.createPublicWraps, (underlying, kind))`, and `answer`, one six-word return of
`publicWraps(underlying)` taken from the test's factory after a partial creation (some places zero) with its six
named places beside it. **And a third, `returned`** (Codex review A-1): the three-word return of one
`createPublicWraps(underlying, kind)` call that created some of the places and stopped for gas, with its three named
places. The entry returns `address[3]` and the view `address[6]`; a lane or an SDK that read a simulation of the
entry as the view's six words would refuse every real one, so each shape has its known answer. The relay rows of spec §10 "Relay" on the built `RelayFeeRouter` with the stub release.

- [ ] **Step 1 (red):** `PublicWrapsKat.t.sol` against a missing file (red), then written; one row flipped by hand makes
  it fail. `PublicWrapsRelay.t.sol`: inner call with a fee creates and pays once; the same signed relay replayed and a
  new signature after completion revert (`PublicWrapsComplete` inside) and move no fee; gas under the reserve reverts
  (`PublicWrapGasLow` inside), no fee; fee 0 accepted. Positive control for M41: with the mutant the
  **new-signature** replay pays one fee; the identical replay is the nonce control (`relay` charges the fee after
  the inner call, and its fee nonce is spent) and pays nothing either way.
- [ ] **Step 2:** G-evm (only `test/v2` and `test/metatx` change: default set; no other set needed, the tests read no
  set). Commit.

### Task A5: `ua-rs` helpers and bindings (PWR-0015)

**Starts from:** A4. **Waits for:** nothing.

**Required properties:** in `factory.rs`, beside `create3_salt` / `create3_address`: the calldata of
`createPublicWraps(address,uint8)` from `(underlying, wrap_kind)`; the decoder of `publicWraps(address)`'s six words
into six named places (each word an address or zero, any other length or a word with high bytes refused by name);
`public_wrap_address(factory, underlying, wrap_kind, d)` (PWR-0004), `d ∈ {0, 2, 6}` else refused; and the decoder
of the entry's own three-word return into three named places (PWR-0015: the node lane and the SDK read a simulation
with it), 96 bytes and nothing else, so neither decoder accepts the other's answer. `wrap_kind` an enum
`Zether` / `Pqz`; `token_kind` private to the formula. Nothing to sign. Bindings `ua-c`, `ua-cxx`, `ua-qt`,
`ua-dart-frb` carry them; the four identity-layer ports stay PLANNED (PWR-0015). The create-token `initArgs`
builder and `MAX_DEPS` in the same file are not touched (PQZ L2 Task 3, Zether L2 Task 13).

- [ ] **Step 1 (red):** every row of `public_wraps.json` reproduced (red: no function), **the `calldata` column
  byte for byte, the `answer` column decoded into its six named places and the `returned` column into its three**;
  the six-word decoder refuses 191 and 193 bytes, the `returned` bytes (96) and a word with a non-zero high byte;
  the three-word decoder refuses 95 and 97 bytes and the `answer` bytes (192); `d = 1` refused. Each binding's own test reads two rows.
- [ ] **Step 2:** G-ua. Commit. Then mutants: `PW-A5-1` (`token_kind` 3 / 5 swapped), `PW-A5-2` (salt without `d`),
  `PW-A5-3` (decoder places permuted, killed by the `answer` row), `PW-A5-4` (`wrap_kind` written into the calldata
  as the token kind 3 / 5, killed by the `calldata` row), `PW-A5-5` (the three-word decoder accepting 192 bytes, or
  its places permuted, killed by the `returned` row and the refusal); the record in its own commit.

### Task A6: `clientkeys` (PWR-0015)

**Starts from:** A4 (parallel to A5). **Waits for:** nothing.

**Required properties:** `publicWrapAddress`, the calldata and the two decoders in `factory.js`, as A5, read against
`public_wraps.json`. The `mode` change of the creation config (`CONFIG`, `creationInitArgs`) is **Part S's** (PQZ L2
Task 3), not this plan's.

- [ ] **Step 1 (red):** `public-wraps.test.js`: the vector rows with their `calldata`, `answer` and `returned`
  columns, the decoders' refusals. **Step 2:** G-ck. Commit. Then the same five mutants as A5 in JS; the record in
  its own commit.

### Task A7: the node row and lane (PWR-0014)

**Starts from:** A5. **Waits for:** nothing for the row and the lane logic; a real creation in e2e waits for B (B6).

**Required properties:** PWR-0014 as written: the `PLAIN` row `("createPublicWraps", ["open_factory"], "address
underlying,uint8 wrapKind")`, named fields, `HEX_ARGS_REFUSED`; the new contract kind `open_factory` (target = the
chain's configured `token_factory`, else `CALL_TARGET_REFUSED`; `factory` stays the `SmartKeyAccountFactory`);
the `selector_audit/OpenFactory.json` row is A3's (it lands with the entry), read here: allow-list equal both
directions (NODE-JOB-0019), and a commit of this task that touches the file runs `test/governance/SelectorAudit.t.sol`;
the job object as PWR-0014 documents it (the target in `op.token`, the job's own `validUntil`, no `args.target`);
`params.relay_unsigned_public_wraps` default `false` (`UNSIGNED_WRITE_NOT_PAID`); the lane's steps 1–4:
- the pre-read through the node list, checked against `ua-rs`'s addresses; `PUBLIC_WRAP_ADDRESS_MISMATCH` leaves
  the job `queued`;
- one `eth_call` at the direct-send limit of PWR-0013 with the entry's three-word return decoded, no
  `eth_estimateGas`, no step-down;
- **a simulated `PublicWrapsComplete` completes the job with the places of a second `publicWraps` read**, made
  after the simulation and address-checked as the first; the first read's places are never the result; the
  simulation and that read are one logical read (one endpoint pinned to one block hash, or the sticky read);
- send, receipt, start again; three sends at most; a failed send not resent, its job `dead` naming that send's
  hash where the simulation after it gives no error (spec PWR-0014 step 3, "What the job names for a send that
  reverted": no replay at the receipt's block); one job in flight per `(chain, underlying, wrapKind)`;
- **the states are the node's existing ones (PWR-0014 step 4):** every send is the lane's own journaled row, as
  NODE-JOB-0029's cache parts; the send count is read from the store, never held in memory; the job is `queued`
  under `PUBLIC_WRAPS_PENDING` between its sends, ends `consumed` at completion (also with nothing sent), ends
  `dead` with the decoded error and its sends' hashes in the three error cases, and is never `signed`,
  `broadcast` or `mined` itself. **A put-back under `PUBLIC_WRAPS_PENDING` counts no attempt, and every `dead` of a
  job that has made a send (by an error case, expiry, the attempt cap or a deny entry) waits until its sends are
  settled**, then steps 1 and 2 decide `consumed` or that end. **A cancel while any send is unsettled is refused
  `409 TOO_LATE`**, the job unchanged; once every send is settled, cancel works as for any job. No state, no
  edge, no change of `tests/api/transitions.json`.

The relay-fee form is an ordinary relay job whose inner target passes the `open_factory` guard (step 5) — **nothing
else of the relay is built here**. The direct-send limit's inputs (the regime, `tx_gas_cap`) are the node's per-chain reading (NODE-LANE-0023),
never a literal.

- [ ] **Step 1 (red):** spec §10's node list except the `mode` row (Part S: PQZ L2 Task 3's
  `token_config_without_mode_is_refused`), on the node's mocked-RPC lane harness: calldata
  equals `public_wraps.json`'s `calldata` column; **the pre-read decodes as its `answer` column and the simulated
  return as its `returned` column, and each decoder refuses the other's length** (Codex review A-1); the job object
  of PWR-0014 parses as written and is refused by name with `args.target` or without `validUntil`; hex refused; audit and guard agree both ways; `open_factory` only the configured target (and
  unset refused); flag off refused, on runs; as a relay inner call it runs with the flag off; **a relay job whose
  inner target is not the chain's `token_factory` is refused `CALL_TARGET_REFUSED`, nothing sent** (the guard runs on
  the inner target as on the direct path, PWR-0014; its control: the same job to `token_factory` runs); a wrong pre-read address
  refused, nothing sent, job `queued`; 2-decimal underlying with two wraps `consumed`, nothing sent; **two heads**
  (the first read answers three zeros, another sender completes the wraps, the simulation reverts
  `PublicWrapsComplete`): the result holds the second read's three addresses, not three zeros; ample cap and stub
  reserve `R`: three in one send at the direct-send limit (the test that fails under an `eth_estimateGas` limit);
  a lane cap holding one creation: three sends, the job `queued` under `PUBLIC_WRAPS_PENDING` between them and
  never `mined` at a receipt, then `consumed` with the three; **a restart after the first receipt:** the lane reads
  one send from the store, makes at most two more, and the job's state is the one before the restart; a restart
  after the third send makes no fourth; **a restart with the third send in flight:** `queued` under
  `PUBLIC_WRAPS_PENDING`, not `dead` before that send's receipt; **expiry with a send in flight:** not `dead`
  before the receipt, `consumed` if the send completed the wraps; **a cancel with a send unsettled:** `409
  TOO_LATE`, the job unchanged, and accepted once every send is settled; six put-backs under
  `PUBLIC_WRAPS_PENDING` at the default `max_attempts`: `queued`, not `ATTEMPTS_EXHAUSTED`; **a cancel racing a
  send's journal:** either `cancelled` with zero sends, or the row journaled and the cancel `409 TOO_LATE` (a send
  row is journaled only for a job `leased` in the same store transaction); a simulated `VersionNotYetUsable` after one send: `dead`
  with that error and the send's hash; the second read on the simulation's endpoint and block (a second read one
  block behind is not answered as zeros); a cap under one reserve: refused with the simulated `PublicWrapGasLow`,
  nothing sent; a race lost: `consumed` although the send reverted; another revert not resent, the job `dead` with
  that error; one in flight under concurrency; every state a job passes through is an edge of
  `tests/api/transitions.json`, which the task does not edit.
- [ ] **Step 2:** G-node. Mutants, after the commit: **M17** (with the form "the target check skipped for a relay
  inner call", killed by the row above), **M35** (with the spec's forms of 2026-12-07: the first read's places answered, the send count in memory, the
  job `mined` at its first receipt, the job `dead` while one of its sends is `signed` or `broadcast`, a
  cancel accepted while a send is unsettled, a send row journaled for a job not `leased`, the second read not tied
  to the simulation's endpoint and block, a put-back counted as an attempt), **M40** (its estimate half). Docs:
  `job-api.md` call table row, the refusal `PUBLIC_WRAP_ADDRESS_MISMATCH`, the waiting reason
  `PUBLIC_WRAPS_PENDING` and the direct job's states, **NODE-JOB-0007's cancel table** (the `409 TOO_LATE` row of a
  direct job with a send unsettled) and the states table's expiry and attempt rows (the wait past `validUntil`,
  the put-back that counts no attempt), the `open_factory` kind; `submit-lanes.md` the third exception to NODE-LANE-0023's form;
  `ops.md` the operators' note of PWR-0014 (flag, cap sizing, the relay-fee note); `node.example.toml` the flag (no secret).
  Each section BUILT only where code and tests exist. Commit.

**As built (2026-12-14):** the lane rows ran on the lane harness, whose jobs arrive by the legacy pull path; the
cancel rows, the put-back row and the journal race ran on the node store and the own queue, where those rules live
(spec PWR-0014 step 4, "Where these rules hold": not claimed for a pull-path job). Follow-up F1 below.

### Task A8: the SDK, bindings and CLI (PWR-0015)

**Starts from:** A5. **Waits for:** nothing for what is listed; `AUDITOR_BLIND_TO_POOL`, the `pool` request field and
the read of `poolOn()` are B2; the `mode` bytes of the create-token builder are Part S's (PQZ L2 Task 3); the whole
relay-fee send, `not_now(relay_limit)` included, is the SDK relay plan's (spec PWR-0015, "The SDK's sends are two").

**As built (2026-12-14), and where the rest is built.** A8 built the read, the action with the payer's own
transactions, the results, the defaults, the facts, the warnings, the label, the bindings and the CLI. Three parts of
the list below were not built, and the spec now places each:

| Part | Status | Built where |
|---|---|---|
| the node's plain job as an SDK send | not specified; open point 3 for the owner | not an SDK send: the direct row is posted by a namespace's client through the job API (SPECIFIED at the node, built on branch `public-wraps-build`, not merged, A7); an SDK send needs a door that takes the job, the owner's ruling (open point 3) |
| the relay-fee send | SPECIFIED | the SDK relay plan (not written; open point 2), with the node's exact-`gas_limit` rule and fee quote |
| `not_now(relay_limit)` | SPECIFIED; the result type names it (built on branch `public-wraps-build`, not merged, A8), no path returns it | the SDK relay plan, with the send it belongs to; M36's two relay forms (a relay job handed over although its simulation failed; the step-down applied to a relay) run there |

**`UNDERLYING_FEE_ON_TOP` (2026-12-14).** A8 built the refusal of the creation, from the request's record. The spec's
rule is the wrap, into any wrap (PWR-0015, "Where it applies"); that half is B2's. The creation's refusal stays
as built.

**Required properties:** PWR-0015 as written for: `public_wraps(chain, underlying) -> PublicWraps` (named places; node list
per ARCH-POS-0015; every non-zero answer checked against `public_wrap_address`, a mismatch refused);
`create_public_wraps(chain, underlying, wrap_kind)` (PWR-0005's loop, three sends at most; the send: the
transaction itself with a native account (the other sends are placed by the as-built table above); the senders' rules 1 and 2 of PWR-0013: the direct-send limit, the
balance lowering it, the step-down for a client's own direct transaction only, an empty revert counted as out of gas);
the per-`d` results table with each mapping, `no_precompile` and `no_key_kind`
confirmed at ample gas (`no_key_kind` for either kind: `0x0141`, `0x0142`); after a simulated
`PublicWrapsComplete` the places of a second read; the default `d`; the default `wrap_kind`, decided with `d` as a
pair, with its reason; under the majority option the two deciding reads as agreed reads at one block (CLI-RPC-0005),
the deciding call sent to every endpoint with one explicit gas limit (2^24, or the chain's `tx_gas_cap` or block gas limit where lower; never a lane's cap, a balance or a caller's choice) and one fixed sender (a constant of the SDK, the zero address, never the user's
account), its compared value "success, or the revert's data"; a read with no answer of the chain (a transport
failure, `EndpointNoMajority`) returned as its error with no default kind; the simulation and the second read as
one logical read, which rests on the simulation's endpoint under the majority option too; the facts a wallet shows; the warnings `RELEASE_DEPRECATED`, `RATE_MISMATCH`; the one refusal
`UNDERLYING_FEE_ON_TOP`; the label rule; the wording. No gas figure in SDK code (the reserve is
read from the release). The binding surface: the two calls added to `binding_list.rs`, which `binding.rs` (UniFFI)
and `wasm/js.rs` read, with `tests/binding.rs` holding that list equal to the exported calls. **The Dart surface is
not read from that list:** flutter_rust_bridge scans the SDK itself and its generated Dart and Rust files are
committed, so they are regenerated (`SCAAS_GEN=dart clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh`, then
`--check`) and the generated Dart is shown to hold the read and the action. And a CLI read and action with the
SDK's names.

- [ ] **Step 1 (red):** spec §10's SDK list except `AUDITOR_BLIND_TO_POOL` and `mode` (B2), on mocked RPC and the stub
  release's revert data; the wording check with a planted "official" string as its positive control. Named here so
  the red list is explicit (the spec's rows of 2026-12-07): **the second read** (three zeros read first, the wraps
  completed before the simulation: three `exists`, no `not_possible(decimals)`); **no majority, no default** (two
  endpoints, one failing or one answering `SelfTestFailed` against the other's creation: `EndpointNoMajority` and
  no default kind, never `zether`; two honest endpoints with different `eth_call` gas caps, each holding one
  creation, agree); **the second read's block** (a second read answered one block behind the simulation is not
  returned as zeros); **the pair** (only the PQZ `d = 0` wrap made, a newer kind 5 release inside its
  notice, an 18-decimal underlying: `(zether, 6)`); **the refusal** (an underlying recorded as charging a fee on
  top: `UNDERLYING_FEE_ON_TOP`, nothing built; the same underlying without the record proceeds).
- [ ] **Step 2:** G-sdk, the bindings' checks. Mutants, after the commit: **M36, M37** (without its
  `AUDITOR_BLIND_TO_POOL` form), **M40** (SDK half), **M45**. Docs: `docs/clients/scaas-sdk.md` the public-wraps section, BUILT for what is built.
  Commit.

### Task A9: deploy and the anvil e2e

**Starts from:** A7 and A8 (Step 1 sends through A7's node row). **Waits for:** nothing. The deploy to a chain is the
owner's reset.

**Required properties:** `OpenFactoryLib` is deployed, linked, Blockscout-verified and in the books as
`open_factory_lib` today; what is new is that the larger library of A1 passes through that path unchanged (its
deploy's fit, the link, the verify list); the deploy self-check calls `publicWraps` and expects six zeros (PWR-0016); no script creates a
public wrap; kinds 3 and 5 enabled as today's deploy does (`setTokenKindEnabled`), else stated. The router release,
the fourth registry library, the pool libraries, the sink key and the kind 4 / 5 publish-order check in the same
script are the pool plans' (controller call 8); A9 adds the self-check only. **No factory of this branch goes to a
shared chain from a tree with `MAX_DEPS` = 4** (spec "Build when"; the cap's move to 5 is Zether L2 Task 13): such
a factory could not publish the Zether pool release. The branch reaches `dev` after both pools (owner 2026-12-06),
so the owner's reset runs from a tree that holds the cap at 5.

- [ ] **Step 1:** the node-e2e / anvil deploy (deploy changes need e2e before merge): the factory deploys and links;
  `createPublicWraps` on today's releases reverts `PublicWrapUnsupported` through the node row (flag on), the job
  refused by name, nothing sent (on a tree whose releases carry the hook this row needs a hookless fixture release:
  B6). **Step 2:** `test_deploybook.py` and the deploy tests green. Commit.

### Task A10: Part A's checkpoint (no round gate, no merge)

- [ ] Each A task has run its own suites at the default set, its mutants and every pin it moves. Record
  `runs/2026-12-04-public-wraps-a-summary.txt` (`step | commit | rc | counts`). An early Fable review of Part A is
  optional (controller call: none; the round's review is B7). The full matrix waits for B7 (branch strategy item 4).

### Follow-ups of Part A (spec text of 2026-12-14; none blocks Part B)

- [ ] **F1, the store's rules through an EVM lane (PWR-0014 step 4).** **Waits for:** an EVM chain served by the
  node's own queue ([NODE-JOB-0010](../../node/job-api.md#NODE-JOB-0010)) and, for its last row, the own queue
  scheduler's attempt-cap and deny edges (not built); both the node plan's, no task of this plan.
  **Required properties:** for a direct job whose row the node store holds, run by the EVM lane: a cancel while a
  send row is unsettled answers `409 TOO_LATE` and the job is unchanged, and is accepted once every send row is
  settled; six put-backs under `PUBLIC_WRAPS_PENDING` at the default `max_attempts` leave it `queued`; a cancel
  racing the send's journal ends `cancelled` with zero sends or `409 TOO_LATE` with the row journaled; the attempt
  cap and a deny entry do not end it while a send row is unsettled. **Tests:** those four rows on the lane harness
  with a store-backed job, each with its control (the same cancel with no send row is `cancelled`; a put-back
  under another reason counts; the race run in both orders, the cancel first leaving no row and no send, the
  journal first leaving the cancel `409 TOO_LATE`; the same job with no send row is ended by the cap and by the
  deny entry); the M35 forms of A7 for them re-run against the lane.
- [ ] **F2, the reason of a reverted send (PWR-0014 step 3; spec review R-8).** **Waits for:** nothing; tests and
  a mutant only, no change of the lane. **Required properties:** after a send that reverted, a head simulation
  that reverts ends the job `dead` with that decoded error and the send's hash; one that succeeds ends it `dead`
  naming the send's hash with no decoded error; no call is made at the receipt's block. **Tests:** the first case
  as a new row beside `a_public_wraps_job_ends_by_the_simulation_after_its_send` (which holds the second), the
  mocked RPC failing any `eth_call` pinned to the receipt's block. G-node. Mutant **M35**, a new form: the lane
  replays the call at the receipt's block and names its answer as the job's error.

---

## Part B — needs the pool releases (branch `public-wraps-build`)

**Common wait:** Part A done; the named pool commit merged into `public-wraps-build` (branch strategy item 3). One
release of kinds 3 and 5 carries the pool and the hook together (spec "Build when"); PWR-0012's remainder rule is in
`dev` (core-l0 T2d). A B task reads an interface only at the commit of the L2 task that fixes it and assumes nothing
that commit does not hold.

### Part B against the pool L2 plans

"PQZ L2" and "Zether L2" are the two plans of § "Where the pool stands"; Part S is PQZ L2 Tasks 2, 3, 25 on
`pool-shared`.

| Task | Built by the pool plans (not here) | What stays here | Takes (branch at the L2 task's commit) | Interface it reads, and the task that fixes it |
|---|---|---|---|---|
| B1, PQZ half | PWR-0001 / PWR-0002 as PQP-0001 / PQP-0002: the field (PQZ L2 Task 3), the resolution, the op 15 probe and `ProbeGasLow` (Task 6), the sink check (Task 7); their creation gas pins | spec §10 test 21's PQZ rows on the built release, with the spec's mutants | `pqz-pool-l2` at **PQZ L2 Task 7** | `poolOn() → bool`, `poolConfig() → PqzPoolConfig`, `PoolUnsupportedSet()`, `PoolUnsupportedOnThisChain()`, `IOpenFactory.ProbeGasLow(uint256)`, the stand-in's `setPoolSelftest(bytes32, uint256)`, `PqzMock._mockPoolSelftest(bytes32)` (Task 6); `poolSink()`, `PoolSinkKeyMismatch()`, `ENV_PQZ_POOL_SINK`, `script/pqz/PoolSinkKey.sol` (Task 7); `PqzSet.HAS_POOL`, `POOL_SELFTEST` (PQZ L0 Tasks 4, 21) |
| B1, Zether half | PWR-0001 / PWR-0002 as ZAP-0001 / ZAP-0002: the field (PQZ L2 Task 3), the probe and `probeGas()` (Zether L2 Task 11), the fifth env dependency (Task 13), the resolution and `poolOn()` (Task 14) | test 21's Zether rows on the built release, with the spec's mutants | `zether-pool-l2` at **Zether L2 Task 14** ("this commit fixes the interface the public-wraps plan's Task B1 (Zether half) reads") | `isSupportedOnThisChain() → bool`, `probeGas() → uint256`, `error ProbeGasLow(uint256 gasLeft)` in `IZetherPool`, `harness/PoolVerifierTwin.sol` (Task 11); `ENV_ZETHER_POOL = 4`, `MAX_DEPS = 5` (Task 13); `poolOn() → bool`, `poolConfig() → IFactoryToken.ZetherPoolConfig`, `PoolDisabled()`, `PoolKeyDigest(uint8)`, `harness/PoolFixture.sol` with its five-dependency env (Task 14) |
| B2 | the `mode` bytes in `clientkeys`, `ua-rs`, the SDK's create-token builder and the node's `TokenConfig` row, `create_config.json`, the node's `mode: missing` refusal and its mutant, the operators' note (PQZ L2 Task 3) | the SDK's request naming, `AUDITOR_BLIND_TO_POOL`, the SDK's read of `poolOn()` | `dev` holding Part S (**PQZ L2 Task 3**; no commit of the Zether plan) | `IFactoryToken.PqzPoolConfig` / `ZetherPoolConfig`, `ConfidentialConfig.pqzPool` / `.zetherPool` (Task 3); `poolOn()` of each design against a stub until that design's B1 commit is in the branch |
| B3 (kind 3) | the kind 3 release with the pool's `initialize` and first writes, on the test-SRS harness (Zether L2 Task 27's tree) | the hook, PWR-0009 … PWR-0011, `PUBLIC_WRAP_GAS` (kind 3) | `zether-pool-l2` at **Zether L2 Task 27** (its controller call 9; Task 31's release keys are not needed to build B3) | B1's Zether rows; how `initialize` learns the resolved pool state: read from Zether L2 Task 14's commit (`bacf66124` on `zether-pool-l2`), which fixes no return shape this plan may assume; the faces' rows in `script/modules/entries.json`: the pool rows in group `O` (CTR-TOK-0030's Change of 2026-12-06, which replaces the `K` forwarders of Zether L2 controller call 10), the two hook rows in group `K` |
| B4 (kind 5) | the kind 5 pool release: libraries, `LinkClosure` pins, deploy scripts (PQZ L2 Task 27) | the hook, PWR-0009 … PWR-0011, PWR-0019, `PUBLIC_WRAP_GAS` per set | `pqz-pool-l2` at **PQZ L2 Task 27** | B1's PQZ rows; `PqzPoolInitLib.resolve(PqzPoolConfig, uint8 kind, ConfidentialConfig) → bool on` (PQZ L2 Task 6); `poolSelftestGas` and the priced rows of `chain/engine-pqz.json` (PQZ L0 / L1 Task 30, the owner's calibration); the faces' rows: the pool rows in group `O` (CTR-TOK-0030's Change of 2026-12-06, which replaces the wait for PQZ L2 Task 1's grouping), the two hook rows in group `K`; the face is measured with both |
| B5 | — | `public_wrap_config.json` | B3's and B4's commits | `publicWrapGas()`, `publicWrapConfig` (this plan's) |
| B6 | the kind 4 / 5 publish-order check in the deploy script (`test_publishOrder_refusedBeforeSchedule`, PQZ L2 Task 27, its controller call 15: the one guard; its scope by env and the `0x0142` check over the registry line are that task's own since the review of 2026-12-14); the anvil e2e of the Zether release with the release keys (Zether L2 Task 31) | the public-wrap e2e on both; the measured gas rows | `pqz-pool-l2` at **PQZ L2 Task 27**; `zether-pool-l2` at **Zether L2 Task 31** | the deploy scripts as those tasks leave them; the local Nethermind copy with the calibrated pool schedule (PQZ L0 / L1 Tasks 27, 30) |
| B7 | both pool releases reviewed, gated and merged into `dev` by the owner (PQZ L2 Task 28, Zether L2 Task 34) | the round end | `dev` | — |

### Task B1: the pool field's three states, tests only (PWR-0001, PWR-0002)

**Unblocked by:** PQZ half: PQZ L2 Task 7's commit (which needs the PQZ L1 and the owner's calibration merged, PQZ L2
prerequisites 2–4). Zether half: Zether L2 Task 14's commit. Each half lands when its own commit is in the branch.

**Required properties:** none is built here. PWR-0001 and PWR-0002 are PQP-0001 / PQP-0002 and ZAP-0001 / ZAP-0002, closed by the L2
tasks of the table (PQZ L2 Task 6: "the public-wraps plan's Task B1 keeps only its own tests for PQZ"; Zether L2
controller call 9 the same for Zether). B1 shows that the built releases meet the spec's own test 21.

- [ ] Spec §10 test 21 in full, on the built releases, with M33's and M44's positive controls: PQZ half at the four
  sets on the pool's own stand-in `PqzPoolPrecompile` (controller call 4; a test that wants the pool sets `POOL_SELFTEST`, every existing fixture
  is pool off by PQZ L2 controller call 11), Zether half on `PoolVerifierTwin` and `PoolFixture`. A row the L2
  task's own test already asserts under another name is still run here by the spec's number.
- [ ] A row that fails is a finding against the L2 task, fixed on the pool branch and re-merged; no pool source is
  edited on `public-wraps-build` (the stand-in's op 6 setter of controller call 4 is a test file's one tracked hunk).
- [ ] Gates: the new test files' directories at the four sets (PQZ) and at the default set (Zether); no source
  moves, so no size gate and no pin. Mutants **M15, M32, M33, M44** applied to the pool sources through this plan's
  runner, each killed by test 21 (the L2 runners hold the same classes under their own names, e.g.
  `init-failed-probe-read-as-off`, `probe-low-gas-return-false`; a kill there does not count here). **One form has
  no target here** (Codex review X-4): M44's "`CUSTOM` accepted on a release that does not build the kind's pool"
  for the PQZ kinds. PQZ L2 Task 6 removes that case, and Part S's record holds its kill
  (`cfg-custom-accepted-off-*`): B1 reads it from that record, as B2 reads M40's `mode` form, and runs the Zether
  form on the four-dependency env, which keeps a live case.

### Task B2: what Part S leaves of `mode` in the SDK (spec §3 "What moves, by layer")

**Unblocked by:** Part S in `dev` (PQZ L2 Task 3's commit: the struct's final shape and the node's row with `mode`
required). Not by a commit of the Zether plan. **First check, before any edit** (review X-1): that commit declares
`IFactoryToken.ZetherPoolConfig` with the seven fields of ZAP-0001, `depositProofSystem` last (owner 2026-12-06:
the field stays); a struct of another shape is a stop, reported to the controller, because B2, B3's default bytes
and B5's vector would otherwise be built on a shape that moves again.

**Required properties:** the SDK create-token request `pool: "default" | "custom" | "off"`, omitted = `mode = 0` in one
place, over the builder Part S moved; `AUDITOR_BLIND_TO_POOL` decided on the request alone; the pool read from
`poolOn()`, tested against a stub until the design's B1 commit is in the branch and against a token of that commit
after. The warning is returned in the prepared create-token operation the wallet reviews before signing (spec §3).
A failed `poolOn()` read is an error, never "off" (PWR-0002; owner 2026-12-20: no pre-pool release is
considered). **Nothing of the node, of `ua-rs`'s or `clientkeys`'s
encoders, or of `create_config.json`.**

**Added 2026-12-14, the wrap's refusal (PWR-0015, "Where it applies"; spec §11 item 22; not built by A8):** every
operation the SDK prepares that deposits an underlying into a wrap, public or not, takes the client's record of that
underlying as a named request field, as `create_public_wraps` does, and with the record set is refused
`UNDERLYING_FEE_ON_TOP` before anything is built or signed, with no read of the chain and no label. The entries
are, today, `mtxWrap`, `mtxWrapLeg`, `mtxWrapToUA`, `mtxWrapShield`, `mtxWrapOrder`, `mtxAddReserve`.
`op/prepared.rs`'s lists (`QUOTABLE`, `UNMEASURED`) are gas-coverage lists and mark no row as a deposit, so the test
keeps two test-only name lists, deposit and not-deposit, and fails on any row of `QUOTABLE` or `UNMEASURED` that is
in neither or in both (the gas coverage test already holds those two lists complete): a new entry fails it until
it is classified. The read and an unwrap are not refused: an unwrap's request gains no such field
and the SDK keeps the record nowhere. Tested with no RPC answer configured (a request made fails the test).

- [ ] Red first: the SDK `mode` rows of spec §10 (omitted pool → 0; the warning's five negative cases with no chain
  read); `poolOn()` always read on a token of kind 2, 3, 4 or 5: a true read shows the pool, a false read none, a
  reverting read is an error, never "off" (owner 2026-12-20: no pre-pool release is considered, the chain's
  capabilities are the only distinction; the row "a token of a release older than the pool: no pool, no `poolOn()`
  call made" is withdrawn). **The wrap's refusal, one row per deposit entry:** the record set: `UNDERLYING_FEE_ON_TOP`,
  no prepared operation, no signature, no request; its controls: the same request without the record is prepared,
  and after a refusal an unwrap of the same wrap is prepared (the unwrap requests' shape in the binding list is
  unchanged: no record field). G-sdk, the bindings' checks (each deposit request gains a field). Mutants **M37** (its
  `AUDITOR_BLIND_TO_POOL` form, and for the wrap: the refusal a warning; the refusal dropped from one entry, once
  per entry; a new row added to `QUOTABLE` left unclassified, which the classification test must refuse). M40's `mode` form is PQZ L2 Task 3's
  `node-mode-defaults-to-zero`: B2 checks that Part S's mutant record lists it killed and re-runs nothing.

### Task B3: the kind 3 hook (PWR-0008 … PWR-0011)

**Unblocked by:** B1 (Zether half) and Zether L2 Task 27's commit (the kind 3 release with the pool's `initialize` and
first writes, the dearest case PWR-0013 measures, on the test-SRS harness).

**Required properties:** PWR-0008 (`publicWrapConfig`, `publicWrapGas` declared on the face through their
`entries.json` rows, bodies in `ZetherWrappedLib`, no body module: two group `K` rows, a forwarder in the face into
the linked library; the pool's own rows are group `O`, CTR-TOK-0030's Change of 2026-12-06, and are not this task's;
the face is measured with both, and over its line it goes to the owner); PWR-0009's kind 3 column, the symbol probe's
stipend, acceptance rule and 128-byte copy bound; PWR-0010's order, a code-less underlying ending `DecimalsUnreadable`;
PWR-0011 for `creatorId == pad(factory())` only: `PublicWrapNeedsKeyKind(0x0141)` where the env registry has no home
for the Zether account kind, before the pool is resolved, then `PublicWrapNeedsPool`; the token-side errors in
`IZetherToken`; PWR-0013's kind 3 constant: one literal `≥ measured × 1.25`, measured regular +
state with no reservoir in the dearest case of PWR-0013 on the reference underlying, under the lower ceiling. The
measured creation checks the four key digests of the token's options (ZAP-0009) and reads no release key; the pool
struct is Part S's seven-field `ZetherPoolConfig`, written here only as PWR-0009's all-zero default (`mode = 0`).

- [ ] Red first: spec §10 tests 13 (kind 3; `probeGas()` as Zether L2 Task 11 pins it, on the twin; **its comparison
  with the vector file is B5's**, which writes `public_wrap_config.json` from this commit: here the config's fields
  and bytes are asserted directly against PWR-0009), 14, 15, 16, 17, 18 (the pool row, and **the `0x0141` row**: a
  registry fixture without that kind, `PublicWrapNeedsKeyKind(0x0141)` with no record left, `createToken` with the
  same bytes as the control), 19's kind 3 rows with their order (no `0x0141` home on a state whose pool resolves
  off gives `PublicWrapNeedsKeyKind`), and tests 1, **4** and 10 again on the real release. **Test 4 there** (review X-4; the bound of
  PWR-0010 lives in the release's `publicWrapConfig`, which the stub does not have): three separate rows, the array in the order `d` = 0, 2, 6. (i) `D = 2`: `[a0, a2, 0]`. (ii) `D = 0`: `[a0, 0, 0]`.
  (iii) the pair at the bound: `D = 34` gives `[0, 0, a6]` (only `d = 6` has `D − d = 28`; `publicWrapConfig` answers
  empty for `d` = 0 and 2), and `D = 35` (`D − d = 29` at `d = 6`) has no possible wrap, so `publicWrapConfig`
  answers empty for all three and the call reverts `PublicWrapsComplete()`. No row reverts `RateInvalid`. Row (iii)
  is M30's killing test: with the bound at 29 the `D = 35` call reaches `initialize` and reverts there.
- [ ] **10f on the real release, with its outcome order** (review E-1; the stub's rule "any of three outcomes at
  any limit" is not enough here, because the pool's own probe also answers `ProbeGasLow`): over the swept limits,
  `ProbeGasLow` appears only below the lowest limit that gives `PublicWrapGasLow`; from the first limit that
  creates `k ≥ 1` on, **every** limit succeeds with `k` non-decreasing, so no limit reverts a call that had already
  created a wrap (PWR-0005, PWR-0013). **Its control is a fixture, not M34** (Codex review E-9): removing the margin need
  not make a later creation start and run short inside the sweep (where one creation fits under 2^24 the sweep
  goes from refusal to one success and stays there). So M34's form `reserve = measured` is killed by test 13's
  bound, and the sweep's ability to fail is shown on a stub release whose reserve is under its creation's cost and
  whose second creation is reachable: one limit above the first success reverts there, and the test fails. The
  outcomes seen on the real release are recorded in the commit.
- [ ] G-evm, G-size (the release faces against their line; a release over its line goes to the owner). Commit, then
  mutants **M10–M14, M16, M30, M31** (its kind 3 form, killed by the `0x0141` row), **M34** (kind 3). Pins: `PUBLIC_WRAP_GAS` (kind 3) created, with its measured figure in
  the commit; and every pin the hook's code moves, old → new in this commit (§ "Pins that move or are created"),
  the commit message naming the file that holds the PWR-0011 checks as Zether L2 Task 14's `initialize` leaves room
  for them.

### Task B4: the kind 5 hook (PWR-0008 … PWR-0011, PWR-0019)

**Unblocked by:** B1 (PQZ half) and PQZ L2 Task 27's commit. That commit already stands on what the reserve needs:
the calibration's `poolSelftestGas` and priced rows (PQZ L0 / L1 Task 30), the full pqz gate on the final core tree
(PQZ L0 / L1 Task 28: the set constants no longer move), and PQZ L2 Task 1's grouping of the faces' rows.

**Required properties:** as B3 for kind 5 (`PqzWrappedLib`, `IPqzToken`), plus PWR-0011's `PublicWrapNeedsKeyKind(0x0142)`
(home and the home's `verifierOf(0x0142)` answering `PqzSet.PQZL_ID`, core-l0's check, in `dev`) and
`PublicWrapNeedsPqzl()`, in the table's order; `PUBLIC_WRAP_GAS` one literal per set by `PqzSet.NAME`, last arm
`type(uint256).max`, the `n2816-kmax65536` literal the gas that reaches `PublicWrapNeedsPool` × 1.25; measured on
the priced stand-in at the set's costliest recorded schedule, the pool on with its sink pointer stored
(`ENV_PQZ_POOL_SINK`, PQZ L2 Task 7). **If a reserve exceeds the lower ceiling of PWR-0013, stop: the numbers go to the
owner before the release is published.**

- [ ] Red first: tests 13 (per set; the comparison with the vector file is B5's, as in B3; **the selection's last
  arm**: the kind 5 selection reached with a set name that is no set's answers `type(uint256).max`, the row that
  kills M34's last-arm form, which no build of the four sets reaches), 14–19 (19's every row with its exact error
  and the two-fault order; per-set expectations as written), 20 (PWR-0019 on one factory), and tests 1, **4** and 10
  on the real release at the four sets, 10f under the pool stand-in's charging rule (controller call 4):
  - **at the three sets with a pool**, test 4 and 10f as B3 states them (the `D − d = 28 / 29` pair; the outcome
    order and its fixture control);
  - **at `n2816-kmax65536`** (no pool; Codex review X-5) no row expects a created address. Test 4 reads the hook's
    bytes for the `28 / 29` pair directly; a place that reaches `initialize` reverts `PublicWrapNeedsPool` and
    leaves no record; `D = 35` reverts `PublicWrapsComplete`. Test 10: every limit of 10f gives `ProbeGasLow`,
    `PublicWrapGasLow` or, from the reserve up, `PublicWrapNeedsPool` with an empty state diff (spec test 19's
    per-set line).
- [ ] **The face's room** (owner 2026-12-06): the hook's two rows go into the kind 5 face as group `K` rows, beside
  the forwarders of the pool's group `O` rows (CTR-TOK-0030's Change of 2026-12-06); the face is measured with both.
  If the face is over its line with them, stop: the sizes go to the owner, no body module and no other lever is
  taken.
- [ ] G-pqz, G-size. Commit, then mutants **M10–M14, M16, M30, M31** (its kind 5 forms), **M34, M43** (M43 at
  `n2048-kmax1024`). Pins: the
  four per-set literals created; every pin the hook's code moves, old → new in this commit, as in B3.

### Task B5: the release vectors (PWR-0016)

**Unblocked by:** B3 and B4 (each design's half may land on its own).

**Required properties:** `public_wrap_config.json` per PWR-0016 (per release and kind: `publicWrapGas()`, kind 5 per set;
the config bytes for `D` = 18, 6, 2, 0 and each symbol-rule row; equal across sets; **plus the pair at PWR-0010's
bound**, `D − d = 28` with its config bytes and `D − d = 29` with the empty answer, an addition to PWR-0016's rows),
written by a forge test, read by
`ua-rs`, `clientkeys` and the SDK where they read configs. **B5 owns test 13's file-backed assertion** (Codex review
A-8: B3 and B4 run before the file exists): `publicWrapConfig` equals the vector for each `(D, d)`, run on both
releases once the file is written, with one row flipped by hand as its control. The pool `mode` rows are the pool plans' create-token
vectors (`create_config.json`, PQZ L2 Task 3) and are not written again. G-evm / G-pqz as the writer's directory
needs; G-ua, G-ck, G-sdk (the SDK reads the file).

### Task B6: deploy and e2e

**Unblocked by:** B3 with Zether L2 Task 31's commit (the Zether release over the release keys, its anvil e2e); B4
with PQZ L2 Task 27's commit and a local Nethermind copy whose schedule prices every pool row (PQZ L0 / L1 Tasks 27,
30).

**Required properties:** **no second publish-order guard:** PWR-0016's deploy-script check for kinds 4 / 5 is PQZ L2
Task 27's, and B6 shows a kind 5 release with the hook passing through it **in both environment cases of PWR-0016**:
- **an env that names a `PqzKeyVerifier`** (on a chain with this set's precompile; the two refusals by name on any
  other chain are Task 27's own tests, owner rulings 2026-12-14)**:** refused without the schedule (op 15 not answering `POOL_SELFTEST` in a
  mined block), refused on a wrong sink pointer, refused while no `0x0142` list of the env's registry line holds a
  UA (PWR-0016: the walk over the line's enabling generations), accepted
  once one PQZ key has been registered and proven on that registry line; the registration is shown before the
  approval is created;
- **an env that names no `PqzKeyVerifier` (`deps[ENV_PQZ_VERIFIER]` zero)** (PWR-0019's first release; test 20's): accepted on the sink pointer check alone, no
  op 15 asked.

**The guard's two changes are `pqz-pool-l2` Task 27's own** (the op 15 condition scoped to an env that names
a verifier; the `0x0142` check for kind 5 over the registry line), stated there with their tests and mutants
since the review of 2026-12-14 (B-2; was: a request this plan made to that task); B6 edits no guard. Until Task 27's commit holds them,
the cases above that need them are red and B6 waits.
The deploy script makes those checks before it creates the approval of a kind 4 / 5 pool release or deploys it.
An approval or a deploy made by another tool (the SDK's or the CLI's approval entry or native send) takes no
off-chain check; the release's own `validateEnv` refuses its deploy on-chain until the pool schedule is in force
(PWR-0016, "The publish order on-chain"; owner 2026-12-14; `pqz-pool-l2` Task 24b; was: the SDK's entry under
Task 27's guard, withdrawn).
Kinds 3 and 5 enabled. Test 13's reserve rule (`PUBLIC_WRAP_GAS ≥ measured × 1.25`) re-run on the Zether release
over the release keys: a figure above B3's is a stop, old → new with the owner's word.
E2E: node and SDK create the public wraps through the direct row; **the relay case is a node relay job with a fee
signed by the test** (the node's relay job and A7's inner-target rule exist; the SDK's relay-fee flow, its fee quote
and the node's exact-`gas_limit` rule are PLANNED and outside B6, open point 2). Both on anvil (Zether) and on
the local PQZ Nethermind copy (`--memory` capped, removed after; receipts only, no timing). The per-chain gas rows of
release data are measured receipts on those chains (not a calibration); a real public chain's rows are the owner's.

- [ ] **Value through a public wrap's pool against the permissionless `rescue`** (review E-2; a public wrap is the
  one class where anyone may call `rescue` for ever and the pool is always on), one path per kind on a public wrap
  the e2e created, with the real provers: wrap, shield, pool deposit, a stranger's `rescue(U)` moves 0, pool
  withdraw, unshield, unwrap pays `k · 10^(D − d)` in full. Mutant `PW-B6-1` on the release: the leg's `reserve`
  not raised on wrap, killed by the stranger's `rescue` moving value.
- [ ] **No hookless first release on a factory with the entry** (review E-4; a hookless pool release published
  first would make the hook release a later one, under PWR-0017's 7 days). **The check runs before the approval, not
  at publish** (Codex review E-7: `deployTokenImplementation` is open to anyone who holds the approved bytes, so a
  check at publish comes after an approval can be live): from the commit that holds the hook, the deploy script
  refuses to create the approval of a kind 3 / 5 release, on a factory that declares `createPublicWraps`, unless
  the linked candidate answers both hooks (`publicWrapGas()` with one word, `publicWrapConfig` for the reference
  underlying). One test beside `test_publishOrder_refusedBeforeSchedule`
  (`test_publish_refusesHooklessWrapRelease`, with the hook release as its control): a refusal leaves no live
  approval and no catalogue row. Mutant `PW-B6-2`, the check dropped. A9's deploy, on a tree without the hook, is
  unchanged.
- [ ] **The hookless regression keeps a fixture** (Codex review A-10): A9's e2e row (`PublicWrapUnsupported`
  through the node row) cannot hold on releases that carry the hook. B6 runs it against a hookless fixture release
  (the stub's "no `publicWrapGas`" mode, catalogued on the e2e chain) in a deployment of its own; the success case
  runs on a fresh deployment of the hook releases.

### Task B7: the round end (branch strategy item 4)

**Unblocked by:** the anonymity pool, **both designs** (PQZ L2 Task 28 and Zether L2 Task 34 done), in `dev` by the
owner's merges. No half of this branch is merged before that (owner 2026-12-06).

The order below is the rule (Codex review A-6): the CI run is dispatched on the round's **final commit, after that
commit is pushed** ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)); a dispatch by branch name before the push would
test the remote's older head, and every step that edits comes before it.

- [ ] Merge `dev` into `public-wraps-build` by branch strategy item 4's rule (`dev`'s resolution of the pool files,
  this plan's lines re-applied, generated files regenerated, pins re-measured old → new).
- [ ] Fable review per `scaas-review` (every area of ARCH-POS-0022), looped until no P0 / P1 / P2; its fixes are
  commits of this branch.
- [ ] Docs: the token half of CTR-TOK-0032 in `docs/contracts/token-wrappers.md` and the status lines of CTR-TOK-0032 and
  CTR-TOK-0016's Change in `docs/decisions.md` BUILT where code and tests exist, with the commits; G-docs.
- [ ] The local-only runs, on the final SHA: `script/pqz/at-set.sh --clean others sensitive` and
  `script/pqz/at-set.sh --clean others modules` (CI leaves `test/modules` out of its non-default cells, so the
  local `modules` scope holds them), the local-only node e2e, the anvil deploy e2e and the Nethermind copy.
- [ ] The secret scan of the outgoing diff, then, on the owner's word, the push of that explicit SHA.
- [ ] The round's full gate **once**, on that pushed commit: CI `gh workflow run ci.yml --ref public-wraps-build -f
  full=ci-full` (every forge directory, the set-sensitive tests at the four sets, node and e2e, clients, vectors).
  Record `runs/<date>-public-wraps-summary.txt` with the run's `headSha`, which must equal the PR head. Any edit
  after it restarts the local runs and the dispatch.
- [ ] PR into `dev` on the owner's word. The release stays **UNAUDITED** until an AI audit round covers it at its
  commit (ARCH-POS-0014).

## Mutants by task

| Task | Mutants |
|---|---|
| A1 | M20, PW-A1-1, PW-A1-2 |
| A2 | M19 (three forms, each by a row of A2's own harness) |
| A3 | M1–M9, M18, M21–M29, M38, M39, M41, M42 |
| A4 | M41 (relay replay) |
| A5, A6 | PW-A5-1 … PW-A5-5 (and their JS twins) |
| A7 | M17 (direct and relay inner target), M35, M40 (estimate) |
| A8 | M36 (less its two relay forms: the SDK relay plan's), M37 (less `AUDITOR_BLIND_TO_POOL`), M40 (SDK), M45 |
| B1 | M15, M32, M33, M44 (on the pool sources the L2 plans built; M44's PQZ pre-pool form read from Part S's record) |
| B2 | M37 (`AUDITOR_BLIND_TO_POOL`; `UNDERLYING_FEE_ON_TOP` at the wrap) |
| Part S (PQZ L2 Task 3) | M40 (`mode`), as `node-mode-defaults-to-zero`; read from its record by B2 |
| B3 | M10–M14, M16, M30, M31 (the `0x0141` form), M34 (kind 3) |
| B4 | M10–M14, M16, M30, M31 (the `0x0142` forms), M34, M43 (kind 5) |
| B6 | PW-B6-1, PW-B6-2 |

All 45 spec mutants are placed; none is dropped. Two forms are run by Part S, where their code is built: M40's
`mode` default, and M44's `CUSTOM` on a PQZ release that builds no pool.

## Pins that move or are created

| Pin | Task | Old → new |
|---|---|---|
| `size-baseline/factory.json` `OpenFactory` | A1, A2, A3 | 34,712 → built (recorded per task) |
| `size-baseline/factory.json` `OpenFactoryLib` | A1 | new row (1,610 today → built) |
| `test/v2/layout/OpenFactory.json` | A1, A2 | new (`_rec` slot 8 … `_firstVersion` last) |
| creation gas pins (`createToken`, every kind, every set's sensitive tests) | A1, A3 | old → new (about +7,900 regular) |
| `test/vectors/sdk_gas/` `gov_router_mtxCreateToken_*` rows, `clients/scaas-sdk/gas/reference/` | A1, A3 | old → new, regenerated |
| `test/vectors/selector_audit/OpenFactory.json` | A3 | one row added |
| `createPublicWraps` three-created gas (10h) | A3 | new |
| `PUBLIC_WRAP_GAS` kind 3; kind 5 per set | B3, B4 | new, with the measured figure |
| `script/modules/entries.json` (two hook rows per wrapped face, group `K`) and `script/modules/face_abi.json` (the token-side errors), both edited by hand; the faces | B3, B4 | rows added; the faces regenerated |
| `size-baseline/` (`zether.json`, `pqz.json`): `ZetherWrappedLib`, `PqzWrappedLib`, the kind 3 and kind 5 faces | B3, B4 | old → new |
| creation gas pins and `test/vectors/sdk_gas/` rows of every kind whose bytecode the PWR-0011 checks move: kinds 3 and 5 always; kinds 2, 10, 11 or 4, 12, 13 as well if the checks sit in a library those kinds link (`ZetherLib`, `PqzStateLib`), at the four sets where set-sensitive | B3, B4 | old → new; the commit names the file |
| every pin, size row and generated file after a merge | branch strategy items 2 – 4 | regenerated; old → new on the merged tree |

Moved by the pool plans, not here (listed so no B task moves them twice): every kind's creation gas pins with the
wider `ConfidentialConfig` (PQZ L2 Task 3); the kind 4 / 5 creation pins with one op 15 call more (PQZ L2 Task 6);
the Zether kinds' pins and `LinkClosure` rows (Zether L2 Task 14); `OpenFactory`'s size row with `MAX_DEPS` (Zether
L2 Task 13); `probeGas()` (Zether L2 Task 11).

## Review of the reconciliation

Round 1 (2026-12-06; Fable, areas A the plan and Part A, X cross-layer against the pool L2 plans, E adversarial;
approve with fixes, no P0, no P1; plan text only, nothing built, UNAUDITED). Fixed in this revision: A-1, A-2
(controller call 7: three sources at the pre-move commit, a scope after A2, fail closed, artifacts under
`cache/test-fixtures/premove/`), A-3 (the audit row in A3), A-4 (M19's formula rows in A2), A-5 (the SDK gas rows,
A2's size row), A-6 (commit, then mutants), A-7 (gate recipes, A9's start, the binding list); X-1 (the seven-field
`ZetherPoolConfig`, by the owner's later ruling), X-2 (two stand-ins, one owner each), X-3 (the after-merge rule),
X-4 (test 4 on the real releases, the bound's vector rows), X-5 (the `calldata` and `answer` columns), X-6 (the
pins B3 / B4 move), X-7 (app cores PLANNED; the `decisions.md` status lines), X-8 (references); E-1 (10f's outcome
order on a real release, M34's positive control), E-2 (value through the pool against `rescue`), E-3 (the relay
inner target), E-4 (no hookless first release once the hook exists).

Round 2 (2026-12-06; Fable, the changed rows only; 19 of 19 round-1 rows fixed, the owner's rulings stated
correctly; one P2 and three P3 new, no P0, no P1). Fixed in this revision: R2-1 (the pre-move build runs inside each
set lane, by a call A1 adds to `script/pqz/lanes.sh`), R2-2 (re-anchoring limited to the two factory sources and
detected by the test), R2-3 (test 4's three rows written apart), R2-4 (the stand-in's op 6 setter tracked through
later merges, the kind 5 reserves measured again).

Round 3 (2026-12-06; Fable, R2-1's row; approve, no P0, P1 or P2; one P3). Fixed in this revision: R3-1 (the
`mutants` lane builds the pre-move factory by the same rule as the other scopes). The review is closed: no P0, P1
or P2 is open. Plan text only; every line it plans is UNAUDITED until built and covered by an AI audit round.

Codex round (2026-12-07; Codex, areas A, X and E, on the plan at `0441de5fe`; every row checked by a fresh Fable
agent, [ARCH-POS-0037](../../decisions/ARCH-POS-0037.md): no P0, no P1; of 20 distinct rows reported P2, 12 confirmed, 6
wording, 2 rejected; plan text only, UNAUDITED). Fixed in this revision: A-1 (the `returned` column and the two
decoders), A-3 (the stand-in's self-test on the charge), A-4 (M41's replay named), A-5 and A-6 (B7's order, its
local commands), A-7 (`face_abi.json` merged by hand, the faces' ABI assertion), A-8 (B5 owns the file-backed
assertion), X-2 (groups `O` and `K`), X-4 (M44's PQZ pre-pool form from Part S's record), X-5 (B4 at the set
without a pool), X-7 (B6's relay case), X-8 (the pin files' names after ARCH-POS-0041's split), X-11 (the kind 3
key-kind check in B3), X-12 and X-13 (A7's second read, its states and the restart row), X-14 (A8's cases named),
X-15 (B6's two environment cases and the request to PQZ L2 Task 27), E-7 (the hook check before the approval);
and the P3 rows A-10, A-11, X-10, X-16, E-9, E-14. Rejected, no change: A-2, X-3, A-12. The steps the spec's own
Codex fixes need (spec §11 item 21) are in the same tasks. A fresh Fable re-review of the changed text follows.

## Open points for the owner

Closed since 2026-12-04: "no L2 plan exists" (both exist, § "Where the pool stands"); "where PWR-0001 / PWR-0002 are
built" (the pool L2 plans and Part S, ARCH-POS-0031's Change of 2026-12-05; B1 is tests only, B2 the SDK's remainder);
the split merge and the kind 5 hook rows (owner rulings 2026-12-06, at the top).

1. **Conditional:** if `OpenFactory`'s margin falls below 1 KB after A3, or a release face exceeds its line in B3 / B4
   (for kind 5 with the hook's rows in the face: the owner's ruling 2026-12-06), or a kind 5 reserve exceeds PWR-0013's
   lower ceiling, the sizes or numbers go to the owner (by the spec's rules). Zether L2 Task 13 also moves
   `OpenFactory`'s bytecode: the margin is read again on the tree that holds it.
2. **The node's generic exact-`gas_limit` relay rule and the SDK's fee-quote read** (spec PWR-0014, PWR-0015) have no plan
   yet; the relay-fee form of a public wrap is complete only when those relay plans are built. The SDK relay plan
   also holds what A8 left of PWR-0015: the relay-fee send of `create_public_wraps`, its result
   `not_now(relay_limit)`, and M36's two relay forms.
3. **An SDK send of the node's plain `createPublicWraps` job** (spec PWR-0015, "The SDK's sends are two"). The direct
   row needs a namespace's grant and door A takes no factory job (PWR-0014), so a wallet cannot post it; an SDK
   send of it is not specified. If a wallet is to use the lane-paid row, the owner rules on a door that takes the job
   (which namespace it is booked to, its bucket and switch, as door A's fee-0 records have); until then a wallet
   without a native account waits for the relay-fee send, and a sponsor's service posts the plain job.
