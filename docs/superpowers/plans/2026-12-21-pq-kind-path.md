# A declared path per PQ verify kind, the live fork gate, Zether without EIP-2537: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the [pq-kind-path spec](../specs/2026-12-21-pq-kind-path.md) (KP-1 to KP-25): a chain row may declare
each PQ verify kind's path (`pqPaths`), fail closed per kind; the deploy checks EIP-2537 and EIP-8037 on the live
chain before any sender sends; classical Zether is refused by name without EIP-2537.

**Architecture:** no file under `smartcontracts/evm/src/` changes (KP-9). The work is in the deploy layer
(`script/deploybook.py`, `script/pq_verifiers.py`, `script/DeployBase.sol`, `../scripts/deploy.sh`, one new gate
module beside `script/forkcheck.py`), one new vector file and its generator, every sender that creates a contract,
and two read paths in the clients (the SDK's per-kind path read; a check of the verifier service's start rule). The
gate is one Python implementation with a command line; every sender calls it before its first send.

**Tech stack:** Python 3 stdlib (deploy scripts, gate, tests, mutant runner); Solidity 0.8.38 / Foundry 1.9.0
(`DeployBase`, forge tests); Node 26 with `@noble/post-quantum` 0.7.1 (the ML-DSA edge rows); Rust 1.100.1
(`pqz-core/ffi/src/bin/fndsa-vectors.rs`, `clients/scaas-sdk`, `scaas-pqz-verifier`, the harnesses); anvil 1.9.0;
the local Nethermind copy (`pqz-core/nethermind/chain/copy.sh`).

**Spec:** [2026-12-21-pq-kind-path](../specs/2026-12-21-pq-kind-path.md), the authority for every rule. Normative
texts: [accounts.md](../../contracts/accounts.md#pq-kind-path), [evm.md `pq-paths`](../../networks/evm.md#pq-paths)
and [`fork-live-gate`](../../networks/evm.md#fork-live-gate), [zether.md](../../contracts/zether.md#zether-no-eip2537),
[scaas-sdk.md](../../clients/scaas-sdk.md#pq-kind-path), [ops.md](../../node/ops.md#pq-kind-path); entries
[NET-EVM-0006](../../decisions/NET-EVM-0006.md), [ARCH-POS-0046](../../decisions/ARCH-POS-0046.md),
[ARCH-POS-0044](../../decisions/ARCH-POS-0044.md), [CTR-UA-0069](../../decisions/CTR-UA-0069.md). This plan states
what each interface must guarantee and how that is tested. It writes no signature: the implementer picks names and
types that satisfy the properties, following the neighbouring code.

**Status:** PLAN (2026-12-21). Written by Opus from the settled spec (ARCH-POS-0036). Reviewed by Fable (area A,
findings A-1 to A-16), verified and fixed by a fresh agent (ARCH-POS-0037). Task 1 done at `97c3a111e`.

## Global constraints

- **No `src/` edit.** Runtime and init bytecode of every contract stay byte-identical and the size gate does not move
  (KP-9). A task that finds it needs a `src/` change stops and reports.
- **Owner rulings of 2026-12-21, applied as requirements** (the spec's §10, closed):
  1. A declared `precompile` address may equal a Draft EIP's number (EIP-8355's `0x12`, `0x13`, `0x14`). The profile
     check has no Draft-number case; KP-21 and KP-22 hold for it as for any address (CTR-UA-0069's Change).
  2. A declared kind that does not fit the chain's budget is not installed, as built, and the deploy JSON records
     `<kind>_path` `not installed` with the cap and the budget (KP-3).
  3. `forkcheck.py`'s check (4) is a throwaway older-fork anvil, no deploy target: the gate does not bind it, and it
     stays on the completeness list's "no deploy target" list.
  4. The EIP-8037 slope window is 1,400 to 1,700 gas per runtime byte, both ends inclusive, compared in integers:
     4,200,000 ≤ E2 − E1 ≤ 5,100,000 for R1 = 1,000 and R2 = 4,000. Only the owner widens it.
  The spec's items 1, 2 and 4 stand as written (KP-21 and KP-22 run by the deploy, the wrappers unedited; no keep
  commitment; a flag on a declaring row refused).
- **Stop and report to the owner with numbers, never work around:** a Nethermind slope outside the window (Task 1);
  an edge row the generator cannot produce (Task 10, with its attempt count); a red in the verifier service's start
  check (Task 17: its fix is PLANNED by the spec, not in this round).
- **Named refusals, zero sends.** Every refusal of this plan is a named error (`CHAIN_ROW_PQ_PATHS`,
  `PQ_FLAG_WITH_PATHS`, `PQ_PROBE_FAILED <kind>`, `PQ_WRAPPER_MISSING <kind>`, `PQ_PRECOMPILE_HAS_CODE <kind>`,
  `PQ_EDGE_FAILED <kind> <row>`, `FORK_NO_EIP2537`, `FORK_NO_EIP8037`, `ZETHER_NO_EIP2537`), and a test asserts zero
  sends (the counting RPC stub's send count, or the sender's nonce on an anvil) on each refusal before a send.
- **KP-8: a row without `pqPaths` behaves as today, bit for bit.** Every existing test of `UADeploy.t.sol`,
  `test_pq_verifiers.py`, `test_deploybook.py`, `e2e.py --self-test` and `test_mldsa_on.py` runs unchanged in what it
  asserts; the SCaaS testnet row's wrapper addresses are compared before and after (Task 12).
- **Interfaces as properties.** The new module's file name, its command line and the send-site list's file name are
  fixed below because other tasks call them; every function name and argument shape is the implementer's.
- **Mutants** through `scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)): one runner
  `runs/2026-12-21-pq-kind-path-mutants.py` on `runs/mutants_lib.py`, one list per task in
  `runs/mutants/pq-kind-path/<task>.py`, each mutant naming the test that must kill it. A surviving mutant is a
  finding. A red test is seen red before its code and the red line goes into the commit message.
- **Machine.** Heavy commands through `scripts/capped`, foreground, never inside `timeout`. Docker bypasses
  `capped`: the copy's compose limits memory per node. The copy uses `COPY_SUBNET=10.76.25` (or `10.76.23`),
  **never `10.76.24`**, its own `COPY`, `COPY_PROJECT` and `COPY_PORT`; `copy.sh down` after each run, **never
  `-v`**, never a wipe of another copy's data. The live testnet stack, its containers and its RPC port are not
  touched. No timing or calibration run.
- **Commits** by explicit path (`git commit --only -- <paths>`), no push, the trailer of the brief.

### Gate recipes

- **G-py:** from `smartcontracts/evm`, the task's `python3 -I script/test_<x>.py` (CI runs every
  `script/test_*.py`).
- **G-forge:** from `smartcontracts/evm`, `../../scripts/capped forge test --match-path <the task's test files>`;
  `--ffi` for the `test_sender_*` cases.
- **G-size:** `T=$(mktemp -d); ../../scripts/capped forge build src --sizes --json > "$T"/sizes.json; python3
  ../../scripts/size_gate.py "$T"/sizes.json size-baseline` (unchanged figures: the evidence of KP-9).
- **G-src:** `git diff --name-only 46b842c52..HEAD -- smartcontracts/evm/src smartcontracts/evm/foundry.toml
  smartcontracts/evm/remappings.txt` prints nothing (no input of the contracts' bytecode moved).
- **G-docs:** `python3 scripts/docs_check.py check`, `… paths`, `python3 scripts/decisions_split.py --check`,
  `python3 scripts/features_table.py --check`, `python3 scripts/test_docs_check.py`.
- **G-fmt:** `scripts/format.sh --check` over every language touched.

## Review focus

The input classes the spec implies and no KP test names; each line's test is added to the task named.

1. **A `pqPaths` object with a duplicated key** (a kind twice, or `path` twice in one entry): Python's `json` and
   forge's `vm.parseJson*` both keep the last value and neither reports the duplicate (forge 1.9.0, checked
   2026-12-21: `{"a":1,"a":2}` reads `a` = 2 and one key), so forge cannot refuse it. The Python readers refuse it by
   name (`CHAIN_ROW_PQ_PATHS`): the table check, and the same function over a run-time profile wherever one is read
   before forge (`deploy.sh evm` where it loads `PQ_TEST_PROFILE`, both arms of `UA_GEN_BOOK`; the chain step). Task 8,
   Task 11.
2. **Address case.** A declared address in mixed or checksum case and the same address in lower case are one
   address: "two kinds at one address" catches them, and the wrapper address is the same in Python and Solidity for
   either spelling. Task 8, Task 12.
3. **A declared address equal to a Draft EIP's number** (`0x…12`) passes the profile check and still meets KP-21
   and KP-22 at the chain step (owner ruling 1). Task 8, Task 11.
4. **The gate's `from` with no balance.** `eth_estimateGas` names the run's sender, which on a fresh harness key
   may hold nothing before funding: the gate's answer must not depend on it. Task 1 records Nethermind's estimate
   for an unfunded `from`; Task 3's anvil case runs the gate from an unfunded address.
5. **The gate's nodes are another chain.** A node of the gate's list whose chain id or block-0 hash differs from the
   chain the entry sends to is refused by name before either check, never counted as a verdict
   ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): no mixing). Task 3 (a stub node of another chain), Task 4
   (`deploy.sh evm`'s gate list equals the list its chain step reads, and its chain matches `NET`'s id and block 0).

## Group ends ([ARCH-POS-0043](../../decisions/ARCH-POS-0043.md))

- **Group A, the live fork gate:** Tasks 2 to 6. Ends at Task 6; Task 7 runs its group end.
- **Group B, the declared path and Zether's name:** Tasks 8 to 14. Ends at Task 14 (the last task that edits deploy
  code before Task 19, which needs settled deploy code); Task 15 runs its group end.
- **Group C, the clients:** Tasks 16 and 17. Ends at Task 17; Task 18 runs its group end.
- **The round's end:** Task 21.

Streams: Task 1 first, alone. Groups A and B run one after the other (both edit `pq_verifiers.py` and `deploy.sh`).
Group C touches only `clients/scaas-sdk/` and `scaas-pqz-verifier/` and may run beside A and B, one `capped` slot.

---

## Task 1: The EIP-8037 estimate probe on Nethermind (R2-6) — may stop the plan

Before any code of the gate. Output: `smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe-nethermind.txt`
(the date is the run's).

**Files:** Modify `smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.sh` (an option to run against a given
RPC instead of starting anvil, sizes 1,000 and 4,000 only in that mode); create the run record.

Done at `97c3a111e`: `E2 − E1` = 4,627,300, inside the window; the block parameter accepted; an unfunded `from`
answered alike. The plan goes on.

- [x] **Step 1: the harness option.** With a given RPC the script starts no anvil and asks, per size, the estimate
  with `from` and `data` only, then the same with the head's block number as the block parameter, then once more
  from an address that holds nothing (review focus 4). The receipt column stays when the run's key is funded (the
  copy's throwaway signer key, read from the copy's `signer.json`, never printed); without it the column says so.
  The anvil regimes are unchanged (run them once: the five regimes' figures equal the committed record).
- [x] **Step 2: the copy.** `COPY=<repo>/scratchpad/kp1-copy COPY_PROJECT=kp1 COPY_PORT=<free> COPY_SUBNET=10.76.25`
  `copy.sh init`, `copy.sh genesis0 <engine-pqz.json>`, then `python3 -I smartcontracts/evm/script/onchain/copygen.py
  <copy dir>` (the Amsterdam transitions, `eip8037TransitionTimestamp` among them: without it the copy charges no
  EIP-8037 state gas; the record's command list), `up` with the image the
  latest copy run used (`scaas/nethermind-pqz:2.2.0-pooll2-n2304-kmax4096`, the one Task 19 uses); record the image
  id, the client version (`web3_clientVersion`), the genesis hash and the block gas limit.
- [x] **Step 3: run** the harness against the copy's RPC under `scripts/capped`, then `copy.sh down` (no `-v`).
- [x] **Step 4: read.** Record E1, E2, `E2 − E1`, the slope, whether the block parameter was accepted and gave the
  same figures, the unfunded `from`'s answers, and the receipts. **If `E2 − E1` is outside 4,200,000 to 5,100,000,
  or the node refuses the block parameter, or an unfunded `from` is refused: stop the plan here** and send the
  record to the owner with its numbers; no gate code is written and the window is not moved.
- [x] **Step 5: commit** the harness change and the record.

## Group A: the live fork gate (KP-23 to KP-25)

### Task 2: The send sites, classified (KP-23's list), with the completeness test

**Files:** Create `smartcontracts/evm/script/send_sites.json` (the list) and `smartcontracts/evm/script/test_send_sites.py`;
modify `.github/workflows/ci.yml` and `.github/ci_changes.py` (A-15).

**Required properties.**
- **The unit is the send site:** every place outside any `legacy/` directory that broadcasts a forge script or
  sends a raw or signed transaction to an EVM chain. The scan's patterns are listed once in the test (at least
  `--broadcast`, `cast send`, `forge create`, `eth_sendRawTransaction`, `eth_sendTransaction`, alloy's and the SDK's
  send calls, `send_raw_transaction`); a site is keyed by its path and the stripped text of the matched line, with a
  count where one text repeats, so `deploy.sh` counts once per arm.
- **Each site on exactly one list,** with its reason: `gated` (the spec's KP-23 entries, each naming the entry
  that gates it: a site reached only through `deploy.sh evm` names that arm), `calls only` (sends to deployed
  contracts, creates none: `clients/scaas-rpc/tests/anvil.rs`, `docker/e2e.py`'s own raw sends,
  `scaas-node/src/submit.rs`, `scaas-rpc`, unless the scan finds a creation there), `no deploy target` (the stub
  servers, `runs/` harnesses, `forkcheck.py`'s check (4): owner ruling 3).
- **Both ways:** the test fails on a site on no list, on a site on two, and on a listed site that is gone. A
  `calls only` site whose line creates a contract (`--create`, `forge create`, a creation transaction without `to`)
  fails the test.
- **CI runs the test on any change that can add a send site:** today `script/test_*.py` run in `contract-evm`,
  which `ci_changes.py` selects only for `smartcontracts/evm/` and three client paths (`ci_changes.py:59`), so a
  broadcast added under `scaas-node/tests/` or `clients/` would not run it. The test (a static scan) runs in an
  always-on job; a test of the CI layout shows that job runs it whatever paths changed (e.g. a change under
  `scaas-node/tests/` alone).
- The spec's list was read at `c793a1fd1`: a site found here that the spec does not place is classified by the
  spec's own three rules and named in the commit message; a site that fits none stops the task.

- [ ] **Step 1 (red):** the test over the empty list: every site found is "on no list". Seen red.
- [ ] **Step 2:** classify every site; the test green.
- [ ] **Step 3: mutants:** one `gated` site deleted from the list (gone-site direction is the scan's: "on no
  list"); a fabricated site added (the "gone" direction); a `forge create` line moved to `calls only`; one scan
  pattern removed (a known site falls out: the test names it).
- [ ] **Step 4:** G-py; commit.

### Task 3: The gate, one implementation (KP-23, KP-24, KP-25)

**Files:** Create `smartcontracts/evm/script/fork_live_gate.py` and `smartcontracts/evm/script/test_fork_live_gate.py`.

**Interfaces.** Produces: a function the Python senders import (node list, the run's sender address, the agreement
mode, the expected chain id and block-0 hash) and a command line `python3 -I script/fork_live_gate.py
<rpc[,rpc…]> --from <address> [--rpc-agree] [--chain <id> --block0 <hash>]` that exits 0 with one line naming both
checks passed, else 1 with the refusal names. Both read `UAPrecompileProbe`'s creation code from the forge artifact
of `script/UAPrecompileProbe.sol` in the out directory the caller's forge run uses (`FOUNDRY_OUT`; `deploy.sh`
exports `out/release`, deploy.sh:142), never another; a missing artifact is a named refusal, not a pass. The gate
builds nothing: **each entry builds `script/UAPrecompileProbe.sol` into that out directory before the gate** (Tasks
4 to 6). Today `deploy.sh evm` builds nothing before `set-gate` (its first build is the chain step's, deploy.sh:258),
so without that build every entry on a clean checkout is refused by the missing artifact, and a stale `out/` asks
another probe than `DeployBase._precompiles`.

**Required properties.**
- **EIP-2537:** an `eth_call` with no `to` of `UAPrecompileProbe`'s creation code, as `DeployBase._precompiles`
  asks it; the first word of the 64-byte answer is the verdict. Anything else (a revert, another length, the word
  0) is `FORK_NO_EIP2537`.
- **EIP-8037:** the fixture init code returns R zero bytes (the harness's `PUSH2 R, PUSH0, RETURN`): same length and
  same count of non-zero bytes at R1 = 1,000 and R2 = 4,000. Two `eth_estimateGas` calls whose call object holds
  exactly `from` (the run's sender) and `data`, at the pinned block by number. Passes iff 4,200,000 ≤ E2 − E1 ≤
  5,100,000 in integers; else `FORK_NO_EIP8037`.
- **Both always run;** a refusal names every check that failed, each once.
- **The pinned block:** one block for both checks, named by number. Under failover it is the answering node's;
  under `--rpc-agree` it is pinned as the chain step's reads pin it (reuse `pq_verifiers`'s reading helpers or
  `forkcheck`'s, not a third copy).
- **Failover (default):** one node answers the whole gate; a call it refuses or fails (the block parameter
  included) refuses the run under that check's name, saying the node failed; the next node is never asked.
- **`--rpc-agree`:** each node gives a verdict per check from its own answers; a node whose call fails gives none; a
  check passes only on a strict majority of "passes" among the listed nodes. Nodes are compared by verdict, never by
  an estimate's number.
- **One chain:** where the caller names the chain id and block-0 hash, a node that reports another is refused
  before any check (review focus 5).
- **No exemption, no default pass:** `scaas-testnet` and `local-…-testnet` keys are gated like every chain; no code
  path returns "passed" without both verdicts.
- **Zero sends:** the module sends nothing; the stub counts every method it sees and the test asserts no send method.

**Tests** (`test_fork_live_gate.py`; the counting RPC stub of `test_pq_verifiers.py`, imported, not copied):
every case of the spec's §7 "Over the counting RPC stub" list, by name: slope 200 with probe passing
(`FORK_NO_EIP8037` alone); slope 1,530 with probe failing (`FORK_NO_EIP2537` alone); slope 200 plus a large constant
(`FORK_NO_EIP8037`); a slope above the window; slope 1,530 plus a constant (passes); the ends 4,200,000 and 5,100,000
pass, 4,199,999 and 5,100,001 refuse; a call carrying `gas`, `to`, `value` or a fee field, or lacking `from`, fails
the stub's case; failover: a first node failing each call in turn, or refusing the block parameter, before a sound
node: refused, the second node never asked; agreement: two nodes with different in-window estimates pass, two
different verdicts refuse, three nodes 2 pass / 1 fail pass, three nodes 1 pass / 1 fail / 1 error refuse; a node of
another chain refused (review focus 5); the creation code the gate sends equals
`type(UAPrecompileProbe).creationCode` (an `--ffi` forge case beside `test_sender_address_equals_deploybase`), and an
out directory without the artifact is refused by name. **Anvil cases** (opt-in, local; one anvil each on localhost, stopped by PID):
a local key at `osaka` names `FORK_NO_EIP8037`, and names `FORK_NO_EIP2537` too only if the probe's creation passes
`forkcheck.py`'s allow-list scan at that fork (else the single-name case is the stub's, and the test says which
held); at `cancun` both names; at `amsterdam`, with and without `--enable-tx-gas-limit`, both pass, from an unfunded
`--from` (review focus 4).

- [ ] **Step 1 (red):** the stub tests over an absent module. Seen red.
- [ ] **Step 2:** the module; the stub tests green; the anvil cases green locally.
- [ ] **Step 3: mutants** (the spec's §7 list, those of this module): each check removed; a failed call counted as passed; the lower bound lowered to 200; the upper bound removed; the
  slope replaced by `E ≥ R × 1,530`; verdicts compared by number; an end made exclusive; failover moving to the next
  node; strict majority replaced by unanimity; the chain check removed. The module takes no chain key, so the
  exemption mutant is Task 4's, in its callers.
- [ ] **Step 4:** G-py; G-fmt; commit.

### Task 4: The gate in `deploy.sh`, the chain step run alone, `deploy_pqchatstore.py`

**Files:** Modify `smartcontracts/scripts/deploy.sh` (arms `evm` and `hedera`), `smartcontracts/evm/script/pq_verifiers.py`
(its command line), `smartcontracts/evm/script/deploy_pqchatstore.py`; tests in `script/test_pq_verifiers.py`,
`script/test_deploy_pqchatstore.py`, `script/test_send_sites.py`.

**Required properties.**
- **`deploy.sh evm`:** after `set-gate` and before the chain step and before any forge run but the probe's build
  (both arms of `UA_GEN_BOOK`), the gate runs once over the chain step's node list (`TX_CAP_NODES`, default `NET`),
  with `RPC_AGREE` mapped to `--rpc-agree`, naming `$C` and `$G0` (review focus 5), over `FOUNDRY_OUT`. Before the
  gate, `deploy.sh` builds `script/UAPrecompileProbe.sol` into `FOUNDRY_OUT` by its own forge command
  (`script/release.sh forge`, the `"${RF[@]}" build` of the chain step), never another profile (A-3). `set-gate` stays first: a chain whose
  declared fork is not `amsterdam` is refused `FORKCHECK_SET_FORK` with no gate call (KP-24). A refusal stops the run before
  `feegate`, the book copy and any send, and restores nothing it did not touch.
- **The chain step run alone** (`pq_verifiers.py` as `mldsaalt.sh` runs it) is an entry: its command line runs the
  gate before its first read that may lead to a send, after building the probe into its `FOUNDRY_OUT` when run
  alone. When `deploy.sh` has gated, it says so to the chain step by an
  explicit argument that only `deploy.sh` passes (the send-site test checks no other caller passes it), so the entry
  passes the gate once.
- **`deploy.sh hedera`:** the gate before its forge run. On a Hedera network HSCS lacks EIP-2537, so the run is
  refused `FORK_NO_EIP2537` (the spec's KP-23); `scaas-node/tests/e2e_hedera.rs` broadcasts on its own anvil and is
  Task 6's.
- **`deploy_pqchatstore.py`** (`deploy`, `probe`, `local`): `local` starts its anvil at `amsterdam`, not `cancun`;
  every subcommand that sends refuses a chain whose declared fork is not `amsterdam` as `set-gate` does
  (`FORKCHECK_SET_FORK`, reusing `forkcheck.set_gate`'s rule, not a copy), then builds the probe into its out
  directory and passes the gate, before its first send; NET-EVM-0018's five checks no longer gate its sends.

**Tests.** Per entry, on an anvil at `osaka` (and on the failing stub where the entry is Python): refused by name,
the sender's nonce 0; at `amsterdam` the existing runs pass the gate (CI's `deploy.sh evm` on anvil;
`deploy_pqchatstore.py local` in `contract-evm`). `deploy.sh evm`'s refusal leaves `deployments/<key>.json` as it
was. A chain key whose declared fork is not `amsterdam` is refused `FORKCHECK_SET_FORK` with zero gate calls (the
counting stub sees no `eth_call` or `eth_estimateGas`; KP-24). A local key (`local-…-testnet`) on an anvil at
`osaka` is refused `FORK_NO_EIP8037`: the case that kills an exemption restored in a caller. Each refusal case
asserts the refusal's name, not a non-zero exit alone. `deploy.sh evm` at `amsterdam` with a `FOUNDRY_OUT` that
lacks the probe artifact passes the gate (the probe build's case). The send-site entries of these sites name their
refusal test.

- [ ] **Step 1 (red):** the refusal cases at `osaka`, and `deploy_pqchatstore.py local` asserting its anvil runs
  `amsterdam`. Seen red.
- [ ] **Step 2:** wire the gate; green; the existing `test_deploy_pqchatstore.py` and `test_pq_verifiers.py`
  unchanged in what they assert.
- [ ] **Step 3: mutants:** the gate removed from `deploy.sh evm`; moved after the chain step; removed from the
  `UA_GEN_BOOK` arm; from `deploy.sh hedera`; from `pq_verifiers.py`'s command line; the "already gated" argument
  passed by another caller (the send-site test); `deploy_pqchatstore.py local` back at `cancun`; its fork refusal
  removed; the gate moved before `set-gate` (the `FORKCHECK_SET_FORK` case's zero-call count); the local and testnet
  exemption restored in `deploy.sh` and in `deploy_pqchatstore.py` (the local-key `osaka` case); the probe build
  removed from `deploy.sh evm` (the probe build's case).
- [ ] **Step 4:** G-py; G-fmt; commit.

### Task 5: The gate in `script/pqz/`, `script/onchain/` and the copy's own e2e

**Files:** Modify the `gated` sites of `smartcontracts/evm/script/pqz/` (`e2e.py`, `public_wraps_e2e.py`),
`smartcontracts/evm/script/onchain/` (`run.sh`, `zether.sh`, `zetherpool.sh`, `pqzkeys.sh`, `wraplimits.sh`,
`rescue.sh`, `pq.py`, `sched.py`, `mldsa_on_pqz.py`, and any forge run under `script/release.sh` that broadcasts, as
Task 2 placed them) and `pqz-core/nethermind/chain/e2e.py`; tests beside each (`e2e.py --self-test`,
`script/onchain/test_*.py`, a new case file where an entry has none).

**Required properties.** Each entry passes the gate once before its first send; where several sites share one
entry (a group of `run.sh`), the gate sits in the entry and Task 2's list names that entry for each site. An entry
reached only through `deploy.sh evm` (`matrix.sh`, `mldsa_on_local.sh`, `mldsa_on_copy.sh`, `scripts/e2e-zether.sh`,
`scripts/e2e-public-wraps.sh`, `docker/e2e.py`'s deploy) is gated there and gains no second call. No entry runs on a
chain before Amsterdam. Each entry builds the probe into its forge out directory before the gate (Task 3), and
passes `--chain` and `--block0` wherever it knows its chain (every entry that sends to a named RPC: it reads both
from that RPC before the gate, as `deploy.sh` does), so review focus 5 holds beyond `deploy.sh`.

**Tests.** Per entry: refused at `osaka` (or on the failing stub for an entry with a stub test) with zero sends,
asserting the name `FORK_NO_EIP8037` (not any non-zero exit); and a positive at `amsterdam` (the spec's §7 "Per
sender": "refuses … and passes at `amsterdam`"): an anvil at `amsterdam` for the entries an anvil serves (the
`script/onchain/` groups, `pqz/public_wraps_e2e.py` where it runs on anvil), the copy run of Task 19 for those that
need the PQZ precompiles (`pqz/e2e.py`, `pqz-core/nethermind/chain/e2e.py`, `mldsa_on_pqz.py`). The send-site list
names, per entry, its refusal test and where its positive runs; Task 21's local list holds the positives CI does not
run. The send-site entries name their test.

- [ ] **Step 1 (red)**, **Step 2** wire, **Step 3 mutants:** the gate removed from each entry in turn (its
  refusal test turns red); a site moved from `gated` to `no deploy target` without its gate (the spec's last mutant:
  its per-sender case turns red); one entry's gate given another node variable (its `amsterdam` positive turns
  red). **Step 4:** G-py; G-fmt; commit.

### Task 6: The gate in the harnesses that broadcast on an anvil of their own

**Files:** `scaas-node/tests/e2e.rs`, `scaas-node/tests/e2e_ua_portable_soroban.rs`, `scaas-node/tests/e2e_hedera.rs`,
`clients/scaas-sdk/tests/common/anvil.rs`, `clients/pqchat-core/tests/common/chain.rs`, `clients/pqvault-core/tests/e2e.rs`,
`scaas-pqz-verifier/tests/anvil.rs`, `smartcontracts/soroban/scripts/e2e-ua-portable-local.sh`; `script/test_send_sites.py`.

**Required properties.** Each harness runs the gate's command line on its anvil, from its deploy key's address,
with `--out` naming the out directory its `forge script` uses (the gate builds the probe there and reads the anvil's
chain id and block-0 hash from the anvil itself: a harness knows no other pair, so it passes no `--chain` / `--block0`;
as built, review D-10 of 2026-12-22), after the anvil is up and before that broadcast; a refusal fails the harness with the gate's line.
Each harness's anvil hardfork may be set from the test's environment (test code only) so the refusal case can run.
The send-site test gains its last rule: **every `gated` site names a refusal test that exists** (the test name is
found in the named file).

**Tests.** Per harness, one opt-in case at `osaka`: the harness fails with `FORK_NO_EIP8037` and the deploy key's
nonce on that anvil is 0 (read before the harness stops its anvil and printed in the failure). The harnesses' own
runs at `amsterdam` are the positive control (`scaas-node`'s e2e runs on CI; the others locally, Task 21).

- [ ] **Step 1 (red):** the send-site rule (every `gated` site names a test) over the tree: the harnesses fail it.
- [ ] **Step 2:** wire each harness and its refusal case; run each refusal case once locally (`capped`, one crate at
  a time).
- [ ] **Step 3: mutants:** the gate call removed from one harness of each language (Rust, shell): the send-site
  test's "names a test" rule holds, so the refusal case is what kills it; the "names a test" rule removed.
- [ ] **Step 4:** each touched crate's clippy (`-D warnings`); G-fmt; commit.

### Task 7: Group A's end

- [ ] Every `script/test_*.py` of `smartcontracts/evm`; `forge test` of every forge directory at the default set (the
  scripts the gate touches feed `UADeploy.t.sol`'s `--ffi` cases); `scaas-node` `cargo test` and `cargo test --test
  e2e -- --ignored`, under `capped` at its default, with no other `capped` job beside it (AGENTS "Machine": the whole
  node suite runs alone); `CAPPED_MEM=4G` only for a command oomd killed at 3 GB; the
  touched clients' and the verifier service's test suites; `deploy.sh evm` on an anvil at `amsterdam` (CI's
  `contract-evm-release` recipe); G-src; G-size; G-fmt. No pin moves in this group; a moved pin is a finding. One
  `step | commit | rc | counts` summary in `smartcontracts/evm/runs/<date>-pq-kind-path-group-a.txt`; commit.

## Group B: the declared path (KP-1 to KP-10, KP-20 to KP-22) and Zether's name (KP-16 to KP-19)

### Task 8: The profile check, `CHAIN_ROW_PQ_PATHS` (KP-1, KP-2: the table)

**Files:** Modify `smartcontracts/evm/script/deploybook.py` and the `description` of `smartcontracts/evm/chain-uids.json`
(the table's own schema text names `pqPaths`; no row declares it, §8); tests in
`smartcontracts/evm/script/test_deploybook.py`.

**Interfaces.** Produces one check function over a profile row (a table row or a run-time profile), and the kind
names and path names as data the chain step and the DeployBase comparison (Task 12) read.

**Required properties.** A row without `pqPaths` is untouched. A row with it is refused `CHAIN_ROW_PQ_PATHS`, naming
the row and the case, for each of: not an object; a kind missing; a key that is no kind; a `path` not one of the
kind's two (`precompile` or `cache` for ML-DSA, `precompile` or `solidity` for Falcon; exact strings); a `precompile`
without a 20-byte non-zero address or without `source`; a software path with an address; two kinds at one address,
compared case-insensitively (review focus 2); `pqPaths` beside `keepsOwnPrecompiles` or `ownPrecompiles`; a
duplicated key at any level of `pqPaths` (review focus 1). A declared address equal to `0x…12`, `0x…13` or `0x…14`
passes (owner ruling 1; review focus 3). `table()` runs it on every row, before anything is sent.

**Tests.** From one valid declaring row (the positive control: `mldsa65` on `precompile`, the rest software) one
case per refusal, one change each; the Draft-number address passes; every committed row still passes.

- [ ] **Step 1 (red)**; **Step 2** the check; **Step 3 mutants:** each refusal removed in turn (its case turns red);
  the address compare made case-sensitive; a Draft-number refusal added (the ruling's case turns red).
  **Step 4:** G-py; commit.

### Task 9: The other readers of the table over a declaring row (KP-2's reader tests, KP-11)

**Files:** tests only, each over a fixture table (never the committed one) that holds a declaring row:
`clients/clientkeys/test/evm.test.js`; `clients/scaas-rpc/tests/evm_chain_profiles.rs`;
`clients/scaas-sdk/tests/evm_chain_profiles.rs`; `smartcontracts/vectors/chainuid/gen_chain_uid.py` (its check);
`smartcontracts/evm/script/chainuid/migrate_table.py`; `pqz-core/nethermind/chain/patch-chainspec.py` (its self-check);
the node's table test (`scaas-node/src/config.rs`'s tests, KP-11). A reader that fails is fixed in place to ignore
the field (none reads it); no reader gains a use of it.

**Required properties.** Each reader loads the fixture and gives for the other rows what it gives for the committed
table; the node starts on it (KP-11).

- [ ] **Step 1 (red or proof):** each test over the fixture. A reader that is red is fixed (Step 2). A test green at
  once is shown able to fail: its mutant is the fixture's declaring row made malformed JSON in the field's position
  (or removed, where the test asserts the row is read).
- [ ] **Step 3:** each reader's own suite; G-fmt; commit. `pqz-core/nethermind/chain/patch-chainspec.py` is not in
  the pqz gate's paths; no gate step reads it but its self-check.

### Task 10: The edge rows, `smartcontracts/vectors/ua/pq_precompile_edge.json` (KP-22)

**Files:** Create `smartcontracts/vectors/ua/gen_pq_edge.mjs` (beside `gen_mldsa_cache.mjs`, same pinned noble
0.7.1 and the same import pattern), `smartcontracts/vectors/ua/pq_precompile_edge.json`,
`smartcontracts/evm/test/ua/PqPrecompileEdge.t.sol`; modify `pqz-core/ffi/src/bin/fndsa-vectors.rs` (32-byte twins of
the Falcon classes held at another message length) and so `smartcontracts/vectors/fndsa/verify.json`;
`smartcontracts/vectors/README.md` (the file's row); `.github/workflows/ci.yml` and `.github/ci_changes.py` (the
generator's `--check` in the job that has `clients/clientkeys` installed, selected by a change of the generator, the
file or `verify.json`; the selector's own test).

**Required properties.**
- **Layout:** each row is `pk ‖ sig ‖ 32-byte message` at the kind's lengths, nothing else; its expected reading
  (`1`: the 32-byte word 1; `0`: anything `PqUA.callBool` reads as false); its kind, class and the name of its valid
  twin.
- **ML-DSA `‖z‖∞`** (three kinds): a real key pair from a fixed seed (noble's `keygen`), and a FIPS 204 signing
  loop **reimplemented in the generator** (A-2): noble 0.7.1 exports only `PARAMS` and the three kind objects from
  `ml-dsa.js` and `XOF128`, `XOF256`, `genCrystals` from `_crystals.js`; ExpandA, ExpandMask, SampleInBall, Decompose,
  MakeHint and the packing sit inside its closure. The loop is built on `genCrystals` and the XOF readers, as
  `gen_mldsa_cache.mjs` rebuilds ExpandA and checks it against noble. **Required property, with its test:** with the
  standard `z` bound the generator's loop gives, for the fixed seed and message, exactly the bytes of noble's
  deterministic `sign` (per kind); the edge mode then differs from it in the `z` rejection alone: it keeps the first
  attempt whose `‖z‖∞` is the wanted value and passes every other check. Rows at `γ1 − β − 1` (valid), `γ1 − β` and
  one value above (refused). The loop lives in the generator only; size the task as a signing reimplementation for
  three kinds, not a wrapper. A row not produced within the generator's attempt bound stops the task: the
  owner gets the kind, the value and the attempt count; no row is dropped silently.
- **ML-DSA hints** (three kinds): byte changes of a valid signature under the real key as `test_malformed_hints`
  makes them: non-zero padding; a repeated index with the count raised by one; two indices of one polynomial
  swapped (from a signature with a polynomial holding two hints). The valid twin is the signature unchanged. The
  count-above-ω class is named in the file's note as left out, with the spec's reason.
- **EIP-8355 and ACVP cases:** only a case whose formatted message is `0x0000 ‖ 32 bytes` is a row; the note counts
  the cases left out per source and names a source with none.
- **Falcon** (two kinds): the `wire` classes the spec lists; a class `verify.json` holds at a 32-byte message is
  taken as is; one held at another length gets a 32-byte twin generated by `fndsa-vectors.rs`, written as new rows
  (every existing row of `verify.json` byte-identical: the readers of `verify.json` — `fndsa/check.py`,
  `clients/ua-rs/tests/fndsa/rows.rs`, `DeployBase._pqProbeRows`, the forge Falcon tests — pass unchanged; Step 1
  lists every reader and how it walks the file first). The `frame-*` and message-length rows are not edge rows.
- **Generated, then checked:** `--check` regenerates into memory and compares byte for byte; a class missing fails
  it; a test compares the file's class list with the generator's list of classes (both ways).
- **Each refused ML-DSA row is refused by its class's check alone** (A-1): the generator holds a verify of its own
  (FIPS 204 verify on the same primitives, its answers equal noble's `verify` on the valid rows) with one
  switch per class (the `z` bound, the hint padding, the hint index order). For every `0` row it asserts, before
  writing, that the verify with all checks on refuses the row and the verify with exactly that row's class switched
  off accepts it. A wrong `w1`, a wrong hint mask or a second defect fails the generator, so a precompile that lacks
  only that class's check is what the row catches.

**Tests.** `PqPrecompileEdge.t.sol`: every row through `MlDsa.sol` and `FnDsa.sol`'s software path gives its
expected reading (the positive control of the expectations); every row's lengths are the kind's.

- [ ] **Step 1:** list `verify.json`'s readers and how each walks the `wire` rows.
- [ ] **Step 2 (red):** the forge test over an absent file. Seen red.
- [ ] **Step 3:** `fndsa-vectors.rs`'s twins (its `--check` green, old rows byte-identical); the generator; the file;
  the forge test green; `--check` green.
- [ ] **Step 4: mutants:** a class dropped by the generator (`--check` and the class-list test red); the changed
  loop restored to the standard one (the rows above the bound cannot be made: the generator fails); one row's
  expectation flipped (the forge test red); one row's message length 33 (the length test red); a second defect put
  into one `0` row (one more byte of `c̃` changed: the lax verify refuses it, the generator fails); one byte of the
  reimplemented loop's ExpandMask changed (the noble-equality test fails).
- [ ] **Step 5:** the gate steps that read the touched files at the default set: `fndsa-vectors --check`,
  `fndsa/check.py`, `ua-rs`'s Falcon row tests; G-fmt; commit. `ffi/src` changed: the `pqz-gate.yml` post-check is
  asked once on the final core tree, after Task 21's review fixes (A-13); it blocks nothing.

### Task 11: The chain step under `pqPaths` (KP-2 sender, KP-3 to KP-7, KP-21, KP-22 at the chain step)

**Files:** Modify `smartcontracts/evm/script/pq_verifiers.py`; tests in `smartcontracts/evm/script/test_pq_verifiers.py`
(the counting RPC stub gains: code per address apart from call answers).

**Required properties.**
- **The run-time profile** (`PQ_TEST_PROFILE_JSON`) passes Task 8's check (the same function) before use; a malformed
  one refuses `CHAIN_ROW_PQ_PATHS` with zero reads past the profile. `deploy.sh evm` applies the same function to
  the content of `PQ_TEST_PROFILE_JSON` once it is set, after its load from `PQ_TEST_PROFILE` (deploy.sh:242-245)
  or as a caller exported it (`scripts/e2e-public-wraps-pqz.sh`, `pqzpool.py`, `ragequitfit.sh`), before any forge
  run, in both arms of `UA_GEN_BOOK` (the later generation runs no chain step): the duplicated key is refused there,
  since forge cannot see it (review focus 1).
- **The declaration decides** on a declaring profile: a kind is sent a wrapper iff declared `precompile`, at the
  CREATE2 address computed from the declared address (never `0x…5caa` substituted); no activation is read; a
  software kind's address is never called.
- **`PQ_FLAG_WITH_PATHS`:** `MLDSA_PRECOMPILE` or `FNDSA_PRECOMPILE` set (to either value), or `DEPLOY_SET` set, on
  a declaring profile: refused before any read that may lead to a send.
- **KP-21:** at the pinned block, before any simulation, each declared address is read for code;
  `PQ_PRECOMPILE_HAS_CODE <kind>` if any.
- **KP-22:** every row of the kind in the edge file is `eth_call`ed at the declared address at the pinned block under
  the kind's probe gas (`PqUA.probeGas` of the precompile cap); any answer but the expected reading is
  `PQ_EDGE_FAILED <kind> <row>`. The reading equals `PqUA.callBool`'s: success, exactly 32 bytes, the word 1; anything
  else reads as false.
- **Order per kind (R1-1):** KP-21; then the probe: the creation's simulation for a fresh wrapper, or for a wrapper
  already there (KP-4) its two probe rows `eth_call`ed at the declared address; a revert or a wrong answer is
  `PQ_PROBE_FAILED <kind>`; then the edge rows (KP-22). So an address that answers no row (absent, or stopped
  answering) is `PQ_PROBE_FAILED`, never `PQ_EDGE_FAILED`. The edge rows run on both paths (the spec: every row
  before any send, per declared kind).
- **Node list:** the code read and the edge calls go through the chain step's node-list reads (failover, or
  `--rpc-agree`'s strict majority per answer, ARCH-POS-0015), never a single node of its own.
- **Sent = simulated:** the bytes sent are the bytes simulated, byte for byte.
- All refusals: zero sends; no kind moves to software; no other address is tried.

**Tests.** On a run-time profile declaring `mldsa65` `precompile` at a non-`5caa` address and the rest software:
deploys with exactly one wrapper, the siblings' addresses never called (KP-5); precompile absent:
`PQ_PROBE_FAILED mldsa65`, zero sends; an address with code that answers: `PQ_PRECOMPILE_HAS_CODE`; without code,
answering wrongly on one `0` row per class and kind family (and on a `1` row): `PQ_EDGE_FAILED` naming the row; one
that reverts on a `0` row passes; each flag `on` and `off`, and `DEPLOY_SET=mldsa-on` alone: `PQ_FLAG_WITH_PATHS`;
a wrapper present over a precompile that stopped answering: `PQ_PROBE_FAILED`; sent creation equals simulated; a
Draft-number declared address (`0x…12`) reaches KP-21 and KP-22 (review focus 3); KP-2 for the sender: one
parametrised case over every refusal of Task 8 (and the valid row passing) through the run-time profile, each
`CHAIN_ROW_PQ_PATHS` with zero reads past the profile, the duplicated key among them (review focus 1); `deploy.sh
evm` under `UA_GEN_BOOK` with a duplicated-key profile refused before any forge run, once given as
`PQ_TEST_PROFILE` and once exported as `PQ_TEST_PROFILE_JSON`; the reading (A-11): a
`1` row answered by 64 bytes whose first word is 1, or by the word 2: refused; a `0` row answered by the word 2 or
by empty return data: passes; a wrapper already there over a stand-in lax on one `0` row and right on both probe
rows: `PQ_EDGE_FAILED` (A-10);
under `--rpc-agree` with three nodes: two "no code" and one "code" passes KP-21, the reverse refuses, and an edge
answer that differs per node follows the majority (A-9); KP-8: every existing case unchanged.

- [ ] **Step 1 (red)**; **Step 2** the code; **Step 3 mutants:** the flag read restored on a declaring profile; the
  software path after a failed probe; the kind's own address in place of the declared one; KP-7's refusal removed;
  the code read removed; the edge call skipped; the re-probe of a present wrapper skipped; the edge rows skipped when
  the wrapper is present; the reading loosened to "last byte is 1"; the code read sent to the first node only under
  `--rpc-agree`; the profile check skipped in `deploy.sh`'s `UA_GEN_BOOK` arm; the sent creation rebuilt from the
  kind's own address. **Step 4:** G-py; commit.

### Task 12: `DeployBase` under `pqPaths` (KP-2 in forge, KP-3, KP-4, KP-6, KP-7, KP-8, KP-21 in forge, the JSON)

**Files:** Modify `smartcontracts/evm/script/DeployBase.sol`; tests in `smartcontracts/evm/test/ua/UADeploy.t.sol`,
`test/ua/MlDsa.t.sol`, `test/ua/FnDsaVectors.t.sol`.

**Required properties.**
- **The profile check in forge:** `DeployBase` refuses the cases of Task 8 on the profile it reads (table row or
  run-time profile), `CHAIN_ROW_PQ_PATHS`, before any registry transaction, all but the duplicated key: forge's JSON
  cheatcodes keep the last value and report no duplicate (review focus 1), so that case is the Python readers'; a test compares the kind list and the
  path names with Task 8's data (an `--ffi` case, like `test_sender_address_equals_deploybase`).
- **`_pqVerifier` on a declaring profile:** the declared path; neither flag read; `PQ_FLAG_WITH_PATHS` where either
  flag variable is set; `PQ_WRAPPER_MISSING <kind>` where the declared wrapper has no code. Fit unchanged:
  `_pqKindFits` and `_cacheFits` decide installation as built (owner ruling 2).
- **KP-21 in forge:** before any registry transaction, each declared address holds no code, read through one
  overridable code read (as `_runtimeProfile` and `_precompiles` are); the production body reads the account's real
  code. The mutant removes the requirement in the production body, never in a harness.
- **KP-6:** the wrapper address from the declared address equals the chain step's, per kind, mixed-case and lower-case
  spellings alike (review focus 2; `--ffi`).
- **The deploy JSON:** `pq_path_source` `profile` or `flags`; on `profile` each installed kind's `<kind>_path` equals
  the declaration, `mldsa_precompile` and `fndsa_precompile` hold `profile`; a kind not installed records
  `<kind>_path` `not installed` with its cap and the budget, beside the console line (owner ruling 2).

**Tests.** KP-2 in forge (A-4): from one valid declaring run-time profile (the positive control), one case per
refusal of Task 8 but the duplicated key, one change each, each `CHAIN_ROW_PQ_PATHS` with no registry transaction.
Over a harness that answers "no code" for its etched stand-in: `mldsa65` declared at a non-`5caa` address
deploys with one wrapper bound to it (KP-5, KP-6), the siblings' addresses never called (`vm.expectCall(sibling, …,
0)` per sibling, A-12); the same stand-in through the production code read is refused
`PQ_PRECOMPILE_HAS_CODE` with no registry transaction; a test shows the production read gives an etched address's
code and an empty account's none; the wrapper's code missing: `PQ_WRAPPER_MISSING`; each flag set: refused; a
`cache` kind that does not fit: `not installed` in the JSON; the JSON fields on `profile` and on `flags`; KP-10 and
the per-kind caps (in `test/ua/MlDsa.t.sol` and `test/ua/FnDsaVectors.t.sol`): the existing probe tests (length,
failed probe, cap property) on a non-`5caa` address, a stand-in answering another length or in a two-call form makes
the creation revert, and one burning more than `PqUA.probeGas` of the kind's precompile cap makes it revert; KP-8: every
existing `UADeploy.t.sol` case unchanged, and the SCaaS testnet row's five wrapper addresses equal before and after
(a pinned list in the test, taken at `46b842c52`).

- [ ] **Step 1 (red)** (the KP-10 cases test built wrappers and may be green at once: each is shown able to fail by
  its mutant below); **Step 2** the code; **Step 3 mutants:** the flag read restored on a declaring profile; the
  wrapper's answer-length check bypassed in the KP-10 stand-in (its case turns red); the software path after a
  missing wrapper; the kind's own address in place of the declared one; the code requirement
  removed in the production body; KP-7's refusal removed; `not installed` not written; `pq_path_source` fixed to
  `flags`; each forge refusal of KP-2 removed in turn (its case turns red). **Step 4:** G-forge
  (`test/ua/UADeploy.t.sol`, `test/ua/MlDsa.t.sol`, `test/ua/FnDsaVectors.t.sol`, with `--ffi` for `test_sender_*`);
  G-size; G-src; commit.

### Task 13: `ZETHER_NO_EIP2537` (KP-16 to KP-19)

**Files:** Modify `smartcontracts/evm/script/DeployBase.sol` (`_deployTokenFactory`'s refusal text); tests in
`smartcontracts/evm/test/ua/UADeploy.t.sol` (or the file that holds the `DEPLOY_ZETHER` deploy cases).

**Required properties.** `DEPLOY_ZETHER` where `_precompiles()` does not pass BLS12-381 is refused
`ZETHER_NO_EIP2537`, before any registry, factory or Zether transaction of the forge run. A deploy without
`DEPLOY_ZETHER` is never refused by that name. The registry's `zether-bls12381` predicate and `_checkGen1Kinds`
are unchanged (KP-18); no profile field is read (KP-16).

**Tests.** KP-17: failing probe with `DEPLOY_ZETHER`: refused by name, no transaction of the run before it (the
harness counts broadcasts); passing probe: deploys. KP-18: failing probe without it: no `0x0141`, `_checkGen1Kinds`
passes; passing probe: the registry holds it, a registry without it refused. KP-19: `ZetherNoEip2537.t.sol` unchanged.

- [ ] **Step 1 (red):** the name asserted (today's message fails it). **Step 2.** **Step 3 mutants:** the probe
  result ignored in `_deployTokenFactory`; `0x0141` installed whatever the probe says; the refusal moved after the
  factory's creation. **Step 4:** G-forge; G-size; G-src; commit.

### Task 14: The other readers of the rule and of the deploy JSON (KP-20)

**Files:** Modify `smartcontracts/evm/script/pqz/e2e.py` (`ml_path`, its self-test table `ml_path_rows`);
`smartcontracts/evm/script/onchain/mldsaalt.sh`, `mldsaalt.py`, `mldsa_on.py`, `verifiers.py`; tests in
`script/onchain/test_mldsa_on.py`, `e2e.py --self-test`, `verifiers.py --self-check`.

**Required properties.** `ml_path` on a declaring profile gives the declared wrapper (code required there) for a
`precompile` kind and the cache for a software one, the same address as the chain step and `DeployBase`; it never
installs the cache verifier for a kind declared `precompile`. The `mldsaalt` group is refused `PQ_FLAG_WITH_PATHS`
on a declaring row. Every reader of `mldsa_precompile` and `fndsa_precompile` takes `on` or `off` only and refuses
`profile`, another value or a missing field by name (no reader reads a missing field as `on`). The matrix's
`verifiers` group reads `not installed` as a kind with no verifier, not a malformed path.

**Tests.** `ml_path_rows` gains the declaring profile's rows (KP-20); `mldsaalt` on that profile refused; each
reader over a book whose fields hold `profile` and over one lacking them: refused by name.

- [ ] **Step 1 (red)**; **Step 2**; **Step 3 mutants:** the flag read restored in `ml_path`; a missing field read as
  `on` (each reader in turn); `mldsaalt`'s refusal removed. **Step 4:** G-py; commit.

### Task 15: Group B's end

- [ ] Every forge directory at the default set (`DeployBase` is compiled into the deploy tests); every
  `script/test_*.py`; `e2e.py --self-test`, `verifiers.py --self-check`; the vector checks of Task 10; Task 9's
  reader suites; G-src (with no `src/` input moved, no set-sensitive pin can move: the other three sets are ci-full's,
  Task 21); G-size; `deploy.sh evm` on an anvil at `amsterdam` with and without a run-time profile that declares
  `mldsa65` on `cache` and the rest software (no chain on anvil serves an ML-DSA precompile: the `precompile` path's
  real positive is Task 19); G-fmt. Summary `runs/<date>-pq-kind-path-group-b.txt`; commit.

## Group C: the clients (KP-12, KP-13, KP-15)

### Task 16: The SDK reads each kind's path (KP-12, KP-13)

**Files:** Modify `clients/scaas-sdk/src/line.rs` (`mldsa_cached`) and `clients/scaas-sdk/src/op/gas.rs` (`verify_row`
and its callers); tests in the crate's quote tests over its registry stand-in (`tests/common/fake_chain.rs`).

**Required properties.** The cached/precompile answer is per kind, for all five kinds: each signer's verify row is
taken by its own kind's verifier (`verifierOf(kind)`, then `PRECOMPILE()`), also when one operation holds kinds on
different paths. A failed read of one kind's verifier is that kind's software side only (the whole estimate where
no software row exists, as built).

**Falcon rows (A-6).** As built a row's `path` is the registry line's (`precompile` or `fallback` per depth,
`gas/generate.py:285`; `gas.rs:1410-1416`), not the verifier's, and the reference table's Falcon quote rows
(`0x0132`, `0x0135`: no registry, no path, depth 0, no `stand_in`) hold the Solidity verifier's measured cost
(`sdk_gas.json#verify_0x0132_delta`, `#verify_0x0135_delta`). So:
- a Falcon row's verifier path (`precompile` or `solidity`) is carried apart from the line's `path` (a value set or a
  column of the implementer's choice that cannot be read as the other); a test shows a line row is never read as a
  verifier-path row;
- a Falcon row with no verifier path is a `solidity` row;
- a kind on Solidity takes only `solidity` rows, never a `precompile` row (the under-quote KP-13 removes); a kind on
  a precompile takes its `precompile` row where one exists, else its `solidity` row (today's answer). Its bound
  (R1-2): it is safe only while the precompile path costs no more than the Solidity row (2,356,000 and 4,825,000
  with margin), and a Falcon precompile may cost up to the kind's cap (`CAP_FNDSA512` 2,500,000, `CAP_FNDSA1024`
  5,250,000); a precompile priced in that band is under-quoted and a self-relay runs out of gas (gas lost, nothing
  else). No listed chain is in that band; a chain that is gets its measured `precompile` row (KP-14);
- the row parser accepts `solidity` where a verifier path is read; `gas/generate.py`, `inputs.json`,
  `reference/UARegistry.json` and `gas-8037-table.json` stay unchanged (`generate.py --check` byte-identical), so no
  quote pin moves; a moved pin is a finding.
The SDK reads no path from a profile (KP-12). No field, record or error is added to the SDK's public types, a
binding or the CLI (the spec's layer table).

**Tests.** KP-12: two chain profiles differing only in a `pqPaths`-shaped field give the same quote. KP-13: stand-in
`mldsa65` on a precompile-backed verifier, `mldsa44` on the cache: each takes its own row, an operation with both
takes both, a failed read of one is the cached side for that one only; stand-in `fndsa512` on a precompile,
`fndsa1024` on Solidity: each takes its own path's row (a `precompile` and a `solidity` row of each kind in the
stand-in's data); a failed read is the Solidity side; `fndsa512` on a precompile over the reference rows alone (no
`precompile` row) takes the Solidity row; a line row (`fallback`, depth ≥ 1) of `0x0132` never answers a quote.

- [ ] **Step 1 (red)**; **Step 2**; **Step 3 mutants:** the single answer for all kinds restored; the path filter
  dropped for a Falcon kind. **Step 4:** `capped cargo test`, `cargo clippy --all-targets -- -D warnings`; G-fmt;
  commit.

KP-14 (a declaring chain's gas rows) is PLANNED data: no chain declares `pqPaths` today (the spec's §8), so no row
is measured in this round.

### Task 17: The verifier service's key follows its own kind's path (KP-15) — a check of built behaviour

**Files:** tests in `scaas-pqz-verifier` (the start check's crate tests over registry stand-ins); no source change
expected.

**Required properties.** The start check asks for the cached expanded key exactly where the registry's verifier of
the key's own kind names no precompile, whatever the other ML-DSA kinds' paths.

**Tests.** Stand-in A (`mldsa65` cached, `mldsa44` on a precompile) with an `mldsa65` key: the cache is asked;
stand-in B (the reverse) with an `mldsa65` key: not asked; B with an `mldsa44` key: asked.

- [ ] **Step 1:** the tests. Green at once is the expected result (the check finds no bug); red stops the task and
  goes to the controller with the case (the fix is PLANNED by the spec, not in this round).
- [ ] **Step 2: mutant:** the start check reads another ML-DSA kind's verifier (the tests turn red).
- [ ] **Step 3:** the crate's `cargo test --locked`, clippy; commit.

### Task 18: Group C's end

- [ ] `clients/scaas-sdk` and every crate over it that Task 16 reaches (`pqchat-core`, `pqvault-core`, the app cores'
  quote tests): `cargo test`, clippy; `scaas-pqz-verifier`'s suite at the default set; G-fmt. Summary
  `runs/<date>-pq-kind-path-group-c.txt`; commit.

## Local runs, docs, the round's end

### Task 19: One real positive on the Nethermind copy (KP-21), and the gate on Nethermind

Output: `smartcontracts/evm/runs/<date>-pq-kind-path-copy.txt`. Local only, by hand, as the other copy runs are.

- [ ] **Step 1:** a copy as in Task 1 (`COPY_SUBNET=10.76.25` or `10.76.23`, never `10.76.24`; own `COPY`,
  `COPY_PROJECT`, `COPY_PORT`; `init`, `genesis0`, then `script/onchain/copygen.py <copy dir>` before `up`: without
  it the copy charges no EIP-8037 state gas and the gate refuses `FORK_NO_EIP8037`, Task 1's record), the PQZ image
  that serves the ML-DSA precompiles, `copy.sh chain-profile` for the chain's key.
- [ ] **Step 2:** a run-time profile declaring `mldsa65` `precompile` at `0x…5caa0013` (the address the client
  serves) and the four others on software; `deploy.sh evm` on the copy, neither half replaced: the live gate passes
  (both checks named in the log), KP-21 and every edge row of `mldsa65` pass, one wrapper is created, the deploy JSON
  says `pq_path_source` `profile`, and one `mldsa65` UA verify goes through the wrapper (receipt). Then, on the same
  copy, the `amsterdam` positives of Task 5's PQZ entries (`pqz/e2e.py`, `pqz-core/nethermind/chain/e2e.py`,
  `mldsa_on_pqz.py`), each gate line kept for the record.
- [ ] **Step 3:** `copy.sh down` (no `-v`); the record: image, genesis hash, commit, the gate's lines, the wrapper
  address, the receipts; commit.

### Task 20: Docs, status

- [ ] Status tags move to BUILT where code and tests now exist, each naming its tests and commit:
  `accounts.md#pq-kind-path`, `evm.md#pq-paths` and `#fork-live-gate`, `zether.md#zether-no-eip2537`,
  `scaas-sdk.md#pq-kind-path` (with Task 16's Falcon fall-back and its bound), `ops.md#pq-kind-path` (the check's
  result), the Status lines of NET-EVM-0006,
  ARCH-POS-0046, ARCH-POS-0044, CTR-UA-0069 (their Change lines); the BUILT texts that change with the build:
  [hedera.md](../../networks/hedera.md) (`deploy.sh hedera` refused `FORK_NO_EIP2537`) and
  [pqchat.md](../../contracts/pqchat.md) (the `cancun` gate gone); `evm.md`'s NET-EVM-0011 anvil line if Task 1 or 3
  changed what it says; the spec's status line; `features.toml`'s part (`b`). Everything stays UNAUDITED.
- [ ] G-docs; commit.

### Task 21: Review and the round's end

- [ ] **Review:** skill `scaas-review` on the branch by a fresh Fable agent, areas: deploy scripts, contracts
  (forge harnesses, no `src/`), vectors, SDK, verifier service, cross-layer, cryptography (the edge generator's
  signing loop, the rows' classes), adversarial (a lax precompile, a lying node, a sender that skips the gate); then
  Codex for the cryptography area. Each P0 to P2 verified by a fresh agent before its fix
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- [ ] **Local runs CI does not do:** each harness's refusal case at `osaka` and its run at `amsterdam` (Task 6's
  list) where CI does not run it; the opt-in anvil cases of Tasks 3 to 5 (the gate at `osaka`, `cancun` and
  `amsterdam` with and without `--enable-tx-gas-limit`; the entries' `osaka` refusals); Task 5's `amsterdam` positives on anvil (the `script/onchain/` groups
  through `matrix.sh` on an anvil at `amsterdam`, `public_wraps_e2e.py`); `docker/e2e.py` through `deploy.sh evm`;
  the Soroban localnet harness `e2e-ua-portable-local.sh`; Task 19's copy run, with Task 5's PQZ positives, if a
  later task changed the deploy path or an entry after it. One summary in `runs/<date>-pq-kind-path-local.txt`.
- [ ] **The round's end on CI:** `gh workflow run ci.yml --ref pq-kind-path -f full=ci-full` (every forge directory,
  the set-sensitive tests at the four sets, node and e2e, clients, vectors), and the whole-list mutant sweep by its
  own dispatch of `mutants.yml` with `runs/2026-12-21-pq-kind-path-mutants.py`, sharded by task. Their URLs and
  tables go into the round's summary. Merge and push stay the owner's.
- [ ] **The pqz gate post-check, last** (A-13; AGENTS "Gate once, on the final core tree"): after the review's fixes,
  ask for the `pqz-gate.yml` run on the commit holding the last edit of `ffi/src` (Task 10's, or a review fix's) and
  of the files its steps read (`verify.json`); the push is the owner's word. A post-check; it blocks nothing; its
  table and URL go to `runs/<date>-pqz-gate-<sets>-summary.txt`.
