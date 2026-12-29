# PQZ anonymity, L2 (the contract layer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Revision 2026-12-12, the fix round for the owner's Change of 2026-12-07**
> ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)). The parts written before the Merkle hash op (op 13), the lazy
> frontier writes and the packed wire form now follow the specs as they stand
> ([PQP-0007](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007), [PQP-0027](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027), [PQP-0037](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0037),
> [PQP-0061](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0061) and §10.1 of the contract spec; [PQP-0054](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054);
> [PQP-0119](../specs/2026-11-30-pqz-anonymity.md#PQP-0119)), and the "Superseded in part" banner is gone. Changed: Task 5 (the note tree on both
> paths: the lazy insert, one frontier entry per insert, the token's checks in order, `PoolMerkleHashFailed()`, the
> differential; it now creates the stand-in); controller call 4 (op 13 replayed from both sources, an input in
> neither failing the test, the fixed charge); controller call 5 and Task 9 (the `entries` stage records each
> scripted entry's op 13 calls); Part C's header and Task 11 (tree writes in forge, the path a token takes); Tasks 14
> to 17 (the packed `out` and link fields, their length and canonical tests, the four views that take a packed
> field); Task 18 (the association tree by `APPEND` and `PATH`, the exclusion by `PATH`, the frontier repair; the
> names `assocInsertFrontier`, `assocWriteNode` and `assocExclude` are gone, and `nodeAt` stays only as PQP-0009's
> read rule); Task 26 (the first-insert rows, the stand-in's charge, the bounds file by name); Task 28 (`APPEND` and
> `PATH` through the real token and plugin); Review Focus 2 and 8, the File Structure, the artefacts table, Task 0's
> checks, the appendix rows. No task number moved. Two questions the specs and the built artefacts leave open are
> at the end ("Open questions of the fix round"); the tasks they stop name them. The
> [Merkle hash plan](2026-12-08-pqz-merkle-hash.md) built op 13, `merkle-op.json`, the link's packed L0 rows and the
> bounds harness (branch `pqz-anonymity-build`, UNAUDITED); it takes none of this plan's tasks.

> **Op numbers (owner 2026-12-08, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day).** The
> Merkle hash op is op 13 and the pool self-test op 15 (it was op 13; the Merkle hash was specified as op 15). The tasks below use these numbers.
> The [Merkle hash plan](2026-12-08-pqz-merkle-hash.md)'s Task 0 moves the built self-test.

> **Addition 2026-12-13 (owner): Task 30, the ragequit's fit on a real chain.** L1's exit check resolves the ragequit
> (op 12) per depositor kind from bounds (PQP-0053, "After the owner's run"; record
> `pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`), and forge and anvil do not enforce EIP-7825's 2^24 cap.
> Once Task 17 has built `mtxPoolRagequit`, the unfit cases, the public ragequit of every admitted depositor kind and
> the real gas of each are checked on a local Nethermind chain, in two configurations. No task number moved.

**Goal:** build layer L2 of the PQZ anonymity design on EVM: the pool property of the PQZ token kinds 4, 5, 12 and 13,
its state, its entries (§6), its views, its typed structs, the router op that relays the exclusion, the payment KEM
record space with family 2, and the release, gas rows and deploy that ship them. Part U (owner 2026-12-12) builds first
the contract and deploy side of the Falcon and ML-DSA verify kinds.

**Architecture:** pool state lives in the token, in its own ERC-7201 namespace `scaas.pqz.pool`; the pool bodies and
the hash live in linked external libraries (PQP-0004, owner's answer to §18 Q4); every entry and view is a declared
function of the
token's ABI (ARCH-POS-0029), one row of `script/modules/entries.json` from which the faces and body modules are generated
(CTR-TOK-0030). Every pool row is in group `O` (owner 2026-12-06, controller call 9): the face holds the declared
forwarder, the kind's pool body module `<Kind>O` the `onlyDelegated` entry, and its body calls into a library. Step 1 of a hidden deposit runs the token's own op-1 path with
the receiver replaced by the sink; every other proof goes to the precompile's ops 8–12 and 14 on a `PRECOMPILE` token
or to the inline verdict on an `OFFCHAIN` token (PQP-0060). The token builds every statement from its state and the
entry's named arguments; the forge tests read entry-bound rows made in two steps from the token's own state
(controller call 5), and real proofs cross a real verifier in the deploy e2e on the local Nethermind copy.

**Tech Stack:** Solidity 0.8.38 / Foundry 1.9.0 (`isolate = true`, Amsterdam), Python 3 stdlib (deploy and e2e
scripts, mutant runner), Node (`clientkeys`, the typed rows), Rust 1.100.1 only where a byte format moves in another
layer (Part S).

**Spec:** [L2 contract](../specs/2026-11-30-pqz-anonymity-contract.md) (the authority for every rule: PQP-0001 … PQP-0009,
PQP-0020 … PQP-0042, PQP-0060, PQP-0061, PQP-0070, PQP-0071, PQP-0080, PQP-0081, PQP-0108 … PQP-0110, PQP-0124), the
[overview](../specs/2026-11-30-pqz-anonymity.md) (§0 PQP-0107, §1 rulings, §15 vectors and PQP-0119, §22 PQP-0120), the
layers below ([L0 core](../specs/2026-11-30-pqz-anonymity-core.md),
[L1 verify](../specs/2026-11-30-pqz-anonymity-verify.md)),
the [public wraps spec](../specs/2026-12-04-public-wraps.md) (PWR-0001, PWR-0002, PWR-0011, PWR-0016, PWR-0019 edit the pool
contracts), rulings [ARCH-POS-0038](../../decisions/ARCH-POS-0038.md), [ARCH-POS-0039](../../decisions/ARCH-POS-0039.md),
[CTR-GOV-0034](../../decisions/CTR-GOV-0034.md), [ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); for Part U the
[Falcon precompile spec](../specs/2026-12-08-fndsa-precompile.md). The spec is not reopened
here: a task cites a rule by its id and restates only the values a test asserts.

**Status:** PLAN, not started (2026-12-05; revised 2026-12-06 after the Fable review of the two pool L2 plans, areas
A and X, and the owner's ruling on the registry size; re-review 2026-12-09, adjudicated rows A-1 … A-11 and F-1 … F-5
applied under ARCH-POS-0037: 11 confirmed, 3 wording, none rejected; controller call 16; Codex pass C, rows C-1 …
C-14: 9 confirmed, 5 wording, none rejected; fix round 2026-12-12 for the Change of 2026-12-07, the note above, not
yet reviewed). The spec is SPECIFIED.
Progress (2026-12-17): on branch `pqz-pool-l2`, Tasks 0 … 27 are built (Task 26's Step 4b open, waiting for
fix-round question 2); Task 28 onward not started. **UNAUDITED.** 2026-12-17: Step 4b built (controller call 24).
2026-12-19: Tasks 28 to 30 are built and the code review's findings fixed (controller call 29); the chain runs those fixes
owe are named in their records. 2026-12-21: Task 4b is built on branch `pqz-l2-4b` (from `dev`); the full pqz gate on the final core tree
not run; **UNAUDITED**. The two sentences above and below on what is built describe the dates they carry.
Part S (Tasks 2, 3, 25, S-end) is built and merged into `dev` (PR #74, `12c1797a8`); nothing else of L2 is built
(Task 25d, added 2026-12-13 for the owner's ruling on the request record's `kemPkHash`, is built on branch
`request-kem-hash`, `c19a26499`, not yet in `dev`; **UNAUDITED**). Every relation,
hash,
statement and contract this plan builds is **UNAUDITED**; the pool release is an audit unit
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: the Zether pool has its own L2 plan.

**Branches:** two, each its own worktree from `dev` (`scripts/vendor.sh link <main checkout> core kat research`, then
`check`): `pool-shared` for Part S (the pieces both pool designs share), merged into `dev` on its own; `pqz-pool-l2`
for Tasks 0, U1 … U6, 1 and 4 … 29, started from a `dev` that holds Part S. Commits local, staged by explicit path, `git commit
--only -- <paths>` (`rtk proxy git …` where the hook rewrites), `git diff --cached --name-only` read before each
commit, the session's attribution lines, no `Signed-off-by`. No push and no merge: the owner says so.

## Prerequisites

**Part S (Tasks 2, 3, 25) needs one thing:** branch `core-l0-spec` merged into `dev` (owner 2026-12-02; it changes
`src/pqz/PqzSet.sol` and the registry's `0x0142` verifier). Part S consumes no L0 / L1 artefact and waits for neither
L0, L1 nor the calibration. Task 25's size question is ruled (owner 2026-12-06, after the sketch on branch
`registry-size-sketch`: a fourth registry library, the registry rearranged to fit its lines, `paymentKems` kept at
registration; answer 15).

**Tasks 0, U1 … U6, 1 and 4 … 29** (Task 0 checks each; none is assumed):

1. **Part S is merged into `dev`.**
2. **L0 is merged and reviewed clean.** L0 is merged into `dev` (PRs #71, #72); op 13 and its inputs are built on
   `pqz-anonymity-build` (the Merkle hash plan's Tasks 1–11).
3. **L1 is merged and reviewed clean, with its calibration** (L0 / L1 plan Tasks 22–30; PQP-0053: the calibration is
   L1's exit gate and the owner's run). Tasks U1 … U6 and 4 … 29 are not built before it.
4. **The calibration's outcome is recorded:** each price under its ceiling, or the owner's decision where one is not
   (PQP-0053); the sets that keep the merged hidden withdraw (PQP-0003), as each set's `POOL_MERGED_WITHDRAW`.

**One addition this plan needs in the L0 / L1 plan** (that plan is edited on its own branch; until it is, these
lines are the record, and Task 0 checks it in the merged code):

- **L0 / L1 Task 4 produces `PqzSet.POOL_MERGED_WITHDRAW`** (PQP-0003's clarification): a `bool` written by `gen_set.py`
  from `set.toml` into `PqzSet.sol` only. It is a contract-only constant: inside `SET_DIGEST` (which hashes every
  constant of `PqzSet.sol`), outside the id-digest rows (`digests()`) and outside the Rust and C# outputs. Task 4's
  Produces names it, and its `selfcheck` gains one row: flipping the flag in a `set.toml` moves `SET_DIGEST` and no row
  of `id-digests.json`. So a later flip by the owner needs `gen_set.py --all --check` and the forge matrix, no version
  bump and no pqz gate.

**Nothing else is asked of L0 for the entry-bound rows** (review R2-6). The stage `entries` of `pqz-pool-vectors`
(controller call 5) is written in Task 9 here: the binary is compiled only under `test-hooks` (`required-features =
["prove", "test-hooks"]`, L0 / L1 Task 18), and code compiled only under that feature runs its affected steps, not
the full gate (owner 2026-11-16). The stage calls `pqz-stmt`'s builder and `pqz-ffi`'s prove as they are and edits no
file compiled without `test-hooks`.

The verifier service is a side service, not L1 ([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)): L2 does not wait for
it. An `OFFCHAIN` pool token is tested with a test verifier UA that signs verdicts (the existing `PqzOffchainBase`
pattern); the service's own build is its own round.

**What waits for this plan.**

- **The Zether pool's L2 plan** takes Part S's merge into `dev` as its prerequisite: its Task 13 (the Zether checks on
  the two fields and the env cap), its Task 25 (its token pinned against the router) and its Part F (a check that the
  registry release is in `dev`). It waits for nothing else of this plan: not for Task 0, L0 / L1 or the calibration.
- **The public wraps** ([spec](../specs/2026-12-04-public-wraps.md); plan `2026-12-04-public-wraps.md` on branch
  `public-wraps-plan`) wait for the pool release (PWR-0011). This plan builds what the pool spec itself holds of them:
  the three states of the pool field and its probe rule (PQP-0001, PQP-0002, which carry PWR-0001 and PWR-0002), and the deploy
  script's publish-order check for kinds 4 / 5 (PWR-0016, Task 27). It builds no hook: `publicWrapConfig`,
  `publicWrapGas`, `PublicWrapNeedsPool` and `PublicWrapNeedsKeyKind` (PWR-0008 … PWR-0011) are that plan's Tasks B3 and
  B4. **Its Task B2 waits for Task 3's commit** (the struct's final shape, the node's row with `mode` required); B2
  keeps the SDK's request naming (`pool: "default" | "custom" | "off"`), the `AUDITOR_BLIND_TO_POOL` warning **and
  the SDK's read of `poolOn()`** (tested against a token of this design's B1 commit, Task 7; until then against a
  stub), and nothing of the node. Its B1 takes Task 7's commit, its B4 Task 27's; its B6 reuses Task 27's publish-order
  check
  and adds no second one for kind 5.

## L0 / L1 artefacts this plan consumes

| Artefact (L0 / L1 plan task) | What it is | Used by |
|---|---|---|
| `PqzPoolPermMds.permute`, `PqzPoolPermP2.permute` in `src/pqz/pool/`, installed per lane (T1, T3) | the generated permutation per set and matrix; stubs at `n2816-kmax65536` | Task 4 |
| `PqzSet.HAS_POOL`, `PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`, `POOL_SELFTEST` (T4, T21) | the pool flag, the two verifier ids, the op-15 word | Tasks 0, 6, 7, 9 |
| `PqzSet.POOL_MERGED_WITHDRAW` (T4, the addition above) | the sets that keep the merged hidden withdraw: true at `n2304-kmax4096` and `n2048-kmax1024`, false at the other two, unless the calibration moved one | Tasks 0, 7 |
| `vectors/pqz-pool/<set>/hash-{mds,p2}.json` (T1) | permutations, compressions, sponges per tag, roots after 0–5 inserts, the empty root, the index bounds | Tasks 4, 5 |
| `…/derive.json` (T17) | `π`, the sink seed and key, labels | Tasks 5, 7 |
| `…/notes.json` (T18) | note words, leaves, nullifiers, `c`, `vMemo`, `cw`, `linkCommit`, roots, every ciphertext | Tasks 4, 5 (hash and tree KATs) |
| `…/typed.json` (T19) | every typehash of PQP-0109, each `ctx`, the folded `memoHash` | Tasks 8, 10 |
| `…/stmts.json`, `max-proof-len.json`, `step1.json` (T20) | the statement layouts per op, set and variant (header offsets, lengths, opTags); step 1's op-1 statements | Task 9 (headers, opTags, lengths), 10 |
| `pqz-pool-vectors` (T18, a `test-hooks`-only binary), `pqz-stmt`'s builder (T6), `pqz-ffi`'s prove (T16) | what the stage `entries` is built on; `entries.json`: per scripted call its named arguments, statement and proof, built from the forge fixture | Task 9 (writes the stage, the schema and the fixture, runs the stage); Tasks 10 … 19, 24 read the rows |
| `…/proofs/*.bin.json`, `cheat.json`, `forced.json`, `negatives.json` (T20) | L0's own positives, cheat-witness and forced-circuit proofs, named byte mutations | Task 28 (sent to the precompile directly, in the wire form `u8(op) ‖ be4(len(statement)) ‖ statement ‖ proof`: the chain's verifier accepts and refuses each as L0's does) |
| `…/selftest.json` (T21) | the op-15 digest and its preimage | Tasks 6, 28 |
| the precompile's ops 8–12, 14 and their input rules (T22; PQP-0050) | `…01` valid, `…00` otherwise, never a revert on a cryptographic failure | Tasks 9 … 19 (stand-in), Task 28 (real) |
| op 15 `OP_POOL_SELFTEST` and the schedule check (T21, T27; PQP-0051) | one word, `POOL_SELFTEST` or another | Tasks 6, 28 |
| the priced rows and `poolSelftestGas` in `chain/engine-pqz.json` (T30; PQP-0053) | the price per `(op, id, stmtLen)` | Tasks 6, 26, 28 |
| `pqz-core/nethermind/pool_ceilings.py`, `pool-ceilings.json` (T29) | the per-shape ceilings per key (`n2560-kmax16384`: bytes and kind only; a shape with a missing input is unresolved) | Tasks 0, 26 |
| `pqz-ffi`'s pool prove (T16, `pool::prove`, a typed witness) for ops 8–12 and 14, through Task 9's `entries` stage; `pqz_prove` for op 1 only (its `pqz_ffi::prove` refuses ops 8–15) | real proofs for the e2e | Task 28 |
| op 13 `OP_POOL_MERKLE_HASH`, `APPEND` and `PATH` (the Merkle hash plan's Tasks 1–3; PQP-0054; built, UNAUDITED) | hashes only, no state: `APPEND` returns the root and the node at the lowest zero bit of the index (128 bytes, 64 at `2^32 − 1`), `PATH` the 32 nodes of one leaf's path (2,048 bytes); a refusal is the 32-byte zero word, a success of the call | Tasks 5, 11–18 (stand-in), Task 28 (real) |
| `vectors/pqz-pool/<set>/merkle-op.json` (the Merkle hash plan's Task 4, stage `merkle`; PQP-0119's op 13 row, source 1) | op 13's fixture-independent answers per set and matrix, each row with its full input, status, returned length and bytes: `rows` by class (`append-seq`, the first 1,000 inserts; `append-carry` across `2^20`; `append-terminal`, the last three indices; `append-31`; `path-sample` and `path-terminal`; `scenario`; `control`, `bound`, `refusal`) and `scenarios`, the synthetic trees of PQP-0007 and PQP-0037 (`stored-deposits-ascending`, `stored-deposits-descending`, `stored-exclusion`, `frontier-exclusion-h0`, `-h16`, `-h31`, `frontier-exclusions-consecutive`, `frontier-exclusion-capacity`), each with its leaves, its calls by row name and its final root, replayable from the file alone | Task 5 (the `APPEND` rows, the stand-in's loader), Task 18 (the scenarios), Task 26 (the charge's controls); read only |
| `pqz-ffi`'s precompile entry for op 13 (the Merkle hash plan's Task 3: usable with no edit to a file compiled without `test-hooks`) | the native answer with its status and the count of bytes written | Task 9 (the `entries` stage records each scripted entry's op 13 calls through it: PQP-0119's source 2) |
| the link's packed rows in L0's files (the Merkle hash plan's Task 6; PQP-0027, PQP-0029) | `linkHash = keccak256(abi.encode(PqzPoolLink))` over the stored-form `u` and `v`, op 14's `ctx`, statements, proofs and proof hashes made anew; `notes.json` keeps the link expanded (`be8`) | Tasks 8 (`ctx` rows), 16 |
| the four op 13 prices `poolAppendMdsGas`, `poolAppendP2Gas`, `poolPathMdsGas`, `poolPathP2Gas` in `chain/engine-pqz.json` (the Merkle hash plan's Task 13, which is the L0 / L1 plan's T30 Step 2; PQP-0051, PQP-0054) | one fixed price per mode and `hashMatrix`, with no length term, part of the complete pool schedule | Tasks 0 (present), 26 (the stand-in's charge), 28 |
| `pqz-core/nethermind/pool-evm-bounds/` (the Merkle hash plan's Task 12, built: `bounds.py`, its forge harness, the generated `bounds.json`) | PQP-0053's conservative EVM-side bounds before L2, regular gas, at `n2048-kmax1024` and `n2304-kmax4096`: `append`, `pathStored`, `exclusion1`, `exclusion2`, `codec1`, `codec2`, `hashMds`, `hashP2`; `pool_ceilings.py` reads them; L2's measurement replaces them | Task 26 (Step 4b; fix-round question 2) |

A row L2 needs and L0 does not hold is requested from its generator (PQP-0119: no generator recomputes a row another
owns; a reproducer alone is a defect). No vector, `PqzSet.sol` or generated library is hand-edited.

## Global Constraints

- Sets by name: pool sets `n2048-kmax1024`, `n2304-kmax4096` (the committed and design set), `n2560-kmax16384`;
  `n2816-kmax65536` has no pool (`PqzSet.HAS_POOL` false; the flag is read, never the name). Kinds: 4 `NORMAL_PQZ`,
  5 `WRAPPED_PQZ`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`.
- **No `fallback()` routing** (ARCH-POS-0029): every entry and view is a declared function of the token's ABI, on the
  face a declared forwarder into the kind's module O with the calldata passed through; its body sits in a linked
  external library.
- **The faces and `*Modules.sol` are generated** (CTR-TOK-0030): `script/modules/gen_faces.py` writes them from
  `script/modules/entries.json`; `face_abi.json` pins the ABI. No task edits a generated file: it adds or changes
  `entries.json` rows, runs `python3 script/modules/gen_faces.py` (from `smartcontracts/evm`) and then `… --check`.
  Every pool row's `group` is `O`, the pool body module of its kind (owner 2026-12-06, controller call 9); Task 1
  measures it. No pool row is `K` (kept in the face) and none goes into an existing module.
- **Size: this plan decides no split, and no module but the pool module O the owner ruled (2026-12-06, controller
  call 9).** Lines of `scripts/size_gate.py`: release 35,386 B, module
  35,570 B, library
  35,694 B, plain 35,286 B; ceiling 131,072 B runtime and 262,144 B init. Baseline today: `NormalPqzToken` 20,248,
  `WrappedPqzToken` 27,437, `NormalPqzRegulatedToken` 24,339, `WrappedPqzRegulatedToken` 31,882, the fullest module
  `NormalPqzTokenQ` 34,895 (675 B under its line), `GovernanceRouter` 31,285, `UARegistry` 35,049, `UARegistryAuxLib`
  35,152. Where a task's build puts a contract over its line: stop,
  write the sizes into the task's run file, name the candidate levers
  ([evm-size-levers](../../research/evm-size-levers.md); a further linked library first, a body module second) and
  ask the owner. For a face or an O module no lever is named: its numbers go to the owner and nothing else is tried
  (the ruling of 2026-12-06). `size-baseline/` is a ratchet: a row moves only with its reason and old → new in
  the commit.
- **Gas:** `foundry.toml`'s `isolate = true` and `gas_limit`; a pin moves only with old → new in the commit. A
  transaction fits only if regular + state gas fits the block (EIP-8037, ARCH-POS-0033), and its regular gas fits 2^24.
  **No timing and no calibration by an agent.** An entry that does not fit, or keeps less than the spec's headroom:
  stop and ask (Task 26).
- **Pinned:** storage layout (`test/v2/layout/`), typehashes (`*TypehashIsPinned`), `LinkClosure` release pins.
- **Explicit parameters:** named, typed parameters and typed EIP-712; only a proof, a ciphertext, a key and a
  signature stay `bytes`. **Never lose ciphertext:** every pool ciphertext stays in state (SSTORE2), never only an
  event. **Never a decryption oracle** (ARCH-POS-0013): no entry decrypts.
- Heavy commands through `scripts/capped`, foreground, never inside `timeout`; no `sleep` or `until` loop, no
  background shell or `anvil` left behind. `at-set.sh` takes no outer `capped`. Docker only with `--memory`.
- Mutants: one runner for the plan, `runs/2026-12-05-pqz-pool-l2-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task selected by `POOL_TASK=<n>`, run in the mutants lane
  (`smartcontracts/evm/script/pqz/at-set.sh mutants <command>`), record `runs/2026-12-05-pqz-pool-l2-<n>-mutants.txt`.
  Each mutant names the test that must kill it and that test's failure text; "killed elsewhere" counts as a survivor.
  The mutants lane builds the work tree's set (`n2304-kmax4096`); a mutant whose killing test reads another set names
  that set in its list entry (`set=<name>`), and its command installs that set's `PqzSet.sol` from the lane's own copy
  of `pqz-core/params/sets/<name>/` into the lane's `src/pqz/` before its build (never the work tree's file, which
  `gen_set.py` owns; the next `lanes.sh` call restores the lane), records the set beside the mutant, and requires the
  named test to fail there (review of 2026-12-13, L-6).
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

Sized per AGENTS.md "Smart contracts (EVM)" and ARCH-POS-0043 (owner 2026-12-09: per task, its test red first, its
own tests, its mutants, the build and the size gate; per group of tasks, ending at the last task that edits source,
the sweeps at the default set, every pin moved old → new and the other sets; the full matrix once, at the round's
end, on CI). **Each task** runs its red, its own test files at the default set, its mutants, the build with
`gen_faces.py --check`, and G-size; G-node-eq where it moves a row that test reads. **Each group end** (after Task U5,
after Task 9, after Task 24b, after Task 27; controller calls 16 and 20) runs once: G-default; then, where a commit of the group edits
`src/pqz/` (the groups ending at Tasks 9 and 24b; AGENTS.md's PQZ row), every forge directory at the other three
sets, `at-set.sh others test --no-match-path 'test/modules/*'`, and `others modules`; else (the groups ending at
Tasks U5 and 27, unless a fix of one edits `src/pqz/`) `others sensitive` and `others modules`; G-node, G-ck; and moves
every gas pin the group moved, old → new, in its own commit; a red there is fixed in its own commit and traced to
its task.

- **G-pool** (a group end's): `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test --match-path
  'test/pqz/pool/*'`, then `smartcontracts/evm/script/pqz/at-set.sh others test --match-path 'test/pqz/pool/*'`. Four
  sets: the pool's behaviour differs per set (statement lengths, the merged form, no pool at `n2816-kmax65536`). At
  the group ends that run every forge directory at the other three sets, its `others` command is contained in that
  run and is not run apart.
- **G-kinds** (a group end's, inside G-default): at the default set
  the directories that hold PQZ pins, one run each, `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test
  --match-path 'test/<dir>/*'` for every directory with a test that deploys a PQZ kind: today `pqz`, `as`, `gas`, `v2`,
  `governance`, `modules`, `metatx`, `wrap`, `merge`, `ua`; the list is computed, not kept by hand, at each
  group end (`grep -rlE 'NormalPqz|WrappedPqz|PqzFixture|PqzRegFixture|pqzEnv' test --include='*.sol' | cut -d/ -f2 |
  sort -u`, from `smartcontracts/evm`, less `helpers`, `legacy` and `research`), so a new directory is never missed;
  then the other three sets by the group end's rule above (gas pins move with bytecode; a missed per-set pin once
  hid a red). With it: `python3 script/modules/gen_faces.py --check`.
- **G-default** (a group end's; Part S had its own, S-end): every
  forge directory at the default set, `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test`; then the other three sets by the
  group end's rule above. It contains G-kinds.
- **G-size** (the release build, controller call 21; review of 2026-12-14, C-2): `cd smartcontracts/evm && T=$(mktemp -d)
  && ../../scripts/capped script/release.sh forge build src --sizes --json > "$T"/sizes.json && FOUNDRY_OUT=out/release
  python3 ../../scripts/size_gate.py "$T"/sizes.json size-baseline`, from the commit that holds `script/release.sh`
  (Task 1's), as CI's job `contract-evm-release` runs it. The gate reads the bytecode a deploy sends: the faces of
  kinds 5 and 13 on via-IR, every other contract as in the default build. A size read from the default (legacy) build
  is not a row of this gate and stops no task: kind 13's face is 39,077 B there and 24,869 B in the release build
  (`runs/2026-12-05-pqz-pool-l2-release-profile.txt`). Old: the default build, which checked an artifact no deploy
  sends.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`.
- **G-ck:** `cd clients/clientkeys && ../../scripts/capped npm test`.
- **G-node-eq** (every task that moves `selector_audit/<Contract>.json` or `typed_ops.json`): the node's equality tests, `cd
  scaas-node && ../scripts/capped cargo test -j 2 --lib -- guard::tests typed::tests`. **G-node** (a group end's;
  Part S had its own): `cd scaas-node && ../scripts/capped cargo test && ../scripts/capped cargo clippy --all-targets -- -D warnings`
  (the node suite alone on the machine, AGENTS.md "Machine").
- **G-signers** (Tasks 2, 3, 10, 25): the `ua-rs`, every `ua-*` and the SDK job's commands as the header of
  `.github/workflows/ci.yml` lists them, each through `scripts/capped` (`dotnet build-server shutdown` after the
  `dotnet` one).
- **G-round:** Task 28 (Task 29, then Task 30, between its Steps 2 and 3); Part S has its own (Task S-end).

**What every task that adds an entry or links a library also moves** (controller call 10; a task leaves its gates
green): (a) the entry's `entries.json` rows on the kinds its row names, group `O` (controller call 9), and the
regenerated faces and modules (the face's declared forwarder, the entry of `<Kind>O`, `face_abi.json`), with every size
row the commit moves, old → new; (b) its
`selector_audit/<Contract>.json` row in PQP-0124's class, with the node rows the node's equality tests read (`typed.rs` row,
`guard.rs` rule; PQP-0124's clarification), G-node-eq; (c) a library linked for the first time joins
`script/DeployBase.sol`'s `_pqzLibs` and `script/pqz/e2e.py`'s link
list (with `script/pqz/test_e2e_linked.py`), the scripts' own copies of the PQZ link closure, and
`Catalogue.closureLibs` and `LinkClosure.t.sol`'s names in that commit. Tasks 22 and 27 keep the both-ways and release
checks over the whole.

## Review Focus

1. **A creation whose gas limit chooses "pool off".** A `DEFAULT` creation with the op 15 call starved must revert
   `ProbeGasLow`, never land with `poolOn() = false`: Task 6's sweep over every gas limit, direct and relayed.
2. **Step 2s landing out of order under `poolAssocStep() = 2`, with an exclusion in between** (two adjacent deposits,
   the second completed first; the first excluded before its step 2): Task 18's stored-node tests, on the op path and
   on the Solidity path, each root against a rebuild from the leaves and the two paths' slots against each other.
3. **A digest lane `≥ q` anywhere a digest enters** (every struct field, each member of `path`, `vMemo`'s lanes 2–7
   under `CREATOR`): Task 8's per-field table test, re-run per entry in Tasks 10 … 19.
4. **A deferred fee whose recipient is refused, or whose registry is down or gas-starved, at the payment** (the link,
   step B): the redirect on a decision, the revert on no decision, nothing consumed: Task 20.
5. **A key rotation or an auditor replacement between step A and step B, or before the link**: step B and the link
   re-proved at the new version land; the obligation's auditor epoch does not move: Tasks 15, 16.
6. **A backend chosen by anything but `DeployBase`.** Per kind the flag, the profile, the fork block and code at the
   CREATE2 address `DeployBase` computes decide; a missing wrapper refuses by name, never Solidity; the cap is in the
   address. Tests: Task U3 (`wrapper_missing_refused`, `lowered_cap_other_address`), Task U1 (the cap property).
7. **A send before a refusal.** The sender simulates every creation, then sends, the `0x0142` creation included; a
   revert or a read failure sends nothing. Tests: Task U4 (`revert_refused_zero_sends`).
8. **An op 13 answer, or a caller's digest, relied on beyond what the token checked** (PQP-0007, PQP-0037; the op
   checks form only). A frontier entry at a zero bit of the next index read; a sibling taken from `path` where the
   token stores the nodes; the two-call exclusion's first root not compared with the stored one, or its second call
   given other siblings than the first; a returned length accepted that is not the call position's; a fallback from
   the op to the Solidity hash inside a call; in forge, a stand-in miss that passes as `PoolMerkleHashFailed()`.
   Tests: Tasks 5 and 18.

## File Structure

`P` = `smartcontracts/evm/src/pqz/pool/`, `T` = `smartcontracts/evm/test/pqz/pool/`.

| Path | Responsibility | Task |
|---|---|---|
| `P/PqzPoolTypes.sol` | `PqzPoolDigest` (Task 2), then the structs of §6, errors, events, constants (`POOL_SINK`, `PURPOSE_PQZ_POOL`, `POOL_DEPOSIT_TAG`, typehashes) | 2, 8 |
| `P/IPqzPool.sol` | the declared entries and views; `IPqzToken` inherits it | 6 … 21 |
| `script/modules/entries.json`, the generated `<Kind>.sol` and `<Kind>Modules.sol`, `script/modules/face_abi.json` | one row per pool entry and view per kind, with its group; regenerated, never edited | 1, 6 … 22 |
| `P/PqzPoolHashMds.sol`, `P/PqzPoolHashP2.sol` | linked libraries, one ABI: `compress`, `sponge`, `tcompress` over the generated `permute` | 4 |
| `P/PqzPoolStore.sol` | the namespace `scaas.pqz.pool`: the storage struct and its slot | 5 |
| `P/PqzPoolTree.sol` | internal: the note tree and the association tree, each on both paths with one storage (op 13 on a `PRECOMPILE` token, the hash library otherwise), the exclusion's tree part and the frontier repair, the root rings | 5, 18 |
| `P/PqzPoolInitLib.sol` | linked: PQP-0002's checks and resolution, PQP-0003's constants, the sink check | 6, 7 |
| `P/PqzPoolStmtLib.sol` | linked: the statement builders and the statement views | 9 … 17 |
| `P/PqzPoolDepositLib.sol` | linked: step 1's pool effects, step 2, the public deposit, the delivery record | 10, 11, 12 |
| `P/PqzPoolWithdrawLib.sol` | linked: public withdraw, merged, step A, step B, the link, the fee rules | 13 … 16 |
| `P/PqzPoolExitLib.sol` | linked: ragequit, exclusion, the ASP root | 17, 18, 19 |
| `P/PqzPoolViewLib.sol` | linked: PQP-0042's views and ordered pages | 21 |
| `P/PqzPoolLayer.sol` | abstract, between `PqzLayer` and the kinds' cores, **internal functions only** (no external or public one: every module inherits the core): each entry's body `_pool<Entry>(…)`, the common checks, the token's hooks (`_regSender`, `_regReceiver`, `_regFeeTo`, the UA ledger) around the library calls | 6 … 21 |
| `src/factory/IFactoryToken.sol` | `PqzPoolConfig` and `ZetherPoolConfig` (both pool config structs live here, beside `ConfidentialConfig`, and nowhere else); `ConfidentialConfig` gains `pqzPool`, `zetherPool`; `ENV_PQZ_POOL_SINK` | 3, 7 |
| `src/zether/ZetherLib.sol` and the Zether kinds' init | ZAP-0001's rule for a release that carries `zetherPool` without building the Zether pool | 3 |
| `src/pqz/{PqzLayer,PqzCore,PqzStateLib,PqzTransferLib}.sol`, the eight kind files under `src/pqz/` and `src/regulated/` | the sink as op 1's receiver, the reserved ids; the kind files are regenerated from `entries.json`, never edited | 3, 6, 10, 20, 22 |
| `src/governance/GovernanceRouter*.sol` | `mtxPqzPoolExclude`, `mtxZetherPoolExclude` | 2 |
| `src/ua/UARegistry*.sol`, `IUARegistry.sol` | the payment KEM record space, the published payment requests, `paymentKems` at registration | 25 |
| `scaas-node/src/{typed,guard,abi,indexer}.rs` | the rows the node's equality tests read, in the commit that moves the JSON | 2, 3, 10 … 22, 25 |
| `test/pqz/helpers/{PqzMock,PqzFixture}.sol`, `test/as/confidential/PqzRegFixture.sol`, `test/gas/SdkGasDeploy.sol` | the existing suites' op-15 answer: pool off unless a test asks | 6 |
| `T/PqzPoolFixture.sol`, `T/PqzPoolPrecompile.sol`, `T/PqzPoolEntriesFixture.t.sol`, `T/*.t.sol` | the fixture, the priced stand-in (op 13's replay from Task 5, op 15 from Task 6, the proof ops from Task 9), the writer of `entries-fixture.json`, one test file per task (Tasks 5 and 18: a second one for the tree harness's long runs) | 4 … 24 |
| `smartcontracts/vectors/pqz-pool/<set>/{entries-fixture,entries}.json` | the entry-bound rows (controller call 5), the op 13 calls of each scripted entry among them | 9 |
| `smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` | read only: the stand-in's source 1 and the tree harness's scenarios | 5, 18, 26 |
| `pqz-core/nethermind/pool-evm-bounds/bounds.json`, `pqz-core/nethermind/pool-ceilings.json` | L2's measured EVM side in place of the bounds; the ceilings regenerated | 26 |
| `test/v2/layout/namespaces.json`, `test/v2/LinkClosure.t.sol`, `test/vectors/selector_audit/<Contract>.json` | the pins | 5, 22, 27 |
| `smartcontracts/vectors/factory/create_config.json`, `smartcontracts/vectors/typed/typed_ops.json` | regenerated rows | 2, 3, 10, 22 |
| `smartcontracts/evm/script/DeployBase.sol`, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/copy.sh` | the sink key, the libraries, the e2e | 27, 28 |
| `smartcontracts/evm/test/gas/SdkGasConfPqz.t.sol`, `test/vectors/sdk_gas/<Contract>.json`, `clients/scaas-sdk/gas/reference/<Contract>.json` | gas pins and rows | 26 |
| `smartcontracts/evm/script/onchain/{pqzpool.py,groups.json,sched.py,matrix.sh,notrun.json,README.md}`, `smartcontracts/evm/runs/2026-12-09-pqz-pool-l2-onchain-*` | the pool group of the on-chain run (`script/onchain/matrix.sh`) | 29 |
| `T/PqzPoolPublishOrder.t.sol`, the kinds 4 / 5 `validateEnv` path, the fixtures that deploy a PQZ release | the publish order on-chain (PWR-0016) | 24b |
| `docs/contracts/pq-zero-knowledge.md`, `docs/contracts/accounts.md`, `docs/decisions/{ARCH-POS-0038,CTR-GOV-0034}.md` | the component-doc text of the built rules | 27 |
| `smartcontracts/evm/src/ua/{FnDsa,MlDsa}.sol`, `test/helpers/FndsaTestPrecompile.sol` (new), a metered test backend (new), every caller of either constructor (`script/DeployBase.sol`, `test/helpers/{DeployHarness,MldsaKit}.sol`, `script/pq_verifiers.py`, `pqz-core/nethermind/chain/e2e.py`); tests `test/ua/{FnDsa,FnDsaVectors,MlDsa}.t.sol` | the verifiers' constructors, `probeGas`, the cap in the address (FP-6, FP-13 (g)) | U1 |
| `smartcontracts/evm/script/DeployBase.sol` (two refusals; the run-time profile under the key rule, controller call 19), `smartcontracts/scripts/deploy.sh` (`evm`: no chain step with `UA_GEN_BOOK`), `test/helpers/DeployHarness.sol`; to `smartcontracts/evm/legacy/fndsa-precompile/`: the Draft and verify-only code of `script/{pq_verifiers.py,DeployBase.sol,DeployUAGen.s.sol}` and the tests that pin it; tests `test/ua/UADeploy.t.sol` | the Draft and verify-only refusals (FP-16) | U2 |
| `smartcontracts/evm/chain-uids.json`, `script/DeployBase.sol` (the per-kind function, `FNDSA_PRECOMPILE`, the deploy JSON), `smartcontracts/scripts/deploy.sh` (`evm`: the env loop), `test/helpers/DeployHarness.sol`, the client tests that read `chain-uids.json`; to `legacy/fndsa-precompile/`: `_pqPrecompiles`' ML-DSA part, `_mldsaPrecompile`, the handed-in branch of `_mldsaVerifier`, the ML-DSA part of `script/PqPrecompileProbe.sol`, the tests that pin them; tests `test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol` | `DeployBase` decides each of the five kinds; the profile; the two flags | U3 |
| `smartcontracts/evm/script/pq_verifiers.py` (reduced to the sender), `smartcontracts/scripts/deploy.sh` (`evm`); to `legacy/fndsa-precompile/`: its probe, candidate and cap-check code with the old `script/test_pq_verifiers.py` cases; tests `script/test_pq_verifiers.py` (the sender's), `test/ua/UADeploy.t.sol` | the chain step as a sender | U4 |
| `smartcontracts/evm/script/deploybook.py`, `smartcontracts/scripts/deploy.sh` (the set check), `script/onchain/{mldsaalt.sh,MldsaAlt.s.sol,mldsa_on.py,mldsa_on_local.sh,matrix.sh,verifiers.py}`, the gas-row writer, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/{copy.sh,e2e.py}`; tests `script/test_deploybook.py`, `script/onchain/test_mldsa_on.py` | the deploy sets over both flags, the matrix, the gas rows, the run-time profile and the e2e runs | U5 |

## Controller calls (the owner may override each)

1. **The library cut** above (six pool libraries and two hash libraries). PQP-0004 rules "linked external libraries";
   the cut is this plan's. Task 1 measures it. A re-cut after a measurement is a size lever: stop and ask.
2. **`PqzPoolLayer`** holds each entry's internal body and every call of a token hook, as `PqzLayer` does for op 1 (a
   library cannot call the token's overridable hooks); it holds no pool logic and no external function.
3. **The sink pointer's place in the env:** `deps[ENV_PQZ_POOL_SINK]`, index 1, after `ENV_PQZ_VERIFIER`; 0 where
   the release's set has no pool. `PqzStateLib.validateEnv` accepts one or two deps (answer 8, PQP-0005's clarification).
4. **The forge verifier is a stand-in** (`T/PqzPoolPrecompile.sol`, etched at the precompile's address; a
   `vm.mockCall` cannot run out of gas, PQP-0002): op 15 answers the word the test sets and burns the price the test
   sets (for a pool row the charge is `RowBurner`'s formula, CTR-PQZ-0011: the row's price `+ 3 · ⌈len(input) / 32⌉`,
   less the call's own base as `PqzStateGas.t.sol`'s `RowBurner` subtracts it, as the precompile charges
   `RowGas(input) + 3 · ⌈len / 32⌉`); ops 8–12 and 14 answer `…01` only for an input whose `keccak256` is in its
   accept set, which the fixture fills from `entries.json`, and `…00` otherwise. So a token whose statement differs
   from the row by one byte is refused in forge. **Op 13 is replayed, never recomputed** (PQP-0007, PQP-0119: a
   Solidity recomputation would compare the hash library with itself). The stand-in matches a call's whole input
   against a row of either source, `<set>/merkle-op.json` (the fixture-independent rows; Task 5 writes the loader)
   and the op 13 calls `entries.json` records for each scripted entry (Task 9), and returns that row's status and
   bytes: 32 bytes for a refusal, 64, 128 or 2,048 for a result. **An input found in neither source fails the test**,
   and no expected revert hides it: a miss is never what the token reports as `PoolMerkleHashFailed()` (Task 5's
   `test_standIn_miss_failsTheTest`). A negative is what the test configures, for one call position at a time: a
   failed call, the 32-byte zero word, or a result of another length in place of the replayed answer. The charge: the
   price the input's first three bytes select (mode and matrix, Task 0's schedule), once, with no length term, a
   refused input included (PQP-0054); an input whose mode or matrix byte selects no price takes the miss charge
   `MinGas + 3 · ⌈len / 32⌉`, and no pin reads it; a pin is taken with no fixture-lookup overhead (Task 26). Real
   verification, and the real op, are Task 28's e2e. The public-wraps plan's priced stand-in is this file: whichever
   branch lands first writes it, the other reuses it.
5. **Entry-bound rows are made in two steps** (review X-6; the method the Zether L2 plan uses, its controller call 6;
   answer 10 in this form). A statement reads more state than a tree: the registry keys and versions of the
   depositor, the recipient and the auditor, the auditor epoch, deposit records, the depositor's op-1 account. L0
   does not promise that state, so the token names it: (1) the forge test `T/PqzPoolEntriesFixture.t.sol` creates the
   fixture tokens (a fixed CREATE3 salt per variant) and writes `entries-fixture.json`: the chain word, each token's
   address, domain separator, pool config, `π`, `poolPsid`, the sink pointer's hash, the registry key bytes and
   versions of the test UAs (fixed seeds), the auditor epochs, each depositor's op-1 counters; (2) `pqz-pool-vectors
   entries` (the stage is written in Task 9, under the `test-hooks` rule) reads it and writes `entries.json`: an ordered
   script of calls per token (deposits first), each row with
   its named arguments, the statement, the proof (fixed seed under `test-hooks`, `"zeroKnowledge": false`,
   `"ctxSource": "call"`), the leaf and root the call must leave, **and every op 13 call the entry makes on a
   `PRECOMPILE` fixture token, in call order, each with its full input, the native status, the returned length and
   the bytes** (PQP-0119's source 2: the note leaf is the row's `cm`, the association leaf `H_5(H_6(π; n))` takes the
   fixture token's `π`; review of 2026-12-08, D-3). The script therefore also holds the entries that write a tree and
   carry no proof (the public deposit, the exclusion, each with its named arguments and no statement), and an
   `OFFCHAIN` fixture token's rows hold no op 13 call: it makes none. The forge entry tests replay the script through
   the token's entries and first assert their own token address and digests equal the row's. No L0 row is replaced;
   L0's `stmts.json` and `proofs/` stay L0's own KATs. Proof-carrying rows: every variant at `n2304-kmax4096` under
   `mds`; one variant per op at the two other pool sets and under `p2` (the selection of the L0 / L1 plan's
   controller call 12), **less the ops the fixture token's `poolWithdrawForm()` refuses**: no token takes an op-10
   row under `p2` or at a set whose `POOL_MERGED_WITHDRAW` is false (nor an op-9 `WITHDRAW-COMMIT` / op-11 row where
   the form is 1), so for those the script's row is the named refusal (`PoolWithdrawForm(uint8)`, no statement and
   no proof), and L0's own positives of such an op stay L0's and go to the precompile in Task 28. **The fixture's
   fields are a schema**,
   `smartcontracts/vectors/pqz-pool/entries-fixture.schema.json`
   (one row per field: name, type, the token or registry view it is read from): top level `set`, `chainId`,
   `chainUid`, `registry`, `tokens[]`, `uas[]`; per token `variant`, `kind`, `address`, `create3Salt`,
   `domainSeparator`, `poolConfig` (PQP-0001's nine fields), `pi` (6 words), `poolPsid`, `sinkPointerDataHash`,
   `withdrawForm`, `assocStep`, `auditorUA`, `auditorEpoch`, `shieldScale`; per UA `ua`, `seedLabel`, `kind`,
   `signingKeyHash`, `pqzKey`, `pqzKeyVersion`, `op1SendCounter`. The forge writer and the stage's `--check` both
   refuse a file with a field missing, unknown or of another type, so either side can be tested alone.
6. **Task order:** the shared pieces first and apart (Part S); then creation and state, deposits, withdraws,
   ragequit, association, the regulated kinds, views, relay lists, the ledger invariant, `OFFCHAIN`, gas, release,
   round end.
7. **One commit moves `ConfidentialConfig` in every layer** (Task 3), as PQP-0001 says the rows "move once, with that
   release" and AGENTS.md says a byte format changes everywhere at once (answer 2).
8. **This plan builds the three shared pieces**, both designs' halves: both pool fields with ZAP-0001's rules for the
   Zether kinds (Task 3), the router release with both exclusion ops (Task 2), the payment KEM record with both
   families (Task 25) (answer 3, ARCH-POS-0031's Change of 2026-12-05). The Zether L2 plan builds none of them.
9. **Pool rows take group `O`, a body module of their own per kind** (review A-1; owner ruling 2026-12-06, recorded
   as a Change under
   [CTR-TOK-0030](../../decisions/CTR-TOK-0030.md);
   it replaces this call's first form, "not chosen here, taken from Task 1's numbers", and the leave of the same day
   under [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) to pick a grouping by the numbers, for the pool rows). Each
   pool entry and view is a row of `entries.json` in group `O` (`GROUP_ID` 13, the letter the Zether pool uses on
   its kinds). The modules are `NormalPqzTokenO`, `WrappedPqzTokenO`, `NormalPqzRegulatedTokenO` and
   `WrappedPqzRegulatedTokenO`. The face keeps declared forwarders only (ARCH-POS-0029: no `fallback()` routing):
   `_forward(_MO)` for an entry, `_forwardView(_MO)` for a view, the calldata passed through with no decode in the
   face. The module's entries are `onlyDelegated`; their bodies are `PqzPoolLayer`'s internal functions (controller
   call 2), which call the linked pool libraries (PQP-0004). Not N (the owner chose O). Not K (K is "kept in the
   token"). No pool row goes into an existing body module (`NormalPqzTokenQ` is 675 B under its line).
   **Why:** the Zether round measured the same choice (its `runs/2026-12-05-zether-pool-l2-baseline.txt`, Steps 3
   and 3c): the rows as K forwarders added 12.3–13.4 KB to every face and put two of four over the release line;
   with module O the faces gained 4.2–5.0 KB, no existing module moved and every row fitted. The PQZ figures are
   Task 1's: the Zether ones are not carried over.
   **Stop:** a face or an O module over a line, in Task 1's sketch or after the real build: the numbers go to the
   owner; no other grouping and no other lever is tried.
10. **Each task moves the pins it breaks** (review A-2, B-2 class; R2-9): `Catalogue.closureLibs`, `LinkClosure`'s
    names and the deploy scripts' copies of the closure (`DeployBase._pqzLibs`, `e2e.py`'s link list) with the first
    link of a library, the `selector_audit/<Contract>.json` row and the node rows with each entry, as "Gate
    recipes" lists. The lists a task's own tests read move in that task; a gas pin of an existing suite moves at the
    group end.
11. **Existing suites get the pool off** (review A-3): `PqzMock._mockSelfTest()` also answers op 15 with the zero
    word, so every existing kind 4 / 5 creation stays a pool-off token and pays one mocked call; a test that wants
    the pool calls `_mockPoolSelftest(PqzSet.POOL_SELFTEST)` or etches the stand-in. Task 6 names the fixtures and
    pins it.
12. **The read behind `poolAssocStep()`** (review A-6; PQP-0003's clarification as corrected): 1 iff the call
    `verifierOf(mldsa65)` returns a non-zero address and that address's `PRECOMPILE()` call succeeds and returns
    exactly one non-zero word; every other outcome is 2. `UAStore.noPrecompile` is not reused (its polarity on a
    non-answer is the other one).
13. **`POOL_MERGED_WITHDRAW` is contract-only** (review A-7): in `PqzSet.sol`, outside the id-digest rows and the
    Rust and C# outputs (Prerequisites; PQP-0003's clarification as corrected).
14. **Both `gov_router` node rows land with the router release** (review X-5): Task 2's commit adds the PQZ and the
    Zether row, since it moves `typed_ops.json` and `selector_audit/<Contract>.json` for both ops; the rule is one for both
    designs (PQP-0124, ZAP-0084, CTR-GOV-0034's Change of 2026-12-06).
15. **Task 27 owns the deploy script's publish-order check** for kinds 4 / 5 (PWR-0016; review X-8): one guard, which
    the public-wraps plan's B6 reuses. **Its scope is every path that publishes** (review of 2026-12-14, B-1, B-2):
    all four rows of PWR-0016, the env without a verifier and the kind 5 key rule included, before each approval and
    before each deploy the native admin sends without one, in `DeployBase` and in `script/pqz/e2e.py`; Task 27
    states the properties and tests. **Every publisher is named there with its treatment** (re-review of
    2026-12-14, B-1): those two take the guard; the five that publish a PQZ kind under an env of one dependency,
    zero, publish no pool release: the three scripts of the on-chain run, on factories of their own, take the
    shared env-shape check instead, and the two local anvil tests keep their literal env and are named, unchanged
    (re-review 2 of 2026-12-14, B-6); an inventory test fails on an executable publisher that is not listed. **A
    pool release exists only at a set with a pool** (`PqzSet.HAS_POOL`; re-review 2, B-5): at the set without one
    the guard is not entered and the PQZ kinds are published as at `dev`. **The guard binds the repository's
    publishing harnesses only** (owner ruling 2026-12-14, PWR-0016; re-review 4, B-10 to B-12): the SDK and the CLI
    are generic signing tools, outside it, and listed as such in Task 27's inventory; the precompile's rows are
    enforced on-chain by the release's own `validateEnv`, Task 24b. Old (re-review 3, B-8; controller calls 9 and
    10 of that review, never built): the SDK's approval entry under the guard, with its tests and mutants in
    Task 27; withdrawn.
16. **The group ends of ARCH-POS-0043 (owner 2026-12-09)** (re-review 2026-12-09, A-3; adjudicated, ARCH-POS-0037):
    after **Task 9** (the last task that edits `pqz-core/` and the shared base `PqzCore`, `PqzStateLib`; Part C
    replays `entries.json` built on that tree), after **Task 24b** (the last task that can edit `src/` before Task 26's
    gas pins, which need settled bytecode; was Task 24, until Task 24b was added on 2026-12-14), after **Task 27** (the last task that edits source before Task 28's e2e,
    receipts, review and CI). What stays per task, because its own tests and build read it: `gen_faces.py --check`,
    the `closureLibs` / `LinkClosure` names with a library's first link, the `selector_audit` row with the node rows
    (G-node-eq), the layout and typehash pins. The same re-review's other adjudicated rows (A-1 + F-1, A-2, A-4 …
    A-11, F-3 … F-5) are applied in the text where each falls; the open items they leave are in "Execution notes".
17. **The pool group of the on-chain run is in this round** (owner 2026-12-09): Task 29 adds the group `pqzpool` to
    the on-chain run (`script/onchain/matrix.sh`), run on `matrix.sh local` after Task 28's e2e and before its review;
    `matrix.sh scaas-testnet` with it after the next reset, the owner's call, outside this round. Wording (owner
    2026-12-09): "the on-chain run (`script/onchain/matrix.sh`)" and "the full CI run (`ci-full`)", never a bare
    "matrix" for either; files and earlier task text keep their names.
18. **The Falcon keys in the local e2e before calibration** (the Merkle plan's call 11). Task U5's local e2e uses
    run-time fixture price values in the local copy's own chain spec only: never committed, never written through
    `add-schedule.py`, named as fixtures in its log. Task U5's precompile-path run does not wait for the Merkle plan's Task 13.
19. **The run-time profile in `DeployBase`** (the Merkle plan's call 14, 2026-12-08).
    FP-13's key rule extends to `DeployBase`: a run-time profile, a file named by an environment variable, is read only
    when its key equals the chain id and the block-zero hash read from the node **and `chain-uids.json` has no row for
    that `(chain id, block-zero hash)` and the chain id is a test chain's** (`DeployBase._isTestChain`, the fixed
    list); otherwise `chain-uids.json` alone. A listed chain is decided by
    `chain-uids.json` alone, whatever a profile keyed to it says (FP-9: production entry points read `chain-uids.json`
    and nothing else; review of 2026-12-13, L-2), and so is a chain outside the test list: an unlisted production
    chain gets Solidity, whatever a profile keyed to its public identifiers says (FP-9's "Test profiles" as amended;
    re-review R-4). The local copy's id is 22779, on the list. It is built in Task U2, before the first `deploy.sh evm` case
    that needs it, with its confinement tests (`runtime_profile_other_genesis_unused`: a profile keyed to another
    block-zero hash is not used; `runtime_profile_listed_chain_unused`: a profile with the right key for a chain that
    `chain-uids.json` lists, and content that conflicts with the row, is not used;
    `runtime_profile_production_chain_unused`: a profile with the right key for an unlisted chain whose id is outside
    the test list is not used, Solidity installed) and mutants (`dp-profile-any-genesis`,
    `dp-profile-overrides-listed`, `dp-profile-on-mainnet`); Task U5 applies the key rule and the listed-chain rule
    in `script/pqz/e2e.py`, a test tool that deploys no production registry (FP-13). The sender
    (`script/pq_verifiers.py`), which `deploy.sh evm` runs before `DeployBase`, reads the profile under the same three
    conditions (re-review R2-1), built in Task U4 with its test and mutants.
20. **Part U is a group of its own** (owner 2026-12-12: the Merkle plan's Part C joins this plan; controller call on the
    gates, ARCH-POS-0043). It ends after Task U5 with the group end's runs of "Gate recipes"; no task of it edits
    `src/pqz/`, so the other three sets run `others sensitive` and `others modules`. A task's own "the other sets" steps
    move there. Its tasks' mutant lists go into this plan's runner (`POOL_TASK=U1` and so on). Its code is an area of
    Task 28's review: the contracts and deploy scripts, and the cross-layer check of `verify.json`, the profile, and the
    sender's and `DeployBase`'s addresses.
21. **The release profile: kinds 5 and 13 on via-IR** (owner ruling 2026-12-13, at Task 1's stop; levers B, Yul
    forwarders and via-IR measured on the sketch branch, `runs/2026-12-05-pqz-pool-l2-release-profile.txt`).
    `foundry.toml`'s `[profile.release]` compiles `WrappedPqzToken` and `WrappedPqzRegulatedToken` with via-IR
    (`compilation_restrictions`), every other contract with legacy codegen; the default build stays legacy everywhere,
    and dropping the profile is the switch back. Every forge run that deploys goes through `script/release.sh` (its own
    `out/release`, `cache/release`, cleaned when the profile block changes); `script/pqz/e2e.py` refuses another build;
    the size gate reads the release build (`<name>.via-ir` twins dropped); the verify paths read it and name each
    contract's compilation profile. The forge suites, local and CI, run the default (legacy) build of the same source:
    via-IR bytecode is exercised by the deploy e2e (CI job `contract-evm-release`: the release build, the size gate,
    `deploy.sh evm` and `wraplimits` setup on anvil) and the on-chain groups, not by the unit suites (a forge suite
    under via-IR does not compile in 3 GB, nor on a CI runner). Tasks 4 → 9 run on legacy and check sizes under release
    (G-size).
22. **The hash generator writes the contract's constants** (2026-12-14, under the owner's auto-run grant; owner: no;
    open question 4, closed, holds the text): `gen_pool_hash.py` writes the sponge's `IV0` … `IV5` and the empty
    subtrees `Z` into both Solidity outputs at every set, contract-only outputs; the Rust outputs, the pool ids and
    every vector stay byte-identical. It is a `pqz-core` edit of this plan beside Task 4b's and Task 9's; the one pqz
    gate after Task 9 covers the three.
23. **Where the on-chain publish order sits, and what it does to the fixtures** (2026-12-14, with the owner ruling
    of that day in PWR-0016, "The publish order on-chain"; these two points are the controller's, owner: no).
    (a) *In the release's `validateEnv`, not in `OpenFactory`'s own code and not at the approval.* Read at `dev`
    `854e3f110`: `OpenFactory` imports nothing of the set and is one bytecode for the four sets; an approval holds
    hashes only; the factory already calls the release's `validateEnv` at every `deployTokenImplementation` and
    bubbles its revert. So the release, which is compiled at its set, makes the two precompile calls, the factory's
    code and size row do not move, and the approval takes no check: it publishes nothing, and the deploy under it
    meets the check. The other choice: a set-specific `OpenFactory` that also refuses at `approveTokenRelease`,
    four factory bytecodes and a factory size cost for an entry that publishes nothing. (b) *The fixtures of
    controller call 11.* A fixture that deploys a kind 4 / 5 release under an env that names a verifier, at a set
    with a pool, answers op 15 with `POOL_SELFTEST` for the release's deploy and with the zero word afterwards, so
    the tokens the existing suites create stay pool-off as call 11 says. Task 24b names the fixtures.
24. **How L2's measurement enters the bounds file** (2026-12-17, under the owner's auto-run grant; owner: no;
    fix-round question 2, closed, holds the text): options (a) and (i). `bounds.py` gains the mode `l2`, which reads
    the figures Task 26's test `T/PqzPoolBounds.t.sol` pins (`test/vectors/pqz-pool-bounds/<set>/<test>.json`) and
    writes `bounds.json` with L2 as each item's source (`"source": "L2"`; `--check` then holds every bound to its
    pin); the forge harness and `bounds.py result` stay the record before L2. The test meters the harness's own
    intervals (from the entry's first check to its last storage write) around the tree library's, the decoder's and
    the hash library's calls on L2's code, over the harness's named worst cases. Under (a) Task 26 edits a second
    file under `pqz-core/` (`bounds.py`, beside the generated `bounds.json`); Task 9's sentence names it. No gate
    step reads either.
25. **The exclusion's token kind** (2026-12-17, under the owner's auto-run grant; owner: no): Task 26's exclusion rows
    measured on a kind 12 token stand for kind 13: both faces forward `poolExclude` to the same
    `PqzPoolLayer._poolExcludeBody` and `PqzPoolExitLib.exclude`, and no kind-13-only code path touches the exclusion
    (read at `bfb9faf96`).
26. **The pool vectors before Task 28** (2026-12-17, under the owner's auto-run grant; owner: no): the pool vectors of
    the three pool sets are regenerated by their generators before Task 28 uses real proofs. What was stale: the
    `"inputs"` digests only. `hash-mds.json` and `hash-p2.json` carry `set.toml`'s digest, which moved with
    `a22d04bdd` and `ffeadb76a`, so every file downstream of them failed its generator's check (`STALE_INPUT`):
    `pqz-pool-vectors --check` and clientkeys' `pqz-pool-vectors.mjs --check`. Regenerated in the chain's order, at
    each set: clientkeys `derive`, `notes`, clientkeys `typed`, `merkle`, `proofs`, clientkeys `auth`, `entries`.
    37 files moved, one `"inputs"` line each; no other byte moved. Both generators' `--check` and
    `pqz_kat.py --check --pool` pass at the three sets; `pqz_kat.py --check` passes at `n2304-kmax4096`. The image
    built from this tree has the reviewed library hash of its set (`ffi/build.rs` embeds `selftest.json`'s rows, not
    the file). The pqz gate's post-check reads these files and runs after this change.
27. **The `entries` stage serves the chain's flows** (owner ruling 2026-12-17, at Task 28 Step 1's stop): the stage
    `entries` of `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`, compiled only under feature `test-hooks`, may be
    extended for the remaining Step 1 rows of Task 28, Task 29's D / R / O flows and Task 30. It is the one file
    under `pqz-core/` these tasks edit; no other `pqz-core` file moves. Under the rule of 2026-11-16 (code compiled only
    under `test-hooks`) the change runs its affected steps only: the stage's own tests, `pqz-pool-vectors --check`
    with the committed vectors byte-identical where the stage regenerates them, and the Rust step under `test-hooks`;
    no full pqz gate. An edit that would reach code compiled without `test-hooks`, or a file a gate step reads, stops
    and goes to the owner.
    Controller calls of the same day: (1) a chain without the pool rows runs as the contract and the publish guard
    behave: the kind 4 release is refused (`PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE`, PWR-0016), and a `DEFAULT` token of a
    kind the deploy publishes there is accepted with `poolOn()` false (Task 28 Step 1's bullet); (2) the e2e deploy's
    registration order on a second deployment of one copy is fixed in `e2e.py` with the check it failed.
28. **Task 30's proofs, the cached `msig`, the images and the tools** (2026-12-18, after Task 29; owner: no):
    (a) *Task 30's proof length.* Its rows use honest proofs. Fiat-Shamir draws the opened columns, so no prover can
    choose the verifier's maximum length; the gap to that maximum is priced per row (the calldata bytes at their cost,
    and the length charge the bounds model), and the record holds both figures, as measured and at the maximum.
    (b) *The `msig` depositor of the groups `pq` and `pqoff`.* No contract limit moves. On a chain where the 2-of-2
    ML-DSA-65 `msig` is over the registry's limit (the cache path), the run asserts the refusal `UAKeyData(0x0120)` as
    a negative and uses an `msig` that fits for the rest of the group; on the precompile path the 2-of-2 ML-DSA-65
    account stays. One rule in both groups.
    (c) *Two commits beside the tasks.* `pqz-core/nethermind/pool-evm-bounds/bounds.py` is formatted (formatter output
    only, `bounds.json` and `pool-ceilings.json` byte-identical, no pqz gate), and the build record of the
    `n2048-kmax1024` image is committed.
    (d) *The images.* Both pool images (`n2304-kmax4096`, `n2048-kmax1024`) are built once more, on the final tree
    after the review's fixes; Task 28's last e2e (Step 1 again, whose commit Step 6 compares) and Task 30's chain run
    use those. Until then Task 30 builds what its run needs, with self-tests and mutants, and runs no chain part.
    (e) *The default set's whole `forge build`.* It runs once more at 4 GB, because the 3 GB cap killed it.
    (f) *`mutants_lib`'s parallel lanes.* A task with an expected-to-survive control row is refused by name
    (`LANES_CONTROL`) instead of counted wrongly; such a task runs serially.
    (g) *Task 30's `msig` row* (2026-12-19). Its members come from the search over the deployed caps
    (`script/DeployBase.sol`) and the kinds the driver signs, `p256` and `bls12381-minsig` added: at `n2304-kmax4096`
    `w` 10,139,611, inside C0's band and below C1's (from 10,154,921). The band's upper end 10,195,070 is
    `registrable_w`'s arithmetic at one 3,328 B signature slot, reached by no member set of deployed kinds: it and C1's
    band stay covered by the bound's arithmetic, not by a landed transaction. No cap of the run's own registry: that is
    no deployed configuration. The self-test pins the search's maximum, over the signed kinds and over every deployed
    kind, so a new kind or cap moves the row.
29. **The L2 review's fixes** (2026-12-19, review of 2026-12-18 and its verification; owner: no, the owner may
    override each):
    (a) *The auditor's key before the spend* (E-2). A public withdraw with the link, and step A wherever
    `auditorMode != NONE`, read the key of `auditorAt(auditorEpoch)` at the token's exact length before the nullifier is
    consumed, and refuse with nothing written (PQP-0026, PQP-0028;
    [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#auditor-key-before-spend)).
    (b) *The verifier bound along the registry line* (E-1). A verifier's record held by another generation counts its
    holder's worst, the hand-off and the walk, and this generation's own cap where it carries the kind verify-only
    ([CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md#verifier-bound-line)); the Rule and the bound's two lines stand.
    (c) *The release's publish under forge* (G-1). The deploy scripts read ops 6 and 15 from the chain by `eth_call` and
    etch what forge's simulation lacks, to be proven by `deploy.sh evm` and the continuation on the local Nethermind
    copy (owed). Forge's replay before the broadcast runs without the stub and refuses the release; measured on a local
    anvil with a reduced script of the same shape: `[Revert] NO_PRECOMPILE`, `Error: Simulated execution failed.` The
    call's second form (the driver's own sender) was set for that case. The build keeps the first form and skips the
    replay instead: `deploy.sh` and the continuation pass `--skip-simulation`, with which the same script wrote its plan
    and its fixed-gas transactions reached the node, and `DeploySend` runs every transaction on its own fork, the stub
    in place, before it sends one ([NET-EVM-0011](../../networks/evm.md#NET-EVM-0011)). What is lost: forge's second run
    of a plain `forge script --broadcast`; the continuation, which sends so, rests on its own guards and on the node.
    (d) *The gas rows of the envelope twin and the creation* (G-4). L2 measures the hidden deposit's `UAEnvelope` twin and
    each kind's creation; the `reference/` rows with the `variant` key are L4 Task 18's (Task 26, PQP-0120).
    (e) *`REST` and `REST_FLOOR`* (B-1, B-6, D-1). The figures are measured outputs under R1 of
    [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md): regenerated over the costliest entry of an opening token, the first
    use of a high tree level and a full root ring, old -> new in the commit and the entry's table; a verifier shape
    whose admission flips is listed for the owner (R5). The figures, the flips and the owner's ruling
    on `n2560-kmax16384`: [the entry's last Change](../../decisions/CTR-PQZ-0028.md#verifier-rest-figures).
30. **One pool image, one set on a chain** (2026-12-19; owner: no; it follows the owner's ruling that the SCaaS chains
    run `n2304-kmax4096`). Replaces call 28 (d)'s second image and Task 30's `n2048-kmax1024` chain run ("Where", and
    its "Coverage" for that set): the image is built once more at `n2304-kmax4096` only, and every chain run of Tasks 28
    to 30 is at that set. Task 30's 108 rows at `n2048-kmax1024` are recorded `NOT RUN` on a chain; their figures rest
    on the bounds and the forge tests. The driver keeps that set, for a customer chain that chooses it: it needs an image
    built at the set, since the precompile is compiled for one set.
31. **Task 30's control on a token of its own** (2026-12-19, the code re-review's R1-8; owner: no). A refused row's
    positive control lands on another token of the same release, configuration and shape, not on the refused row's
    token. Why it is enough: every row's token is created by the same code with the same configuration (`run_row`,
    `token_cfg`: the variant alone decides it), and the refused call is counted only for the node's cap error or, at
    2^24 and the state gas's room, for running out of gas by name (`out of gas`, the registry's `UAVerifyGas()`); any
    other refusal fails the row. So the token's address is not a factor. The one token would need a second depositor,
    which the fixture stage does not serve (its script starts from empty trees and deposit 0). No rework of the stage.

## Size and gas: where this plan stops for the owner

| Point | What is measured | Lever candidates named, none chosen |
|---|---|---|
| Task 1, the faces and modules | each of the four faces, each of their existing body modules and each new `<Kind>O`, with the pool rows in group `O`; `WrappedPqzRegulatedToken` has 3,504 B to its line; `NormalPqzTokenQ` (675 B) takes no pool row | none: module O is ruled (owner 2026-12-06, controller call 9); a face or an O module over a line goes to the owner with the numbers |
| Task 1, the libraries | each pool library against 35,694 B | a further library along the file's functions |
| Task 2 | `GovernanceRouter` (31,285 B today, line 35,286 B) with two ops | the ops' shared pipeline in `GovernanceRouterBase`; a linked library |
| Task 25 | ruled (owner 2026-12-06): a fourth library and a rearranged registry, no line raised. The stop that remains: after Task 25's step 0, `UARegistry` or a library still over its line | none left to choose here: the numbers and what was tried go to the owner |
| Task 26 | every entry's regular gas against 2^24 with the spec's headroom, regular + state against the block | the two-step form for the merged withdraw (PQP-0003); otherwise numbers to the owner |
| Task 27 | each kind's creation (regular + state) against the block with the pool's `initialize` | none here: numbers to the owner |

## Other chain families

PLANNED per [PQP-0108](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0108): no family but EVM has a PQZ kind today
(Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos, each in its own row there). Each takes these rules in its own
PQZ round, with one rule on every chain. This plan plans nothing for them.

---

## Part S — the shared pieces (branch `pool-shared`; their own gate and merge, ahead of Task 0)

Tasks 2, 3 and 25 keep their numbers (other plans cite them). They consume no L0 / L1 artefact; their entry is
`core-l0-spec` in `dev` (Prerequisites), checked as Task 0's Step 1 first line and nothing more. Order: 2 and 3 in
either order, 25 (its size ruling is made, answer 15), then S-end. The Zether L2 plan's prerequisite is
S-end's merge.

### Task 2: The router ops of CTR-GOV-0034

Both ops, in one router release (controller calls 8, 14).

**Files:**
- Create: `smartcontracts/evm/src/pqz/pool/PqzPoolTypes.sol` (`struct PqzPoolDigest { uint256 w0; uint256 w1; }`
  only, at this task)
- Modify: `smartcontracts/evm/src/governance/GovernanceRouter.sol`, `GovernanceRouterBase.sol`, `IGovernanceRouter.sol`
- Modify: `clients/clientkeys` typed-op table and `smartcontracts/vectors/typed/typed_ops.json` (regenerated);
  `smartcontracts/evm/test/vectors/selector_audit/<Contract>.json` (the router's two `SIGNED` entries)
- Modify: `scaas-node/src/typed.rs` (two `gov_router` rows of `TYPED`, built from named fields),
  `scaas-node/src/guard.rs`
  (their rules: `path` empty or 32 digests, `siblings` exactly 32 words, every decode bounded by length and depth)
- Modify: `clients/ua-rs` (the two `gov_router` typed rows and calldata builders; `tests/entries.rs`'s
  `vector_pairs("gov_router")` count 63 → 65), `clients/scaas-sdk/src/surface.rs` (a `PLANNED` row for each
  of the two pairs, read by `tests/completeness.rs`: their SDK entry points are L4's)
- Modify: `smartcontracts/evm/test/gas/SdkGasRouter.t.sol`, `test/vectors/sdk_gas/<Contract>.json`,
  `clients/scaas-sdk/gas/reference/<Contract>.json` (by `generate.py`)
- Test: `smartcontracts/evm/test/governance/GovRouterPoolExclude.t.sol`, `GovRouterTypehash.t.sol`,
  `test/governance/SelectorAudit.t.sol`; the node's tests in `typed.rs` and `guard.rs`

**Interfaces:**
- Consumes: CTR-GOV-0034's table (both ops' parameters and type strings, verbatim) and its Changes.
- Produces: `mtxPqzPoolExclude(MetaTxLib.UAEnvelope e, address target, uint64 depositNo, bytes32 ref,
  PqzPoolDigest[] path, bytes32 chainUid, IUARegistry.UASig auth)` forwarding `poolExclude(depositNo, ref, path,
  chainUid)`; `mtxZetherPoolExclude(MetaTxLib.UAEnvelope e, address target, bytes32 label, bytes32 ref, bytes32[32]
  siblings, bytes32 chainUid, IUARegistry.UASig auth)` forwarding `poolExclude(label, ref, siblings, chainUid)`;
  constants `UA_PQZ_POOL_EXCLUDE`, `UA_ZETHER_POOL_EXCLUDE`, `POOL_EXCLUDE_PQZ_SELECTOR` (of
  `poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)`), `POOL_EXCLUDE_ZETHER_SELECTOR` (of
  `poolExclude(bytes32,bytes32,bytes32[32],bytes32)`), `PQZ_POOL_DIGEST_TYPEHASH`. Each token later pins its own
  selector against these (Task 18 here; the Zether plan's Task 25).

- [ ] **Step 1: Write the failing tests.** Forge: `test_pqzPoolExcludeTypehashIsPinned`,
  `test_zetherPoolExcludeTypehashIsPinned` (each equals `keccak256` of CTR-GOV-0034's string);
  `test_forwardedSelectorConstants` (both constants equal `bytes4(keccak256(<signature>))`);
  `test_pqzExclude_forwardsNamedArgs` (a stub target records `depositNo`, `ref`, a 32-member `path` of distinct
  digests, `chainUid`; the signed digest equals `typed_ops.json`'s row); `test_pqzExclude_emptyPath`;
  `test_zetherExclude_forwardsNamedArgs` (32 distinct siblings);
  `test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm` (`MetaTxLib.canon`, per op);
  `test_exclude_feeZeroRelays`; `test_exclude_siblingChainWord_refused` (nothing written, no grant debited);
  `test_exclude_wrongSigner_refused`; `test_routerMtxSelectors_staysEmpty`; a gas pin per op,
  **named for what it measures, "router and stub target"** (`test_gas_mtxPqzPoolExclude_routerAndStub`,
  `test_gas_mtxZetherPoolExclude_routerAndStub`: the router's pipeline and the holder's signature over a stub that
  records its arguments; no token's exclusion is in the figure). Node: `typed::tests::gov_router_pool_exclude_rows`
  (each row's digest equals `typed_ops.json`'s); `guard::tests::pool_exclude_path_is_empty_or_32`,
  `guard::tests::pool_exclude_siblings_are_32`; the existing router equality test over `selector_audit/<Contract>.json`.
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/governance/GovRouter*'` in
  `smartcontracts/evm` and G-node-eq. Expected red: the selectors do not exist (compile error); the node's router
  test names two `SIGNED` entries with no `TYPED` row.
- [ ] **Step 3: Implement** by `mtxSetAllowed`'s shape (`_uaCall`: the signed words and the call built apart).
- [ ] **Step 4: Run** the same; PASS. G-default, G-size (the router's row old → new; **over 35,286 B: stop**), G-ck,
  G-node, G-signers (`ua-rs`'s `table_both_ways("gov_router")` and the SDK's completeness test go red on the two new
  pairs until their rows are there), G-fmt; `reference/<Contract>.json` and `sdk_gas/<Contract>.json` regenerated with a row per op, chain
  profile and holder key
  class, each row labelled `router and stub target` in its `source`: a floor of the relayed call, never a quote for
  it. The relayed exclusion on a real token is measured where the token exists and replaces the row old (stub) →
  new: the PQZ op in Task 26 here, the Zether op in the Zether L2 plan's gas task.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `router-path-hash-skips-member` (one `path` member left out of the signed
  hash) killed by `test_pqzExclude_forwardsNamedArgs`; `router-siblings-hash-of-31` killed by
  `test_zetherExclude_forwardsNamedArgs`; `router-chainword-unsigned` killed by
  `test_exclude_siblingChainWord_refused`; `router-forwards-other-selector` killed by
  `test_pqzExclude_forwardsNamedArgs`; `router-relayer-in-digest` killed by
  `test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm`; `guard-path-31-accepted` and
  `guard-path-33-accepted` killed by `pool_exclude_path_is_empty_or_32`; `guard-siblings-31-accepted` killed by
  `pool_exclude_siblings_are_32`.
- [ ] **Step 6: Commit** `pool-shared T2: GovernanceRouter mtxPqzPoolExclude and mtxZetherPoolExclude, both node rows
  (CTR-GOV-0034)`, the size row and both gas pins new in the body.

Closes: PQP-0110 (the router's half); CTR-GOV-0034 for both designs: contract, vectors, gas rows, both node rows.

### Task 3: `ConfidentialConfig` gains `pqzPool` and `zetherPool`, in every layer

A release that carries both fields and builds neither pool (PQP-0001, ZAP-0001): this task's tree is that release, for the
PQZ kinds and for the Zether kinds.

**Files:**
- Modify: `smartcontracts/evm/src/factory/IFactoryToken.sol`: `PqzPoolConfig` (PQP-0001, verbatim) and `ZetherPoolConfig`
  (ZAP-0001, verbatim), both declared here and nowhere else; the two fields after `pqzOpening`, `pqzPool` then
  `zetherPool`
- Modify: every kind's unused-field check; `src/pqz/PqzStateLib.sol` (`init`) and `src/zether/ZetherLib.sol` with the
  Zether kinds' init (the "release that does not build the pool" rule, each design reading its own field only)
- Modify: `clients/clientkeys/src/factory.js` (`CONFIG`, `creationInitArgs`), `clients/ua-rs` create-token
  `initArgs` builder, `clients/scaas-sdk` create-token builder, `scaas-node/src/typed.rs` (the `TokenConfig` STRUCTS
  row: `pqzPool` and `zetherPool` as named objects, every field named, `mode` required);
  `smartcontracts/vectors/factory/create_config.json` regenerated; `docs/node/ops.md` (the operators' note)
- Test: `smartcontracts/evm/test/v2/PoolConfigField.t.sol`; the create-token tests of each layer

**Interfaces:**
- Produces: `IFactoryToken.PqzPoolConfig`, `IFactoryToken.ZetherPoolConfig`, `ConfidentialConfig.pqzPool`,
  `.zetherPool`; errors `PoolConfigInvalid(uint8)`; on this tree `poolOn()` does not exist yet. **This commit is the
  "struct's final shape" the public-wraps plan's Task B2 waits for**; B2 keeps the SDK's request naming, the
  `AUDITOR_BLIND_TO_POOL` warning and the SDK's read of `poolOn()` (Prerequisites).

- [ ] **Step 1: Write the failing tests** (kinds 0–5, 8–13): `test_fieldOrder` (the ABI encoding of a config with
  each field set equals the regenerated `create_config.json` rows); `test_allZeroPoolFields_accepted_everyKind`;
  `test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts` (either field on kinds 0, 1, 8, 9; `pqzPool` on the
  Zether kinds; `zetherPool` on the PQZ kinds: `ConfigFieldForOtherKind(4)`);
  `test_zetherPool_mode2_onPqzKind_reverts` and `test_pqzPool_mode2_onZetherKind_reverts`
  (`ConfigFieldForOtherKind(4)`); `test_ownField_defaultAndOff_acceptedOff` (kinds 4, 5, 12, 13 by `pqzPool`; kinds 2,
  3, 10, 11 by `zetherPool`); `test_ownField_custom_refusedBeforePoolRelease` (`ConfigFieldForOtherKind(4)`, the PQZ
  kinds and the Zether kinds); `test_ownField_defaultOrOff_nonZeroField_reverts` (`PoolConfigInvalid(n)` at the first
  non-zero field, one row per field of each struct); `test_ownField_mode3_reverts` (`PoolConfigInvalid(1)`). Node:
  `typed::tests::token_config_pool_objects_named`; `typed::tests::token_config_without_mode_is_refused` (a job whose
  `config` lacks `pqzPool`, `zetherPool` or either `mode`: `BAD_PAYLOAD: … mode: missing`, with the full-shape job
  as its control; never read as zero). The readers' own tests, each producing the same `initArgs` bytes as the vector
  (node, `ua-rs`, `clientkeys`, SDK).
- [ ] **Step 2: Run** `scripts/capped forge test --match-path 'test/v2/PoolConfigField.t.sol'`. Expected red:
  `pqzPool` is not a member (compile error).
- [ ] **Step 3: Implement**; regenerate `create_config.json` with its generator; move the four builders and the node
  row in the same commit.
- [ ] **Step 4: Run** G-default (creation gas pins of every kind move with the wider struct: old → new, at the four
  sets), G-size, G-ck, G-node, G-signers, G-fmt.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `cfg-fields-swapped` (`zetherPool` before `pqzPool`) killed by
  `test_fieldOrder`; `cfg-other-kind-unchecked` killed by `test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts`;
  `cfg-zether-field-read-on-pqz` killed by `test_zetherPool_mode2_onPqzKind_reverts`; `cfg-pqz-field-read-on-zether`
  killed by `test_pqzPool_mode2_onZetherKind_reverts`; `cfg-custom-accepted-off-pqz` and
  `cfg-custom-accepted-off-zether` killed by `test_ownField_custom_refusedBeforePoolRelease`;
  `cfg-mode-bound-dropped` killed by `test_ownField_mode3_reverts`; `cfg-first-nonzero-skips-last-field` killed by
  `test_ownField_defaultOrOff_nonZeroField_reverts`; `node-mode-defaults-to-zero` (the public-wraps spec's M40 in
  its `mode` form) killed by `token_config_without_mode_is_refused`.
- [ ] **Step 6: Commit** `pool-shared T3: ConfidentialConfig.pqzPool / zetherPool in every layer; both pools off
  until built (PQP-0001, ZAP-0001)`, the pins old → new in the body, and the operators' note of the job shape change.

Closes: PQP-0001 (the field, its order, the other design's field, `OFF` and `DEFAULT` before the pool is built); ZAP-0001's
same rows for the Zether kinds (the Zether plan's Task 13 re-runs these tests and replaces the Zether `CUSTOM` one
when its Task 14 builds the pool); PWR-0001's node half (`mode` required).

### Task 25: The payment KEM record in the registry, both families (PQP-0080, ZAP-0054)

ZAP-0054 is the one definition; PQP-0080 takes it with family 2 and restates none of it. Built here for both families
(controller call 8). **The size is ruled** (owner 2026-12-06, after the sketch on branch `registry-size-sketch`; a
Change under the registry-trio ruling in `decisions.md`, CTR-TOK-0024's entry): **a fourth registry library is
allowed; the registry code is rearranged and optimised so that `UARegistry` and every library fit their current
lines (no line is raised); `paymentKems` stays at registration, the full set declared when the UA registers, no
field dropped.** Four parts, one commit each; each ends with G-size, and **a contract over its line stops the task**.

**25-0 — the room, before any payment code.** The sketch's figures are the target (placement 4, every entry
declared): `UARegistry` 37,007 B against 35,286 (1,721 B over; 1,246 B over with the views merged), `UARegistryAuxLib`
35,712 against 35,694 (18 B over, from the common part), `UARegistryRegLib` 34,440 (fits), the new `UARegistryPayLib`
10,020 (25,674 B free). **The views are not merged:** ZAP-0054 names `paymentKemCount`, `paymentKemLatest`,
`paymentRequestCount` and `paymentRequestLatest` each as its own view (PQP-0080 takes them so), and merging them is a
spec change; the room is found by rearranging.

**Files:** Create `smartcontracts/evm/src/ua/UARegistryPayLib.sol` (empty of payment code at 25-0: it receives what
is moved); Modify `UARegistry.sol`, `UARegistryAuxLib.sol`, `UARegistryCoreLib.sol`, `UARegistryRegLib.sol`,
`UAStore.sol`, `test/helpers/Catalogue.sol` and `test/v2/LinkClosure.t.sol` (the registry's closure gains the
library), `size-baseline/` (the source directory's file; `_forms`: `UARegistryPayLib` `library`), the deploy scripts' registry link step
(`script/DeployBase.sol`, `script/pqz/e2e.py`'s linked deploy and `test_e2e_linked.py`),
`smartcontracts/evm/foundry.toml` (`fs_permissions`: one `read-write` row for `../vectors/ua`); Test
`smartcontracts/evm/test/ua/UARegistryRoom.t.sol`.

- [ ] **Step 1: Write the failing tests:** `test_registrationOf_bytesEqualPreSplit` (for a fixture of every
  registration form: single key, `msig`, `bls12381-multi`, with and without a PQZ key, the raw return data of
  `registrationOf` equals the bytes recorded from the tree before this task, `runs/` holds no copy: the test reads
  `smartcontracts/vectors/ua/registration_of.json`, written once from the untouched branch by `REG_OF=1`, a plain
  `forge test` at the default set in the work tree, not in a lane, so the file is not wiped by a lane's sync);
  `test_everySelector_unchanged` (the registry's ABI artifact against `selector_audit/<Contract>.json` and the six registration
  selectors, each still its old value at 25-0); `test_layoutUnchanged`; a gas pin per moved entry, old → new;
  `test_payLib_missingCode_refused` (the constructor's `UAConfig(0)` rule covers the fourth library).
- [ ] **Step 2: Find the room, in this order, measuring after each (G-size) and writing each figure into
  `runs/2026-12-05-pool-shared-registry-room.txt`:**
  1. **AuxLib's reads of a predecessor's `registrationOf`** take the sketch's variant 6 (the field declared
     `uint256[]` there: an empty array of either type has the same encoding; measured 35,257 B, 437 B free), or a
     split of `UAAttrs`' decode into two steps; either way `test_registrationOf_bytesEqualPreSplit` and a second row
     with `paymentKems` empty in the new shape hold the byte identity, and the "Stack too deep" decode no longer
     occurs in any library or test reader.
  2. **Bodies still on the face move behind `_lib` forwarders** into `UARegistryPayLib` or the library of their
     domain: first the entries that are neither a hot view nor `requireAuthorized` (the candidates are read from
     the face's per-function size, `forge inspect UARegistry methodIdentifiers` with the deletion method of
     [evm-size-levers](../../research/evm-size-levers.md) §2: size measured by removing one body at a time).
  3. **Forwarder shape:** entries of one argument shape share one assembly forwarder (the research note's figure:
     about 120 B per entry); constants answered on the face where that is smaller than a forwarder
     (`paymentKemFamilies`).
  4. **Duplicated internal code**: a helper compiled into both the face and a library is kept in one of them (the
     registration loop keeps its own copy of the payment path in `RegLib`, as the sketch measured: no Reg → Pay
     hop).
  The target before 25a: `UARegistry` at most 35,286 − 1,793 = 33,493 B (the ten forwarders' measured cost), each
  library under 35,694 B with the common part in.
- [ ] **Step 3:** green: every existing registry suite (G-default), `forge test --isolate --match-path
  'test/ua/{UAGas,UARegistryGroups}.t.sol'` through `scripts/capped`, the size gate. The hot path does not move to a
  library: `requireAuthorized`'s pins unchanged, a moved cold entry's pin old → new (one more library hop, about
  +19 k cold as the sketch's hop test measured).
- [ ] **Step 4: Stop rule.** The target is not reached after the four steps: stop; the run file's table and what
  each step gave go to the owner. No line is raised, no view merged and no field dropped by this task.
- [ ] **Step 5: Mutants** (`POOL_TASK=25`, list `room`): `aux-decode-drops-field` (variant 6's decode skipping a
  word) killed by `test_registrationOf_bytesEqualPreSplit`; `paylib-forwarder-wrong-lib` killed by
  `test_everySelector_unchanged`'s call-through rows; `paylib-code-unchecked` killed by
  `test_payLib_missingCode_refused`.
- [ ] **Step 6: Commit** `pool-shared T25-0: UARegistryPayLib, the registry rearranged to its lines`, every size row
  and gas pin old → new; `docs/contracts/accounts.md` §"registry" says four contracts.

**25a — `setPaymentKemKey` and its views.**

**Files:** Modify `smartcontracts/evm/src/ua/IUARegistry.sol`, `UARegistry.sol` (declared forwarders only) and
`UARegistryPayLib.sol` (the bodies),
`test/v2/layout/` (the pointer list's row), `test/vectors/selector_audit/<Contract>.json`, `scaas-node/src/{typed,guard,abi}.rs`
(the rows the equality tests read), `smartcontracts/evm/test/gas/SdkGasRegistry.t.sol`, `test/vectors/sdk_gas/<Contract>.json`,
`clients/scaas-sdk/gas/reference/<Contract>.json` (by `generate.py`); Test `smartcontracts/evm/test/ua/PaymentKem.t.sol`.

**Interfaces:** Produces `enum PaymentKemFamily { NONE, ZETHER_POOL, PQZ_POOL }`, `UAPaymentKemRecord` and its
typehash, `PURPOSE_PAYMENT_KEM = keccak256("scaas.ua.purpose.payment-kem.v1")`, `setPaymentKemKey(bytes32 ua, uint8
family, uint64 version, IUARegistry.KemKey kem, IUARegistry.UASig sig)`, `paymentKemAt`, `paymentKemCount`,
`paymentKemVersions` (`n ≤ 100`), `paymentKemLatest`, `paymentKemFamilies()`; event `UAPaymentKemSet`; error
`PaymentKemFamily`.

- [ ] **Step 1: Write the failing tests:** `test_UAPaymentKemRecordTypehashIsPinned`; `test_writeChecks_inOrder`
  (each check of ZAP-0054's write entry against an accepted record); `test_family1_and_family2_accepted`,
  `test_family0_and_unlisted_refused` (`PaymentKemFamily`); `test_scheme1_key1601Bytes`;
  `test_zetherUA_andNonPqKind_publish` with `test_setKemKey_stillRefusesThem` (the `KemHolder` lift is for this
  record only); `test_versions_outOfOrder_sparse_writeOnce`; `test_msigSignature_40KB_storedAndReadWhole`;
  `test_latest_isLastPublished_notHighest`; `test_families_bitMask`; `test_chatKemSpace_untouched`;
  `test_perFamilyVersions_independent`. **Gas** (review X-13: the Zether L2 plan reads the family-1 row from the gas
  files and the SDK derives the registration split from these rows; no other task measures them):
  `test_gas_setPaymentKemKey_family1`, `test_gas_setPaymentKemKey_family2` in `SdkGasRegistry.t.sol`, regular and
  state gas apart (ARCH-POS-0033), per holder key class, the first version of a `(ua, family)` and a later one; their
  rows in `sdk_gas/<Contract>.json` and `reference/<Contract>.json`, built as `entry = setPaymentKemKey` with `kind = payment-kem-family1` / `payment-kem-family2`, a `fresh` and a
  `used` row each.
- [ ] **Steps 2–4:** red (`setPaymentKemKey` is not a member); implement ZAP-0054 as written; G-default, G-size,
  G-node-eq; `generate.py` and the SDK's gas tests through `scripts/capped` (the two rows present by name).
- [ ] **Step 5: Mutants** (`POOL_TASK=25`): `pk-version-reusable` killed by
  `test_versions_outOfOrder_sparse_writeOnce`; `pk-family-zero-ok` and `pk-family-unlisted-ok` killed by
  `test_family0_and_unlisted_refused`; `pk-sig-not-stored` killed by `test_msigSignature_40KB_storedAndReadWhole`;
  `pk-latest-is-highest` killed by `test_latest_isLastPublished_notHighest`; `pk-purpose-chat` (signed under the chat
  purpose) killed by `test_writeChecks_inOrder`; `pk-families-share-versions` killed by
  `test_perFamilyVersions_independent`; `gas-row-family1-missing` (the family-1 row dropped from `sdk_gas/<Contract>.json`)
  killed by `test_gas_setPaymentKemKey_family1`'s compare with the table.
- [ ] **Step 6: Commit** `pool-shared T25a: registry payment KEM record, families 1 and 2`, the size rows old → new.

**25b — `setPaymentRequest` and its views.**

**Files:** as 25a (the gas files among them); `clients/clientkeys/src/payment-request.js` and
`clients/clientkeys/scripts/ua-payment-vectors.mjs` (the typed rows' generator, with its `node --test` file),
`smartcontracts/vectors/ua/payment_request.json` (generated: `UAPaymentRequestRecord`'s type string and typehash, and
per family 1 and 2 a record with every optional field non-zero, its `hashStruct`, its digest under the registry's
portable domain and a signature by a fixed test key); Test `smartcontracts/evm/test/ua/PaymentRequest.t.sol`.

**Interfaces:** Produces `UAPaymentRequestRecord` and its typehash, `setPaymentRequest(…)` (selector `0x55904983`,
pinned), `paymentRequestCount`, `paymentRequests` (`n ≤ 100`), `paymentRequestLatest`; event `UAPaymentRequestSet`;
the `UAPaymentRequest*` errors; the pinned layout a payer reads as storage words.

- [ ] **Step 1: Write the failing tests:** `test_setPaymentRequestSelectorIsPinned`,
  `test_UAPaymentRequestRecordTypehashIsPinned`; `test_requestChecks_inOrder` (a stale `seq` among them);
  `test_aK_32BytesFamily1_64BytesFamily2` (each other length refused); `test_latest_atCountZero` (`(0, 0, "", "")`);
  `test_signature_65534B_refused_oneMemberFewer_accepted` (`SSTORE2WriteFailed`); `test_layoutRows`;
  **`test_requestDigest_rows`** (review A-25: Part S reads no L0 row, so without it the request digest has one
  implementation; for each row of `payment_request.json`, both families, forge reproduces the typehash, the
  `hashStruct` and the digest from the named fields, and `setPaymentRequest` accepts the row's signature and stores
  the record; a row with one field changed and the old signature is `UAUnauthorized`); the `clientkeys` test of the
  same rows; `test_gas_setPaymentRequest_family1`, `test_gas_setPaymentRequest_family2` (regular and state apart,
  per holder key class) with their `sdk_gas/<Contract>.json` / `reference/<Contract>.json` rows.
- [ ] **Steps 2–4:** red (`test_requestDigest_rows` first: the selector is absent, a compile error); implement;
  G-default, G-size, G-node-eq, G-ck, `generate.py` and the SDK's gas tests.
- [ ] **Step 5: Mutants:** `pr-seq-unchecked` and `pr-chain-unchecked` killed by `test_requestChecks_inOrder`;
  `pr-length-any` killed by `test_aK_32BytesFamily1_64BytesFamily2`; `pr-digest-field-swapped` (two fields of the
  record hashed in the other order) and `pr-digest-omits-family` killed by `test_requestDigest_rows`.
- [ ] **Step 6: Commit** `pool-shared T25b: registry published payment requests`.

**25c — `paymentKems` at registration (six selectors and one topic move).**

**Files:** `IUARegistry.sol` (`UAPaymentKemAttr`, `UAAttrs.paymentKems`), `UARegistry*.sol`; every reader in the one
commit: `scaas-node/src/{typed,guard,abi,indexer}.rs`, `test/vectors/selector_audit/<Contract>.json`, `clients/clientkeys`
(`scripts/ua-portable-vectors.mjs`), `clients/ua-rs` and every `ua-*` registration builder, `clients/scaas-sdk`,
`smartcontracts/vectors/ua/{portable,nested}.json` (regenerated); `docs/node/ops.md`; Test
`smartcontracts/evm/test/ua/PaymentKemRegister.t.sol`.

**Interfaces:** Produces the six registration selectors and `UARegistered`'s topic 0 exactly as ZAP-0054 lists them
(each old value reproduced first); `registrationOf` returning `attrs.paymentKems` empty.

- [ ] **Step 1: Write the failing tests:** `test_sixSelectors_andTopic_pinned` (old → new);
  `test_register_zeroOneTwoEntries` (family 1, family 2, both); `test_splitForm_sameStateWordForWord` (`register`,
  then one `setPaymentKemKey` per family: equal state and equal `UARegistered` data);
  `test_badEntry_revertsWholeRegistration` (a bad entry signature `UAUnauthorized`, a second entry for one family, an
  entry on a registry that lists no family `PaymentKemFamily`: nothing stored); `test_msig_classicalDominant_refused`
  with `test_msig_pqEligible_accepted`; `test_bls12381Multi_withEntry`; `test_frontRunWithoutEntries_repaired`;
  `test_entriesOutsidePop`; `test_registrationOf_returnsEntriesEmpty`; **25-0's
  `test_registrationOf_bytesEqualPreSplit` is replaced here** (the new dynamic member moves `registrationOf`'s head
  and offsets, so the raw bytes cannot stay equal) by `test_registrationOf_oldFieldsEqualPreSplit` (every field of
  the old shape, decoded from the new return data, equals the field decoded from the recorded row of
  `registration_of.json`) and `test_registrationOf_newShape_pinned` (the raw return data of each fixture form in the
  new shape, `paymentKems` empty, equals a new row `registration_of_v2.json` written once by `REG_OF=2` and read by
  AuxLib's predecessor decode test); `aux-decode-drops-field`'s killer is `test_registrationOf_oldFieldsEqualPreSplit`
  from this commit on; the node's `PLAIN` (`REG`) rows and
  `guard.rs` registry rule equal to the contract both ways; `registrationDigest` and `popMessage` of every existing
  vector row unchanged (`registration_blobs.json` does not move).
- [ ] **Steps 2–4:** red (the selector pins hold the old values); implement; G-default, `forge test --isolate
  --match-path 'test/ua/{UAGas,UARegistryGroups}.t.sol'` through `scripts/capped`, G-size, G-ck, G-node, G-signers.
- [ ] **Step 5: Mutants:** `rk-entries-inside-pop` killed by `test_entriesOutsidePop`;
  `rk-registrationof-returns-entries` killed by `test_registrationOf_returnsEntriesEmpty`; `rk-two-per-family` and
  `rk-refusal-does-not-revert-registration` killed by `test_badEntry_revertsWholeRegistration`.
- [ ] **Step 6: Commit** `pool-shared T25c: payment KEM entries at registration, every reader moved`, the six
  registration gas pins old → new, a note for operators on the job shape change; then `docs/contracts/accounts.md`
  gains ZAP-0054's rule (beside CTR-UA-0032, tagged BUILT, **UNAUDITED**), G-docs.

Closes: PQP-0080; ZAP-0054's contract part for both families. Its seed path, the payer by UA, the wallet's default and
the auto-split are L3 and L4.

**25d — the request record's optional `kemPkHash` (owner 2026-12-13; added after Part S merged).**

Built on branch `request-kem-hash` (`c19a26499`; `DeployBase`'s per-step memory release `a7c1c8df1`, which the deploy
test needed; `dev` merged at `9b2c642f0`; the full CI run green at `e86bc643b`; the review of 2026-12-14 approved with
four P3 fixes), not yet in `dev`; **UNAUDITED**. Step 7's whole-tree default-set run went per test directory (one solc
run of the tree exceeds the 3 G and 4 G caps), and the other three sets ran on CI.
[ZAP-0054](../specs/2026-11-30-zether-anonymity-contract.md#request-kem-hash) is the rule; ARCH-POS-0031's
Change of 2026-12-13 the ruling. Part S is in `dev`, so this task has its own branch and worktree from `dev`
(`request-kem-hash`), its own gate and merge, and is the prerequisite of every task that builds the request record's
digest, signing or check above the contract: the Zether pool's L3 plan Tasks 7, 11 and 12 and L4 plan Task 14, the PQZ
pool's L3 plan Tasks 6 and 7 and L4 plan Task 14, and the tasks that rebuild the request digest for the role-3 custody
attestation and its display: the PQZ pool's L3 plan Tasks 9 and 20 and L4 plan Task 17, the Zether pool's L3 plan
Tasks 13 and 19 and L4 plan Task 15 (each restated from the spec before it starts). **How it lands:**
a change to the registry's source for the release every chain is reset to; nothing deployed is upgraded and no
migration is written (CTR-UA-0075's stated limit: a registry of an earlier release is no target of this one).

**Files:** as 25b: `IUARegistry.sol`, `UAKinds.sol`, `UAPayKem.sol`, `UARegistryPayLib.sol`, `UARegistry.sol`,
`UAStore`'s `PayReq`; `scaas-node/src/{typed,guard,abi}.rs`; `test/vectors/selector_audit/<Contract>.json`,
`test/vectors/sdk_gas/<Contract>.json`; `clients/clientkeys/src/payment-request.js`,
`scripts/ua-payment-vectors.mjs` and its `node --test` file; `smartcontracts/vectors/ua/payment_request.json`
(regenerated, never edited); `clients/ua-rs` (`src/ua_portable.rs`, `src/json.rs`, `src/wallet/entries/registry.rs`,
`tests/ua_portable.rs`) and, through it, every `ua-*` wrapper; `clients/scaas-sdk/gas/` (`inputs.json`,
`reference/`); `docs/contracts/accounts.md` (CTR-UA-0075's Change becomes BUILT); `docs/node/ops.md` (the job shape
note); `docs/node/job-api.md` (the `setPaymentRequest` row of the named-entries table: `kemPkHash` between
`kemVersion` and `k`, always named, the zero word written out, an absent one `BAD_PAYLOAD: args.kemPkHash: missing`);
`docs/node/gateway.md` (NODE-GW-0003's selector list: `setPaymentRequest` `0x55904983` → `0xd25ec809`); every other
caller and pin of the old shape, found by `grep -rln setPaymentRequest` outside `legacy/` and moved in the same
commit (review of 2026-12-13, L-4): `scaas-node/src/submit.rs` (the `setPaymentRequestCall` it builds and its pinned
selector `0x55904983` → `0xd25ec809`), `smartcontracts/evm/test/ua/PaymentKem.t.sol` (its `setPaymentRequest` calls),
`test/ua/UARegistryRoom.t.sol` (the signature string), `test/gas/SdkGasRegistry.t.sol` (the encoded call; its
`test_gas_setPaymentRequest_*` are the gas pins below); Test `smartcontracts/evm/test/ua/PaymentRequest.t.sol`, the
`test/v2/layout/` row.

**Interfaces:** Produces the record with `kemPkHash` between `kemVersion` and `k` in the struct, the type string, the
entry's arguments and the views' returns; the typehash and the selector exactly as ZAP-0054 gives them, each old
value reproduced first; the error `UAPaymentRequestKey`; the event unchanged. Required properties: a zero
`kemPkHash` is accepted for every UA kind and writes no new storage word; a non-zero one is accepted only when equal
to the hash stored for `(ua, family, kemVersion)`; the check order is ZAP-0054's (after the version, before the
length); the signature covers the word, zero included; nothing else of the registry moves (every other selector,
typehash, topic and layout row byte for byte).

- [x] **Step 1: Write the failing tests:** `test_setPaymentRequestSelectorIsPinned` (`0x55904983` → `0xd25ec809`) and
  `test_UAPaymentRequestRecordTypehashIsPinned` (`0xa02d6f3b…e629` → `0xb0a40e7b…2f8a`), the old values reproduced
  from the old strings in the test; `test_requestChecks_inOrder` with `UAPaymentRequestKey` in its place;
  `test_kemPkHash_zero_accepted_everyKind` (a single key, an `msig`, `bls12381-multi`), `test_kemPkHash_ofVersion_accepted`
  (the positive control) and `test_kemPkHash_ofAnotherVersion_refused`, `test_kemPkHash_oneBitOff_refused`;
  `test_kemPkHash_signed` (a record signed with the word zero and sent with it set, and the reverse: `UAUnauthorized`);
  `test_views_returnKemPkHash` (zero and set; `(0, 0, 0, "", "")` at count 0); `test_layoutRows` (the new word; a zero
  one unwritten); `test_requestDigest_rows` over the regenerated rows, per family one row with the word zero and one
  with it set; the `clientkeys` test and `ua-rs`'s `tests/ua_portable.rs` over the same rows; the node's `TYPED` / `PLAIN` rows and `guard.rs`'s registry rule equal
  to the contract both ways (the selector audit; the old selector refused); the node's job with `kemPkHash`
  absent refused `BAD_PAYLOAD: args.kemPkHash: missing`, zero sends, beside the same job with the zero word written
  out, accepted (the control); the node's simulation of a job whose non-zero `kemPkHash` is another version's: refused
  with the contract's `UAPaymentRequestKey` by name, zero sends, the same job with the version's hash simulated and
  sent (the control; L-4); `test_gas_setPaymentRequest_family1` and
  `_family2`, each with the word zero and set, with their `sdk_gas` and `reference` rows.
- [x] **Steps 2–4:** red (the pins hold the old values; the new argument is a compile error first); implement;
  regenerate the vectors by their generator; G-default, `script/pqz/at-set.sh others sensitive` and `others modules`
  (a registry change, not a PQZ one), G-size (the registry's rows old → new; a split is the owner's), G-node-eq,
  G-node, G-ck, G-signers, `generate.py` and the SDK's gas tests.
- [x] **Step 5: Mutants** (through `scripts/mutant_guard.py`): `pr-keyhash-unchecked` (any non-zero word accepted)
  killed by `test_kemPkHash_ofAnotherVersion_refused`; `pr-keyhash-zero-refused` killed by
  `test_kemPkHash_zero_accepted_everyKind`; `pr-digest-omits-keyhash` killed by `test_kemPkHash_signed` and
  `test_requestDigest_rows`; `pr-keyhash-not-stored` killed by `test_views_returnKemPkHash`.
- [x] **Step 6: Commit** `registry: the payment request's optional kemPkHash`, the typehash, selector, gas and size
  figures old → new in the message, a note for operators on the job shape change (`docs/node/ops.md`: a job built
  for the old `setPaymentRequest` shape is refused, never sent), the `setPaymentRequest` row of
  `docs/node/job-api.md` (`kemPkHash` between `kemVersion` and `k`, always named, the zero word written out, absent
  `BAD_PAYLOAD: args.kemPkHash: missing`) and NODE-GW-0003's selector in `docs/node/gateway.md` (`0x55904983` →
  `0xd25ec809`), CTR-UA-0075's Change tagged BUILT, **UNAUDITED**;
  G-docs.
- [ ] **Step 7: Gate and merge:** on 25d's final tree, `smartcontracts/evm/script/pqz/at-set.sh --clean
  n2304-kmax4096 test --no-match-path 'test/modules/*'` and `--clean n2304-kmax4096 modules` (the lane builds the
  default set's pre-split side itself, so a fresh worktree without `out/t66b-legacy` runs it too), then `--clean others
  sensitive` and `--clean others modules` (a registry change, not a PQZ one; CI's non-default cells skip
  `test/modules/*`, so the clean `modules` runs are local; review of 2026-12-13, L-5),
  G-size, G-fmt, G-docs; then Task S-end's Steps 2 to 5 on this branch (the anvil deploy of the node e2e, since
  the registry's deploy bytes move; a `scaas-review` round looped until no P0 – P2 is open; the full CI run on the
  owner's word; the merge into `dev` the owner's).

Closes: ZAP-0054's `kemPkHash` at the contract, the node and the vectors. The payer's check and the wallet's default
are L3 and L4 of each pool.

### Task S-end: Part S's gate and merge

- [ ] **Step 1:** on `pool-shared`'s final tree: `smartcontracts/evm/script/pqz/at-set.sh --clean n2304-kmax4096
  test`, then `--clean others test` and `--clean others modules` (a PQZ change by path: Task 2 creates
  `src/pqz/pool/PqzPoolTypes.sol` and Task 3 edits `PqzStateLib.init`, so every forge directory runs at the four
  sets; `others test` contains the sensitive list; every creation pin moved at the four sets is in its task's
  commit), G-size, G-fmt, G-docs.
- [ ] **Step 2:** locally only what CI lacks: the anvil deploy of the node e2e (`cd scaas-node && ../scripts/capped
  cargo test --test e2e -- --ignored`).
- [ ] **Step 3:** a `scaas-review` round (areas: contract, node, clients and vectors, cross-layer, cryptography,
  adversarial), looped until no P0 – P2 is open, each fix a commit; **UNAUDITED**.
- [ ] **Step 4: The matrix on CI, last** (the same order as Task 28, review A-32): after the last commit of Step 3,
  the secret scan, then the push, as two steps, on the owner's word; then `gh workflow run ci.yml --ref pool-shared
  -f full=ci-full` (ARCH-POS-0032). Any commit after the dispatch restarts this step, and Step 1 where it touched a
  contract.
- [ ] **Step 5:** report to the owner only if `gh run view <run id> --json headSha,conclusion` shows `success` on
  the branch's head; the pull request into `dev` and its merge are the owner's word. The merge commit's SHA is
  written into Task 0's run file and is the Zether L2 plan's prerequisite.

---

## Part U: Falcon and ML-DSA verify kinds on the contract and deploy side (branch `pqz-pool-l2`)

Layer L2 of the UA kinds, moved here from the [Merkle hash plan](2026-12-08-pqz-merkle-hash.md)'s Part C (owner
2026-12-12): its Tasks 9c, 9d, 9e, 9f and 9g are Tasks U1, U2, U3, U4 and U5, their text unchanged but for task numbers and
references; Task U6 is the contract and deploy half of its Task 14. The spec is the
[Falcon precompile spec](../specs/2026-12-08-fndsa-precompile.md), revision 10 (FP-6, FP-9, FP-11, FP-13, FP-16, FP-18);
no ruling of its §0 is reopened. "Revision 3" in a task is the Merkle plan's.

**Order:** after Task 0 and before Task 1, U1 → U2 → U3 → U4 → U5 → U6, so the pool's edits of `script/DeployBase.sol` and
`script/pqz/e2e.py` (Tasks 4 to 28) start from the settled deploy code. No pool task consumes Part U's results and Part U
consumes none of theirs. No contract here holds a set constant; a PQZ token's bytecode does not move. The deploy
follows the spec's §0 item 7: `DeployBase` alone decides each kind's path, the chain is the handoff, the chain step only
sends.

**Constraints of this part**, beside the Global Constraints:

- **Contract runs** (AGENTS.md "Any other contract change", not a PQZ change): the task's own suites at
  `n2304-kmax4096` (**R-forge**: `cd smartcontracts/evm && CAPPED_MEM=3G ../../scripts/capped forge test --match-path
  '<paths>'`); then, at each of the three other sets, one set at a time and with no outer `capped`,
  `smartcontracts/evm/script/pqz/at-set.sh <set> sensitive` and then `… at-set.sh <set> modules`; then the size gate
  (AGENTS.md "Verify"). The deploy scripts' Python tests run as `python3 -I smartcontracts/evm/script/<test>.py`. The
  other sets' runs of a task move to the part's group end (controller call 20).
- **What does not change** (FP-12): the key and signature formats; `ua-rs`, `clientkeys` and every `ua-*` (only their
  tests that read `chain-uids.json` follow its new fields, FP-18); the node's jobs, allow-lists and guards; the UA
  registry's storage, entries and typehashes; the other families. A task that finds it must change one of them stops
  and reports.
- **Pins** (FP-18), old → new in the commit that moves them: the CREATE2 addresses of the Falcon and ML-DSA verifiers
  (their constructors change and gain the gas argument, Task U1), the registry and deploy-book addresses that follow,
  the size baseline, the verify paths' gas pins, `chain-uids.json`'s new profile fields with the client tests that read
  it. A figure not known before the run is "measured in the task", then recorded old → new.
- **Backup** (§5, FP-16): the deploy code that leaves the build (the Draft and verify-only paths, the superseded
  handoff) moves to `smartcontracts/evm/legacy/fndsa-precompile/` (this round's subdirectory, as `3zh-mldsa/` and
  `pqz-three-keys/` are theirs, with its entry in `legacy/README.md` naming the spec, FP-16 and the commit the code stood
  at) with the tests that pin it, not built and not tested; never deleted.
  `src/ua/MldsaVerifyOnly.sol` stays in `src/` with its own contract tests.

### Task U1: The verifiers' constructors, the cap in the address, the forge readers

**Files:** Modify `smartcontracts/evm/src/ua/FnDsa.sol` (`FndsaVerifier`; the NatSpec: its 666-byte headered form is not
EIP-8052's signature), `smartcontracts/evm/src/ua/MlDsa.sol` (`MldsaVerifier`), every caller of either constructor
(found by search: `script/DeployBase.sol`, `test/helpers/{DeployHarness,MldsaKit}.sol`, `script/pq_verifiers.py`,
`pqz-core/nethermind/chain/e2e.py`, the forge tests), the size baseline; Create
`smartcontracts/evm/test/helpers/FndsaTestPrecompile.sol` (a test contract with FP-2's interface over `Falcon.verify`)
and a metered test backend (its answer costs a set, adjustable amount of gas); Test `test/ua/FnDsa.t.sol`,
`test/ua/FnDsaVectors.t.sol`, `test/ua/MlDsa.t.sol`

**Required properties** (FP-6, FP-13 (g)):
- Both verifiers take the constructor `(kind, candidate, probeValid, probeInvalid, probeGas)` and a `PRECOMPILE`
  immutable. A zero candidate builds the Solidity verifier (for ML-DSA its path as built) and requires empty probes and
  `probeGas` 0.
- A non-zero candidate **reverts** unless `PqUA.probe(candidate, probeValid, probeInvalid)` passes with each of its
  calls limited to `probeGas` and both probes are exactly `PK + SIG + 32` bytes of the kind. It never falls back to
  Solidity (`MldsaVerifier` falls back today), so the CREATE2 address of a precompile-backed verifier never holds a
  software one, and a creation before activation reverts and leaves the address free.
- **The cap in the address** (§0 item 7 (c)): `probeGas` is one function of the kind's registry cap, the cap less the
  wrapper's own overhead, a constant per kind; it is defined once in Solidity and once in Python (the Python callers
  above and Task U4's sender read it), and Task U4's address test shows the two agree. **The cap property**, per kind
  at each cap `DeployBase` installs (Falcon 2,500,000 / 5,250,000; ML-DSA the precompile path's caps of
  `DeployBase`): a backend that answers the constructor's probe within `probeGas` also answers `verify` and
  `verifyPop` called with exactly the gas the registry forwards to a verifier (the cap, `UAStore`'s forwarding), with
  the words 1 and 0; a backend that needs one gas more makes the constructor revert. That test uses the metered
  backend placed at the boundary; the test precompile over `Falcon.verify` serves the vector rows only.
- `FndsaVerifier.verify`: a wrong `keyData` or `sig` length ⇒ false on both paths; with a precompile
  `PqUA.callBool(PRECOMPILE, keyData ‖ sig ‖ message)`; without, `Falcon.verify` as today; `verifyPop` the same
  `verify`; the message the 32-byte `ua_msg`. Nothing else in the registry moves.
- Every caller keeps its choice of candidate until Tasks U3 and U4 and passes the `probeGas` of its kind's cap
  (`0` with a zero candidate). `pqz-core/nethermind/chain/e2e.py` (534–541) takes the five-argument encoding, its first
  dynamic offset 160, and the cap-derived gas; its run is Task U5's.

- [ ] **Step 1: Write the failing tests:** in `FnDsaVectors.t.sol`, `FndsaVerifier` on every `ua` and `typed` row on
  both paths, the test precompile etched at the candidate address: `test_probe_passes_and_fails` (the probe rows, and
  the twin in place of the positive); `test_wrong_probe_length_reverts` (one byte short and long, each probe;
  `FndsaVerifier` and, in `MlDsa.t.sol`, `MldsaVerifier`, revision 3);
  `test_precompile_path_word`; `test_precompile_answer_reverting_or_wrong_length_is_false` (a reverting stand-in; a
  31- and a 64-byte answer); `test_failed_probe_reverts_then_deploys_after_activation` (`FndsaVerifier` and, in
  `MlDsa.t.sol`, `MldsaVerifier`: the creation at a CREATE2 address reverts while no backend answers, and the same
  address deploys once the stand-in is etched); `test_zero_candidate_needs_empty_probes_and_zero_gas` (both verifiers,
  as above);
  `test_cap_property` per kind, five cases (the metered backend at the boundary: the constructor passes and `verify`
  and `verifyPop` at exactly the cap answer 1 and 0; one gas more: the constructor reverts).
- [ ] **Step 2: Run** R-forge `test/ua/FnDsaVectors.t.sol` and `test/ua/MlDsa.t.sol`. Expected red: the constructor
  takes one argument.
- [ ] **Step 3: Implement**; the callers; the NatSpec. `chain/e2e.py`'s encoding is compared once with `cast
  abi-encode` of the same five arguments (command and output in the commit body).
- [ ] **Step 4: Run** R-forge over every forge directory that constructs or deploys either verifier or reads a deploy
  book's addresses (at least `test/ua`, `test/governance`, `test/v2`); the other sets' `sensitive` and `modules` runs;
  the size gate. Expected: PASS after the pins below.
- [ ] **Step 5: Pins** (FP-18), old → new in the commit body: the CREATE2 addresses of the Falcon and ML-DSA verifiers
  (the gas argument moves them again), the registry and deploy-book addresses that follow, the size baseline, the
  verify paths' gas pins, the overhead constant per kind (measured in the task). A pin that moves for another reason is
  a finding.
- [ ] **Step 6: Commit** `ua: Falcon and ML-DSA verifiers revert on a failed probe, the cap in the address; FndsaVerifier gains the precompile path (fndsa-precompile FP-6, FP-13 (g))`.
- [ ] **Step 7: Mutants** (`POOL_TASK=U1`): `fc-probe-not-exact` killed by `test_wrong_probe_length_reverts`;
  `fc-fallback-solidity` killed by `test_failed_probe_reverts_then_deploys_after_activation`; `mc-fallback-solidity`
  (`MldsaVerifier` keeps its fallback) killed by its case; `fc-split-skipped-precompile` killed by the `typed` rows on
  the precompile path; `fc-callbool-len` (`callBool` takes an answer of another length) killed by
  `test_precompile_answer_reverting_or_wrong_length_is_false`; `fc-probe-gas-unbounded` (the probe's calls without the
  limit) killed by `test_cap_property`'s one-gas-more case; `fc-overhead-zero` (`probeGas` equal to the cap) killed by
  `test_cap_property`'s `verify` at the cap; revision 3: `mc-probe-not-exact` (`MldsaVerifier` keeps the wrong length's
  turn to Solidity) killed by `MlDsa.t.sol`'s `test_wrong_probe_length_reverts`.

### Task U2: The Draft candidates and the verify-only carry: code to `legacy/`, two named refusals (FP-16)

**Files:** Move to `smartcontracts/evm/legacy/fndsa-precompile/` ("Backup" above): the
Draft-probe and verify-only code wherever it lives (found by search: `script/pq_verifiers.py`, with its `verify-only`
and `differential` subcommands; `script/DeployBase.sol`, the Draft probing and the `gen_verify_only` carry of
`_deployUARegistryGen`; `script/DeployUAGen.s.sol`) and the tests that pin it; Modify `script/DeployBase.sol` (the two
refusals; the run-time profile, controller call 19), `smartcontracts/scripts/deploy.sh` (`evm`: no chain step with `UA_GEN_BOOK`), `test/helpers/DeployHarness.sol`;
Test `test/ua/UADeploy.t.sol`

**Required properties** (FP-16, §0 items 6 and 7 (d)):
- A profile with `probe_draft_precompiles` ⇒ `DRAFT_PROBE_UNAVAILABLE`, one line where `DeployBase` reads the chain's
  profile, before any registry transaction, on every entry point; it replaces `DRAFT_PROBE_UNCONFIRMED`. Draft
  addresses are never probed. On `deploy.sh evm` the sender may by then have sent a wrapper for a listed own
  candidate: that wrapper is valid, and no registry transaction follows.
- A non-empty `gen_verify_only` in the deploy book ⇒ `VERIFY_ONLY_UNAVAILABLE`, one line where the later-generation
  deploy reads the book, before any registry transaction. With `UA_GEN_BOOK`, `deploy.sh evm` runs no chain step (no
  `pq-verifiers` step; a later generation takes its `0x0142` verifier from the home), so nothing is sent before it.
- A later generation forwards every Falcon and ML-DSA kind a predecessor holds to its holder, also where the chain has
  an eligible own backend; `msig` and `0x0142` keep their own carry. No kind is carried verify-only, Falcon included.
- No other check: `deploy.sh` holds none of the refusals, and no test-only seam keeps the moved code running.
- **The run-time profile** (controller call 19; revision 3): `DeployBase` reads a profile from a file named by an
  environment variable only when the profile's key equals the chain id and the block-zero hash it reads from the node
  and `chain-uids.json` has no row for that pair and the chain id passes `_isTestChain`; another key, a listed
  chain, a chain id outside the test list, or no such file ⇒ `chain-uids.json` alone (FP-9; review of 2026-12-13,
  L-2, re-review R-4).
  It is built here because this task's `deploy.sh evm` cases need it; Tasks U3 to U5 use it. The variable's name and the
  means of reading block zero are the implementer's, in the commit body.
- **The local chain** (ARCH-POS-0032, the machine's run; revision 3): the `deploy.sh evm` cases run on the local copy,
  `mldsa_on_copy.sh init` and `up` (Docker under the script's `--memory`), each case's `deploy.sh evm` with its own env
  and the run-time profile keyed to the copy, through `scripts/capped`, foreground; then `mldsa_on_copy.sh down`, also
  after a failure, so no container is left. One git-ignored log per case.

- [ ] **Step 1: Write the failing tests** (forge harness, and `deploy.sh evm` on a local chain, the machine's run,
  ARCH-POS-0032, a fresh `DEPLOY_SALT` so a wrapper would otherwise be sent): `draft_flag_refused_no_registry_tx`
  (through the harness and `deploy.sh evm`: the refusal named, no registry transaction, no call to a Draft address);
  `book_with_gen_verify_only_refused_zero_sends` (through `deploy.sh evm` with `UA_GEN_BOOK`: the refusal named, the
  sender's nonce unchanged); the same deploy without it proceeding and forwarding, on a profile with an eligible own
  backend; a later generation over an ML-DSA holder and over a Falcon holder forwarding to it, `msig` and `0x0142`
  checked unchanged; `gen_book_sends_no_wrapper` (`deploy.sh evm` with `UA_GEN_BOOK`, a valid book and a stale one,
  `GEN_NOT_LATEST`: zero wrapper sends); revision 3, `runtime_profile_other_genesis_unused` (through the harness and
  `deploy.sh evm`: a profile with the chain's id and another block-zero hash is not used, `chain-uids.json` alone decides;
  the control, the same profile keyed to the chain's own hash, is used); `runtime_profile_listed_chain_unused` (L-2,
  through the harness: a chain `chain-uids.json` lists, a profile keyed to its own id and hash whose content conflicts
  with the row: the row decides; the control is the unlisted copy above, whose profile is used);
  `runtime_profile_production_chain_unused` (R-4, through the harness: a chain id outside `_isTestChain`'s list
  that `chain-uids.json` does not list, a profile keyed to its own id and block-zero hash: not used,
  `chain-uids.json` alone decides (FP-9; what that installs is Task U3's `production_chain_profile_is_solidity`);
  the control is the same profile content keyed to a test chain id, used).
- [ ] **Step 2: Run** R-forge `test/ua/UADeploy.t.sol`. Expected red: `DRAFT_PROBE_UNCONFIRMED` (the old path answers).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** R-forge `test/ua/UADeploy.t.sol` and the other forge tests that use `DeployHarness.sol`; the
  `deploy.sh evm` cases; the other sets' `sensitive` runs if a deployed address moves; the size gate;
  `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: Draft ML-DSA probing and the verify-only carry to legacy/, refused by name (fndsa-precompile FP-16)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=U2`): `dr-flag-ignored` (the Draft refusal removed) killed by
  `draft_flag_refused_no_registry_tx`; `dr-after-registry` (the refusal after the first registry transaction) killed
  by its no-registry-transaction assertion; `vo-book-ignored` killed by `book_with_gen_verify_only_refused_zero_sends`;
  `vo-forwards-msig` (the forwarding also takes `msig` or `0x0142`) killed by the later-generation case;
  `ds-chain-step-with-gen` (`deploy.sh evm` runs the chain step with `UA_GEN_BOOK`) killed by
  `gen_book_sends_no_wrapper`; revision 3: `dp-profile-any-genesis` (the run-time profile used whatever its block-zero
  hash) killed by `runtime_profile_other_genesis_unused`; `dp-profile-overrides-listed` (the profile used on a chain
  `chain-uids.json` lists) killed by `runtime_profile_listed_chain_unused`; `dp-profile-on-mainnet` (the test-chain
  condition dropped) killed by `runtime_profile_production_chain_unused` (R-4).

### Task U3: `DeployBase` decides each of the five kinds; the profile; the two flags

**Files:** Modify `smartcontracts/evm/chain-uids.json` (per own precompile its address and the timestamp of the schedule
that activates it; whether the chain keeps its own precompiles), its validator if one exists, `script/DeployBase.sol`
(one per-kind function for the five kinds; `FNDSA_PRECOMPILE`; the deploy JSON), `smartcontracts/scripts/deploy.sh`
(`evm`: the verifier env loop keeps `PQZ_KEY_VERIFIER` only), `test/helpers/DeployHarness.sol` (a test precompile and
its test profile from test code); Move to `smartcontracts/evm/legacy/fndsa-precompile/`: `_pqPrecompiles`' ML-DSA part,
`_mldsaPrecompile`, the handed-in branch of `_mldsaVerifier`, the ML-DSA part of `script/PqPrecompileProbe.sol`, and the
tests that pin them; the client tests that read `chain-uids.json` (`clients/scaas-rpc/tests/evm_chain_profiles.rs`,
`clients/scaas-sdk/tests/evm_chain_profiles.rs`, `clients/clientkeys/test/evm.test.js`) follow its fields; Test
`test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol`

**Required properties** (FP-9 but the sender; FP-13's "same rule"):
- **The flags:** `MLDSA_PRECOMPILE` as built (the three ML-DSA kinds) and `FNDSA_PRECOMPILE` (the two Falcon kinds), each
  `on|off`, default `on`, each read once in `DeployBase`, no codegen; another value refused by name.
- **The candidate** (CTR-UA-0069), per kind, from the profile alone: the listed own precompile on a chain that keeps
  its own (or a Final EIP address with the verifier's interface: none exists), so at most one. EIP-8052's and Draft
  addresses never. The SCaaS testnet profile lists the ML-DSA addresses with the activations of
  `scaas-testnet/genesis.json` and no Falcon address.
- **The rule per kind**, one function in `DeployBase._deployUARegistry`, which every generation-1 entry point passes
  (`deploy.sh evm`, `deploy.sh hedera`, `MldsaAlt.s.sol`, forge's harness): the kind's flag `off`, no candidate, or the
  fork block's timestamp before the listed activation ⇒ the Solidity verifier (ML-DSA on the cache at the cached caps,
  as today), no precompile address called; a candidate listed and active ⇒ the address `DeployBase` computes, the
  CREATE2 with `DEPLOY_SALT` of the wrapper built from the kind, the candidate, the probe rows and Task U1's `probeGas`
  of the cap this registry installs; no code there ⇒ `PQ_WRAPPER_MISSING <kind>` and no registry, never Solidity.
  Falcon's probe rows are `verify.json`'s, by id; ML-DSA's as built.
- **The backend only:** that function picks the backend; whether a kind is installed stays `_pqKindFits` and
  `_cacheFits`, unchanged and separate from it.
- **Nothing handed in:** no `*_VERIFIER` env for the five kinds (the `0x0142` step and its env as they are), no outcome,
  no saved result. `DeployBase` reads its own fork, as every other deploy check does.
- **The deploy JSON:** per kind the verifier's address and its path (`precompile <address>`; `cache` for ML-DSA;
  `solidity` for Falcon) and the two flags (`mldsa_precompile` as built, `fndsa_precompile`), asserted in the existing
  deploy test; `UADeploy.t.sol`'s pins do not move.
- **The profile against the chain spec:** a check compares the SCaaS testnet profile's listed addresses and first
  activation timestamps with `scaas-testnet/genesis.json`'s schedules, an absent key included.

- [ ] **Step 1: Write the failing tests** (the spec's §4 "Deploy, `DeployBase`": the harness with the test precompile and
  its test profile, each of the five kinds): `wrapper_present_is_precompile` (`verifierOf(kind)` the computed address,
  its `PRECOMPILE()` the candidate); `wrapper_missing_refused` (`PQ_WRAPPER_MISSING <kind>`, no registry);
  `before_activation_is_solidity`; `one_flag_off_is_solidity_for_its_kinds` (each flag in turn, the wrappers present,
  the other flag's kinds unchanged); `profile_lists_none_or_keeps_none_is_solidity`; `draft_address_answering_is_solidity`
  (a stand-in at a Draft address, never called); `book_path_per_kind` (the three path values and both flag fields);
  `one_key_schedule_one_of_each` (the profile lists one Falcon activation: one precompile-backed and one Solidity
  verifier); `lowered_cap_other_address` (another address; with only the larger cap's wrapper present,
  `PQ_WRAPPER_MISSING`); `flag_value_refused`; `profile_matches_testnet_chainspec` (and a control with one timestamp
  changed); `production_chain_profile_is_solidity` (re-review R-4: a chain id outside `_isTestChain`'s list that
  `chain-uids.json` does not list, a run-time profile keyed to its id and block-zero hash that lists the five
  addresses as active, a stand-in answering at each: every kind installs the Solidity verifier and no listed address
  is called, `vm.expectCall` count 0; the control is `wrapper_present_is_precompile` on the test chain; killed
  mutant: Task U2's `dp-profile-on-mainnet`, run again here).
- [ ] **Step 2: Run** R-forge `test/ua/UADeploy.t.sol`. Expected red: the first test finds a Solidity verifier
  (`FNDSA_PRECOMPILE` unread).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** R-forge `test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol` and the other tests over
  `DeployHarness.sol`; the three client tests (`clients/scaas-rpc`, `clients/scaas-sdk` by `cargo test --test
  evm_chain_profiles` in `capped`; `clientkeys` by `node --test test/evm.test.js`); the other sets' `sensitive` and
  `modules` runs; the size gate; `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: DeployBase decides each PQ verify kind from the chain profile (fndsa-precompile FP-9, FP-13)`,
  with `chain-uids.json`'s new fields old → new and any address that moves (measured in the task).
- [ ] **Step 6: Mutants** (`POOL_TASK=U3`): `dp-missing-is-solidity` killed by `wrapper_missing_refused`;
  `dp-activation-ignored` (the activation comparison dropped) killed by `before_activation_is_solidity`;
  `dp-cap-not-in-address` (a fixed `probeGas`) killed by `lowered_cap_other_address`; `dp-draft-candidate` killed by
  `draft_address_answering_is_solidity`; `dp-keeps-ignored` killed by `profile_lists_none_or_keeps_none_is_solidity`;
  `dp-one-flag` (one flag read for the five kinds) killed by `one_flag_off_is_solidity_for_its_kinds`.

### Task U4: The chain step is a sender

**Files:** Modify `smartcontracts/evm/script/pq_verifiers.py` (reduced to the sender; the `0x0142` step as it is, its
creation moved after the five simulations), `smartcontracts/scripts/deploy.sh` (`evm`); Move to
`smartcontracts/evm/legacy/fndsa-precompile/`: the probe, candidate and cap-check code left in `pq_verifiers.py` and the old
`script/test_pq_verifiers.py` cases that pin it; Test `script/test_pq_verifiers.py` (from here the sender's tests),
`test/ua/UADeploy.t.sol` (the address comparison)

**Required properties** (FP-9 "The chain step is a sender" and "Reads"; FP-13's "same rule"):
- For each of the five kinds whose flag is `on`, whose candidate is listed and active and whose wrapper address holds
  no code, at one pinned block (number and hash), it simulates the creation by `eth_call` with the transaction it would
  send. Every simulation runs before the step's first send, the `0x0142` creation included; a revert ⇒
  `PQ_PROBE_FAILED <kind>` and nothing sent, never a fall back to Solidity; then the creations are sent. It runs no
  probe rows of its own, checks no cap and prints nothing `DeployBase` reads.
- **Its address function** computes the CREATE2 address as `DeployBase` does (Task U3's candidate rule, Task U1's
  `probeGas`); a test compares the two per kind.
- **Reads** (ARCH-POS-0015): the chain's node list; code reads and simulations at one pinned block; a failover restarts
  the whole read on the next node; under the majority option the complete answers are compared at the same block hash;
  a creation goes out as the same signed bytes. A read no node completes, or one the majority option does not agree on,
  is that rule's read failure, named apart from `PQ_PROBE_FAILED`, nothing sent.
- With `UA_GEN_BOOK` it does not run (Task U2).
- **The run-time profile** (FP-9's "Test profiles", re-review R2-1): the sender reads it under `DeployBase`'s rule
  (controller call 19): only when the chain id is on `_isTestChain`'s list (the sender's copy of the list equals it,
  tested), `chain-uids.json` has no row for the `(chain id, block-zero hash)` read from the node, and the profile's key
  equals that pair; otherwise `chain-uids.json` alone.

- [ ] **Step 1: Write the failing tests** (a counting RPC stub over every send of `deploy.sh evm`'s step):
  `revert_refused_zero_sends` (one kind's simulation reverts, another's passes, the `0x0142` verifier still to create:
  `PQ_PROBE_FAILED <kind>`, zero sends; a positive control sends every creation);
  `no_send_when_code_present_before_activation_unlisted_or_off` (each case on its own); `read_failure_not_probe_failed`;
  `failover_mid_read_restarts` (node 1 fails after its first call: every call of the read on node 2, at the same pinned
  block); `majority_compares_at_one_block_hash`; `same_signed_bytes_to_every_node`; in `UADeploy.t.sol`,
  `sender_address_equals_deploybase` (per kind and installed cap, the sender's address against `DeployBase`'s
  function; the means is the implementer's); `sender_runtime_profile_confined` (R2-1; a profile listing the five
  addresses as active, each case on its own: keyed to another block-zero hash; keyed to a chain `chain-uids.json`
  lists, content conflicting with the row; keyed to an unlisted chain id outside the list: no wrapper simulation and
  no send; the control, the same content keyed to a test chain id, simulates and sends every creation);
  `sender_test_chain_list_equals_deploybase` (the sender's list against `_isTestChain` over every listed id and each
  range's edges and neighbours).
- [ ] **Step 2: Run** `python3 -I smartcontracts/evm/script/test_pq_verifiers.py`. Expected red: the first new test
  (the step still sends `0x0142` first and probes on its own).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** the Python tests, the callers' included (revision 3): `script/test_pq_verifiers.py`,
  `script/test_deploybook.py` and `script/onchain/test_mldsa_on.py`; a caller this task breaks is adapted here, not in
  U5. R-forge `test/ua/UADeploy.t.sol`. `deploy.sh evm` on a local chain with a reverting stand-in, zero sends with the
  `0x0142` verifier still to create (the machine's run): a fresh anvil started and stopped by the case's runner as
  `mldsa_on_local.sh` does (no anvil left, also after a failure), the stand-in at the candidate the run-time profile
  lists (keyed to that anvil) set by `anvil_setCode`, the deploy through `scripts/capped`, foreground, its log
  git-ignored; and the same case on an anvil started with a chain id outside `_isTestChain`'s list (R2-1): zero wrapper
  simulations and sends, the five kinds Solidity. `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: the PQ verify chain step only sends (fndsa-precompile FP-9, FP-13)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=U4`): `sd-send-before-all-simulated` killed by
  `revert_refused_zero_sends`; `sd-0142-first` (the `0x0142` creation before the simulations) killed by the same test;
  `sd-sends-when-off` killed by its case of `no_send_when_code_present_before_activation_unlisted_or_off`;
  `sd-read-failure-as-probe` killed by `read_failure_not_probe_failed`; `sd-latest` (a read at `latest`) killed by
  `failover_mid_read_restarts`' pinned-block assertion; `sd-failover-partial` (the read continues on the next node)
  killed by the same test; `sd-address-drift` (the sender's overhead constant changed) killed by
  `sender_address_equals_deploybase`; R2-1: `sd-profile-on-mainnet` (the test-chain condition dropped),
  `sd-profile-overrides-listed` (the listed-chain condition dropped) and `sd-profile-any-genesis` (the key compared on
  the chain id only), each killed by its case of `sender_runtime_profile_confined`.

### Task U5: The deploy sets, the matrix, the gas rows and the e2e runs

**Files:** Modify `smartcontracts/evm/script/deploybook.py` (`set-check` over both flags), `smartcontracts/scripts/deploy.sh`
(it passes both flags to the set check), `script/onchain/mldsa_on_local.sh` (`FNDSA_PRECOMPILE=off` beside
`MLDSA_PRECOMPILE=off`), `script/onchain/{mldsaalt.sh,MldsaAlt.s.sol,mldsa_on.py,matrix.sh,verifiers.py}`, the gas-row
writer, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/{copy.sh,e2e.py}`; Test `script/test_deploybook.py`,
`script/onchain/test_mldsa_on.py`, the matrix's self-check, the e2e scripts' checks

**Consumes:** the Merkle plan's Tasks 9a and 9b, and Tasks U1 to U4; for every real-node run (Step 4) the node image the Merkle
plan's Task 11 Step 6 builds from its Task 11a's commit at its Task 10's library pin (revision 3); Steps 1 to 3 need no
node.

**Required properties** (FP-11, "The deploy sets", FP-9's test profiles, FP-13's standalone e2e):
- **The deploy sets:** a label fixes both flags (`mldsa-off`: both `off`; `mldsa-on`: both `on`); `deploybook.py
  set-check` and `deploy.sh` read both and refuse a deploy where either differs from its label's value. The producers
  set both (`mldsa_on_local.sh` both `off`; `mldsa_on_copy.sh` on by the default). The forge matrix runs against
  `mldsa-off`; the precompile path's registrations run by real transactions on `mldsa-on`; one fresh-registry
  positive per Falcon degree stays in each.
- **The matrix** resolves each Falcon verifier by its named deploy field, never by position, asserts its `KIND()` and
  `PRECOMPILE()` against the deploy JSON and asks it on the path the deploy chose; `script/onchain/verifiers.py` takes
  the node list instead of one URL. The opposite-mode run (`mldsaalt`) flips both flags, so it covers the five kinds,
  runs the sender with its own salt and reports a skip per kind; on a chain spec with one Falcon key the kind without a
  key verifies on Solidity, its positive counts as a software positive, and its precompile path is a named skip. On
  anvil the precompile side is skipped by name.
- **The gas rows** (FP-11): the precompile path's row is keyed by chain, registry address and signer kind
  (CTR-UA-0065); the unkeyed row stays the Solidity figure. A keyed row is published only when the named registry's
  `verifierOf(kind)`, read through the node list (a failover restarts the read), equals the measured wrapper; a
  difference refuses the row by name. No row is published from a local run.
- **The run-time test profile** (FP-9): written at run time outside the repository, keyed to the local copy's chain id
  and block-zero hash, listing the five addresses with their activation. A reader uses it only when its key equals the
  chain id and block-zero hash read from the node and `chain-uids.json` has no row for that pair (L-2); otherwise the
  readers read `chain-uids.json` alone. `DeployBase`
  takes it by Task U2's route and the sender by Task U4's (controller call 19); `script/pqz/e2e.py` applies the same
  key rule.
- **The local e2e** (`copy.sh`, `chain/e2e.py`): the five kinds register and verify on the precompile path after the
  activating block; on the Solidity path with the listing left out; and in the opposite-mode run. On the precompile
  path, every `ua` and `typed` row of `verify.json` by `eth_call` on each deployed Falcon wrapper, answering the row's
  word, its count in the run table (revision 3). Its chain spec's Falcon keys are run-time fixture values (controller
  call 18).
- **The standalone PQZ e2e** (`script/pqz/e2e.py`, FP-13): it calls the same sender, then FP-9's per-kind rule through
  the sender's address function: a candidate listed and active with the flag `on` gives the computed address, code
  required there, else `PQ_WRAPPER_MISSING <kind>`; no candidate, a candidate before its activation or the flag `off`
  gives the production cache path and its caps (4,250,000 / 5,950,000, MD-11) with every key part cached. It passes
  only when registration and an authorization complete through the resulting registry at both levels. Its profile is
  `chain-uids.json` alone, or the run-time profile under the key rule above.
- Every real-node run records the node image's identity (`docker image inspect`).

- [ ] **Step 1: Write the failing checks:** `set_label_either_flag_other_refused` (each label, each flag at the other
  value); the matrix's self-check on a deploy JSON fixture with the two Falcon verifiers in swapped positions (resolved
  by name), a `PRECOMPILE()` mismatch (refused), anvil (the skip printed by name), the one-key chain (one software
  positive, one named skip); `mldsaalt_flips_both_flags` (the five kinds, its own salt); `crossed_registry_no_gas_row`
  (two registries on one chain, a book entry that crosses them: no row, named); `runtime_profile_other_genesis_unused`
  (a profile keyed to another block-zero hash: `chain-uids.json` alone); `runtime_profile_listed_chain_unused` (a
  profile keyed to a listed chain: its row alone, L-2); in `script/pqz/e2e.py`'s checks,
  `unlisted_scaas_address_not_used`, `no_listing_cache_path`, `wrapper_present_precompile_path`.
- [ ] **Step 2: Run** `python3 -I smartcontracts/evm/script/test_deploybook.py` and the matrix self-check. Expected red:
  the set check reads one flag; resolution by position.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the Python tests; the local e2e (`copy.sh` and `chain/e2e.py`, Docker
  capped with `--memory`, the deploys through `scripts/capped`, foreground; ARCH-POS-0032: the machine's run) on the
  node image the Merkle plan's Task 11 Step 6 built, in both modes and with the listing left out; `script/pqz/e2e.py` with and without a
  listing. Each run writes its own git-ignored log and brings its chain down after, also after a failure (no container
  left); on resume a run whose pass the run file records is skipped. Record `kind | path | mode | register | verify |
  ua/typed rows | image | rc` in the task's run file. Expected: every row passes.
- [ ] **Step 5: Commit** `ua deploy: both flags in the deploy sets; Falcon in the matrix, the gas rows and the e2e runs (fndsa-precompile FP-9, FP-11, FP-13)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=U5`): `mx-by-position` killed by the swapped fixture; `sc-one-flag` (the
  set check reads `MLDSA_PRECOMPILE` only) killed by `set_label_either_flag_other_refused`; `alt-one-flag` killed by
  `mldsaalt_flips_both_flags`; `gr-no-verifierof` (the row published without the registry read) killed by
  `crossed_registry_no_gas_row`; `e2e-profile-any-genesis` killed by `runtime_profile_other_genesis_unused`;
  `e2e-profile-overrides-listed` killed by `runtime_profile_listed_chain_unused`;
  `e2e-fixed-addresses` (the standalone e2e selects fixed addresses) killed by `unlisted_scaas_address_not_used`;
  `e2e-wrapper-ignored` (a present wrapper not used) killed by `wrapper_present_precompile_path`.

### Task U6: Component docs of Part U

**Files:** Modify `docs/contracts/accounts.md`, Changes of CTR-UA-0023, CTR-UA-0040, CTR-UA-0069 (the candidates from the
profile, the deploy rule of the Falcon spec's §0 item 7, the Draft path refused) and CTR-UA-0064 (FP-16's refusals until
their redesign, and the deploy rule of §0 item 7); `docs/networks/evm.md` §3, NET-EVM-0006 and NET-EVM-0015 (the profile's
fields, the two flags), its deploy runbook (the sender, no chain step with `UA_GEN_BOOK`, the Draft and verify-only steps
refused) and its deploy-set text (a label fixes both flags); the Falcon spec's status line;
`docs/superpowers/specs/README.md`'s Falcon row

- [ ] **Step 1:** After Tasks U1 to U5 are committed and their suites green, a Fable agent
  ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md); the Merkle plan's controller call 12) writes the rule texts and moves
  each tag to what code and tests exist for, naming the files and tests. The precompile path's caps (kept at the
  Solidity caps, FP-10) and the published gas rows stay SPECIFIED until measured. Every text keeps **UNAUDITED**.
- [ ] **Step 2: Run** G-docs and `python3 scripts/id_pad.py --check`. Expected: 0 errors each.
- [ ] **Step 3: Commit** `ua deploy: component docs of the Falcon and ML-DSA verify kinds`.

---

## Part A — entry and measurement (branch `pqz-pool-l2`)

### Task 0: The entry gate

No code. **Files:** Create `runs/2026-12-05-pqz-pool-l2-entry.txt`.

- [ ] **Step 1:** `git merge-base --is-ancestor core-l0-spec dev`; Part S's merge commit in `dev`; the L0 and L1
  merge commits in `dev` (op 13, `merkle-op.json` and the bounds harness among them: the Merkle hash plan's Tasks 1
  to 12) and their review ledgers closed with no P0 – P2 open; write each SHA; this plan carries no
  "Superseded in part" banner, and each question of "Open questions of the fix round" has its answer or names, in
  the run file, the task that stops on it; else stop.
- [ ] **Step 2:** `python3 -I pqz-core/params/sets/gen_pool_hash.py --check && python3 -I
  pqz-core/params/sets/gen_set.py --all --check`; `PqzSet.POOL_SELFTEST` non-zero and `HAS_POOL` true at the three
  pool sets, zero and false at `n2816-kmax65536`; `PqzSet.POOL_MERGED_WITHDRAW` present, true at `n2304-kmax4096` and
  `n2048-kmax1024` and false at the other two (or as the calibration's record moved it), absent from
  `id-digests.json`'s preimages and from the Rust and C# outputs (the addition of Prerequisites).
- [ ] **Step 3:** the calibration's record (L0 / L1 plan Task 30) present, the four op 13 prices among the schedule's
  fields (the complete pool row set, PQP-0051, PQP-0054); `python3 -I
  pqz-core/nethermind/pool_ceilings.py --check` green, or the owner's written decision for each price above its
  ceiling; no shape is `unresolved` at `n2304-kmax4096` and `n2048-kmax1024`, or the owner's written decision per
  row; each set's `POOL_MERGED_WITHDRAW` written into the run file beside the price that decided it.
- [ ] **Step 4:** `scripts/vendor.sh check`; G-default green on the untouched branch (the baseline every later
  old → new figure reads).
- [ ] **Step 5:** any line red: stop. Nothing below starts.

Closes: the prerequisites; PQP-0107's build order (b).

### Task 1: The size sketch, and the stop

Accepted by the owner (2026-12-06, ARCH-POS-0031's Change) as the measurement the overview's §2 asks for before a
plan. It measures before any pool logic exists, with every pool row in the ruled group `O` (controller call 9).

**Files:** a throwaway branch `pqz-pool-l2-sketch` (never merged): the declarations of `P/IPqzPool.sol` and
`P/PqzPoolTypes.sol` (every entry of §6, the twin, `poolExclude`, PQP-0042's views, PQP-0061's eight statement views);
**on which kinds:** every entry and view on the four kinds, except `poolExclude`, declared on the regulated kinds 12
and 13 only (PQP-0037 is `CHAIN_DERIVED`, which PQP-0002 refuses on kinds 4 / 5, and a plain kind has no bit 5 for its
`BIT(5)` audit row); the sketch's `entries.json` rows follow that table;
`P/PqzPoolLayer.sol` with one internal body per entry that calls a library function touching one storage word; the
`entries.json` rows of the four kinds in group `O`; `gen_faces.py` with the group (id 13; already there if the
Zether round's Task 14 landed first) and `script/KindModules.sol` with `<Kind>O` on kinds 4, 5, 12 and 13;
regenerated by `gen_faces.py`. Create
`runs/2026-12-05-pqz-pool-l2-size-sketch.txt` on the plan's branch.

- [ ] **Step 1:** write the sketch, one grouping (controller call 9): every row, the state-writing entries (the
  entries of §6 with the twin and `poolExclude`) and the views (PQP-0042's and PQP-0061's), in group `O`. The face holds
  a declared forwarder per row (`_forward(_MO)` for an entry, `_forwardView(_MO)` for a view), the module `<Kind>O`
  the `onlyDelegated` entry, its body `PqzPoolLayer`'s. Regenerate and build (G-size). No other grouping is built.
- [ ] **Step 2:** record every row measured: each of the four faces, each existing body module of the four kinds
  (expected unchanged, and recorded to show it), each `<Kind>O`, each pool library: size today, size with the
  sketch, the form's T-1 and T-2 lines (release 35,386 / 33,594, module 35,570 / 33,780, library 35,694 / 33,903),
  the margin to each; the faces' init sizes; the gas the forwarding adds on one view and one entry, by forge under
  `isolate` (a comparison of two forge figures, not a calibration). The sketch's library sizes are floors, not
  figures.
- [ ] **Step 3: the rule covers every row recorded.** The sketch passes when every face, every body module (the four
  `<Kind>O` included) and every library is under its line, with at least 1 KB to spare on each face and each O
  module. **It passes:** write the table into controller call 9 and go on; Tasks 6 … 22 commit their `entries.json`
  rows in group `O`. **It does not pass, or a library needs a re-cut: stop.** The tables go to the owner; no other
  grouping is built, no lever is applied and no later task starts until the owner answers.

No mutants (nothing merges). Closes: the overview's §2 size measurement; PQP-0120's "size-gate rows, measured before
a plan".

---

## Part B — the pool's state and creation

### Task 4: The hash libraries and the digest

**Holds a core (L0) change carried by the L2 plan** (owner 2026-12-14): the generator's Solidity outputs of controller
call 22 (`pqz-core/params/sets/gen_pool_hash.py`: the sponge's `IV`, the empty subtrees `Z`). By layer it is L0; it
sits here only to schedule it: one branch, one pqz gate. At its build the core L0 index row (the row "PQZ pool: core"
of the [layer table](../specs/README.md#the-layer-table)) records it as an L0 rule, BUILT, UNAUDITED. The hash
libraries and the digest themselves are L2.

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
- [ ] **Step 3: Implement** PQP-0011's three modes exactly (capacity word 8 = tag, word 9 = `len(m)`, words 10–15 =
  `IV + dom`; `κ = (tag, 16, IV + dom)`).
- [ ] **Step 4: Run** its own tests; G-size (two new library rows, form `library`). No kind links them yet: they join
  `closureLibs` in Task 6, with the first link.
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `hash-sponge-len-word` killed by `test_spongeRows_perTag`;
  `hash-tcompress-kappa-on-x` killed by `test_tcompressRows_perTag`; `hash-compress-no-feedforward` killed by
  `test_compressRows`; `digest-lane-bound-off-by-one` killed by `test_unpack_laneQ_reverts`;
  `digest-pack-lane-order` killed by `test_pack_isCanonical`.
- [ ] **Step 6: Commit** `pqz-pool L2 T4: pool hash libraries per matrix, PqzPoolDigest packing`.

Closes: PQP-0008 (the digest, its packing, the nullifier key); the Solidity side of PQP-0010 and PQP-0011.

### Task 4b: The pool hash of all three sets in every build (PQP-0126)

**A core (L0) change carried by the L2 plan** (owner 2026-12-14). By layer it is L0, the core math in `pqzh/ligero`;
it sits here only to schedule it: one branch, one pqz gate. At its build the core L0 index row (the row "PQZ pool:
core" of the [layer table](../specs/README.md#the-layer-table)) and PQP-0126's status record it as an L0 rule, BUILT,
UNAUDITED. Moved here from the [L3 plan](2026-12-09-pqz-anonymity-l3.md)'s Task 1 that day: this plan already edits
the core (Task 4's generator outputs, controller call 22) and owns the pqz gate after Task 9. The
required properties, tests, mutant and commit are the ones that plan stated (owner 2026-12-13, Q1; PQP-0126 "Every
build computes all six"), with the two facts below and their properties, tests and mutants added (the PQZ L3 plan's
review, P-16).

**Files:** Modify `pqzh-ligero`'s pool hash (L0's module, under `pqz-core/pqzh/ligero/src`), with its tests; the
crate that holds the pool hash and its constants for a build without Ligero (the builder's choice among the crates
every `pqz-ffi` build compiles; fact 1 below); `pqz-core/ffi/src/pool.rs` (the export; fact 2 below), with its tests.
**Whose it is** (review of 2026-12-14, C-3): PQP-0126 names this task for the change; "Out of scope" lists it as the
core work this plan carries. The seed derivations, the view-key export and the `n2816-kmax65536` build's pool commands
stay the L3 plan's (its Tasks 1, 2, 3 and 22, its open point 2; the view-key export and import are its Task 3): no test of this task derives a key from a seed.

**Two facts of the tree this task starts from** (the PQZ L3 plan's review, P-16, verified at `dev`):
1. **The `n2816-kmax65536` build has no Ligero.** That build of `pqz-ffi` compiles no `pqzh-ligero`: its feature line
   in `pqz-core/ffi/Cargo.toml` names `pqz-stmt` and `pqzl` only, and the feature `pqzh` (`dep:pqzh-ligero`) is off.
   So "every build" below needs the constants and the hash on a path outside the `pqzh` feature; code that stays
   inside `pqzh-ligero` alone does not reach that build.
2. **No general pool hash is exported.** `pqz-ffi`'s pool module re-exports only the relations' witness type (`Wit`)
   and the circuit cache's mode (`CIRCUIT_CACHE_MODE`), both under `pqzh`. Nothing a caller above `pqz-ffi` can reach computes the pool hash of a named set; the L3
   plan's Task 1 calls such an export, and this task adds it.

**Interfaces:**
- Consumes: the generated pool hash constants per set and matrix (L0 / L1 Tasks 1, 2; `pool_hash_{mds,p2}.rs`).
- Produces: in every `pqz` build of `ua-rs`, the pool hash constants (modulus and generated constants, both
  matrices) of `n2304-kmax4096`, `n2560-kmax16384` and `n2048-kmax1024`, public constants only; and from `pqz-ffi`,
  in every build, an export of the pool hash that takes the set as an input. Consumed by the L3 plan's Task 1; no
  task of this plan consumes it.

**Required properties:** every `pqz` build of `ua-rs` carries those constants; **the `n2816-kmax65536` build
included**, so the constants and the hash compile with the `pqzh` feature off, and no build gains `pqzh-ligero` or
a prover to get them (fact 1); **`pqz-ffi` exports the pool hash of each of the three pool sets in every build**,
the set named by the caller, both matrices, and through that export each set's
hash is the hash its generated constants define (fact 2). **What is public is the constants, not the operands**
(review of 2026-12-14, C-1; old: "public inputs and constants only", which shut out the one consumer): the L3
plan's Task 1 hashes secret operands through this export (`H_13(ask)`, `C_14(ak, nk)`, `C_3(o, d_k)`, PQP-0090),
inside the key worker (PQP-0112). So the export is an in-process call that takes secret operands: its running time
and memory accesses do not depend on an operand's value, it keeps no operand and no intermediate state after it
returns, and it writes none to a log or an error; **the C ABI of `pqz-ffi` gains no symbol**, so no secret operand
crosses that boundary and the node plugin's surface is the one it has. The prover and verifier of a build stay
the one set it links; the verify path of the Nethermind plugin is not touched (no file it compiles changes
behaviour; its own tests and the plugin's KATs unchanged).

- [x] **Step 1: Write the failing tests:** `all_sets_hash_in_every_build` (at each of the four builds, the six
  instances' hashes of one fixed operand row, the words of `hash-*.json`, equal across builds: byte-identical from
  every one, the `n2816-kmax65536` build included, whose carried constants are also compared byte for byte with the
  other builds'; no seed is derived here: review of 2026-12-14, C-3); `active_set_constants_identical` (the build's own set's constants byte-identical to the one-set constants
  before the change, the positive control that nothing of the linked set moved);
  `no_ligero_build_carries_pool_hash` (fact 1: the `n2816-kmax65536` build, built with the `pqzh` feature off and
  no `pqzh-ligero` in its dependency tree, the test asserting both, carries the constants of the three pool sets
  and computes their hash; the control, so that the two dependency assertions can fail: at a pool-set build the
  opposite holds, `pqzh` on and `pqzh-ligero` in the tree, with the same constants and the same hash);
  `export_hash_equals_set_constants` (fact 2: through `pqz-ffi`'s export, for each of the three sets and both
  matrices, the hash of the fixed inputs equals that set's known answer, the word the set's own one-set build
  gave for the same inputs before the change; a set's inputs hashed under another set's name give another word, so a row cannot pass by
  one set answering for all; run at every build, the `n2816-kmax65536` build too);
  `export_adds_no_c_symbol` (C-1: the `pqz_*` symbol list of the built library, as the ffi job's symbol scan reads
  it, is the list before the change; the control: a build with one exported test symbol added fails the compare).
  The operand-independence of the hash's time and memory is a property for the reviewer (the cryptography area of
  Task 28's review), stated here and claimed by no test.
- [x] **Steps 2–4:** red (a build carries its own set's constants only; the `n2816-kmax65536` build has none; no
  export exists); implement; `pqz_kat.py --check` at the four sets, and at the three pool sets `pqz-pool-vectors
  --check` with `pqz_kat.py --check --pool <set>` (the vector binary requires `pqzh`, which the `n2816-kmax65536` build
  does not have: C-3), every row byte-identical; the affected steps of the pqz gate for `ffi/src` at the default set
  (the run record; the checks at the other sets ran in the review's fix round, A-1).
- [ ] **The other affected steps at the three other sets** (`ffi`, `rust`, `fuzz`, `pqz-vectors --check`; AGENTS.md
  "Cryptography"): heavy, not run locally; the full pqz gate on CI (`pqz-gate.yml`, the four sets) covers them. No full
  gate here: it runs once, after Task 9 (Execution notes).
- [x] **Step 5: Mutants:** `hash-one-set-only` (the build's set only) killed by `all_sets_hash_in_every_build`;
  `hash-behind-pqzh` (the constants or the hash compiled only under the `pqzh` feature) killed by
  `no_ligero_build_carries_pool_hash`; `export-ignores-set` (the export answers with the build's own set whatever
  set is named) killed by `export_hash_equals_set_constants`; `export-as-c-symbol` (the hash also offered through the C ABI) killed by
  `export_adds_no_c_symbol`.
- [x] **Step 6: Commit** `pqz-pool L2 T4b: the pool hash of all three sets in every build (PQP-0126, Q1)`.

Closes: PQP-0126's "Every build computes all six", the core side.

**Built** (2026-12-21, branch `pqz-l2-4b`; UNAUDITED): the crate that takes the constants and the hash is `pqz-ffi`
itself (`ffi/src/pool_hash.rs`, exported as `pqz_ffi::pool::hash`; `pool.rs` declares it): the generator's six files
included unedited, the field pqzh-ligero's Barrett arithmetic with `q` a value. `pqzh-ligero`'s one-set hash is not
changed (so `active_set_constants_identical` compares against the constants the build linked before the change).
Tests in `ffi/tests/pool_hash.rs` (no feature required, so every build runs them), plus
`export_refuses_non_canonical` (a word `>= q`, a tag `>= q`, a sponge length outside `1..=19`, each beside its
control). `export_adds_no_c_symbol` reads every `libpqz_ffi.so` of the test's profile (`cargo test` builds the
library under `build/pqz-ffi/<hash>/out/`): one carries this build's list exactly, none a name outside it. Mutants:
`ffi/runs/2026-12-21-l2-t4b-mutants.py`. The pqz gate's affected steps ran at the default set only (the pool hash
test at the four builds); the full gate runs once on the final core tree.

**Review fixes** (review of 2026-12-21, Fable A, E, F and Codex F + E; one fresh agent verified, then fixed; UNAUDITED):
the export writes into the caller's `out: &mut [u64; 8]` (cleared on every refusal), which holds the feed-forward
word, so no operand copy is left; the canonical mask goes through `black_box` (the `ct::mask` idiom) and the result
is branch-free; the external layer reads the state through `black_box` per row (the release code kept a copy of it,
and of every raw operand word, on the stack: E-1, E-2, A-4); the header states the clearing as best effort. A
constant-time check that can fail, `ffi/runs/ct-pool-hash.sh` (memcheck, feature `ctgrind`, the six instances: 39
reports before the fix, 0 after); `TAG_SPEND`, `TAG_IVK`, `TAG_ADDR`, `PoolSet::from_name`, `PoolMatrix::from_u8`;
a const assertion per set that its two files share `q`; a plain `u128 %` reference test at the edges; the no-C-symbol
test reads this build's library (its crate id) and every exported symbol; the blocking `pqz` job runs the test at
`n2816-kmax65536`. Mutants 15 of 15 killed. `pqz_kat.py --check` at the four sets and the pool rows at the three pool
sets ran (the run record); the other sets' remaining affected steps are the full gate's.

### Task 5: The namespace, the pool constant and the note tree

**Files:** Create `P/PqzPoolStore.sol`, `P/PqzPoolTree.sol`, `T/PqzPoolPrecompile.sol` (the stand-in of controller
call 4 with op 13's replay only: Task 6 adds op 15 to it, Task 9 the proof ops); Modify
`test/v2/layout/namespaces.json`, `test/v2/Layout.t.sol`; Test `T/PqzPoolTree.t.sol` (a harness contract over the
store: it takes the leaf as an argument and is told the matrix and the path, op or Solidity; a token's own choice of
path is Task 11's test), `T/PqzPoolTreeDiff.t.sol` (the differential).

**Interfaces:**
- Consumes: Task 4; `hash-*.json` (roots after 0–5 inserts, the empty root, the index bounds); `derive.json` (`π`);
  `merkle-op.json`'s `APPEND` rows per matrix (`append-seq`, `append-carry`, `append-terminal`, `append-31`), each
  with its full input, status, returned length and bytes; op 13's input and answer rule (PQP-0054).
- Produces: `PqzPoolStore.layout() → Layout storage` at `keccak256(abi.encode(uint256(keccak256("scaas.pqz.pool"))
  − 1)) & ~bytes32(uint256(0xff))`, holding PQP-0009's records with the field widths the table gives; the tree
  library's insert, reservation, capacity check (`TreeFull()`), known-root test and root over that layout, with the
  properties below and no signature fixed here; `poolDom(bytes32 chainUid, address token) → uint256[6]` (PQP-0006);
  error `PoolMerkleHashFailed()`; the stand-in's op 13 replay.

**Required properties** ([PQP-0007](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007)), each with its test in
Step 1:

1. **Lazy: one frontier entry per insert.** An insert at `n = nextIndex` reads `frontier[i]` at every set bit `i` of
   `n` and no other frontier entry, computes 32 compressions and writes one frontier entry, `frontier[t]` at the
   lowest zero bit `t` of `n` (two slots; none at `n = 2^32 − 1`), then the root into the ring, the leaf and the
   counters. An entry at a zero bit of `nextIndex` is unwritten or stale: nothing reads it, on either path.
2. **Two paths, one storage.** The 32 hashes come from op 13's `APPEND` mode or from Task 4's library. Which one is
   fixed for the tree's life (on a token by `pqzVerifyMode`: Task 11) and never changes inside a call: no fallback
   from the op to the library, so a sender's gas chooses nothing. Both leave byte-identical storage: every frontier
   slot, the root ring, the leaf, the counters.
3. **The checks on the op path, in this order:** `TreeFull()` before the call; every lane of the leaf `< q`
   (`PoolNotCanonical()`) before it is sent; the index and every node of the input read from the tree's own storage,
   never from an argument; the call succeeds and returns exactly 128 bytes, 64 at `n = 2^32 − 1`, else
   `PoolMerkleHashFailed()` (the op's 32-byte refusal and a call that ran out of gas alike); the returned root and
   node stored as returned.
4. **One insert for every frontier tree.** The insert takes the tree's frontier, ring and counters, so Task 18 uses
   it unchanged for the association tree where `poolAssocStep() = 1`; no second insert is written.
5. **Capacity, ring, empty root:** `nextIndex + reservedLeaves < 2^32` or `TreeFull()`; the last `min(rootCount, 30)`
   roots known; `z_0 … z_32` code constants per set and matrix, `z_32` in the ring from creation.
6. **The stand-in's op 13** (controller call 4): a whole-input match against a loaded row, that row's status and
   bytes back; a miss fails the test and is not `PoolMerkleHashFailed()`; a configured negative replaces one call's
   answer, by position, and leaves every other call replayed.

- [ ] **Step 1: Write the failing tests.** As before the Change: `test_namespaceSlotIsPinned`; `test_layoutIsPinned`
  (the JSON row); `test_emptyRoot_isZ32_andInRing`; `test_rootsAfterInserts_0to5` (the rows); `test_everyLeafStored`;
  `test_ring_keepsLast30` (the 31st insert makes the first root unknown; `min(rootCount, 30)`);
  `test_insertAtTwoPow32_reverts` and `test_lastIndexAccepted` (`nextIndex` set by `vm.store`: `2^32 − 1` inserts,
  `2^32` `TreeFull()`); `test_reserved_countsAgainstCapacity` (`nextIndex + reservedLeaves = 2^32` refuses);
  `test_poolDom_rows` (two chains, two tokens). **The lazy rule, on both paths:** `test_lazy_writesOneFrontierEntry`
  (the recorded storage writes of each insert over a run of indices, and at `2^31 − 1` and `2^32 − 1` by `vm.store`:
  exactly the two slots of `frontier[t]`, none at the last index, beside the root, the leaf and the counters);
  `test_lazy_readsOnlySetBits` (the recorded reads hold no frontier slot at a zero bit; and with a non-zero digest
  stored by `vm.store` at every zero-bit entry the root is the control's). **The op path:**
  `test_opInput_isHeaderLeafAndSetBitNodes` (`vm.expectCall` with the row's exact input: the nodes are the stored
  ones); `test_treeFull_beforeCall` (at `2^32`: `TreeFull()`, `vm.expectCall` count 0 on the precompile);
  `test_leafNotCanonical_noCall` (one lane equal to `q`, one row per lane: `PoolNotCanonical()`, count 0);
  `test_returnedRootAndNode_storedAsReturned`; `test_opPath_neverFallsBack` (no call into the hash library on the op
  path, with the op's call succeeding, refusing and failing) and `test_solidityPath_makesNoOp13Call`;
  **`test_merkleHashFailed_append`** and **`test_merkleHashFailed_appendTerminal`** (PQP-0007's negatives at the
  two `APPEND` positions, 128 bytes expected and 64: a failed call, a successful 32-byte zero word, a successful
  result of another length, the other position's valid length among them, each substituted alone beside the
  successful insert as its control; each reverts `PoolMerkleHashFailed()` with every slot of the tree unchanged).
  **The differential** (`T/PqzPoolTreeDiff.t.sol`, both matrices): `test_diff_first1000`, `test_diff_carry2pow20`,
  `test_diff_lastThree`: the Solidity path and the op path (the native answers replayed from `merkle-op.json`) run
  the same inserts from the same start, the carry's and the last indices' start state written by `vm.store` from
  the rows' own inputs, and after each insert every slot is compared: each frontier entry, the ring, the leaf, the
  counters; the Solidity path's root also equals the row's returned root. Where one test function cannot hold the
  1,000 inserts under `foundry.toml`'s `gas_limit`, the run is cut into consecutive index ranges, each starting from
  the state the last one left, and no index is dropped; the cut is written into the task's run file. **The
  stand-in:** `test_standIn_wholeInputMatch` (a row's input with its last byte changed is a miss);
  `test_standIn_miss_failsTheTest` (a tree write whose input is in neither source, inside a test that expects
  `PoolMerkleHashFailed()`: the test is reported failed, and the same test with the row loaded is its control);
  `test_standIn_configuredNegative_onePosition`.
- [ ] **Step 2: Run**; expected red: no such library.
- [ ] **Step 3: Implement.** The empty subtrees `z_0 … z_32` are code constants per set and matrix, checked against
  the hash rows by `test_emptyRoot_isZ32_andInRing`. If forge cannot make a miss fail a test that expects a revert
  (property 6), stop: it goes to the open questions ("Execution notes"), and no weaker stand-in is written.
- [ ] **Step 4: Run** its own tests at the default set (the layout test among them), G-size; the differential at the
  other two pool sets is the group end's G-pool.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `tree-ring-29` killed by `test_ring_keepsLast30`;
  `tree-full-ignores-reserved` killed by `test_reserved_countsAgainstCapacity`; `tree-full-off-by-one` killed by
  `test_lastIndexAccepted`; `tree-leaf-not-stored` killed by `test_everyLeafStored`; `dom-token-omitted` killed by
  `test_poolDom_rows`; PQP-0007's five: `tree-node-at-other-zero-bit` (the node written at the second-lowest zero
  bit) and `tree-eager-zero-bit-writes` (every zero-bit entry written, the insert before the Change) killed by
  `test_lazy_writesOneFrontierEntry`; `tree-reads-zero-bit-entry` killed by `test_lazy_readsOnlySetBits`;
  `tree-append-length-unchecked` killed by `test_merkleHashFailed_append` and `tree-terminal-length-any-valid` (64
  or 128 bytes accepted at either position) killed by `test_merkleHashFailed_appendTerminal`;
  `tree-leaf-canonical-dropped` killed by `test_leafNotCanonical_noCall`; `tree-full-after-call` killed by
  `test_treeFull_beforeCall`; and `tree-op-falls-back-to-library` killed by `test_opPath_neverFallsBack`;
  `tree-node-from-argument` (a frontier node of the op's input taken from the caller) killed by
  `test_opInput_isHeaderLeafAndSetBitNodes`; `standin-prefix-match` killed by `test_standIn_wholeInputMatch`;
  `standin-miss-answers-refusal` (a miss answered with the zero word) killed by `test_standIn_miss_failsTheTest`.
- [ ] **Step 6: Commit** `pqz-pool L2 T5: namespace scaas.pqz.pool pinned, note tree on both paths, pool constant`.

Closes: PQP-0004 (namespace, layout pin), PQP-0006, PQP-0007 (the note tree, `APPEND`; its `PATH` uses are Task
18's), PQP-0009 (the records' layout), PQP-0119 (op 13's source 1 in forge).

### Task 6: Creation: the mode, the checks, eligibility, the probe

**Files:** Create `P/PqzPoolInitLib.sol`, `P/PqzPoolLayer.sol`, `P/IPqzPool.sol`,
`T/PqzPoolFixture.sol`; Modify `T/PqzPoolPrecompile.sol` (Task 5's stand-in gains op 15),
`src/pqz/PqzStateLib.sol` (`init` calls the pool's resolution after the token's own
self-test), the four cores (inherit `PqzPoolLayer`), `script/modules/entries.json` (rows `poolOn`, `poolConfig` for
the four kinds, group `O`: the first pool rows, so **this task adds module O**, controller call 9; faces and modules
regenerated, the four new `NormalPqzTokenO`, `WrappedPqzTokenO`, `NormalPqzRegulatedTokenO`,
`WrappedPqzRegulatedTokenO` among them), `script/modules/gen_faces.py` (group `O`, id 13, unless the Zether round
added it), `script/KindModules.sol` (each of kinds 4, 5, 12, 13 lists its `<Kind>O`), `test/modules/Groups.t.sol`
(the pool rows' test), the size rows the commit moves, `test/helpers/Catalogue.sol` (a release of each of the four
kinds pins its O module with the others; `closureLibs`:
`PqzPoolInitLib`, `PqzPoolHashMds`, `PqzPoolHashP2`) with `test/v2/LinkClosure.t.sol`'s names, and the same three
in `script/DeployBase.sol` (`_pqzLibs`, its array lengths) and `script/pqz/e2e.py`'s link list with
`script/pqz/test_e2e_linked.py` (review R2-9: the node e2e's anvil deploy runs `script/Deploy.s.sol`, whose env
must list the closure the release links); **the existing
suites' fixtures** (controller call 11): `test/pqz/helpers/PqzMock.sol` (`_mockSelfTest()` also mocks op 15's input
`hex"0f00000000"` with the zero word; new `_mockPoolSelftest(bytes32 word)`), `test/pqz/helpers/PqzFixture.sol`,
`test/as/confidential/PqzRegFixture.sol`, `test/gas/SdkGasDeploy.sol`, and wherever the anvil deploy of the node
e2e and `script/pqz/e2e.py --self-test` stand in for the precompile (the same zero word); Test
`T/PqzPoolCreate.t.sol`, `T/PqzPoolExistingSuites.t.sol`.

**Interfaces:**
- Consumes: Task 3; `PqzSet.HAS_POOL`, `POOL_SELFTEST`; op 15's input `u8(15) ‖ be4(0)` (PQP-0051);
  `IOpenFactory.ProbeGasLow(uint256)`.
- Produces: `PqzPoolInitLib.resolve(PqzPoolConfig, uint8 kind, ConfidentialConfig) → bool on` (stores the config
  and the answer); views `poolOn() → bool`, `poolConfig() → PqzPoolConfig`; errors `PoolConfigInvalid(uint8)`,
  `PoolUnsupportedSet()`, `PoolUnsupportedOnThisChain()`; the stand-in's `setPoolSelftest(bytes32 word, uint256
  price)`.

- [ ] **Step 1: Write the failing tests**, PQP-0002's creation vectors one test each: `DEFAULT` on kinds 4 / 5 eligible
  (`poolOn()` true, `poolConfig()` all zero); each ineligible case accepted with `poolOn()` false (`OFFCHAIN`; kinds
  12 / 13; `HAS_POOL` false; op 6 passes and op 15 answers `…00`), with `test_default_offchain_makesNoOp15Call` and
  `test_default_noPoolSet_makesNoOp15Call` (`vm.expectCall` count 0); `DEFAULT` without the precompile
  (`SelfTestFailed`); `OFF` on the four kinds; every `CUSTOM` refusal of PQP-0002 with its field number (`hashMatrix >
  1` → 2, `hashKind ≠ 0` → 3, `ragequitMode > 1` → 4, `associationMode > 2` → 5, `CHAIN_DERIVED` on kinds 4 / 5 → 5,
  `CHAIN_DERIVED` with `LINEAGE` → 4, the three `aspUA` cases → 6, `auditorLink` with `auditorMode = NONE` → 7, the
  four `denominations` cases → 8, `maxFee = 0` on kinds 12 / 13 → 9); `CUSTOM` at `n2816-kmax65536`
  (`PoolUnsupportedSet()`); `CUSTOM` with op 15 answering another word (`PoolUnsupportedOnThisChain()`); `CUSTOM` on
  an `OFFCHAIN` token accepted with no op 15 call; **`test_probeGasSweep_default`** and
  **`test_probeGasSweep_custom`**: over every gas limit from the creation's floor to its full cost in steps of the
  stand-in's price / 64, direct and through `mtxCreateToken`, the creation reverts (`ProbeGasLow` once the probe is
  reached) or gives `poolOn() = true`, never `false`; `test_probe_returnsNoWord_reverts` (`ProbeGasLow`);
  `test_default_withAuditor_poolOn_linkOff`. In `PqzPoolExistingSuites.t.sol`:
  `test_pqzFixtureToken_isPoolOff` and `test_pqzRegFixtureToken_isPoolOff` (`poolOn()` false on the tokens the
  shared fixtures create), `test_unmockedOp15_isProbeGasLow` (the control: without the fixture's mock the same
  creation reverts), `test_mockPoolSelftest_turnsPoolOn`.
- [ ] **Step 2: Run**; expected red: `poolOn()` is not a member (compile error).
- [ ] **Step 3: Implement** PQP-0002 in its order (the mode first); the field numbers are PQP-0002's clarification
  (answer 6). **Task 3's `test_ownField_custom_refusedBeforePoolRelease` is replaced for the PQZ kinds** by this
  task's `CUSTOM` vectors (the pool is now built); its Zether-kind rows stay as they are until the Zether plan's
  Task 14, so "a release that carries the field without building the pool" stays tested there.
- [ ] **Step 4: Run** its own tests (pool off in every existing suite; the kind 4 / 5 creation gas pins, moved by
  one mocked op 15 call and the resolution, move old → new at the four sets at the group end), the node e2e's anvil
  deploy (`cd
  scaas-node && ../scripts/capped cargo test --test e2e -- --ignored`: the PQZ releases publish with the longer
  closure; its red, seen before the script lists move, is the release's link check), `python3 -I
  script/pqz/test_e2e_linked.py`, G-size (**a face, module or library over
  its line: stop**; for a face or an O module the numbers go to the owner and no other lever is tried).
  **Module O, each property with its test** (controller call 9; the plan states no signature), all green here:
  (1) **one group:** every pool row of a kind is in group `O`, `<Kind>O` holds the kind's pool rows and no other
  entry, no pool row is kept in the face and none is in `Q`, `S` or another module: `test_g_poolEntriesRunInO` in
  `test/modules/Groups.t.sol`, against a per-kind table in the test that each entry task extends with its rows
  (`poolExclude` on kinds 12 and 13 only; the Zether kinds' rows, if that round landed first, stay as they are);
  (2) **the face only forwards:** each pool selector called on the face reaches `<Kind>O` and no other module, and
  the face returns the module's bytes: `test_g_everyStubForwardsToItsModule`, which walks `kindModuleNames`;
  (3) **no direct call:** every entry of `<Kind>O` called on the module itself reverts `NotDelegated()`:
  `test_m_directCallRefused`; (4) **the module is the kind's:** `test_m_constructorChecksEveryModule` and
  `test_m_layoutEqualsTheKind`; (5) **O is last in `modules()`** (group ids in order, 13 after R's 12) and **pinned
  in the env after the libraries** with its code hash, its link references inside the closure: `LinkClosure.t.sol`'s
  env-equals-closure tests over kinds 4, 5, 12, 13 and `test_moduleOpcodes` over O; (6) **every deploy path lists
  it:** every script that deploys a PQZ kind's modules deploys and pins `<Kind>O`; the node e2e's anvil deploy
  above is its test; (7) **the generator is the source:** `gen_faces.py --check` green;
  (8) **the size gate reads O as a module:** G-size lists each `<Kind>O` under the module lines (the form comes
  from `KindModules.sol`'s list). A count one of these tests pins moves old → new in the commit. The differentials of
  `test/modules/Diff*.t.sol` keep every existing row: a pool row has no pre-split body, so where a differential
  would walk it, it is left out by its group, with that reason.
- [ ] **Step 5: Mutants** (`POOL_TASK=6`; the spec's three first): `init-set-condition-dropped` (`set=n2816-kmax65536`,
  where `HAS_POOL` is false) killed by the `HAS_POOL`-false test; `init-offchain-condition-dropped` killed by `test_default_offchain_makesNoOp15Call`;
  `init-op15-not-compared` killed by the "`…00`" test; `init-failed-probe-read-as-off` killed by
  `test_probeGasSweep_default`; `init-custom-starved-read-as-unsupported` killed by `test_probeGasSweep_custom`;
  `init-regulated-default-on` killed by the kinds 12 / 13 test; one `init-custom-<field>-unchecked` per `CUSTOM`
  refusal, each killed by its test; `mock-selftest-skips-op15` (the fixture's op-15 mock dropped) killed by
  `test_pqzFixtureToken_isPoolOff`; `init-probes-op13` (the probe's first byte 13) killed by the `DEFAULT`-eligible
  test (`poolOn()` true); `grp-pool-row-in-q` (one pool row's group set to `Q` in `entries.json`, the files
  regenerated) killed by `test_g_poolEntriesRunInO`; `o-entry-not-delegated-only` (the `onlyDelegated` guard dropped
  from one entry of a generated `<Kind>O`) killed by `test_m_directCallRefused` and by `gen_faces.py --check`.
- [ ] **Step 6: Commit** `pqz-pool L2 T6: pool creation, three modes, eligibility, the op 15 probe (PQP-0001, PQP-0002)`.

Closes: PQP-0001 (resolution, `poolOn()`), PQP-0002 (all but the sink and `poolAssocStep` rows, Task 7); PWR-0001 and PWR-0002's
PQZ half, so the public-wraps plan's Task B1 keeps only its own tests for PQZ.

### Task 7: Fixed at `initialize`: the sink key, `poolPsid`, the withdraw form, `poolAssocStep`

**Files:** Modify `P/PqzPoolInitLib.sol`, `src/factory/IFactoryToken.sol` (`ENV_PQZ_POOL_SINK`),
`src/pqz/PqzStateLib.sol` (`validateEnv`), `test/helpers/Catalogue.sol` (`pqzEnv`), `script/DeployBase.sol` and
`script/pqz/e2e.py` (the PQZ env's `deps[ENV_PQZ_POOL_SINK]`: 0 where the deploy stores no key, so the anvil
deploy's tokens stay pool off; the key's store and the publish order are Task 27's), `script/modules/entries.json`
(five view rows per kind; regenerated); Create
`smartcontracts/evm/script/pqz/PoolSinkKey.sol` (the expansion the deploy script and the tests share); Test
`T/PqzPoolInit.t.sol`.

**Interfaces:**
- Consumes: Tasks 4–6; `derive.json` (the sink seed and key per set: its `keccak256`, first and last 4
  coefficients); `PQZH_POOL_ID_MDS` / `_P2`; `PqzSet.POOL_MERGED_WITHDRAW`; `IUARegistry.verifierOf`.
- Produces: views `poolConstant() → uint256[6]`, `poolSink() → (bytes32 sink, address pointer, bytes32 seed)`,
  `poolPsid() → bytes32`, `poolWithdrawForm() → uint8`, `poolAssocStep() → uint8`; error `PoolSinkKeyMismatch()`;
  constant `POOL_SINK = keccak256("scaas.pqz.pool.sink.v1")`.

- [ ] **Step 1: Write the failing tests:** `test_sinkSeedAndKey_rows` (PQP-0005's seed from `chainUid` and
  `PqzSet.NAME`; the expansion's hash equals the row); `test_init_acceptsMatchingPointer`;
  `test_init_pointerNoCode_reverts`, `test_init_pointerOtherBytes_reverts`, `test_init_pointerOtherChainsKey_reverts`,
  `test_default_wrongPointer_reverts` (each `PoolSinkKeyMismatch()`); `test_poolOff_readsNoPointer`;
  `test_poolPsid_followsHashMatrix`; `test_emptyRoots_pushed` (the note ring, and the association ring under
  `CHAIN_DERIVED`); `test_withdrawForm_table`: form 1 only for `ALL`, no link, Cauchy, `PRECOMPILE` and
  `PqzSet.POOL_MERGED_WITHDRAW` true, on kinds 4, 5, 12 and 13 alike; form 2 for each single deviation (each
  association mode, the link, `hashMatrix = 1`, `OFFCHAIN`, a set whose flag is false);
  `test_withdrawForm_readsFlagNotName` (no comparison of `PqzSet.NAME` in the form's code: the lane of a set with the
  flag false gives form 2
  with every other condition met); **`test_assocStep_readRows`**, the four rows of controller call 12 on a
  `CHAIN_DERIVED` token: `verifierOf(mldsa65)` = 0 → 2; a verifier without the `PRECOMPILE()` getter (the call
  fails or returns no word) → 2; a verifier answering the zero word → 2; a verifier answering a non-zero word → 1;
  `test_assocStep_zero_whenNotChainDerived_noRegistryRead` (`ALL` and `NAMED_ASP`: 0, `vm.expectCall` count 0 on
  `verifierOf`); `test_chainDerived_cauchy_whereStep2_reverts` (`PoolConfigInvalid(2)`);
  `test_poolOn_oneDepEnv_reverts` (`deps[1]` absent: `PoolSinkKeyMismatch()`, never an index panic);
  `test_poolOff_oneDepEnv_and_twoDepEnv_accepted`; `test_validateEnv_oneOrTwoDeps` (zero and three refused).
- [ ] **Step 2: Run**; expected red: `poolSink()` is not a member (compile error).
- [ ] **Step 3: Implement.** `initialize` expands the key and compares `keccak256` with the pointer's data past its
  leading zero byte. The form reads `POOL_MERGED_WITHDRAW` (answer 7); `poolAssocStep()` is controller call 12's
  read, written without `UAStore.noPrecompile`.
- [ ] **Step 4: Run** its own tests (the pool-on creation's pin is new here: **regular gas of the sink check over
  1 M, or the creation over the block: stop**, PQP-0005), G-size; the existing suites are pool off, so their creation
  pins move only by the env read, at the group end.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `sink-check-dropped` killed by `test_init_pointerOtherBytes_reverts`;
  `sink-seed-uses-set-digest` killed by `test_sinkSeedAndKey_rows`; `sink-codesize-only` killed by
  `test_init_pointerOtherChainsKey_reverts`; `form-ignores-link`, `form-ignores-matrix`, `form-ignores-offchain`,
  `form-ignores-assoc` each killed by `test_withdrawForm_table`; `form-ignores-merged-flag` (`set=n2560-kmax16384`, the pool
  set whose `POOL_MERGED_WITHDRAW` is false, or the one Task 0 recorded) killed by `test_withdrawForm_readsFlagNotName`; `assocstep-constant-1`,
  `assocstep-no-verifier-reads-1`, `assocstep-failed-call-reads-1` and `assocstep-zero-word-reads-1` each killed by
  `test_assocStep_readRows`; `assocstep-read-when-not-chain-derived` killed by
  `test_assocStep_zero_whenNotChainDerived_noRegistryRead`; `sink-index-unguarded` killed by
  `test_poolOn_oneDepEnv_reverts`.
- [ ] **Step 6: Commit** `pqz-pool L2 T7: sink key check, poolPsid, withdraw form, assoc step (PQP-0003, PQP-0005)`.

Closes: PQP-0003; PQP-0005 (the key, its pointer, the check); PQP-0002's sink and `poolAssocStep` rows.

### Task 8: The typed structs, their typehashes and `ctx`; the common checks

**Files:** Modify `P/PqzPoolTypes.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolTyped.t.sol`.

**Interfaces:**
- Consumes: `typed.json` (PQP-0109's strings, typehashes, one `ctx` per fixture).
- Produces: the eleven structs of PQP-0109 with their typehash constants; `ctxOf*(struct) → bytes32` per struct (the
  EIP-712 `hashStruct`, every `bytes` hashed by the token); `PURPOSE_PQZ_POOL =
  keccak256("scaas.ua.purpose.pqz-pool.v1")`; the modifier-like internal `_poolCommon(bytes32 chainUid, address
  token, uint64 validUntilBlock)` with errors `PoolDisabled()`, `PoolTokenMismatch()`, `ChainUidMismatch(expected,
  got)`, `PoolExpired()`, in that order.

- [ ] **Step 1: Write the failing tests:** one `test_<Struct>TypehashIsPinned` per row of PQP-0109 (eleven);
  `test_ctxRows` (every `ctx` of `typed.json`, with its non-zero relayer, fee recipient, recipient and salt);
  `test_ctx_bindsEveryField` (one field changed per row, the word differs); `test_commonChecks_order` (two faults
  at once give the earlier error, one pair per adjacent pair of the five checks); `test_digestFields_canonical`
  (table: every digest field of every struct at lane `Q`, `PoolNotCanonical()`).
- [ ] **Step 2: Run**; expected red: the typehash constants are not members (compile error).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** its own tests, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `ctx-skips-delivery` and `ctx-skips-validUntil` killed by
  `test_ctx_bindsEveryField`; `common-chainuid-unchecked`, `common-token-unchecked`, `common-expiry-unchecked` each
  killed by `test_commonChecks_order`; `common-canonical-skips-w1` killed by `test_digestFields_canonical`.
- [ ] **Step 6: Commit** `pqz-pool L2 T8: pool typed structs, pinned typehashes, ctx, common checks (PQP-0109)`.

Closes: PQP-0109; §6's common checks and context word.

### Task 9: The two verification paths

**Files:** Create `P/PqzPoolStmtLib.sol` (the 192-byte header of PQP-0040 and the dispatch),
`T/PqzPoolEntriesFixture.t.sol`, `smartcontracts/vectors/pqz-pool/entries-fixture.schema.json`,
`smartcontracts/vectors/pqz-pool/<set>/entries-fixture.json` and `entries.json` (written by the two steps of
controller call 5); Modify `smartcontracts/evm/foundry.toml` (`fs_permissions`: one `read-write` row for
`../vectors/pqz-pool`, as the rows of `../vectors/pqz` and `../vectors/factory`); Modify
`pqz-core/ffi/src/bin/pqz-pool-vectors.rs` (the stage `entries`: `test-hooks`-only code, and
the only file under `pqz-core/` this task edits; the plan's other core edits are Task 4's generator outputs (controller call 22), Task 4b's pool hash and Task 26's two bounds files (`pqz-core/nethermind/pool-evm-bounds/bounds.json` and its
generator `bounds.py`, which gains the mode `l2`: controller call 24), which no gate step reads; **no file a gate step reads is edited here**: not
`smartcontracts/vectors/pqz/pqz_kat.py`, not a gate script, harness, `negative.json` or an L0 vector row; review
R3-1); Modify `P/PqzPoolLayer.sol`,
`src/pqz/PqzCore.sol` (the verdict
check takes the id to compare), `Catalogue.closureLibs` (`PqzPoolStmtLib`); Test `T/PqzPoolVerify.t.sol`.

**Interfaces:**
- Consumes: ops 8–12, 14 and their answer rule (PQP-0050); `stmts.json` headers; CTR-PQZ-0029's `_check`.
- Produces: `_poolVerify(uint8 op, bytes memory statement, bytes calldata proof, PqzSignedVerdict calldata
  pqzVerdict)` reverting `ProofRejected()`; on `OFFCHAIN` the verdict's field 2 compared with `poolPsid`
  (`PqzVerdictMismatch(2)`), no precompile call; `header(bytes32 opTag, bytes32 ctx) → bytes` (192 B); the 31
  `opTag` constants of PQP-0041, selected from the token's `A`, `C`, `L`, `U`.

- [ ] **Step 1: Write the failing tests:** `test_opTags_rows` (31 preimages and hashes);
  `test_header_rows` (offsets 0–160 against `stmts.json`); `test_precompile_calledWithOpStatementProof`
  (`vm.expectCall`); `test_precompile_zeroWord_reverts` (`ProofRejected()`); `test_precompile_nonWordAnswer_reverts`;
  `test_offchain_neverCallsPrecompile`; `test_offchain_verdictWithPqzlId_reverts` and
  `test_op1Verdict_withPoolId_reverts` (`PqzVerdictMismatch(2)` both ways); `test_offchain_statementHashBound`,
  `test_offchain_proofHashBound`; **`test_precompileToken_nonEmptyVerdict_ignoredAsOp1Does`** (a `PRECOMPILE` token
  never reads
  `pqzVerdict`, CTR-PQZ-0029, as op 1's `test_precompile_ignoresPqzVerdict`: the valid row lands with an empty verdict
  and with a populated one, to the same state; a rejected proof is `ProofRejected()` with a populated verdict too,
  and no `requireAuthorized` call is made for the verdict, `vm.expectCall` count 0).
- [ ] **Step 2: Run**; expected red: `_poolVerify` and the opTag constants do not exist (compile error).
- [ ] **Step 3: Implement.**
- [ ] **Step 3b: The entry-bound rows** (controller call 5). `FIXTURE=1 scripts/capped forge test --match-path
  'test/pqz/pool/PqzPoolEntriesFixture.t.sol'` in each lane writes that set's `entries-fixture.json` (the fixture
  tokens exist from Task 7; the file holds no secret: test seeds and public words only). **The lane's file is
  copied out before the next lane run** (`lanes.sh` syncs the work tree's vectors into the lane with `--delete`, so
  a file written only in the lane is wiped, and the stage reads the work tree): `cp
  scratchpad/lanes/<set>/smartcontracts/vectors/pqz-pool/<set>/entries-fixture.json
  smartcontracts/vectors/pqz-pool/<set>/` from the repo root, for each of the three pool sets; then `PQZ_SET=<set>
  scripts/capped cargo run --manifest-path pqz-core/ffi/Cargo.toml --release --offline -j2 --no-default-features
  --features pqzl-rust,set-<set>,prove,test-hooks --bin pqz-pool-vectors -- entries`, then the same with `--check`
  (byte-identical regeneration; `STALE_INPUT` if the fixture moved). `test_fixtureFile_equalsTokens` re-derives every
  word of the fixture from the live tokens and fails on a difference, so a later task that moves a token's address
  or config sees it here and regenerates; `test_fixtureFile_matchesSchema` and the stage's
  `entries_refuses_schema_violation` (a field dropped, an unknown one, a wrong type: one row each) pin the schema.
  **A property Task 28 reads** (Codex re-review C-1): the stage accepts any fixture file in the schema, among them
  one Task 28's e2e writes from the deployed tokens' views, not only the forge fixture; if it cannot, the open item
  in "Execution notes" applies. **The stage is finished here under the `test-hooks` rule** (review R2-6): red first (`pqz-pool-vectors entries`
  is an unknown stage), then the stage, then its affected steps and no full gate: R-ffi of the L0 / L1 plan with
  the filter `pool` at the three pool sets, `pqz-pool-vectors --check` (every stage, L0's rows byte-identical),
  `python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check` run **unedited** (it does not read `entries.json`; it
  shows L0's rows did not move), R-lint. **What checks the entry rows** (review R3-1), and nothing else does: (1)
  the stage's own `--check`, which rebuilds every row's statement with `pqz-stmt`'s builder from the fixture and the
  row's named arguments, re-proves under the fixed seed, verifies each proof with `pqz-ffi`'s verify and compares
  byte for byte; (2) the forge row tests, which compare each row's statement with the token's own statement view
  (`test_<view>_rows`, Tasks 10 … 17) and here `test_fixtureRow_headerIsTokens`. No Python cross-check is added for
  these rows: `pqz_kat.py` is read by the gate's vectors step, so an edit to it after L0 / L1's gate would restart
  that gate; the two independent builders of an entry row's statement are Rust (`pqz-stmt`) and Solidity (the
  token), which is the comparison L2 needs. The stage edits no file compiled without `test-hooks`; if it would need
  one (a builder or prover change), or a gate-read file, stop: that is a core edit and the gate's rule.
  Mutants, each with its killer in this task: `entries-ignores-fixture-token` (the statement built for a constant
  token word) killed by the stage's test `entries_two_tokens_two_statements` (the same scripted call on two fixture
  tokens gives two statements that differ in the header's `token` word and in `ctx`, and each equals the builder's
  for its own token) and by the forge `test_fixtureRow_headerIsTokens` (in `PqzPoolEntriesFixture.t.sol`: the
  header words `proofSystemId`, `chainId`, `token`, `chainUid` of the first **pool-op** row (ops 8–12, 14) of each
  fixture token equal that live token's `poolPsid()`, chain id, address and `chainUid`, built by this task's
  `header`; a step-1 row is an op-1 statement and is checked against the token's own id, its PQZL or PQZH value id,
  PQP-0061, never `poolPsid()`);
  `entries-schema-unchecked` killed by `entries_refuses_schema_violation`.
- [ ] **Step 3c: The op 13 calls of the scripted entries** (controller call 5; PQP-0119's source 2). Required
  properties of the stage: for every scripted entry on a `PRECOMPILE` fixture token its row holds, in call order,
  each op 13 call the token makes, by the table "The tree writes of each entry" of the contract spec's §10.1, with
  the full input, the native status, the returned length and the bytes; the stage builds each input as the token
  does, from the script's own tree state (the note leaf is the row's `cm`; the association leaf is `H_5(H_6(π; n))`
  with the fixture token's `π`; an exclusion's `path` where `poolAssocStep() = 1` is the 32 siblings at its
  `depositNo`), and takes the answer from `pqz-ffi`'s precompile entry (the entry `merkle-op.json`'s rows come
  through; the Merkle hash plan's Task 3), never from a second implementation of the hash; the length is the count
  the native boundary reports; `--check` regenerates every call from the fixture; an `OFFCHAIN` token's rows hold no
  call. The script gains the entries that write a tree without a proof (the public deposit, the exclusion direct
  and relayed) on the fixture tokens that take them. Red first, in the stage's tests: `entries_records_merkle_calls`
  (per scripted entry the modes and the count of §10.1's table; step 2 of an excluded record holds the note
  `APPEND` alone; an `OFFCHAIN` row none), `entries_merkle_calls_chain` (each call's returned root is the root its
  row says the call leaves, and the next call's input holds the nodes this one returned),
  `entries_assoc_leaf_takes_token_pi` (the same deposit number on two fixture tokens: two association leaves). In
  forge: `test_fixtureRows_op13Loaded` (the fixture loads every recorded call into the stand-in beside
  `merkle-op.json`'s rows; through Task 5's tree harness each recorded call sent to the stand-in answers its recorded
  bytes, and the same call with its row left out fails by the miss rule of Task 5, the control; no entry is needed:
  step 2 exists from Task 11, which replays a scripted step 2 with and without its row, review of 2026-12-13, L-7). **What checks these rows:** the stage's `--check`, and the forge replay, where the token
  builds the input itself and the stand-in matches it whole, so the stage and the token are the two builders of
  every op 13 input and the stored root is compared with a rebuild from the leaves in the entry's own task. The
  same `test-hooks` rule and the same stop hold as in Step 3b. Mutants, with their killers:
  `entries-merkle-call-dropped` (an entry's second call not recorded) killed by `entries_records_merkle_calls`;
  `entries-merkle-root-not-chained` (a call built from the tree before the previous call's write) killed by
  `entries_merkle_calls_chain`; `entries-assoc-leaf-constant-pi` killed by `entries_assoc_leaf_takes_token_pi`.
- [ ] **Step 4: Run** its own tests, G-size; op 1's verdict path and its pins (unchanged, or old → new) at the
  group end after this task.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `verify-answer-nonzero-accepted` killed by
  `test_precompile_nonWordAnswer_reverts`; `verdict-id-is-pqzl` killed by `test_offchain_verdictWithPqzlId_reverts`;
  `verdict-skips-proof-hash` killed by `test_offchain_proofHashBound`; `offchain-also-calls-precompile` killed by
  `test_offchain_neverCallsPrecompile`; `optag-ignores-U` killed by `test_opTags_rows`; `precompile-token-reads-verdict`
  (a populated verdict
  checked, or refused, on a `PRECOMPILE` token) killed by `test_precompileToken_nonEmptyVerdict_ignoredAsOp1Does`.
- [ ] **Step 6: Commit** `pqz-pool L2 T9: pool proofs by the precompile or the verdict (PQP-0060, PQP-0061)`.

Closes: PQP-0060; PQP-0061 (the verdict's id and hashes; no verifier fee on pool entries but step 1); PQP-0119 (op
13's source 2, the stage's side).

---

## Part C — the entries

Every task of this part: each entry is a declared function of the kinds its `entries.json` row names (`poolExclude`:
kinds 12 and 13 only) (its `entries.json` rows in group `O`, controller call 9; faces and modules regenerated: a
declared forwarder on the face, the `onlyDelegated` entry in `<Kind>O`), `nonReentrant`, checks before effects,
relayable at fee 0; its body is an
internal function of `PqzPoolLayer` calling a library. The task adds its rows to `test_g_poolEntriesRunInO`'s table
(Task 6), and each state-writing entry has one test that a second call into the token in the same transaction, after
the entry returned or reverted, is not refused by the guard, and one that a call into the token made **while the entry
runs** is refused `IMetaTx.Reentrancy()`: the guard is transient, so the re-entry comes from inside the entry's own
execution, through a test harness the implementer names in the commit (e.g. a test build of the kind whose hook the
entry calls, `_regReceiver` or the verdict path's, calls the entry again, as `PqzWrapped.t.sol`'s
`test_reentryIntoTheRestatedAdminEntriesRefused` re-enters from a hook leg); the same harness disarmed lands (the
control); and a mutant per entry, `<entry>-guard-dropped` (its `nonReentrant` removed), killed by that test (review of
2026-12-13, L-9). Each statement view is tested **byte for byte** against its
`entries.json` rows per variant (`test_<view>_rows`); each proof-carrying positive replays the row through the
stand-in, and its first negative, **`test_changedInput_proofRejected`**, is the same call with one statement input
changed (`ProofRejected()`). **On a signed entry** (step 1's `pqzAuth`, the ragequit's `poolAuth` over `proofHash`)
the signature is checked before the proof, so the changed input, or a mutated proof, is **signed again by the
fixture holder** and then answers `ProofRejected()`; the replay under the old signature is its own row
(`test_changedInput_oldSignature_authRejected`, `AuthRejected()`). `PAUSE` behaviour per §6 is one test per entry. Each
task also moves what "Gate recipes"
lists: the `selector_audit/<Contract>.json` row of each entry it adds, with the node rows the equality tests read, and
`closureLibs` for a library it links first. After each: its own tests, G-node-eq, G-size; **a face, module or
library over its line stops the task**; for a face or an O module the numbers go to the owner and no other lever is
tried (controller call 9). "Red" in a Step 2 below is always the named compile error: the task's entry
is not a member of `IPqzPool`.

**Tree writes in forge** (controller call 4; PQP-0007, PQP-0119). A `PRECOMPILE` token computes every tree write by
op 13, and the stand-in answers only an input it finds in `merkle-op.json` or among the calls `entries.json`
records. So a test that lands a tree write on a `PRECOMPILE` token follows the script of controller call 5, whose
rows hold that write's calls; a test whose state the script does not hold (a fuzzed order, a tree driven to a far
index, a full recompute after free inserts) runs on an `OFFCHAIN` token, whose tree is the Solidity path, or through
the tree harness of Tasks 5 and 18 on `merkle-op.json`'s scenarios. A call the script lacks is added to the script
and the stage is run again (Task 9's Steps 3b and 3c); no test loads an answer computed in Solidity. Where an
entry's revert is expected on a `PRECOMPILE` token, the stand-in's miss rule (Task 5) keeps a missing row from
passing as that revert.

### Task 10: Hidden deposit, step 1 (PQP-0020)

**Files:** Create `P/PqzPoolDepositLib.sol`; Modify `P/PqzPoolLayer.sol`, `Catalogue.closureLibs`, the kinds'
`_mtxSelectorsBody()` and `_uaAllowed` (the row of step 1's direct overload, as op 1's: the twin's inner self-call
is refused without it, `UAMetaTxBase`'s `_uaAllowed(f.sel)`),
`smartcontracts/vectors/typed/typed_ops.json` (the `UAPqzPoolDepositHidden` row, by `clientkeys`), and what reads
every row of that file in the same commit, by Task 2's pattern (review of 2026-12-13, L-1): `clients/ua-rs` (the
`UAPqzPoolDepositHidden` typed row that `tests/wallet_typed.rs` builds **and its entry row with the calldata
builder**, `node` set: the twin has a node row, so `tests/entries.rs`'s `table_both_ways("pqz")` refuses an
exclusion as `PqzAuth`'s, which has no node row and no entry; `vector_pairs("pqz")` old → new, 26 → 27 on the
built tree; the twin's message carries `mode`, `relayer` and `feeRecipient` as `UAPqzTransferSingle`'s, so
`canon_unbound("pqz")` runs the row with a non-zero unbound value; re-review R-5),
`clients/scaas-sdk/src/surface.rs` (a `PLANNED` row for the pair, where that table lives: its SDK entry point is
L4's; `tests/completeness.rs` reads it),
`P/PqzPoolStmtLib.sol`, `src/pqz/PqzLayer.sol`,
`PqzCore.sol`, `PqzTransferLib.sol` (the sink as op 1's receiver; the folded `memoHash`; the absent `O_t`; the
reserved-id refusals on op 1, op 7, `mtxShield`); Test `T/PqzPoolDepositHidden.t.sol`, `T/PqzPoolReserved.t.sol`.

**Interfaces:**
- Consumes: `step1.json` (op-1 statements per class with the folded word, `to = POOL_SINK`, `pk_t = pk_pool`);
  `typed.json` (`foldMemoHash`, the `UAPqzPoolDepositHidden` digest); Tasks 5–9.
- Produces: `mtxPoolDepositHidden(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery delivery, bytes
  proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)` and its `UAEnvelope` twin;
  `poolDepositHiddenStatement(t, commitment, delivery, binding) → bytes`; `sinkCredit[n]`; the deposit record; event
  `PoolDepositPending(n, depositor, entryRef)`; errors `PoolSinkRequired()`, `PoolSinkReserved()`,
  `PoolDepositsFull()`, `DeliveryMalformed()`, `PoolNotAdmitted(bytes32)`. `PqzPoolDelivery`'s third member is
  **`sealedNote`**
  (`struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo; }`, PQP-0081 as renamed
  2026-12-06: `sealed` is a reserved word of Solidity), one name in the type string `D`, the ABI, the node's JSON and
  the vectors.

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
  `POOL_SINK` (`PoolSinkReserved()`), a test per entry (`test_op1_toSink_refused`, `test_op7_legToSink_refused`,
  `test_mtxShield_toSink_refused`, `test_feeRecipientSink_refused_<entry>`); `test_sinkKeyRead_onlyInsideDepositHidden`.
- [ ] **Step 2: Run**; expected red: `mtxPoolDepositHidden` is not a member of `IPqzPool` (compile error).
- [ ] **Step 3: Implement.** The token's class decides the relation before `memoHash` is folded (Codex ALL-20).
- [ ] **Step 4: Run** its own tests, G-node-eq (the `UAPqzPoolDepositHidden` row of `typed.rs` and
  `typed_ops.json`, the direct overload's `guard.rs` rule), G-signers (`ua-rs`'s `table_both_ways("pqz")` and
  `wallet_typed.rs`, and the SDK's completeness test, go red on the new pair before its rows exist and green with
  them; `entries_pqz` green needs the entry row, its count and `canon_unbound`: with the node row present and the
  `ua-rs` row absent or `node` unset it is red, the positive control of the row, R-5), G-size; op 1's own suites and pins (unchanged, or old →
  new) at the group end.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `step1-memohash-unfolded`, `step1-fold-skips-delivery` killed by
  `test_foldedMemoHash_rows`; `step1-sink-not-required` killed by `test_toNotSink_reverts`; `step1-writes-pending-slot`
  killed by `test_lands_recordsAndEvent`; `step1-no-reserve` killed by `test_treeFull`;
  `op1-accepts-sink-receiver` killed by `test_op1_toSink_refused`; `op7-accepts-sink-leg` killed by
  `test_op7_legToSink_refused`; `step1-empty-opening-everywhere` killed by
  `test_openingToken_emptyOpeningTo_refusedOutsidePool`; `twin-accepts-transfer-single-auth` killed by
  `test_twin_authOverUAPqzTransferSingle_refused`; `step1-delivery-unchecked` killed by
  `test_deliveryMalformed_table`; in `clients/ua-rs` (through `scripts/mutant_guard.py`, as every mutant):
  `uars-step1-row-no-node` (the entry row's `node` unset) killed by `entries_pqz`'s `table_both_ways`;
  `uars-step1-canon-keeps-relayer` (the row's builder not zeroing an unbound `relayer`) killed by `canon_unbound`.
- [ ] **Step 6: Commit** `pqz-pool L2 T10: hidden deposit step 1, sink records, reserved ids (PQP-0020, PQP-0005)`.

Closes: PQP-0020; PQP-0005 (sink records, reserved ids on op 1, op 7, `mtxShield`); PQP-0009 (deposit record, per-UA list).

### Task 11: Hidden deposit, step 2 (PQP-0021)

**Files:** Modify `P/PqzPoolDepositLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolDepositComplete.t.sol`.

**Interfaces:**
- Consumes: op 8; `entries.json` rows `NOTE-IN` `C0`, `C1`; Task 10's records.
- Produces: `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolNoteInStatement(PqzPoolNoteIn) → bytes`; the completion log; event `PoolDeposited(depositNo, leafIndex,
  leaf)`; errors `PoolCreditUnknown(uint64)`, `PoolCreditConsumed(uint64)`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows`; `test_step2_needsItsOp13Row` (a scripted step 2 on
  a `PRECOMPILE` fixture token lands with its recorded op 13 row loaded, and without it fails by Task 5's miss rule,
  never as another revert; moved from Task 9, L-7); `test_statementBody_fromState_onlyLeafFromCalldata`
  (the statement **body**, past the 192-byte header: a record field changed by `vm.store` moves it, and of the
  calldata only `leaf` does; the header's `ctx` word is the `hashStruct` of the whole `PqzPoolNoteIn`, so `depositNo`
  and `validUntilBlock` move the statement at offset 160); **`test_ctx_bindsValidUntilBlock`** (the same call with
  only `validUntilBlock` changed: another `ctx` word in `poolNoteInStatement`, and the old proof is
  `ProofRejected()`; the unchanged call lands as its control) and `test_ctx_bindsDepositNo` (two `PqzPoolNoteIn` that differ in
  `depositNo` only, both credits pending: the words at offset 160 of `poolNoteInStatement` differ and each equals the
  `hashStruct` the test computes for that struct from the pinned `PqzPoolNoteIn` typehash (`typed.json`'s rows, all
  `depositNo = 17` on L0's token, stay Task 8's `test_ctxRows`); no `ProofRejected()` claim);
  `test_lands_insertsLeaf_setsStatus2_logsCompletion`; `test_reservedReleased`; `test_unknownCredit`,
  `test_publicDepositNo_refused` (`source = 2`), `test_consumedTwice`; `test_anyoneMaySend`;
  `test_openUnderPauseAndFreeze`; `test_expiredAttempt_freshProofLands`; `test_completionLog_packsEightPerSlot`;
  `test_noComplianceRead` (kinds 12 / 13: `vm.expectCall` count 0 on the compliance registry);
  **`test_treePath_followsVerifyMode`** (PQP-0007: a `PRECOMPILE` token's step 2 makes the one `APPEND` call its row
  records and no call into the hash library's compression; an `OFFCHAIN` token's step 2 makes no op 13 call; the two
  tokens' tree slots after the same leaves are equal).
- [ ] **Steps 2–4:** red (`mtxPoolDepositComplete` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `step2-leaf-unbound-to-proof` killed by
  `test_changedInput_proofRejected`; `step2-commitment-from-calldata` killed by
  `test_statementBody_fromState_onlyLeafFromCalldata`; `step2-ctx-omits-deadline` (`validUntilBlock` left out of the
  hashed struct) killed by `test_ctx_bindsValidUntilBlock`; `step2-ctx-omits-depositNo` killed by
  `test_ctx_bindsDepositNo`; `step2-consumed-not-set` killed by `test_consumedTwice`;
  `step2-reserved-not-released` killed by `test_reservedReleased`; `step2-accepts-source-2` killed by
  `test_publicDepositNo_refused`; `step2-completion-not-logged` killed by
  `test_lands_insertsLeaf_setsStatus2_logsCompletion`; `step2-tree-path-ignores-mode` (an `OFFCHAIN` token sent to
  the op, or a `PRECOMPILE` one to the library) killed by `test_treePath_followsVerifyMode`.
- [ ] **Step 6: Commit** `pqz-pool L2 T11: hidden deposit step 2 (PQP-0021)`.

Closes: PQP-0021; PQP-0009 (completion log).

### Task 12: Public deposit (PQP-0024) and the delivery record (PQP-0081)

**Files:** Modify `P/PqzPoolDepositLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolDepositPublic.t.sol`,
`T/PqzPoolDelivery.t.sol`.

**Interfaces:**
- Consumes: `typed.json` (`PqzPoolPublicDeposit`), `entries.json` rows (public leaves `H_1(d_lo, d_hi, passed, label,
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
  precommitment`); `test_paused_refuses`; `test_publicDeposit_deliveryMalformed`
  (each length off by one, `DeliveryMalformed()`); delivery: `test_record_hidden_leafIndexSentinel_thenDepositRecords`,
  `test_record_public_leafIndex`, `test_record_withdrawPass_depositNoSentinel` (driven from Task 13 on),
  `test_storedBytesEqualCalldata`, `test_lengthsOnly_noRecipientNamed`. **The log's order and the empty delivery**
  (PQP-0009's paragraph of 2026-12-14, owner; required properties: indexes in landing order from 0, `depositNo`
  rising strictly among the deposits' records, `leafIndex` rising strictly among the public deposits' and the
  withdraws' records, a hidden deposit's record unchanged by its step 2, and no record, no count move, no pointer
  and no event for the empty form): `test_delivery_orderInterleaved` (one history: a step 1 with a delivery, a
  public deposit with one, a public deposit with the empty form, a second step 1 with a delivery, a withdraw's
  pass, then the two step 2s in reverse order; the records read back by index are the four non-empty ones, at indexes
  0–3 in landing order, the two orders hold, the leaf of the empty-form deposit appears in no record, and both hidden
  records still hold `2^32 − 1` after their step 2; the withdraw's row driven from Task 13 on, the step 2 rows
  from Task 11's entry); `test_delivery_emptyAppendsNothing` (per entry that takes a delivery, as each task brings
  it: `deliveryCount` equal before and after, `vm.recordLogs` holding no `PoolDelivery`, the slot at the old
  count still zero; the control: the same call with a non-empty delivery moves the count by one and emits once).
  If Task 12's commit exists when this is built, the two tests and any fix land as a commit under its title.
- [ ] **Steps 2–4:** red (`mtxPoolDepositPublic` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `pub-nonce-not-consumed` killed by `test_nonceConsumed_replayRefused`;
  `pub-passed-unchecked-lineage` killed by `test_passed1_underLineage_refused`; `pub-leaf-omits-passed` killed by
  `test_leaf_rows`; `pub-cap-skipped` killed by `test_maxShielded_asMtxShield`; `pub-denomination-any` killed by
  `test_denominationNotListed`; `delivery-kemct-len-unchecked` killed by `test_publicDeposit_deliveryMalformed`;
  `delivery-event-only` (the SSTORE2 write dropped) killed by `test_storedBytesEqualCalldata`;
  `delivery-empty-recorded` (the empty form stored as a record) killed by `test_delivery_emptyAppendsNothing`;
  `delivery-count-not-advanced` (a record written at `deliveryCount` without the increment, so the next overwrites
  it) and `delivery-hidden-leaf-rewritten` (step 2 writing the leaf into the delivery record) killed by
  `test_delivery_orderInterleaved`.
- [ ] **Step 6: Commit** `pqz-pool L2 T12: public deposit, delivery record (PQP-0024, PQP-0081)`.

Closes: PQP-0024; PQP-0081 (the contract's part: lengths, storage, the record); PQP-0039 is closed in Task 21.

### Task 13: Public withdraw without the link (PQP-0026), `LINEAGE` and `CREATOR` fields

**Files:** Create `P/PqzPoolWithdrawLib.sol`; Modify `Catalogue.closureLibs`, `P/PqzPoolStmtLib.sol`,
`P/PqzPoolLayer.sol`; Test
`T/PqzPoolWithdraw.t.sol`, `T/PqzPoolFees.t.sol`.

**Interfaces:**
- Consumes: op 9; `entries.json` rows `WITHDRAW` (`A0`, `C0` / `C1`, `L0`); the rows' words (nullifiers both
  modes, `vMemo`).
- Produces: `mtxPoolWithdraw(PqzPoolWithdraw w, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolWithdrawStatement(w) → bytes`; the nullifier record; the spend log; internal `_feeAmounts`, `_feeRecipient`,
  `_payoutDestination` (shared by Tasks 14–17); event `PoolWithdrawn(nf, changeIndex, recipient, amount, fee)`;
  errors `PoolNotRelayer()`, `PoolFeeTooHigh()`, `PoolFeeRecipient()`, `PoolAmountRange()`, `UnknownRoot()`,
  `UnknownAspRoot()`, `NullifierSpent()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows` (`C0`, `C1`); `test_checkOrder` (PQP-0026's list, an
  adjacent pair per test); `test_relayerBound_otherSender`; `test_feeAboveMax` (`maxFee`, `maxFee + 1`; `maxFee = 0`
  unbounded), nullifier unspent after the refusal; `test_positiveFee_zeroRecipient`; `test_amountRange`
  (`amount + fee + feeL = 2^64`); `test_linkFields_nonZero_withoutLink` (`PoolFieldForMode()`);
  `test_recipient_reserved_table` (`POOL_SINK`, `SHIELD_POOL`, `UA_POOL`, zero with a positive amount
  `ZeroRecipient()`, the token's own address `TransferToSelf()`), the same table for `feeRecipient`
  (`test_feeRecipient_reserved_table`);
  `test_treeFull`; `test_unknownRoot`, `test_rootAged31`; `test_aspRoot_nonZero_underAll` (`PoolNotCanonical()`);
  `test_nullifierSpent`; `test_lands` (the record, the spend log entry event 1, the change leaf inserted even when
  zero, `amount · shieldScale` to `recipient` and `fee · shieldScale` to `feeRecipient` out of `SHIELD_POOL`,
  `totalShielded − amount − fee`); `test_lineage_vMemoOrDelivery_refused` (`PoolFieldForMode()`);
  `test_creator_vMemoLanes2to7_nonZero` (`PoolNotCanonical()`); `test_creator_passDelivery_recorded`;
  `test_paused_refuses`; `test_spendLog_fullKey_andPackedEvents`;
  **`test_malformedDelivery_noVerifierCall`** (PQP-0026's clarification: `DeliveryMalformed()` with `vm.expectCall`
  count 0 on the precompile, and on an `OFFCHAIN` token before the verdict's signature check; the well-formed call
  as its control).
- [ ] **Steps 2–4:** red (`mtxPoolWithdraw` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `wd-relayer-unbound` killed by `test_relayerBound_otherSender`;
  `wd-fee-checked-after-spend` killed by `test_feeAboveMax`; `wd-root-window-unchecked` killed by `test_rootAged31`;
  `wd-nullifier-not-recorded` killed by `test_nullifierSpent`; `wd-zero-change-not-inserted` and
  `wd-totalShielded-omits-fee` killed by `test_lands`; `wd-recipient-reserved-unchecked` killed by
  `test_recipient_reserved_table`; `wd-fee-recipient-reserved-unchecked` killed by
  `test_feeRecipient_reserved_table`; `wd-amount-range-wraps` killed by `test_amountRange`;
  `wd-lineage-accepts-vmemo` killed by `test_lineage_vMemoOrDelivery_refused`; `wd-delivery-after-proof` (the check
  moved back behind the verification) killed by `test_malformedDelivery_noVerifierCall`.
- [ ] **Step 6: Commit** `pqz-pool L2 T13: public withdraw, fee rules, payout destination (PQP-0026)`.

Closes: PQP-0026 (without the link); PQP-0032 and PQP-0033 (the contract's part of a withdraw: the mode fields, `vMemo`,
the nullifier per mode comes from the statement); §6's fee rules (amounts and beneficiaries at the first spend) and
public payout destination; PQP-0009 (nullifier record, spend log).

### Task 14: The hidden payout and the merged hidden withdraw (PQP-0027, PQP-0035)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolWithdrawHidden.t.sol`.

**Interfaces:**
- Consumes: op 10; `entries.json` rows `WITHDRAW-HIDDEN` (`C`, `U`), their `out` in the packed wire form and their
  statement `pqz-stmt`'s from the same ciphertext; op 1's blob layout (CTR-PQZ-0023, CTR-PQZ-0040) and credit checks;
  the stored form and the expansion the token already applies when it reads a blob
  ([pq-zero-knowledge.md §4.4](../../contracts/pq-zero-knowledge.md#stored-form)).
- Produces: `mtxPoolWithdrawHidden(PqzPoolWithdrawHidden w, PqzPoolOutput out, bytes proof, PqzSignedVerdict
  pqzVerdict)`; `poolWithdrawHiddenStatement(w, out) → bytes`; internal `_creditPayout(bytes32 recipient, uint64
  keyVersion, bytes16 salt, PqzPoolOutput out, PqzPoolDigest nf) → bytes32 entryRef` (used by Tasks 15, 17);
  `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`; event
  `PoolWithdrawHidden(nf, changeIndex, recipient, fee)`; error `PoolWithdrawForm(uint8)`; **the packed-field
  decoder**, one internal function with the properties below and no signature fixed here, used by this entry, step B
  (Task 15), the link (Task 16), the hidden ragequit (Task 17) and the four statement views that take a packed field;
  the shared case table `T/PqzPoolPackedCases.sol`.

**Required properties of the packed fields** ([PQP-0027](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027),
"The output ciphertext's wire form"; [PQP-0061](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0061)):

1. **The wire form is the stored form.** `u`, `vRecipient` and `vAuditor` (and the link's `u` and `v`) each travel in
   their own named `bytes` field, every coefficient in `PACK_BITS = LOG2Q` bits, big-endian, coefficient 0 first; a
   `u` is `N·PACK_BITS/8` bytes and a `v` `2·PACK_BITS` bytes (13,248 and 92 at the design set). The widths are read
   from `PqzSet`; no source file holds a literal of them. No field holds two components.
2. **Checks:** each present field has exactly its stored length (`BadPayload()`); every coefficient is `< q`
   (`PoolNotCanonical()`). No run-time check for a bit that belongs to no coefficient (owner 2026-12-13, fix-round
   question 1, closed): a forge assertion over `PqzSet` that `N·PACK_BITS` and `16·PACK_BITS` are multiples of 8 runs at
   every set with a pool (controller call T14-1 (b'), 2026-12-14, under the owner's delegation of that day, in place of
   the compile-time assertion first planned; owner: no). It reads the widths from `PqzSet` (never a literal).
3. **The statement is rebuilt, the blob is not repacked.** The token rebuilds the exact `be8` statement bytes from
   the fields by that expansion and writes the fields into the blob as received: no entry packs a ciphertext on
   chain, and the whole ciphertext stays in state (CTR-PQZ-0007).
4. **Nothing else moves:** the relation, the statement layout, the typehashes and `poolPsid` are as before; in ops
   10, 11 and the hidden ragequit `ctx` binds `openingsHash`, not the fields, so a row's statement is the `be8` one.
5. **The view decodes as the entry does** (PQP-0061): `poolWithdrawHiddenStatement` runs the same decoder, with the
   same two errors, and returns the exact statement bytes; it repeats no authorization, balance or state check of
   the entry.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows` (each row's packed `out`: the view's bytes equal
  the row's statement, the independent builder's); `test_form2Token_refused` (`PoolWithdrawForm(2)`),
  and from Task 15 `test_form1Token_stepARefused` (`PoolWithdrawForm(1)`); the recipient's credit checks, one test
  each, `test_credit_<Error>` (`AccountNotRegistered`, `StaleKeyVersion`, `PqzhHolderKind`, `AuditorAsParty` when
  `vAuditor` is present,
  `ZeroU`); **`test_packed_cases`** (the table of `T/PqzPoolPackedCases.sol`, here for `mtxPoolWithdrawHidden` and
  for `poolWithdrawHiddenStatement`: the positive control first, then one change at a time per present field `u`,
  `vRecipient`, `vAuditor`: one byte short and one byte long, `BadPayload()`; a coefficient equal to `q` and one
  above it, at the first and at the last coefficient, `PoolNotCanonical()`; nothing written on the entry;
  Tasks 15, 16 and 17 add their entry's and view's rows to the same table; no unused-bit row at any view);
  **`packed_no_unused_bit_assert`** (built as `test_packed_noUnusedBit`, T14-1 (b'): it passes at each of the three
  pool sets, and a mutant of the set whose `N·PACK_BITS` is not a multiple of 8 fails it, the negative that shows
  the assertion can fail); `test_view_repeatsNoEntryCheck` (the
  view returns the statement where the entry refuses for a reason the statement does not hold: a spent nullifier, a
  sender that is not `relayer`, a passed `validUntilBlock`); `test_openingsHash_mismatch`;
  `test_vAuditor_presentIffAuditorMode` (and always on `OPTIONAL`); `test_blob_isOp1Layout` (parsed by the existing
  op-1 reader helper; `P(v_f)` and the sender-only fields zero); **`test_blob_holdsFieldsAsReceived`** (the blob's
  `P(u ‖ vRecipient)` and `P(vAuditor)` are the calldata fields' bytes, and the op-1 reader's expansion of them is
  the statement's `be8` words); **`test_blob_writeAsReceived_gas`** (review of 2026-12-13, L-8: a repack of canonical
  input writes the same bytes, so byte equality cannot see it; the entry's regular gas at the fixture's call is at
  most the figure recorded at this task's commit plus a margin below the measured cost of one pack of `u`, both in
  the run file; the pin moves old → new only with a reason, as every gas pin); `test_pendingSlot_andCredited`;
  `test_entryPtr_andEntryRef`; **`test_nullifierRecord_auditorEpoch`** (review of 2026-12-13, S-5: the nullifier
  record's `auditorEpoch` equals `entryAuditorEpoch[entryRef]` at epoch 0 and at a non-zero epoch, read from the
  record's storage by the fixture's slot reader, the views being Task 21's (re-review, S-5's residue); it shares
  `outBlob`'s slot, 20 + 4 bytes: the record's slot count unchanged);
  `test_onlyFeeLeavesShieldPool`; `test_disclosure_leg0Only`;
  `test_ciphertextInState`; `test_malformedDelivery_noVerifierCall` (as Task 13's, on this entry).
- [ ] **Steps 2–4:** red (`mtxPoolWithdrawHidden` is not a member); implement; its own tests, G-node-eq, G-size (op-1
  readers and `test/pqz/PqzState*` unchanged: at the group end).
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `hid-form-unchecked` killed by `test_form2Token_refused`;
  `hid-keyversion-unchecked` killed by `test_credit_StaleKeyVersion`; `hid-auditor-as-party-unchecked` killed by
  `test_credit_AuditorAsParty`; `hid-openingshash-unchecked` killed by `test_openingsHash_mismatch`;
  `hid-auditor-copy-optional-dropped` killed by `test_vAuditor_presentIffAuditorMode`; `hid-entryref-omits-nf`
  killed by `test_entryPtr_andEntryRef`; `hid-record-omits-epoch` (the record's `auditorEpoch` left 0) killed by
  `test_nullifierRecord_auditorEpoch`; `hid-pays-amount-publicly` killed by `test_onlyFeeLeavesShieldPool`;
  `hid-delivery-after-proof` killed by `test_malformedDelivery_noVerifierCall`; PQP-0027's two:
  `packed-canonical-dropped-u`, `packed-canonical-dropped-vRecipient`, `packed-canonical-dropped-vAuditor` (the
  check dropped for one field, one mutant each) killed by that field's `q` row of `test_packed_cases`, and
  `packed-expand-wrong-width` (the expansion reading another width than `PACK_BITS`) killed by
  `test_statement_rows`; and `packed-length-unchecked` killed by the length rows of `test_packed_cases`;
  `packed-canonical-first-coefficient-only` killed by the last-coefficient row; `hid-blob-repacked` (the blob
  written from the expanded words) killed by `test_blob_writeAsReceived_gas` (`test_blob_holdsFieldsAsReceived` stays
  the correctness check); `view-hidden-skips-decoder` killed
  by the view's rows of `test_packed_cases`.
- [ ] **Step 6: Commit** `pqz-pool L2 T14: hidden payout, merged hidden withdraw, the packed wire form (PQP-0027,
  PQP-0035)`.

Closes: PQP-0027 (the wire form's decoder for every entry that takes it); PQP-0035; PQP-0061 (the packed view, this
entry's).

### Task 15: The two-step hidden withdraw (PQP-0028)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolTwoStep.t.sol`.

**Interfaces:**
- Consumes: ops 9 (`WITHDRAW-COMMIT`) and 11 (`NOTE-OUT`); their rows; Task 14's `_creditPayout`; the auditor UA
  of an epoch by `PqzCore.auditorUAOf`'s rule: the current `auditorUA` for the current epoch, else `auditorUAs[epoch]`
  (CTR-PQZ-0043; the history holds replaced auditors only; review of 2026-12-13, S-2).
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
  new auditor still receives); **`test_epochAuditor_rows`** (S-2: step A's `AuditorAsParty` and step B's `pk_a` at
  epoch 0, at a non-zero current epoch and at a replaced epoch, each against the UA `auditorUAOf`'s rule gives);
  `test_stepB_keyReused`, `test_stepB_zeroU`; `test_stepB_paysFeeB_fromShieldPool`;
  `test_stepB_openUnderPause`; `test_stepB_anyoneMaySend`, `test_stepB_relayerBound`; `test_stepB_logsEvent5`;
  `test_noDeadline_recordKept` (a failed step B leaves the record);
  `test_stepA_malformedDelivery_noVerifierCall` (as Task 13's, on step A); **the packed `out` of step B**
  (PQP-0027's wire form; Task 14's decoder and case table): `test_packed_cases` gains the rows of
  `mtxPoolWithdrawStepB` and of `poolStepBStatement` (lengths, `BadPayload()`; a coefficient `≥ q`,
  `PoolNotCanonical()`; on the entry the step-A record stays unconsumed), `test_stepB_statement_rows` reads the
  rows' packed `out`, `test_stepB_blob_holdsFieldsAsReceived`, and `test_stepBView_repeatsNoEntryCheck` (the view
  answers for a consumed record and before the link landed).
- [ ] **Steps 2–4:** red (`mtxPoolWithdrawStepA` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=15`): `stepB-ctx-omits-openingsHash` and `stepB-ctx-omits-nullifier` killed
  by `test_stepB_ctxIsItsStruct`; `stepB-keyversion-from-stepA` killed by `test_rotationBetweenSteps_reprovedLands`;
  `stepB-auditor-current-epoch` and `stepA-auditor-as-party-current-not-epoch` killed by
  `test_auditorReplacedBetweenSteps`; `stepB-auditor-history-only` and `stepA-auditor-history-only` (the epoch's
  auditor read from `auditorUAs[epoch]` for the current epoch too) killed by `test_epochAuditor_rows`;
  `stepB-consumed-not-set` killed by `test_stepB_consumedTwice`;
  `stepA-feeB-unbounded` killed by `test_stepA_feeRules_fee_feeB_feeL`; `stepB-feeB-from-sender` killed by
  `test_stepB_paysFeeB_fromShieldPool`; `stepA-delivery-after-proof` killed by
  `test_stepA_malformedDelivery_noVerifierCall`; `stepB-out-decoder-skipped` (step B expanding `out` without the
  length and canonical checks) killed by step B's rows of `test_packed_cases`; `view-stepB-skips-decoder` killed by
  the view's rows.
- [ ] **Step 6: Commit** `pqz-pool L2 T15: two-step hidden withdraw (PQP-0028)`.

Closes: PQP-0028 (without the link and the regulated recheck: Tasks 16, 20); PQP-0009 (step-A record).

### Task 16: The auditor link (PQP-0036, PQP-0029)

**Files:** Modify `P/PqzPoolWithdrawLib.sol`, `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolLink.t.sol`.

**Interfaces:**
- Consumes: op 14 (`LINK`) and op 9's `L1` rows of `entries.json` (`linkCommit` among their words).
- Produces: `mtxPoolLink(PqzPoolLinkOpen l, PqzPoolLink link, bytes proof, PqzSignedVerdict pqzVerdict)`;
  `poolLinkStatement(l, link)`; the link record; event `PoolLinked(nf)`; errors `PoolLinkUnknown()`,
  `PoolLinkDone()`, `PoolLinkPending()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows`; `test_linkToken_zeroLinkCommit_refused`
  (`PoolFieldForMode()`); **`test_linkedWithdraw_paysNothingBeforeLink`** (`amount` and `fee` stay in `SHIELD_POOL`,
  `totalShielded` unchanged, the change spendable); **`test_stepB_beforeLink_refused`** (`PoolLinkPending()`);
  `test_link_unknown`, `test_link_twice`; `test_link_lengths_andLinkHash` (`BadPayload()`: `u` and `v` each one
  byte short and one byte long, and a `linkHash` that is not the hash of the fields); **the packed link**
  (PQP-0027's wire form: `PqzPoolLink`'s `u` and `v` in the stored form; Task 14's decoder and case table):
  `test_packed_cases` gains the rows of `mtxPoolLink` and of `poolLinkStatement` (a coefficient equal to `q` and one
  above it in `u` and in `v`, `PoolNotCanonical()`; the lengths at the view, `BadPayload()`);
  **`test_linkHash_overPackedFields`** (`linkHash = keccak256(abi.encode(link))` over the packed fields: the `ctx`
  word, bytes `[160, 192)` of `poolLinkStatement`, is the `hashStruct` with that hash and not with the hash of the
  `be8` form, and every other byte of the statement is the `be8` expansion; against the `LINK` rows of
  `entries.json`, and against L0's packed link row for the hash, the Merkle hash plan's Task 6);
  `test_link_storesCiphertext_andKeyVersion` (SSTORE2 bytes equal the two calldata fields as received, `u ‖ v`:
  13,340 bytes at the design set); `test_link_writeAsReceived_gas` (as Task 14's, on the link, L-8);
  `test_link_pays_public` (`amount` to the
  recorded recipient, `fee` to its recorded recipient, `feeL` to the link's; `totalShielded − amount − fee − feeL`);
  `test_link_pays_stepA` (`fee + feeL`; step B then pays `w` and `feeB`); `test_link_feeL_aboveMax_atWithdraw`
  (`maxFee`, `maxFee + 1`, for a linked public withdraw's `fee`, `feeL` and a linked step A's `fee`, `feeB`,
  `feeL`: PQP-0009's pins); `test_link_auditorRotated_reprovedLands`; `test_link_auditorEpochFixedAtWithdraw`;
  **`test_linkedWithdraw_zeroRecipient_refused_fee`** and **`…_feeL`** (§6's public payout destination, review of
  2026-12-13, S-1: a linked public withdraw with `recipient = 0`, `amount = 0` and that fee positive reverts
  `ZeroRecipient()` with the nullifier unspent; the same call with a non-zero recipient lands, the control);
  **`test_link_epochAuditor_rows`** (S-2: `pk_a` of the link at epoch 0, at a non-zero current epoch and at a
  replaced epoch, each the UA `auditorUAOf`'s rule gives: the current `auditorUA` for the current epoch, else
  `auditorUAs[epoch]`);
  `test_link_openUnderPause`; `test_link_logsEvent4`; `test_ledgerPin_note10` (PQP-0009's pin: live 1, waiting for the
  link 2, waiting for step B 7; after the link paid out 2; after step B paid out 9).
- [ ] **Steps 2–4:** red (`mtxPoolLink` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `link-withdraw-pays-fee-early` killed by
  `test_linkedWithdraw_paysNothingBeforeLink`; `link-stepB-not-gated` killed by `test_stepB_beforeLink_refused`;
  `link-linked-not-set` killed by `test_link_twice`; `link-hash-unchecked` killed by
  `test_link_lengths_andLinkHash`; `link-ciphertext-event-only` killed by
  `test_link_storesCiphertext_andKeyVersion`; `link-auditor-current-epoch` killed by
  `test_link_auditorEpochFixedAtWithdraw`; `link-totalShielded-omits-feeL` killed by `test_link_pays_public`;
  `link-canonical-dropped-u` and `link-canonical-dropped-v` killed by that field's `q` rows of `test_packed_cases`;
  `link-hash-over-expanded-form` killed by `test_linkHash_overPackedFields`; `link-blob-repacked` killed by
  `test_link_writeAsReceived_gas`; `view-link-skips-decoder` killed by the view's rows;
  `link-zero-recipient-amount-gated` (the zero-recipient refusal kept only for a positive `amount`) killed by
  `test_linkedWithdraw_zeroRecipient_refused_fee` and `…_feeL`; `link-auditor-history-only` (the epoch's auditor
  read from `auditorUAs[epoch]` for the current epoch too) killed by `test_link_epochAuditor_rows`.
- [ ] **Step 6: Commit** `pqz-pool L2 T16: auditor link, payouts released by the link (PQP-0036, PQP-0029)`.

Closes: PQP-0029; PQP-0036 (the contract's part; the auditor tool's read rule is L3's); PQP-0026 and PQP-0028 with the
link; PQP-0009 (link record).

### Task 17: Ragequit (PQP-0030, PQP-0032, PQP-0033)

**Files:** Create `P/PqzPoolExitLib.sol`; Modify `P/PqzPoolStmtLib.sol`, `P/PqzPoolLayer.sol`; Test
`T/PqzPoolRagequit.t.sol`.

**Interfaces:**
- Consumes: op 12 (`RAGEQUIT-PUB`, `RAGEQUIT-HID`, `C0` / `C1`); `typed.json` (`PqzPoolRagequit`,
  `PqzPoolRagequitAuth`); Task 14's `_creditPayout`.
- Produces: `mtxPoolRagequit(PqzPoolRagequit r, PqzPoolOutput out, bytes proof, UASig poolAuth, PqzSignedVerdict
  pqzVerdict)`; `poolRagequitStatement(r, out)`; event `PoolRagequit(nf, depositNo, leafIndex)`; errors
  `PoolPayoutKind()`, `PoolNotDepositor()`, `PoolLeafUnknown()`.

- [ ] **Step 1: Write the failing tests:** `test_statement_rows` (four variants); `test_checkOrder` (PQP-0030's list);
  `test_payout0_and3_refused`; `test_payout1_zeroAmount`, `test_payout1_withOut`; `test_payout2_withAmount`,
  `test_payout2_outLengths`, `test_payout2_openingsHash`; `test_status1Record_refused`; `test_otherDepositor`;
  `test_leafIndexPastNext`; `test_nullifierSpent`; `test_payout2_staleKeyVersion`; `test_statement_usesStoredLeaf`;
  **the packed `out` of the hidden payout** (PQP-0027's wire form; Task 14's decoder and case table):
  `test_packed_cases` gains the rows of `mtxPoolRagequit` with `payout = 2` and of `poolRagequitStatement` (lengths,
  `BadPayload()`; a coefficient `≥ q`, `PoolNotCanonical()`; the nullifier unspent after each), the four variants'
  `test_statement_rows` read the rows' packed `out`, and `test_ragequitView_repeatsNoEntryCheck` (the view answers
  without `poolAuth` and for a spent nullifier);
  **`test_authOverProofHash_required`** (`AuthRejected()` without the depositor's `poolAuth`, with another proof's
  hash, by another UA); `test_public_paysDepositorsLedgerBalance` (`totalShielded − v`); `test_hidden_creditsDepositor`
  (`totalShielded` unchanged); `test_hidden_record_auditorEpoch` (S-5: as Task 14's, on a hidden ragequit);
  **`test_openUnderPause_bothPayouts`**; `test_frozenDepositor_publicLands_valueFrozen`;
  `test_excludedDeposit_ragequits` (driven from Task 18); `test_creator_sameNullifierAsWithdraw_firstWins`;
  **`test_cooperativeExit_lineage`** (a note deposited for another owner: the owner's `C0` proof refused without the
  depositor's `poolAuth`, accepted with it, the payout the depositor's); `test_noAssociationCheck`.
- [ ] **Steps 2–4:** red (`mtxPoolRagequit` is not a member); implement; `Catalogue.closureLibs` gains
  `PqzPoolExitLib`; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`; the first is PQP-0011's G6 mutant): `rq-poolauth-check-dropped` killed by
  `test_authOverProofHash_required` and `test_cooperativeExit_lineage`; `rq-auth-omits-proofHash` killed by
  `test_authOverProofHash_required`; `rq-depositor-from-calldata-unchecked` killed by `test_otherDepositor`;
  `rq-leaf-from-calldata` killed by `test_statement_usesStoredLeaf`; `rq-refuses-under-pause` killed by
  `test_openUnderPause_bothPayouts`; `rq-public-pays-recipient-field` killed by
  `test_public_paysDepositorsLedgerBalance`; `rq-nullifier-not-recorded` killed by `test_nullifierSpent`;
  `rq-out-decoder-skipped` killed by the ragequit's rows of `test_packed_cases`; `view-ragequit-skips-decoder`
  killed by the view's rows; `rq-record-omits-epoch` killed by `test_hidden_record_auditorEpoch`.
- [ ] **Step 6: Commit** `pqz-pool L2 T17: ragequit, both payouts, the cooperative exit (PQP-0030)`.

Closes: PQP-0030; PQP-0032 and PQP-0033 (the ragequit's part).

### Task 18: `CHAIN_DERIVED`: the association tree and the exclusion (PQP-0037, PQP-0110)

**Files:** Modify `P/PqzPoolTree.sol`, `P/PqzPoolExitLib.sol`, `P/PqzPoolDepositLib.sol`,
`P/PqzPoolWithdrawLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolAssocTree.t.sol` (the tree harness of Task 5, on
the association tree: the synthetic scenarios), `T/PqzPoolAssoc.t.sol`, `T/PqzPoolExclude.t.sol`,
`T/PqzPoolExcludeRouter.t.sol`.

**Interfaces:**
- Consumes: op 9's `A1` rows; `hash-*.json`; Task 5's insert and stand-in; `merkle-op.json`'s `scenarios` per matrix
  (`stored-deposits-ascending`, `stored-deposits-descending`, `stored-exclusion`, `frontier-exclusion-h0`, `-h16`,
  `-h31`, `frontier-exclusions-consecutive`, `frontier-exclusion-capacity`: each with its leaves, its calls by row
  name and its final root); the op 13 calls `entries.json` records for the scripted association writes and
  exclusions (Task 9's Step 3c); Task 2's router and its constants; `GovernanceUse.use`, `_holderOnChain` (as
  `freeze`); CTR-GOV-0034's relayed vectors in `typed_ops.json`.
- Produces: `poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid_)`, **declared on
  kinds 12 and 13 only** (its `entries.json` rows for `NormalPqzRegulatedToken` and `WrappedPqzRegulatedToken`; none
  for kinds 4 / 5, where `CHAIN_DERIVED` cannot be created and bit 5 does not exist); `assocEpoch`, the association
  ring; event `PoolExcluded(depositNo, ref)`; errors `PoolAlreadyExcluded()`, `PoolPathMismatch()`; in the tree
  library the association tree's updates with the properties below. No signature of them is fixed here: the names
  `assocInsertFrontier`, `assocWriteNode` and `assocExclude` of this plan's earlier text are not the spec's, and
  `nodeAt(h, i)` is PQP-0009's read rule, not an interface.

**Required properties** ([PQP-0007](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007)'s `PATH` table, PQP-0009,
[PQP-0037](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0037)), each with its test in Step 1:

1. **The frontier tree** (`poolAssocStep() = 1`): the association insert is Task 5's insert on the association
   tree's own frontier, ring and counter, by `APPEND` or by the library, with `H_5(label)` at index `depositNo`, at
   step 1 and at the public deposit, in `depositNo` order.
2. **The stored-node write** (`poolAssocStep() = 2`; step 2 and the public deposit): the leaf `H_5(label)` at
   `depositNo`, both from the deposit record; the 32 siblings read from the token's storage by the one rule
   `nodeAt(h, i)`, the stored node or the constant `z_h` where unwritten; no argument carries a sibling; one `PATH`
   call, or the library's same 32 nodes; the leaf (level 0) and the 32 returned nodes written at their levels, the
   root pushed. Step 2 of an excluded record writes nothing of the association tree and makes no call.
3. **The exclusion where 2:** `path` is empty, else `PoolPathMismatch()`; `0^8` at the record's `depositNo`, the
   siblings by `nodeAt`; one call; the level-0 node and the 32 returned nodes written, the new root.
4. **The exclusion where 1:** `path` holds 32 siblings; the first call hashes from `H_5(label)`, which the token
   computes from the record; its last node must equal the current association root in storage, else
   `PoolPathMismatch()` before anything is written; the second call hashes from `0^8` with the same 32 digests
   from the same memory.
5. **The frontier repair** (where 1), after the old root was checked: with `j = depositNo`, `N` the tree's next index
   (`j < N ≤ 2^32`, 33 bits, never narrowed) and `h = ⌊log2(N XOR j)⌋`: `h = 0` writes `frontier[0] = 0^8`; `h` from
   1 to 31 writes `frontier[h] = PATH[h − 1]` (`PATH[i]` the second call's node at level `i + 1`); `h = 32` writes
   none. The new root is `PATH[31]`. No other frontier entry is written.
6. **Every `PATH` use:** each digest canonical before the call (`PoolNotCanonical()`); the call succeeds and returns
   exactly 2,048 bytes (`PoolMerkleHashFailed()`); the op path and the Solidity path leave byte-identical storage
   with the same order of checks; the path follows the token as in Task 5.
7. **One code for the entry and the harness.** The tree part of each update (its calls, the root comparison, the
   node writes, the repair) is the tree library's and takes the leaf index and the tree's state, so the harness
   runs on a synthetic scenario the code `poolExclude` and the deposits run (PQP-0054: the scenarios run through
   the tree library's harness; an exclusion through the token is a scripted `entries.json` row).
8. **The effects of PQP-0037:** a record whose leaf is in the tree: `assocEpoch + 1`, the window restarted from the
   new root, `excluded = true`; a record still `status = 1` with no leaf (where 2): `excluded = true` only.

- [ ] **Step 1: Write the failing tests.** **The tree harness** (`T/PqzPoolAssocTree.t.sol`; each scenario on the op
  path, its calls replayed from `merkle-op.json`, and on the Solidity path; after each call every slot of the two
  paths compared, and the root compared with the scenario's recorded root and with a tree rebuilt from the
  scenario's leaves): `test_stored_writeIntoEmptySubtree_thenWritten` (`stored-deposits-ascending`);
  **`test_stored_adjacentCompletedOutOfOrder`** (`stored-deposits-descending`: the second first; the first's leaf
  is the second's level-0 sibling); `test_stored_nodesAtTheirLevels` (each of the 33 written nodes, by level and
  index, equals the rebuild's); `test_stored_exclusion` (`stored-exclusion`);
  `test_frontier_exclusionThenAppend_h0` (`N = 1`, `j = 0`: a wrong `frontier[0]` shows only at the append),
  `test_frontier_exclusionThenAppend_h16`, `test_frontier_exclusionThenAppend_h31` (a sparse tree, its other leaves
  `0^8`); `test_frontier_consecutiveExclusions_thenAppend`; **`test_frontier_exclusionAtCapacity`** (`N = 2^32`:
  the root and the epoch moved, no frontier slot written); `test_frontier_repair_writesOneEntry` (the recorded
  writes of each scenario's exclusion hold the two slots of `frontier[h]` and no other frontier slot);
  **`test_frontier_siblingChanged_pathMismatch`** (one sibling changed, one test row per level 0, 16 and 31:
  `PoolPathMismatch()`, nothing written, and a single `PATH` call made);
  `test_frontier_secondCall_sameSiblings` (`vm.expectCall`: the second input is the first with the leaf replaced by
  `0^8`); `test_path_digestNotCanonical_noCall` (the leaf's record digest and one `path` member, a lane equal to
  `q`); **`test_merkleHashFailed_path`** (PQP-0007's negatives at the `PATH` positions: the single call of the
  stored-node write, the single call of the exclusion where 2, and each call of the two-call exclusion while the
  other succeeds; at each a failed call, a successful 32-byte zero word and a successful result of another length,
  substituted alone beside the successful operation as its control: `PoolMerkleHashFailed()`, the tree and the
  epoch unchanged). **The token, the association tree:** `test_step1Inserts_whereAssocStep1` (the frontier, in
  `depositNo` order, one `APPEND` on the association tree per step 1); `test_step2Inserts_whereAssocStep2` (one
  `PATH`); `test_publicDeposit_insertsAssocLeaf` (one `APPEND` where 1, one `PATH` where 2);
  `test_withdraw_aspRootWindow_ofCurrentEpoch` (`UnknownAspRoot()` for a root of an earlier epoch). **The
  exclusion, PQP-0037's order:** `test_freezePairFirst` (the chain word for a role holder
  `ChainUidMismatch`; `FeatureNotSet`; `MissingRole`; `GrantExpired`; `GrantExhausted`; a later refusal reverts the
  debit); `test_poolDisabled`, `test_notChainDerived` (`PoolFieldForMode()`), `test_refZero` (`RefRequired()`),
  **`test_depositNoPastCount_nothingWritten`**, `test_alreadyExcluded`, `test_pathLaneNotCanonical`;
  `test_step1Form_pathReproducesRoot`, **`test_wrongPathForm_refused`** (32 siblings where 2, empty where 1:
  `PoolPathMismatch()`, no op 13 call);
  `test_effects_leafInTree` (leaf `0^8`, the root that of a rebuild from the leaves, `assocEpoch + 1`, the window
  restarted, every earlier root void); **`test_status1Record_flagOnly`** (root and epoch unchanged, no op 13 call;
  its step 2 inserts no association leaf and makes the note `APPEND` alone);
  **`test_exclusionThenInserts_againstFullRecompute`** (in each `poolAssocStep()`: on the scripted rows of a
  `PRECOMPILE` token, and over a longer free order on an `OFFCHAIN` one); `test_exclude_merkleHashFailed_nothingDebited`
  (the token's exclusion with one call of the stand-in configured to fail, in each `poolAssocStep()`:
  `PoolMerkleHashFailed()`, the record, the epoch and the role use unchanged); `test_noReadmissionEntry`;
  `test_checksNeitherPauseNorFreezeState`; `test_tokenWithoutFreeze_hasNoExclusion`;
  `test_plainFaces_haveNoPoolExclude` (the selector is absent from the ABI artifacts of kinds 4 and 5 and present
  on kinds 12 and 13). Router:
  `test_selectorEqualsRoutersConstant`,
  `test_digestTypehashEqualsRouters`; **`test_relayedVectorDigestAndDecode`** (the `mtxPqzPoolExclude` row of
  `typed_ops.json`, made in Part S for a stub target with its own `depositNo`, `ref` and path: the merged router
  reproduces its digest, and its forwarded calldata decodes on the real token's ABI to the row's `depositNo`,
  `ref`, 32 `path` digests and chain word; the row is never sent to land, since its target, deposit and path are
  not this token's); **`test_relayedFreshOpLandsOnRealToken`** (an op signed in the test by the bit-5 holder for the
  real token's state: its address as `target`, an existing `depositNo`, where `poolAssocStep() = 1` the association
  tree's current 32 siblings and where 2 the empty path, as the scripted row holds them with its op 13 calls;
  relayed through the router it excludes the deposit: the
  record says `excluded`, the leaf is `0^8`, `assocEpoch + 1`, `PoolExcluded` emitted; at fee 0 too) (review R2-7);
  `test_relayedAuthoritySet` (CTR-GOV-0034's authority set, direct and relayed, each negative beside its control,
  nothing written and no grant debited on a refusal).
- [ ] **Steps 2–4:** red (`poolExclude` is not a member); implement; its own tests, G-node-eq
  (`poolExclude`'s `BIT(5)` row), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `assoc-level0-sibling-empty` killed by
  `test_stored_adjacentCompletedOutOfOrder`; `assoc-step2-inserts-excluded` and `excl-status1-touches-root` killed
  by `test_status1Record_flagOnly`; `excl-epoch-not-bumped` and `excl-window-not-restarted` killed by
  `test_effects_leafInTree`; `excl-path-unchecked` (PQP-0007's "the first call's root not compared") killed by
  `test_frontier_siblingChanged_pathMismatch` and `test_step1Form_pathReproducesRoot`;
  `excl-second-call-other-siblings` killed by `test_frontier_secondCall_sameSiblings`;
  `excl-path-form-unchecked` and `assoc-stored-sibling-from-path` (a sibling taken from `path` where
  `poolAssocStep() = 2`) killed by `test_wrongPathForm_refused`; `assoc-node-wrong-level` (a returned node written
  one level off) killed by `test_stored_nodesAtTheirLevels`; PQP-0007's length mutants, one per call position:
  `path-length-unchecked-stored-write`, `path-length-unchecked-exclusion-single`,
  `path-length-unchecked-exclusion-first`, `path-length-unchecked-exclusion-second`, each killed by its position's
  row of `test_merkleHashFailed_path`; PQP-0037's three: `repair-path-h` (`PATH[h]` in place of `PATH[h − 1]`)
  killed by `test_frontier_exclusionThenAppend_h16`, `repair-h0-stores-path0` killed by
  `test_frontier_exclusionThenAppend_h0`, `repair-n-narrowed-32` killed by `test_frontier_exclusionAtCapacity`;
  `repair-writes-other-entry` killed by `test_frontier_repair_writesOneEntry`; `excl-count-unchecked` killed by
  `test_depositNoPastCount_nothingWritten`; `excl-ref-zero-accepted` killed by `test_refZero`;
  `excl-use-not-debited` killed by `test_freezePairFirst`; `excl-recompute-skips-node` killed by
  `test_exclusionThenInserts_againstFullRecompute`; `wd-asproot-any-epoch` killed by
  `test_withdraw_aspRootWindow_ofCurrentEpoch`; `token-selector-differs-from-router` killed by
  `test_selectorEqualsRoutersConstant`; `excl-params-swapped` (`depositNo` and `ref` read in the other order in the
  token's entry) killed by `test_relayedVectorDigestAndDecode` (the decoded `ref` is not the row's) and
  `test_relayedFreshOpLandsOnRealToken` (the op does not exclude its deposit); `excl-relayed-holder-unchecked` (the
  router's caller accepted without the bit-5 holder's signature) killed by `test_relayedAuthoritySet`.
- [ ] **Step 6: Commit** `pqz-pool L2 T18: CHAIN_DERIVED association tree by APPEND and PATH, poolExclude, the
  frontier repair, router pins (PQP-0037, PQP-0110)`.

Closes: PQP-0037; PQP-0007 (the `PATH` mode's three uses, `PoolMerkleHashFailed()` at `PATH`); PQP-0110 (the token's
half and the pins); PQP-0009 (association record); PQP-0026 / PQP-0028 with `A1`;
PQP-0070's association insert.

### Task 19: `NAMED_ASP` (PQP-0038)

**Files:** Modify `P/PqzPoolExitLib.sol`, `P/PqzPoolLayer.sol`; Test `T/PqzPoolAsp.t.sol`.

**Interfaces:**
- Produces: `mtxPoolPostAspRoot(PqzPoolAspRoot a, UASig auth)`; `aspRoots[30]`, `aspSeq`; event
  `PoolAspRoot(root, seq)`.

- [ ] **Step 1: Write the failing tests:** `test_signedByAspUA_lands`; `test_otherSigner_refused`;
  `test_signedUnderOtherPurpose_refused` (`PURPOSE_METATX`);
  `test_notNamedAsp_refused` (`PoolFieldForMode()`); `test_nonceConsumed_replayRefused`; `test_expired`;
  `test_rootNotCanonical`; `test_ring_keepsLast30`; `test_withdraw_provesAgainstPostedRoot` (step A, the two-step
  form); `test_openUnderPause`; `test_noLeafListStored` (the entry writes only the ring, the sequence and the
  nonce).
- [ ] **Steps 2–4:** red (`mtxPoolPostAspRoot` is not a member); implement; its own tests, G-node-eq, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `asp-any-signer` killed by `test_otherSigner_refused`;
  `asp-nonce-not-consumed` killed by `test_nonceConsumed_replayRefused`; `asp-ring-29` killed by
  `test_ring_keepsLast30`; `asp-wrong-purpose` killed by `test_signedUnderOtherPurpose_refused`.
- [ ] **Step 6: Commit** `pqz-pool L2 T19: NAMED_ASP roots (PQP-0038)`.

Closes: PQP-0038 (the contract's part; the witness data and the wallet's four states are L4's); PQP-0009 (ASP record).

### Task 20: The regulated kinds 12 and 13 (PQP-0070, PQP-0071)

**Files:** Modify `P/PqzPoolLayer.sol`, `src/regulated/RegulatedBase.sol` and `RegulatedLib.sol` (a non-reverting
read of the fee-recipient hook's decision), the two regulated cores; Test
`T/PqzPoolRegulated.t.sol`, `T/PqzPoolFeeRedirect.t.sol` (under `test/pqz/pool/`, so G-pool runs them at the four
sets; they import `test/as/confidential/PqzRegFixture.sol`).

**Interfaces:**
- Consumes: `_regSender`, `_regReceiver`, `_regFeeTo`; the compliance registry's errors.
- Produces: internal `_feeToDecision(bytes32 feeTo, uint256 fee) → (bool decided, bool allowed)`; event
  `PoolFeeRedirected(nf, from, to, amount)`; the hooks called by every entry as §6's "Regulated checks" names.

- [ ] **Step 1: Write the failing tests**, **one per entry with a `DENIED` account and one with a not-`ALLOWED`
  account**: admission at step 1 (`test_step1_notAdmitted_table`) and the public deposit
  (`test_publicDeposit_notAdmitted_table`) (`PoolNotAdmitted(ua)`; a frozen or paused depositor; the
  lists; eligibility applied to the depositor itself); `test_step2_afterFreeze_lands`; the receiver check of every
  payout recipient (public withdraw, merged, step A, ragequit payout 2), with `test_frozenRecipient_receives`
  (never a freeze check); the fee-recipient hook at each payment (`test_feeRecipientHook_atEachPayment`);
  `test_feeIsWholeNote` (the whole note value in
  `fee`); **deferred fees**: `test_linkFeeRecipient_refusedByDecision_redirects` (one per decision:
  `FeeRecipientFrozen`, `NotAllowed`, `Denied`, `NotEligible`; the fee is added to a public payout, or paid in
  public units beside a hidden credit; `PoolFeeRedirected` emitted; nothing burned: `totalSupply()` unchanged by
  each redirect, with the lists and `KYC` off, review of 2026-12-13, S-1),
  **`test_registryUnavailable_reverts_nothingConsumed`**, **`test_hookGasStarved_reverts_nothingConsumed`** (a gas
  sweep: no gas limit turns a revert into a redirect), `test_redirect_needsPayoutRecipientAllowed`
  (`PoolRecipientRefused(ua)`, the fee and payout held together); **`test_stepB_recipientDeniedBetween`** (reverts
  with nothing consumed; lands once allowed again; a frozen one receives); `test_link_publicRecipientDeniedBetween`;
  `test_ragequit_payout1_runsNoReceiverCheck`, `test_ragequit_payout2_runsCreditChecks`; `test_forceDoesNotReachPool`;
  `test_kinds12and13_formByConditionsOnly` (PQP-0003).
- [ ] **Steps 2–4:** red (`_feeToDecision` does not exist; then `test_step1_notAdmitted_table` fails: the deposit
  lands); implement; its own tests, G-size (`test/as/*` unchanged or old → new: at the group end).
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `reg-step1-no-admission` killed by `test_step1_notAdmitted_table`;
  `reg-public-no-admission` killed by `test_publicDeposit_notAdmitted_table`; `reg-payout-freeze-checked` killed by
  `test_frozenRecipient_receives`; `reg-fee-recipient-unchecked` killed by `test_feeRecipientHook_atEachPayment`;
  `reg-outage-read-as-decision` killed by `test_registryUnavailable_reverts_nothingConsumed`;
  `reg-starved-read-as-decision` killed by `test_hookGasStarved_reverts_nothingConsumed`;
  `reg-redirect-skips-receiver` killed by `test_redirect_needsPayoutRecipientAllowed`; `reg-stepB-no-recheck`
  killed by `test_stepB_recipientDeniedBetween`; `reg-redirect-burns` killed by
  `test_linkFeeRecipient_refusedByDecision_redirects`.
- [ ] **Step 6: Commit** `pqz-pool L2 T20: regulated kinds, admission, receiver and fee hooks, the redirect (PQP-0070,
  PQP-0071)`.

Closes: PQP-0070; PQP-0071 (what a test can show; its stated limits are text); §6's regulated checks and deferred-fee
rule.

### Task 21: Views, ordered pages, events; no resend entry (PQP-0042, PQP-0039)

**Files:** Create `P/PqzPoolViewLib.sol`; Modify `P/PqzPoolLayer.sol`, `P/IPqzPool.sol`; Test `T/PqzPoolViews.t.sol`.

**Interfaces:**
- Produces: PQP-0042's views by their names (`poolRoots`, `poolLeaves(from, count)`, `poolNextIndex`,
  `poolReservedLeaves`, `poolNullifier(nf)`, `poolStepA(nf)`, `poolLink(nf)`, `poolDeposit(n)`,
  `poolDepositCount()`, `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, `poolDeliveries(from, count)`,
  `poolDeliveryCount()` (owner 2026-12-14: the log's end, which L3's continuation reads), `poolAssocRoots`, `poolAspRoots`, `poolDeposits`, `poolCompletions`, `poolSpends`).

- [ ] **Step 1: Write the failing tests:** one per view, `test_view_<name>`, against the records a scripted history
  wrote (a public and a
  hidden deposit, a withdraw, a step A with its link and step B, a ragequit, an exclusion);
  `test_pages_countAbove100_refused` (`PageTooLarge(101)`; 100 the control); `test_pages_pastEnd_short`;
  `test_view_poolDeliveryCount` (required property: the count is the number of records, on the token's face; it is
  0 on a fresh pool token, equals the scripted history's non-empty deliveries, differs there from
  `poolDepositCount()`, `poolDeliveries(0, 100).length` equals it, and `poolDeliveries(count, 1)` is empty while
  `poolDeliveries(count − 1, 1)` holds the last record);
  `test_poolSpends_fullKey_andRecordsUnderIt` (the nullifier record's `auditorEpoch` among the fields served, S-5);
  `test_view_poolNullifier` and that page test both read `auditorEpoch` of the scripted history's merged hidden
  payout and hidden ragequit, written at a non-zero epoch, equal to `entryAuditorEpoch[entryRef]` (the assertions
  Tasks 14 and 17 cannot make before these views exist; S-5's residue);
  `test_viewsOnPoolOffToken` (`poolOn()` false; the others' answer); `test_everyEventOfPqp42_emittedOnce` (the list,
  `vm.expectEmit` per entry); **`test_noDeliverSelector`** (`mtxPoolDeliver`'s selector is absent from every face's
  ABI artifact); `test_walletRebuildsPathFromStateAlone` (leaves pages → the root).
- [ ] **Steps 2–4:** red (`poolRoots` is not a member); implement; `Catalogue.closureLibs` gains `PqzPoolViewLib`;
  its own tests, G-size (**the views are the largest cost in their group: over a line, stop**).
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `view-page-cap-dropped` killed by `test_pages_countAbove100_refused`;
  `view-spends-prefix-key` killed by `test_poolSpends_fullKey_andRecordsUnderIt`; `view-spends-omits-epoch`
  (`poolSpends` serving 0 for `auditorEpoch`) killed by the same test, `view-nullifier-omits-epoch` by
  `test_view_poolNullifier`; `view-deposits-omits-excluded`
  killed by `test_view_poolDeposits`; `view-completions-off-by-one` killed by `test_view_poolCompletions`;
  `view-delivery-count-off-by-one` and `view-delivery-count-is-deposit-count` killed by
  `test_view_poolDeliveryCount`; `view-delivery-count-absent` (the view left off a face) killed by the same test's
  call on the token.
- [ ] **Step 6: Commit** `pqz-pool L2 T21: pool views, ordered pages, events (PQP-0042)`.

Closes: PQP-0042; PQP-0039 (no entry, no selector).

### Task 22: Relay paths and allow-lists (PQP-0124)

The rows themselves landed with each entry (Tasks 10 … 19, controller call 10); this task holds the whole table's
checks, both ways, and what no single entry owns.

**Files:** Modify the batch refusal (step 1's direct overload joined `_mtxSelectorsBody()` and `_uaAllowed` in
Task 10; this task only tests that it is the one pool selector there);
`smartcontracts/evm/test/vectors/selector_audit/<Contract>.json` and `scaas-node/src/{typed,guard}.rs` (whatever the
both-ways tests still find); Test `T/PqzPoolRelay.t.sol`, `test/governance/SelectorAudit.t.sol`, the node's
`guard::tests::allow_lists_equal_the_selector_audit_both_directions` and its PQZ-kind test.

- [ ] **Step 1: Write the failing tests:** `test_table_matchesSelectorAudit_bothWays` (PQP-0124's table against the
  JSON in its classes `SIGNED`, `PERMISSIONLESS(reason)`, `BIT(5)`; a selector on a face and not in the table
  fails, and the reverse); `test_onlyStep1DirectOverload_onMtxSelectors`; `test_poolExclude_onNoList`;
  `test_everyEntryDeclaredOnItsKinds` (a per-kind table: every pool entry and view on the four kinds, `poolExclude`
  on kinds 12 and 13 only; each ABI artifact against it, both ways); `test_g_poolEntriesRunInO` over the complete
  row set (per kind, the pool selectors of the face's ABI equal the entries of its `<Kind>O`, both ways; no pool
  selector in another module of the kind); `test_noUndeclaredSelectorReachesPool` (an undeclared selector reverts on
  the face and on each `<Kind>O` called directly);
  `test_noPoolSelector_batchable` (`mtxBatch` and `uaBatch`, every pool selector, `MtxNotBatchable`);
  `test_unsignedEntries_notReachableByGenericSelfCall`; `test_step1Twin_feeZeroRelays`;
  `test_boundRelayer_isMsgSender`. Node: a `guard.rs` test `pool_entries_equal_pqp124_table` (per PQZ kind, every
  pool selector's class and row against PQP-0124's table, both ways).
- [ ] **Steps 2–4:** red (`test_noPoolSelector_batchable` fails: the batch refusal does not know the pool
  selectors); implement, the node rows edited here where the both-ways tests ask (PQP-0124's clarification, answer
  11); its own tests (the node's `guard` tests among them, G-node-eq), G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `relay-withdraw-on-mtxselectors` killed by
  `test_onlyStep1DirectOverload_onMtxSelectors`; `relay-pool-selector-batchable` killed by
  `test_noPoolSelector_batchable`; `relay-exclude-ua-allowed` killed by `test_poolExclude_onNoList`;
  `audit-row-missing` (a JSON row deleted) killed by `test_table_matchesSelectorAudit_bothWays`;
  `node-pool-row-missing` (a `guard.rs` rule deleted) killed by
  `allow_lists_equal_the_selector_audit_both_directions`; `node-pool-row-wrong-class` killed by
  `pool_entries_equal_pqp124_table`; `exclude-declared-on-plain-kind` (an `entries.json` row for kind 4, faces and modules regenerated by
  `gen_faces.py` as part of the mutation) killed by
  `test_everyEntryDeclaredOnItsKinds`.
- [ ] **Step 6: Commit** `pqz-pool L2 T22: pool relay paths and allow-lists (PQP-0124)`.

Closes: PQP-0124 (the contract's columns, `selector_audit/<Contract>.json` and the node rows its equality tests read; the job
kinds, the relayer's checks and the reads of [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) stay the node's
round).

### Task 23: The accounting ledger as an invariant (PQP-0009)

**Files:** Create `T/invariant/PqzPoolLedger.t.sol` with its handler.

- [ ] **Step 1: Write the failing test:** a handler drives every entry but the merged hidden withdraw (form 2 on both tokens) on a token with `shieldScale ≠ 1`, a top-up
  (`shieldIn > 0`) and non-zero fees of every kind, on a linked `CHAIN_DERIVED` kind 13 token and on a plain kind 4
  token, both `OFFCHAIN` `CUSTOM` tokens (verdicts signed by the test verifier, the tree on the Solidity path), so the
  fuzzed order makes no op 13 call; a scripted sequence on a `PRECOMPILE` token is Tasks 10–20's; the merged form's ledger line is asserted there,
  once, after Task 14's scripted op-10 receipt: the three balances of `invariant_shieldPoolBalance`,
  `invariant_ledgerPartition` and `invariant_reserved`, as plain assertions (`test_mergedWithdraw_ledger`); after
  every receipt: `invariant_shieldPoolBalance` (`balanceOf(SHIELD_POOL) == totalShielded · shieldScale`),
  `invariant_ledgerPartition` (deposited = pending sink credits + live notes + waiting for the link + waiting for
  step B + paid out, the handler's shadow ledger moving one component between exactly two balances per receipt),
  `invariant_reserved` (`reservedLeaves` = sink credits not consumed), `invariant_capacity`.
- [ ] **Step 2: Run**; expected red only if an entry is wrong: the positive control is a handler-side fault flag
  (`FAULT=fee`) that must turn each invariant red once.
- [ ] **Steps 3–4:** fix what it finds in the owning task's file (a new commit under that task's title); its own
  tests, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`): `ledger-stepB-moves-totalShielded-by-w`,
  `ledger-ragequit-hidden-moves-total` and `ledger-public-deposit-unscaled` killed by
  `invariant_shieldPoolBalance`; `ledger-link-omits-fee` killed by `invariant_ledgerPartition`;
  `ledger-step2-keeps-reserve` killed by `invariant_reserved`.
- [ ] **Step 6: Commit** `pqz-pool L2 T23: pool ledger invariants`.

Closes: PQP-0009's accounting paragraph.

### Task 24: The `OFFCHAIN` token and the opening token, every entry

**Files:** Test `T/PqzPoolOffchain.t.sol`, `T/PqzPoolOpening.t.sol` (on `test/pqz/helpers/PqzOffchainBase.sol`).

- [ ] **Step 1: Write the failing tests:** every **pool-op** entry (ops 8, 9, 11, 12 and 14: step 2, the public withdraw,
  step A, step B, the link, the ragequit; **not step 1 and not the merged form**) on an `OFFCHAIN` `CUSTOM` token
  with a signed
  verdict (an EOA verifier and an `mldsa65` one): lands, and is refused without a verdict
  (`test_<entry>_withoutVerdict_refused`), with a verdict over
  another statement, over another proof, under the token's PQZL id; **step 1** apart
  (`test_step1_offchain_ownId`: it lands under the token's own id and is refused under `poolPsid`,
  `PqzVerdictMismatch(2)`, PQP-0061); **the merged entry** apart (`test_offchain_mergedEntry_refusedByForm`:
  `PoolWithdrawForm(2)`, whatever the verdict); `test_ragequit_needsVerdict` (PQP-0060: no verdict,
  nothing leaves); `test_offchainForm_isTwoStep`; `test_stepB_quorumRaisedAfterStepA_waits` (the record kept; lands
  when a fitting quorum is set again); **`test_offchain_recipientRotatesBeforeStepALands`** (PQP-0028, re-review
  R-3: op 9 binds no key version, so the verifier's check holds at its pinned block only: step A's verdict signed,
  the recipient rotated to another version, step A landing with that verdict; step B at the old version
  `StaleKeyVersion`, the record unconsumed; step B at the new version with a verdict over the new key landing, the
  record consumed once; a second case (re-review R2-2: in the first, step A's landing version is step B's), the
  same up to step A's landing, then a rotation after it as in Task 15's `test_rotationBetweenSteps_reprovedLands`:
  step B at step A's landing version `StaleKeyVersion`, the record unconsumed; step B at the newest version with a
  verdict over that key landing, the record consumed once; the control:
  no rotation, step B at the first version landing; the verifier's refusal of an invalid new key is VS-0018's pin,
  the verifier-service plan's); opening token: step 1's absent `O_t`, the payouts' `openingTo` /
  `openingAuditor` and `openingsHash` at step B (`test_stepB_openingsHash_openingToken`) and the hidden
  ragequit; on the merged form (a `PRECOMPILE` token, no openings) the empty openings only; the blob's tail as
  CTR-PQZ-0040.
- [ ] **Steps 2–4:** red where an entry mishandles the verdict (each such test names its entry); fix in the owning
  file, as a commit under that task's title; its own tests, G-size.
- [ ] **Step 5: Mutants** (`POOL_TASK=24`): `offchain-ragequit-no-verdict-needed` killed by
  `test_ragequit_needsVerdict`; `offchain-link-verdict-skipped` killed by `test_mtxPoolLink_withoutVerdict_refused`;
  `opening-payout-hash-unchecked-stepB` killed by `test_stepB_openingsHash_openingToken`;
  `offchain-step1-compares-poolPsid` killed by `test_step1_offchain_ownId`; `offchain-merged-form-accepted` killed by
  `test_offchain_mergedEntry_refusedByForm`; Task 15's `stepB-keyversion-from-stepA` (step B requiring the
  version of step A's time, so a rotation has no remedy), run again on the `OFFCHAIN` token, killed by
  `test_offchain_recipientRotatesBeforeStepALands`'s rotation after step A lands (R2-2).
- [ ] **Step 6: Commit** `pqz-pool L2 T24: OFFCHAIN and opening-token passes over every pool entry`.

Closes: PQP-0060 and PQP-0061 per entry; the opening-token rows of PQP-0020, PQP-0027, PQP-0028, PQP-0030.

### Task 24b: The publish order on-chain: the release's `validateEnv` (PWR-0016)

Added 2026-12-14 (owner ruling of that day, PWR-0016 "The publish order on-chain"; controller call 23); the other
task numbers are unchanged. It was the last task that edits `src/` before Task 26's pins (controller call 16) until
Task 24c (added 2026-12-16), which follows it and is now the last.

**Files:** Modify the kinds 4 / 5 `validateEnv` path (`src/pqz/PqzStateLib.sol` today, which kinds 12 and 13 share:
the kind is a condition of the check) and the PQZ token interface for the three errors, with what follows an
interface edit (`gen_faces.py --check`, the `selector_audit` rows); the fixtures that deploy a PQZ release
(`test/pqz/helpers/{PqzMock,PqzFixture}.sol`, `test/as/confidential/PqzRegFixture.sol`,
`test/gas/SdkGasDeploy.sol`, `test/helpers/Catalogue.sol`), `size-baseline/`. Create `T/PqzPoolPublishOrder.t.sol`.
`src/factory/OpenFactory.sol` is **not** edited.

**Required properties** (PWR-0016's table; stated as properties, the code's shape is the builder's):
- **Where.** The check runs inside the release's `validateEnv`, which the factory reaches by `staticcall` at every
  `deployTokenImplementation`. A refusal reverts the whole deploy by the error's name: no catalogue row, the
  kind's `latestVersion` unchanged, a live approval still live.
- **Entered** only for kinds 4 and 5, in a build with `PqzSet.HAS_POOL`, under an env whose
  `deps[ENV_PQZ_VERIFIER]` is non-zero. Not entered, with zero calls to the precompile's address: an env without a
  verifier; kinds 12 and 13; every build at the set without a pool.
- **The rows.** Op 6 and op 15, each call's success and return data read apart (`PqzSafety.selfTest`'s one boolean
  folds two rows and is not the check): both words → accepted; op 6 succeeding with anything else →
  `PublishEnvVerifierNoPrecompile()`, op 15 not asked; either call failing → `PublishPrecompileUnread()`; op 15
  succeeding with anything but `POOL_SELFTEST` → `PublishPoolScheduleNotInForce()`.
- **No gas limit publishes.** Under the pre-pool schedule the deploy reverts at every gas limit; a starved call is
  a refusal, never an acceptance.
- **The approval is untouched.** `approveTokenRelease` of the release succeeds before the schedule, as at `dev`,
  and the deploy under it reverts until the schedule is in force.
- **`OpenFactory` does not move:** its runtime and init bytecode are byte-identical before and after this task's
  commit, at each of the four sets.
- **Nothing deployed is upgraded** (CTR-TOK-0003, the append-only catalogue): the check is code of the pool
  release, published as a new version; no release in a catalogue gains it.
- **The existing suites** (controller calls 11 and 23): the fixtures answer op 15 with `POOL_SELFTEST` for their
  release's deploy and with the zero word afterwards, so their tokens stay pool-off and Task 6's
  `test_pqzFixtureToken_isPoolOff`, `test_pqzRegFixtureToken_isPoolOff` and `test_unmockedOp15_isProbeGasLow` stay
  green unedited. Any other suite the run shows deploying a kind 4 / 5 release under a verifier env is adapted the
  same way, here.

- [ ] **Step 1: Write the failing tests**, on the priced stand-in at the precompile's address, each through the
  factory's `deployTokenImplementation`, for kind 4 and kind 5, one test per row:
  `test_publishOnChain_scheduleInForce_published` (both words: the release is in the catalogue; the call counts at
  the precompile's address are one op 6 and one op 15);
  `test_publishOnChain_beforeSchedule_reverts` (op 15 answering `…00`: `PublishPoolScheduleNotInForce()`, sent by
  the native admin without an approval, and sent by an account that is not the admin under a live approval; after
  each the kind's `latestVersion` is unchanged and the approval is live; then the complete schedule is activated
  and nothing else changes: the same two sends publish, and the approval is consumed);
  `test_publishOnChain_noPrecompile_reverts` (op 6 succeeding with no data, and a second case with another set's
  word while op 15 answers this set's `POOL_SELFTEST`: `PublishEnvVerifierNoPrecompile()`, the op 15 call count
  zero; the control: the same chain answering `PqzSet.SELFTEST`);
  `test_publishOnChain_precompileUnread_reverts` (op 6 failing; then op 6 answering its word and op 15 failing:
  `PublishPrecompileUnread()` in both, never either other name);
  `test_publishOnChain_gasSweep_neverPublishes` (the pre-pool schedule: over every gas limit from the deploy's
  floor to its full cost, in steps of the stand-in's price / 64, the deploy reverts; the control: with the
  complete schedule the full-cost send publishes);
  `test_publishOnChain_envNoVerifier_noCall` (the zero-dependency env on a chain whose precompile address fails
  every call: published, the call count at that address zero);
  `test_publishOnChain_kinds12_13_notEntered` (a verifier env, the pre-pool schedule: published, the call
  count at the precompile's address zero during the deploy);
  `test_publishOnChain_noPoolSet_noCall` (in the lane of the set without a pool: kinds 4 and 5 under a verifier
  env and the pre-pool schedule published, the op 15 call count zero; the control is
  `test_publishOnChain_beforeSchedule_reverts` at a set with a pool);
  `test_publishOnChain_approvalBeforeSchedule_accepted` (the approval is created under the pre-pool schedule and is
  live);
  `test_publishOnChain_factoryBytecodeUnchanged` (stdlib or forge: `OpenFactory`'s runtime and init code hash
  equal the hashes taken at the task's parent commit, pinned in the test).
- [ ] **Step 2: Run**; expected red: the three errors are not members (compile error); with the errors declared
  and no check, `test_publishOnChain_beforeSchedule_reverts` publishes.
- [ ] **Step 3: Implement**; move the fixtures (the release's deploy under `POOL_SELFTEST`, the zero word after).
- [ ] **Step 4:** its own tests; every suite that deploys a PQZ release at the default set; G-size: the moved row
  old → new in the commit, with its form, `OpenFactory`'s row equal to its baseline (a size stop is the owner's:
  the sizes are reported and no lever is applied here); `gen_faces.py --check`, G-node-eq. **Gas note:** a
  guarded deploy pays op 6 and op 15 once, 2,232,000 + 2,439,000 = 4,671,000 on the SCaaS testnet schedule, on top
  of the release deploy; the step records the kind 4 and kind 5 release deploys' regular and state gas with and
  without the two calls from the forge run (`isolate = true`, no calibration and no timing run) and checks
  regular gas against the chain's transaction cap (2^24) and regular + state against the block of each chain
  profile (ARCH-POS-0033; nothing else is held to 2^24). The check's positive control: a deploy whose regular +
  state exceeds 2^24 while its regular gas is within 2^24 and its total within the block fits, and is not a stop;
  its negatives, one change each: regular gas over 2^24, the total over the block. **Either limit not kept:
  stop**, with the figures, for the owner. No creation's pin moves by the check itself; Task 26 takes its pins on
  this task's bytecode.
- [ ] **Step 5: Mutants** (`POOL_TASK=24b`): `publish-op15-unchecked` killed by
  `test_publishOnChain_beforeSchedule_reverts`; `publish-op6-unchecked` killed by
  `test_publishOnChain_noPrecompile_reverts`'s second case; `publish-failed-read-as-absent` and
  `publish-selftest-boolean` (the check made through `PqzSafety.selfTest`) killed by
  `test_publishOnChain_precompileUnread_reverts`, which asserts the name; `publish-failed-op15-accepted` (a failed
  op 15 call taken for the schedule) killed by `test_publishOnChain_gasSweep_neverPublishes`;
  `publish-entered-without-verifier` killed by `test_publishOnChain_envNoVerifier_noCall`;
  `publish-entered-for-regulated` killed by `test_publishOnChain_kinds12_13_notEntered`;
  `publish-entered-without-pool` killed by `test_publishOnChain_noPoolSet_noCall`; `publish-check-in-factory` (the
  check moved into `OpenFactory`) killed by `test_publishOnChain_factoryBytecodeUnchanged`.
- [ ] **Step 6: Commit** `pqz-pool L2 T24b: the publish order in validateEnv, kinds 4 and 5`. The component-doc
  text is Task 27's Step 5.

Closes: PWR-0016's on-chain rows. Task 27's guard stays the layer before the send: its refused rows assert zero
sends, so none of its tests passes by this task's revert.

### Task 24c: The `OFFCHAIN` verifier kinds widened, and the verifier's gas bound — BUILT

Added 2026-12-16 (owner ruling of that day: [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md#verifier-kinds-2026-12-16)'s
Change; the list and the bound's terms in
[pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md#verifier-bound); spec
[2026-11-06-attested-verify.md](../specs/2026-11-06-attested-verify.md) §4.1's Change, AV-3a). No other task number
moved. It runs after Task 24b's work is committed and is the last task that edits `src/` before Task 26's pins
(controller call 16); its end is a group end. UNAUDITED.

**Files:** Modify the strict shape path of the PQZ token (`src/pqz/PqzCore.sol` today, reached from
`src/pqz/PqzStateLib.sol`'s init, proposal and confirm) and the PQZ token interface for the one new error, with what
follows an interface edit (`gen_faces.py --check`, the `selector_audit` rows, the node's and the clients' error
tables that list `PqzVerifierKind`, `docs/node/job-api.md`'s list of final refusals); the per-set figure `REST` through
its generator (`pqz-core/params/sets/*/set.toml` and `gen_set.py`: open question 5 below, which this task's Step 3
waits for); `size-baseline/`. Create `T/PqzVerifierKinds.t.sol` and `runs/mutants/pqz-pool-l2/24c.py`. Where the
`msig` sum is computed (in the token's library from the registry's views, or by a registry view) is the builder's
choice under the size gate; a size stop is the owner's (the sizes are reported and no lever is applied here).

**Required properties** (stated as properties; the code's shape is the builder's):
- **Kinds.** `fndsa512`, `fndsa1024`, `slhdsa128s` and `mldsa87` are accepted on the strict path as a single key and
  as a member of the one-level `msig`; every kind refused before and not named here is refused as before, by the
  same error.
- **`mldsa87` on the cache only.** On a registry whose `mldsa87` verifier has no precompile, a verdict of an
  `mldsa87` verifier is accepted with the complete three-part cache and refused without it; nothing is ever checked
  on the FIPS 204 key.
- **The bound.** On the strict path (init, a proposal, a confirm) a shape is refused by the new error, and no other,
  exactly when `W + ⌊W / 63⌋ + 5,000 + REST + 16 · A > cap` or `REST_FLOOR + 64 · A > cap` (controller call T24c-2),
  with `W`, `A`, `REST`, `REST_FLOOR` and `cap` as the Change defines them; `cap` is read from the registry (`txGasCap()`), never a literal. The kind and
  registration refusals come first, so their tests keep their error.
- **`msig`.** `W` is the sum over the dearest minimal authorizing set (the registry's own count: the `c` largest
  caps, 45,000 a member, 3,500, the hold); a member that cannot be in that set adds nothing; `A` is the largest
  `MemberSig[]` a quorum signs.
- **Confirm re-checks.** A proposal that passed and whose `msig` changed before the confirm so that it no longer
  fits is refused at the confirm.
- **The read that is not strict is unchanged.** The shape hash of every shape accepted before this task is
  byte-identical; an `OFFCHAIN` check never reverts by the bound or by the kind list (a shape that changed after its
  assignment reads `PqzVerifierChanged()` as before).
- **`REST` and `REST_FLOOR` per set** (controller call T24c-2). Two generated figures per parameter set: over the
  verdict-carrying entries of an `OFFCHAIN` token at that set as the Change defines the measure, the largest standard
  term (15,000 intrinsic + calldata 4 / 16 + execution) and the largest EIP-7976 floor term (15,000 intrinsic + 64 a
  byte), each rounded up to 1,000 with nothing added; at the set without a pool taken over the entries that exist
  there. The generator's
  other outputs (the Rust and C outputs, the ids, every vector) are byte-identical before and after.
- **Nothing deployed is upgraded:** the change is code of the pool release; no gas pin outside the strict path's
  entries moves by more than the bytecode's own shift, and each moved pin is in the commit old → new.

- [x] **Step 1: Write the failing tests**, each through the real token and registry, the registry configured with
  the Solidity caps of the Change's table (and, apart, with the precompile-path caps). Controller call T24c-1 (2):
  a verdict is signed through stand-in verifiers at each kind's cap (the fixture's `SlhStandIn` form), the bound
  tested on the real registry views; each kind's real-signature acceptance stays in the registry's vector rows; no
  `ffi` signer (a fixed vector cannot sign a verdict digest):
  `test_verifierKind_<kind>_strictAccepted` for each of the four kinds, at init and through a proposal and its
  confirm, and `test_verifierKind_<kind>_verdictLands`, a debit of an `OFFCHAIN` token landing with a verdict that
  kind signed (through the kind's stand-in verifier, T24c-1 (2)), with its negatives, one
  change each: the verdict signed over another statement, by another key of the kind;
  `test_verifierKind_msigOfNewKinds_lands` (a 2-of-3 of `fndsa512`, `slhdsa128s`, `p256`);
  `test_verifierKind_mldsa87_uncached_refused_thenCachedLands` (no precompile: refused before the last cache part,
  landing after it, the same verdict);
  `test_verifierKind_othersStillRefused` (the rows of `PqzVerifier.t.sol`'s `test_verifierKind_refused` that stay
  refused keep their expectation; its `mldsa87` rows, single and `msig` member, move to the accepted tests);
  `test_verifierBound_overCap_refused_{init,propose,confirm}` with its control just under: the same shape and the
  same `REST`, the registry's cap of the kind one gas lower so that the left side equals `cap` (accepted) and at the
  figure that makes it `cap + 1` (refused, by the new error); the second inequality the same way, on a shape whose
  `64 · A` decides;
  `test_verifierBound_msig_sumsDearestQuorum` (members that each fit alone and whose quorum does not: refused; the
  control: the threshold one lower, accepted; a dear member the quorum never needs, added: still accepted);
  `test_verifierBound_confirm_afterMsigGrew_refused` (the control: the `msig` unchanged, the confirm lands);
  `test_verifierBound_capFromRegistry` (two registries that differ only in `txGasCap()`: the same shape accepted
  under one, refused under the other);
  `test_verifierShape_nonStrict_unchanged` (the shape hashes of the shapes accepted before this task equal the
  hashes taken at the task's parent commit, pinned in the test; a token whose verifier's `msig` grew past the bound
  after its assignment answers a debit `PqzVerifierChanged()`, never the new error; an assigned verifier that still
  fits keeps landing);
  `test_verifierBound_thisSet`, set-sensitive: for each single-key kind at its Solidity cap and at its
  precompile-path cap, and for the 2-of-3 cached `mldsa65`, the strict outcome at this set equals the arithmetic
  over this set's `REST`, the expected column written per set in the test (as
  `test_register_cachedHolders_thisSet` does for holders);
  `test_offchainRest_isTheCostliestVerdictEntry`, set-sensitive: `REST` and `REST_FLOOR` at least each
  verdict-carrying entry's measured standard and floor term, equal to the largest rounded up to 1,000, the entry
  named (T24c-2).
- [x] **Step 2: Run**; expected red: the four kinds answer `PqzVerifierKind`; the new error is not a member
  (compile error); with the kinds admitted and no bound, every `…_overCap_refused_…` test is accepted.
- [x] **Step 3: Implement.** `REST`'s figures enter by the generator only (open question 5, closed: option (a)).
- [x] **Step 4:** its own tests at the default set; then, a PQZ change and a group end: every forge directory at the
  four sets (`script/pqz/at-set.sh`), every moved pin old → new in the commit; G-size (the moved rows old → new, a
  stop reported with sizes); `gen_faces.py --check`, G-node-eq. **A suite whose fixture's verifier the bound
  refuses is a finding**, reported with the shape, the set and the figures; no pin, bound or test is edited to pass
  it. The table of `test_verifierBound_thisSet`'s outcomes (shape × set × path) and each set's `REST` with its
  entry go into `runs/2026-12-05-pqz-pool-l2-gas.txt` and to the owner; a kind of the list before 2026-12-16 that
  the bound refuses at a set on the Solidity path is reported there, old → new, and is not removed from the list.
- [x] **Step 5: Gas rows into Task 26** (no timing; forge under `isolate = true`): for each added kind, and for
  cached `mldsa44` and `mldsa65` (not measured per kind in 3f), one `OFFCHAIN` debit (op 1) and the set's costliest
  verdict-carrying entry with a verdict of that kind, regular and state gas apart, at each set, as rows of Task 26's
  table; and the three-signature rows the owner asked for (2026-12-16): the same debit relayed by a classical
  envelope signer with a holder verified in Solidity (cached `mldsa65`, `fndsa512`) and a verifier of `fndsa512` and
  of `slhdsa128s`, each row marked fits or over 2^24 (EIP-7825), and the row of three cached `mldsa65` (17,850,000
  at the caps) as the stated limit. Task 26 pins them; a row over 2^24 here is a stated limit, not a stop.
  Built 2026-12-16 as derived upper bounds (the bound's left sides over the measured entry terms,
  `runs/2026-12-05-pqz-pool-l2-gas.txt`); forge rows per kind, with Solidity verifiers at their real cost, are left to
  Task 26 (reported to the controller).
- [x] **Step 6: Mutants** (`POOL_TASK=24c`, through `scripts/mutant_guard.py`), one per refusal and per term:
  `verifier-bound-skipped-init`, `verifier-bound-skipped-propose`, `verifier-bound-skipped-confirm`, each killed by
  its `test_verifierBound_overCap_refused_*`; `verifier-bound-rest-dropped` and `verifier-bound-off-by-one` (`>`
  for `≥`) killed by the same tests' controls; `verifier-bound-floor-line-dropped` killed by the `64 · A` case;
  `verifier-bound-calldata-dropped` and `verifier-bound-hold-dropped` killed by `test_verifierBound_thisSet`;
  `verifier-bound-msig-largest-only` and `verifier-bound-msig-all-members` killed by
  `test_verifierBound_msig_sumsDearestQuorum`; `verifier-bound-cap-literal` killed by
  `test_verifierBound_capFromRegistry`; `verifier-bound-on-nonstrict` killed by
  `test_verifierShape_nonStrict_unchanged`; `verifier-bound-floor-in-line1` and `verifier-bound-standard-in-line2`
  (the two figures swapped into the other line, T24c-2) killed by the `_overCap_` edges and the `64 · A` case;
  `verifier-kind-<kind>-dropped` (four) killed by that kind's
  `…_strictAccepted`; `verifier-kind-list-open` (every kind admitted) killed by
  `test_verifierKind_othersStillRefused`. A survivor is a missing test, added before the commit.
- [x] **Step 7: Commit** `pqz-pool L2 T24c: the OFFCHAIN verifier kinds widened, the verifier's gas bound`, the
  contract doc's three **PLANNED** rows and the bound's paragraph turned BUILT with the measured `REST` per set and
  the outcome table (Task 27's Step 5 takes the rest of the component-doc text).

Closes: CTR-PQZ-0028's Change of 2026-12-16; AV-3a.

---

## Part D — gas, release, round end

### Task 25: in Part S

The payment KEM record is built in Part S (above), ahead of Task 0. Nothing of it is left here: the token checks a
delivery's lengths only (PQP-0081) and reads no registry record.

### Task 26: Gas pins and gas rows (§10, PQP-0120)

No timing. Forge gas under `isolate = true` is deterministic and is what a pin holds. The stand-in charges as the
chain does (controller call 4): a proof call its `(op, id, stmtLen)` row by `RowBurner`'s formula (the calibrated row
of Task 0's schedule `+ 3 · ⌈len(input) / 32⌉`); an op 13 call the one price its mode and matrix select, once, with
no length term (PQP-0054); the miss charge is in no pin. So a pin includes the precompile as the chain charges it.
The stand-in's own lookup (hashing the input, reading the accept set or finding the replayed op 13 row) is not the
chain's cost: it is measured once per kind of call (`test_standIn_lookupOverhead`: the same proof call against a
bare `RowBurner`, the same op 13 call against a burner of its fixed price) and stated beside the pins in the run
file, and each pin is taken with a stand-in that answers each call from its row with no lookup. The `− 2,900` is
taken once per measured transaction, on its first call of the precompile's address, whichever op it carries (the
stand-in is a cold account once; its later calls in the transaction are warm, as every call of the precompile is);
Task 28 Step 2's receipts check it, and whether the node keeps the precompile's address warm (§10.1).

**Files:** Create `T/PqzPoolGas.t.sol`, `T/PqzPoolBounds.t.sol` and its pins `test/vectors/pqz-pool-bounds/<set>/`
(Step 4b, controller call 24); Modify `pqz-core/nethermind/pool-evm-bounds/bounds.py` (the mode `l2`), `smartcontracts/evm/test/gas/SdkGasConfPqz.t.sol`,
`test/vectors/sdk_gas/<Contract>.json`, `clients/scaas-sdk/gas/reference/<Contract>.json` (by `generate.py`),
`clients/scaas-sdk/gas/inputs.json` (the real-token test in `tests`; `gov_router:mtxPqzPoolExclude` out of
`base_stand_in`, or its text the real token's stand-ins), `script/pqz/gas-inputs.py` inputs,
`pqz-core/nethermind/pool-evm-bounds/bounds.json` (the bounds file of the Merkle hash plan's Task 12; how L2's
figures enter it is fix-round question 2) and
`pqz-core/nethermind/pool-ceilings.json` (regenerated); Create `runs/2026-12-05-pqz-pool-l2-gas.txt`.

- [x] **Step 1: Write the pins** (`test_gas_<entry>_<variant>`; `test_rows_regularAndStateApart` over the
  generated table), one per row of PQP-0120's variant table, at each of the three pool sets, for a
  `PRECOMPILE` and an `OFFCHAIN` token where both exist: regular and state gas apart (ARCH-POS-0033), the worst row
  per set named; with them Task 24c Step 5's rows (an `OFFCHAIN` entry with a verdict of each verifier kind, and
  the three-signature rows). **The first-insert rows, as the lazy rule leaves them** (PQP-0007; §10's "Fresh slots at
  landing"): an insert writes one frontier entry, two slots, and they are new only at an index that first uses its
  level (`n = 2^t − 1`); so each entry that inserts is pinned at index 0 (level 0's first use, the ring and the
  counters fresh), at an index that writes a level already written, and, the tree's state set by `vm.store`, at an
  index that first uses a high level and at `2^32 − 1` (no frontier write); the association frontier the same way
  where `poolAssocStep() = 1`; where 2 the stored-node write into an untouched subtree (its 66 slots, 33 nodes, at
  any insert) and over written nodes. No row holds a frontier of 64 new slots: no insert writes them.
  **`test_gas_state_withinBudget`:** each measured state figure is at most §10's budget for the places its entry
  writes (the table of "Fresh slots at landing" and the deferred entries' profile maxima); a figure above is a
  finding and stops as Step 3 does. **`test_treeWrites_callsPerEntry`:** per entry and `poolAssocStep()`, the op 13
  calls a `PRECOMPILE` token makes are those of §10.1's table "The tree writes of each entry", by mode and count,
  and an `OFFCHAIN` token makes none (`vm.expectCall`): the table is what a gas row counts (PQP-0053).
  **`test_standIn_op13_fixedPrice`:** two op 13 calls of one mode and matrix and of different input lengths burn the
  same, a refused input the same as a valid one, and the other mode or matrix another price.
  **The relayed PQZ exclusion on the real token** (review R2-2): `test_gas_mtxPqzPoolExclude_realToken`, the
  router's `mtxPqzPoolExclude` landing on a `CHAIN_DERIVED` kind 13 token, per `poolAssocStep()` (1 with the
  32-member path, 2 with the empty one) and holder key class (§10.1's rows with `PATH`: relayed ≈ 0.93 M where 1
  and ≈ 7.5 M where 2, direct ≈ 0.55 M and ≈ 1.5 M [estimate]; §10's ≈ 9.6 M and ≈ 10.4 M are the Solidity
  hashing before the Change), and the
  direct `poolExclude` beside it (measured on a kind 12 token, which stands for kind 13: the same pool code, controller
  call 25); the row of `reference/<Contract>.json` / `sdk_gas/<Contract>.json` Task 2 wrote as `router and stub
  target` is replaced by this figure, old (stub) → new, its `source` now the real token (new keys in
  `sdk_gas/GovernanceRouter.json`; `SdkGasRouter.t.sol`'s stub test and its `_stub` keys stay as the router's floor,
  no longer the row's source).
- [x] **Step 2: Run** its own tests at the three pool sets; record each figure beside §10's and §10.1's estimate.
  The run file also names, each with its figure, what §10.1's open items 3, 6 and 7 leave to this build: `APPEND`'s
  EVM side at the three sets in this layer's layout (PQP-0008's digests, the leaf stored); the cold or the warm
  call; the wire codec; ops 8, 11, 12 and 14 with the three changes; `PATH`'s EVM side in each of its three uses
  and the exclusion's two-call cost; the stored-node write's EVM side and step 1 with the association `APPEND`.
- [x] **Step 3: Check every row:** regular gas `≤ 2^24` with the headroom §10 states for it, and regular + state
  against the block of each chain profile. **A row over 2^24, a price over a `floor-bound` figure, or an entry no
  profile's block takes: stop**; the row, its estimate and the difference go to the owner (PQP-0003: the merged form
  moves to two-step only by that decision). Every merged shape's headroom under 2^24 at a set Task 0 kept in the list
  is reported to the owner in the run file (the overview's §18 Q7, open: not accepted, not decided), without stopping
  (review of 2026-12-13, L-3). The figures §10.1's open items
  5 and 6 wait for (the Poseidon2 merged form at `n2304-kmax4096` and `n2048-kmax1024`; `poolAssocStep()` and its
  `hashMatrix = 1` requirement) go to the owner with these rows; no form and no rule moves in this task.
- [x] **Step 4:** regenerate `reference/<Contract>.json` and `sdk_gas/<Contract>.json`; `python3 -I
  smartcontracts/evm/script/pqz/gas-inputs.py --check`; the SDK's gas tests through `scripts/capped`.
- [x] **Step 4b:** (fix-round question 2 closed by controller call 24, 2026-12-17: `bounds.py l2` over the pins of
  `T/PqzPoolBounds.t.sol`, `test/vectors/pqz-pool-bounds/<set>/`) L2's measured EVM side of each tree write and of the codec replaces the bounds of
  `pqz-core/nethermind/pool-evm-bounds/bounds.json` (its items `append`, `pathStored`, `exclusion1`, `exclusion2`,
  `codec1`, `codec2`, `hashMds`, `hashP2`, at `n2048-kmax1024` and `n2304-kmax4096`); then regenerate
  `pool-ceilings.json` and run `test_pool_ceilings.py` (PQP-0053: L2's measurement replaces the bound); then each
  scheduled price of `chain/engine-pqz.json`, the four op 13 prices among them, is compared with every
  shape's regenerated figure of its key, by the disposition rule of the L0 / L1 plan's Task 30 Step 2 (no timing
  run), and the lines go into the run file, each with its figure's kind
  (the three kinds of [PQP-0053](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053); L-3): a price above a `7825-margin`
  ceiling by at most 1,000,000 raises that ceiling to the price, old → new in the commit and a `docs/decisions.md`
  Change stating the headroom the entry keeps; above it by more, or above a `floor-bound` figure, stop and the numbers
  go to the owner (ARCH-POS-0018); an `over-cap` shape has no figure and is two-step already (PQP-0003). **This step does not start
  before fix-round question 2 has its answer:** the built file is generated by `bounds.py result` from that
  harness's own figures over its own intervals, and nothing built says how an L2 figure enters it or over which
  interval L2 measures. No gate step reads the file.
- [x] **Step 5: Mutants** (`POOL_TASK=26`): `gas-pin-reads-other-variant` (a pin pointed at the `A0` row for `A1`)
  killed by `test_gas_withdraw_A1`; `gas-row-state-folded-into-regular` killed by
  `test_rows_regularAndStateApart`; `gas-exclude-row-keeps-stub` (the relayed row left at Task 2's figure) killed
  by `test_gas_mtxPqzPoolExclude_realToken`'s compare with the table; `standin-op13-length-term` (the stand-in
  charging an op 13 call `3 · ⌈len / 32⌉` more) killed by `test_standIn_op13_fixedPrice`;
  `step2-assoc-path-called-when-excluded` (step 2 of an excluded record still making its `PATH` call) killed by
  `test_treeWrites_callsPerEntry`.
- [x] **Step 6: Commit** `pqz-pool L2 T26: pool gas pins and rows`, every pin new or old → new in the body.

Closes: §10's pins; PQP-0120's gas rows; PQP-0003's headroom condition, measured.

### Task 27: The release: libraries, pins, deploy scripts, docs

**Files:** Modify `smartcontracts/evm/script/DeployBase.sol`, `script/pqz/e2e.py` (the standalone publisher: its
release loop and the order of its first registration), `script/onchain/pq.py`, `script/onchain/PqzKeys.s.sol`,
`script/onchain/WrapLimits.s.sol` (the on-chain run's three publishers: the env-shape check before their sends),
`script/onchain/mldsa_on_pqz.py` with `script/onchain/test_mldsa_on.py` and `test/governance/GovDeploy.t.sol` (the
two readers that expect kind 5 on a fresh deployment, B-4), `script/KindModules.sol`, `script/deploybook.py`,
`script/verify-blockscout.sh`, `test/helpers/Catalogue.sol` (`closureLibs`), `test/v2/LinkClosure.t.sol`,
`size-baseline/` (the source directory's file); `docs/contracts/pq-zero-knowledge.md`,
`docs/decisions/ARCH-POS-0038.md`, `docs/decisions/CTR-GOV-0034.md` (status lines), `docs/networks/chain-support.md`; Test `script/test_deploybook.py`, `script/pqz/test_e2e_linked.py`.

**The publish-order guard: required properties** (PWR-0016, owner rulings 2026-12-14; controller call 15; review of
2026-12-14, B-1, B-2, B-3). This is the off-chain guard, an extra layer over Task 24b's on-chain check: one guard,
all four rows, on every publishing path of the repository's harnesses:
- **Every publishing path of the harnesses passes it** (B-1). A kind 4 / 5 pool release reaches the catalogue two ways: through
  an approval, or by the native admin's own `deployTokenImplementation`, which needs none (`OpenFactory`'s deploy
  gate passes the admin's own call). Both are in this tree: `DeployBase`'s PQZ release path and `script/pqz/e2e.py`'s
  release loop deploy as the admin. The SDK and the CLI sign such sends too and are outside this guard (the item
  "Signing tools outside the guard", below). The guard runs before each approval is created and before each such deploy; a
  refusal sends nothing: no approval, no catalogue row (the kind's `latestVersion` unchanged). At a set with a
  pool both publish the PQZ kinds only under an env that carries the sink slot (`deps[ENV_PQZ_POOL_SINK]`, the
  pointer this task stores; Task 7 left it 0): they never publish the one-dependency env of the next item.
- **The set without a pool** (re-review 2 of 2026-12-14, B-5; `PqzSet.HAS_POOL` false, at `n2816-kmax65536` only,
  read from the flag and never from the set's name). No release is a pool release there, so the guard is not
  entered and nothing in this list changes that set's publication: kinds 4, 5, 12 and 13 are published as at `dev`
  `854e3f110`, under the env of one dependency, the verifier, with no wait for a pool schedule, no op 15 read, no
  sink slot or pointer, and no key asked for kind 5. Reasons: the plugin refuses at that set a schedule that
  mentions the pool (PQP-0051), so row 2's schedule never comes; and `POOL_SELFTEST` is the zero word there, the
  answer op 15 gives without a row, so the comparison would pass and show nothing. The items below (the
  replacement of `DeployBase`'s missing-verifier refusal by row 1, the key rule, the fresh deployment, the adapted
  readers) are for the three sets with a pool; at this set `DeployBase`, `script/pqz/e2e.py` and their tests keep
  their `dev` behaviour (controller call, the owner may override: the owner's rows are for the pool release; the
  other choice is row 1 without the pointer check at this set too, a change to a release that holds no pool).
- **The inventory: every publisher of a PQZ kind, with its treatment** (re-review of 2026-12-14, B-1; read at `dev`
  `854e3f110`). A **pool release** is a kind 4 / 5 release at a set with a pool (`PqzSet.HAS_POOL`; the next
  item) whose env names a `PqzKeyVerifier` or carries the sink slot. A release under an env of exactly **one dependency, zero** is not one (controller call, the owner may
  override): it names no verifier, so it has no silent case (PWR-0016's first row: a `PRECOMPILE` creation reverts
  `SelfTestFailed(address(0))`, an `OFFCHAIN` token is never `DEFAULT`-eligible), and it has no sink slot, so every
  creation with the pool on reverts `PoolSinkKeyMismatch()` by the token's own check (PQP-0005; Task 7's
  `test_poolOn_oneDepEnv_reverts`). No token of it can hold a pool, and none lacks one silently.

  | Publisher | Publishes | Env | Treatment |
  |---|---|---|---|
  | `script/DeployBase.sol` (`deploy.sh evm`) | kinds 4, 5, 12, 13 on the deployment's factory | the operator's: a verifier or none, the sink slot | the guard |
  | `script/pqz/e2e.py` (also under `pq.py` and Task 29's `pqzpool.py`, which import it) | kinds 4, 5, 12, 13 (and 0, no dependency) on its own deploy | a verifier, or none under `--zero-dep`; the sink slot | the guard |
  | `script/onchain/pq.py`, factory 2 (the `pqoff` group's notice factory) | kind 4 | one dependency, zero | the env-shape check |
  | `script/onchain/PqzKeys.s.sol` (group `pqzkeys`, also on a remote target) | kinds 4, 5, 12, 13 on its own factory | one dependency, zero | the env-shape check |
  | `script/onchain/WrapLimits.s.sol` (group `wraplimits`) | kinds 5, 13 (and 1, no dependency) on its own factory | one dependency, zero | the env-shape check |
  | `scaas-node/tests/e2e.rs`, `scaas-pqz-verifier/tests/anvil.rs` | a new env version and release of kind 4, on an anvil the test starts | one dependency, zero, a literal of the test | named in the inventory; no change (never a shared chain) |
  | `script/onchain/Misc.s.sol` | kind 0 only (the factory's release paths and their negatives) | no PQZ kind | none |
  | `script/DeploySend.s.sol`, `script/deploy_batch.py` | nothing of their own: they send and account `DeployBase`'s plan | — | `DeployBase`'s guard, before the plan is made |
  | `test/**`: the forge tests and their helpers (`Catalogue.sol`, `ProbeModules.sol`; several deploy a kind directly, `test/pqz/PqzWrapped.t.sol` kind 5; the selector audit's JSON) | releases in forge's EVM | any | none (no chain); a class, by its directory |
  | `clients/scaas-sdk/src/admin.rs` (`UAApproveTokenRelease`: prepared by the one router path, signed, then self-relayed by `src/op/`; no node row, CTR-GOV-0023), with the SDK's own tables that name the entry (`src/op/prepared.rs`, `src/surface.rs`, `src/binding_list.rs`) | the approval of any token kind, on the factory the request names | whatever env the factory holds at the request's `envVersion` | none: a signing tool outside the guard (the item below); named in the inventory, by its path |
  | `clients/scaas-cli/src/calls.rs` (`admin ua-approve-token-release`), the generated bindings (`clients/scaas-sdk/bindings/**`, `clients/scaas-sdk/ffi/src/frb_generated.rs`) | the same approval: each calls the SDK's entry and holds no path of its own | the SDK's | none: signing tools outside the guard. The CLI by its path, the bindings a class, by their directories |
  | `scaas-node/src/guard.rs` (the relayer refuses the call as a job, `RELEASE_NOT_A_JOB`), `scaas-node/src/typed.rs`, `clients/ua-rs/src/admin.rs`, `clients/ua-rs/src/wallet/{eip712.rs,entries/router.rs}`, `clients/ua-rs/tests/{admin,entries}.rs`, `clients/clientkeys/{src/evm.js,scripts/typed-ops-vectors.mjs,test/typed-ops.test.js}`, `clients/zether-prover/tests/typed_ops.rs`, `smartcontracts/vectors/typed/typed_ops.json`, `clients/scaas-sdk/gas/{inputs.json,gas-8037-table.json,reference/GovernanceRouter.json}` | nothing: the typed struct, its digest, the calldata, vectors and gas rows; none sends to a node | — | none; named in the inventory, each by its path |
  | `runs/**`, `pqz-core/nethermind/chain/RUNBOOK.md` | nothing: run records and a runbook, text, and three files kept with a record (a forge probe, a mutant list, a gas reader) that send nothing | — | none; a class (`runs/`, `*.md`) |

  **The inventory's scope** (re-review 2, B-6): an executable publisher is a script, tool or test that builds the
  release deploy or its approval and sends it to a node. Each is listed by its path, the three classes above (the
  forge tests under `smartcontracts/evm/test/`; the records, `runs/**` and `*.md`; the SDK's generated bindings,
  `clients/scaas-sdk/bindings/**` and `clients/scaas-sdk/ffi/src/frb_generated.rs`) are listed as classes
  (re-review 4, B-13), and a file that names the call and is in none fails the test. The SDK's and the CLI's
  rows carry the treatment "signing tools outside the guard": listed by path, no helper asked of them. The
  SDK's native send (`clients/scaas-sdk/src/wallet/native_evm.rs`, reached by the CLI) signs any calldata and
  names no call, so no search by name finds it; it is stated here and not a row. **The names are matched in every spelling the tree uses** (re-review 3, B-8):
  `deployTokenImplementation`, and the approval without regard to case and to `_` or `-` between its words
  (`approveTokenRelease`, `UAApproveTokenRelease`, `mtxApproveTokenRelease`, `approve_token_release`,
  `approve-token-release`). Read that way 97 tracked files name the call at `dev` `854e3f110`: 22 forge tests, 24
  run records and runbooks, 21 generated bindings and 30 others, each of the 30 a row above. Old: "about fifty",
  from a search for the two camel-case names alone, which did not see the SDK, the CLI or any `UAApproveTokenRelease`.
  The generic `UAApproveRelease` approves no token kind (`OpenFactory._domain` refuses the token and DEX classes,
  `ClassReserved`), and `UAApproveDexRelease` no PQZ kind: neither is a publisher of this inventory.

  **The env-shape check:** each of the three on-chain publishers passes its release's env through one shared check
  before its `publishTokenEnv` and its deploy: exactly one dependency and it is zero, else refused by name
  (`PUBLISH_HARNESS_ENV`) with nothing sent. A harness that wants a pool on its tokens, or a verifier in its env,
  moves to the guard. One helper per language holds the guard and this check (the Solidity scripts import it, `pq.py`
  takes it from the module `e2e.py` uses); no script carries a copy.
- **Signing tools outside the guard** (owner ruling 2026-12-14, PWR-0016; re-review 4 of 2026-12-14, B-10 to
  B-12; read at `dev` `854e3f110`). The SDK's `UAApproveTokenRelease` entry (which the CLI and the generated
  bindings reach, signed and then self-relayed by a payer, CTR-GOV-0023) and the SDK's native send (any
  destination and calldata, a direct `approveTokenRelease` or `deployTokenImplementation` of the native admin
  among it) are generic signing tools. This task adds no check, no read and no refusal to them, and builds no
  Rust holder of the guard. What they sign is refused on-chain where it would publish before the schedule
  (Task 24b's `validateEnv`); the sink pointer and the kind 5 key rule are checked for the harnesses only
  (PWR-0016, "What the contract does not check"). Old (re-review 3, B-8; never built): the item "The approval
  route of the SDK and the CLI" with `PUBLISH_ENV_UNPUBLISHED`, the build's set, the check before every signing
  path, its five tests and five mutants; withdrawn, and with it re-review 4's B-14 (the signing-path list had no
  other reader).
- **The env that names no `PqzKeyVerifier`** (B-2; row 1): published after the sink pointer check alone, with no
  call to the precompile's address and no key asked, kind 5 included. Today `DeployBase`'s PQZ path refuses a
  missing `PQZ_KEY_VERIFIER` outright, so the row cannot be reached from `deploy.sh evm`: this task replaces that
  refusal by row 1, the releases published under the zero-dependency env (controller call: without it the chain
  without the precompile gets no pool release from the production deploy, against
  [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). Rows 3 and 4 stay refusals by name; a verifier is never
  dropped from an env by the script to reach row 1, the operator names the env.
- **Kind 5's key rule** (B-2; row 2 only): the release is published only after one PQZ key is registered and
  proven on the env's registry line. **The line, not one generation's list** (B-3; controller call: the owner's
  Change of 2026-12-14 in ARCH-POS-0038 says "on the env's registry line", and each generation's `0x0142` list is
  its own, CTR-UA-0071): the guard walks `predecessor()` from the env's registry, at most `MAX_GENERATION` = 16
  generations (CTR-UA-0070), skips a generation that answers `kindEnabled(0x0142) = false`, and passes on the first
  list with one UA. An unproven key is in no list (CTR-UA-0016) and does not pass. Kind 4 asks no key.
- **A fresh deployment** (B-1): a registry line deployed in the same run holds no proven key, so in row 2 that run
  publishes kind 4 and leaves kind 5 unpublished, said in one named line of its output and not an error of the run;
  a later run on the same factory publishes kind 5 once the key exists (controller call: the run cannot fail as a
  whole, since the registry it deploys is where the first key is registered). `script/pqz/e2e.py`, which registers
  its own holders, sends its first proven registration before its kind 5 release.
- **The readers that expect kind 5 on a fresh deployment are adapted here** (re-review of 2026-12-14, B-4; both
  read at `dev`). `test/governance/GovDeploy.t.sol`: `test_deployPqzPublishesEveryKind` expects all twelve kinds
  and one dependency per PQZ env from a verifier stand-in on forge's chain, which has no precompile (row 3 under
  the guard); it becomes the row 2 case on the priced stand-in with the pool schedule and the pointer stored: every
  kind but 5 published and enabled, the PQZ envs holding the verifier and the pointer, kind 5 absent with the named
  line, then published by the continuation on the **same factory and registry** after one proven registration.
  `test_deployPqzRefusals`: its first refusal (no `PQZ_KEY_VERIFIER`) goes, replaced by row 1's publication; its
  second (the probe passes and the gen-1 registry would miss the kind) stays as it is. The on-chain group of
  `script/onchain/mldsa_on_pqz.py` asks for kinds 4, 5, 12 and 13 before it registers its holders
  (`PQZ_KINDS_MISSING`): it asks for 4, 12 and 13 there, and for kind 5 after its first proven registration and the
  deployment's continuation run. **That registration is the registry PQZ key** (`0x0142`, stored and proven,
  CTR-UA-0016, CTR-UA-0029), not the holders' ML-DSA registration (re-review 2, B-7): at `dev` the group registers
  its ML-DSA holders, creates its kind 5 token (`confidential()`) and only then stores and proves Carol's registry
  key (`registry_keys()`), so the `0x0142` lists are still empty where the continuation would run. The group
  stores and proves one holder's registry PQZ key before the continuation and before its first kind 5 creation. Any other reader the group end's suites show is adapted in this task too.

- [x] **Step 1: Write the failing tests:** `test_closure_poolRelease_kinds_4_5_12_13` (the release's closure holds
  the six pool libraries and both hash libraries, each with its code hash, the hash libraries one deployment per set
  shared by the four kinds; the per-task `closureLibs` rows are already there, this is the release pin);
  `test_deployBook_holdsSinkPointer_perChainAndSet`; `test_deployHelper_refusesWrongPointer` (a pointer whose data's
  hash differs from the expansion is not written); the publish order, PWR-0016's rows for an env that names a `PqzKeyVerifier`, by the chain's precompile (owner
  rulings 2026-12-14; the one guard, controller call 15; the precompile is read by the call `06 00000000`):
  `test_publishOrder_refusedBeforeSchedule` (this set's precompile, the call succeeds with `PqzSet.SELFTEST`: the
  script checks that op 15 answers `POOL_SELFTEST` at the head block and that the pointer is stored, before the
  approval. The refused case and its control differ in the schedule alone (re-review 3, B-9): the same env of two
  dependencies, the verifier and the sink slot holding the correct stored pointer, on the priced stand-in; under
  the pre-pool schedule it is refused for the schedule, with the op 15 call count one, the refusal's line naming
  the schedule and not the pointer, and nothing approved or published; with the complete schedule activated on the
  same chain it is published);
  `test_publishOrder_envVerifierNoPrecompile_refused` (no precompile, the call succeeds with no data, and a second
  row with another set's word, the pointer stored in both: refused `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`, nothing
  approved or published, no op 15 read; the control: the same chain answering `PqzSet.SELFTEST` with the pool rows
  passes; old, review of 2026-12-13, S-7: published after the pointer alone);
  `test_publishOrder_precompileUnread_refused` (the precompile could not be read, re-review R-2: the priced
  stand-in with the pre-pool schedule, op 15 answering `…00`, the pointer stored, and the check's call given less
  than its price so that it fails: refused `PUBLISH_PRECOMPILE_UNREAD`, nothing approved or published, never
  `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`; the control: the same stand-in read at its whole price is this set's
  precompile and is refused for the schedule, and with the pool rows passes). The check reads the call's success
  and its return data apart: `PqzSafety.selfTest`'s boolean alone folds "none, or another set's" and "could not be
  read". **The rows the list above adds** (review of 2026-12-14):
  `test_publishOrder_envNoVerifier_pointerOnly` (row 1, kinds 4 and 5, on a chain whose precompile address fails
  every call: published with the pointer stored, the call count at that address zero and kind 5's `0x0142` lists
  empty; refused with a pointer whose data differs, nothing published; the control for the zero count: the same
  chain under an env that names a verifier makes the call and is refused);
  `test_publishOrder_kind5_needsProvenKey` (row 2, the schedule in force and the pointer stored: kind 5 refused
  while every list of the line is empty, still refused with one key stored unproven, published after its proof;
  kind 4 published with the lists empty, the control that the rule is kind 5's);
  `test_publishOrder_kind5_keyOnTheLine` (B-3: a line of two enabling generations, the env naming the newer, whose
  own list is empty, and one proven key in the predecessor's: published; the whole line empty: refused; a third
  case with a middle generation that does not enable `0x0142`: skipped, the key behind it still found);
  `test_publishOrder_everyPath` (B-1: in a refused row, each of the approval's creation, `DeployBase`'s deploy as
  the admin and `e2e.py`'s release loop leaves no live approval and the kind's `latestVersion` unchanged; the
  control: each publishes in a passing row; the published env carries the pointer in the sink slot);
  `test_publishers_inventory` (re-review B-1, stdlib, beside `script/test_deploybook.py`: every tracked file
  outside `legacy/`, `docs/` and `smartcontracts/evm/src/` that names the factory's token release deploy or its
  approval is on the list the test holds, with its treatment as the table above, or in one of the table's three
  classes (a forge test under `smartcontracts/evm/test/`; a record that is not code, `runs/**` or `*.md`; a
  generated binding of the SDK, under `clients/scaas-sdk/bindings/` or `clients/scaas-sdk/ffi/src/frb_generated.rs`;
  re-review 4, B-13: was two classes and a bare `src/`, which read literally skipped the clients' `src/`
  directories); a file under the guard or the env-shape check
  calls the shared helper on the env it publishes, before its send: an import or a mention alone does not pass
  (re-review 2, B-6). The names are matched in every spelling the inventory's scope lists (re-review 3, B-8).
  Negatives on a temp copy of the tree, one change each: a new script naming the deploy,
  off the list; a new Rust file under `clients/scaas-sdk/src/` naming `approve_token_release`, off the list; a new
  file under `clients/scaas-sdk/bindings/` naming it (in the class: passes); a listed on-chain publisher with its
  call of the check removed, the import kept; the control: the tree as it is);
  `test_publishOrder_noPoolSet_published` (re-review 2, B-5; at the set without a pool, in that set's lane: kinds
  4 and 5 under an env that names a verifier, on the priced stand-in with the pre-pool schedule, the only one the
  plugin loads there: published, the op 15 call count zero, one dependency in the env, the `0x0142` lists empty;
  the control is `test_publishOrder_refusedBeforeSchedule` at a set with a pool: the same verifier and the same
  pre-pool schedule, and the env that set requires, a second dependency holding the correct stored sink pointer
  (re-review 3, B-9; was "the same env and schedule", under which the control could refuse for the missing pointer
  and show nothing of the schedule check): refused for the schedule with one op 15 call, then published once the
  complete schedule is active. The other publish-order tests read the set: they run at the three sets with a pool);
  `test_publishOrder_namesAgree` (stdlib: the refusal names of the Solidity and the Python helper are one set of
  strings);
  `test_harnessEnv_shape` (the shared check, in each language: one zero dependency passes; a verifier named, a
  second dependency, an empty list: each refused `PUBLISH_HARNESS_ENV` before any send) and
  `test_harnessRelease_holdsNoPool` (a release of kinds 4 and 5 under the one-dependency zero env, as the three
  publish it: a creation with the pool on reverts `PoolSinkKeyMismatch()`, a `PRECOMPILE` creation reverts
  `SelfTestFailed(address(0))`, an `OFFCHAIN` `DEFAULT` creation answers `poolOn() = false`; the control: the same
  release under an env with the pointer creates the pool);
  the adapted `test_deployPqzPublishesEveryKind` and `test_deployPqzRefusals` of `GovDeploy.t.sol`, and in
  `script/onchain/test_mldsa_on.py` `test_pqzkeys_kind5_after_registration` (the group's order: kinds 4, 12, 13
  asked before its holders' registration; the holders' ML-DSA registration alone leaves every `0x0142` list of the
  line empty and kind 5 unpublished by the continuation; one holder's registry PQZ key stored and proven, then
  the continuation, publishes kind 5, before the group's first kind 5 creation; a kind 5 still absent then stops
  by `PQZ_KINDS_MISSING`); `test_freshDeploy_leavesKind5` (a fresh line in row 2: kind 4
  published, kind 5 not, the named line printed, exit 0; rerun after one proven registration: kind 5 published);
  in `script/pqz/test_e2e_linked.py`, `test_e2e_registers_before_kind5` (the standalone run's sends in order: one
  holder's proven registration before kind 5's release, under the verifier env; under `--zero-dep` no registration
  is waited for). **The release these scripts make of kind 5 is a local test release**
  (anvil, the local Nethermind copy): the public-wraps spec puts the hook in the first pool release of kinds 3 and
  5, so its publication on a shared chain waits for the public-wraps plan's B4 (the spec's "Build when"); no step
  of this plan publishes a pool release of kind 5 to a shared chain.
- [x] **Step 2–3:** red; implement: deploy and link the libraries and each kind's O module (deployed with the kind's
  other modules, pinned in the env after the libraries, last in `modules()`, its own deploy under the release gas
  check every module takes; `test_closure_poolRelease_kinds_4_5_12_13` holds it); store the sink key once per chain
  and set by
  SSTORE2; check each kind's creation (regular + state) against the block (**does not fit: stop**); Blockscout
  verification of every deployed contract, the libraries and the four `<Kind>O` modules included.
- [x] **Step 4:** its own tests, G-size (every new row with its form; the ratchet's moved rows old → new),
  `python3 script/test_*.py`, the anvil deploy of the node e2e (`cd scaas-node && ../scripts/capped cargo test
  --test e2e -- --ignored`).
- [x] **Step 5: Docs:** the component-doc text of each rule the overview's §2 lists as changed (`ConfidentialConfig`;
  CTR-TOK-0030's group table in `docs/contracts/token-wrappers.md`: the row **O**, id 13, on kinds 4, 5, 12, 13 with
  the pool libraries it links;
  CTR-PQZ-0007 and the credit path; CTR-PQZ-0029; CTR-PQZ-0021 / CTR-PQZ-0022; the precompile table; `accounts.md`'s payment
  KEM record is Task 25's), each section tagged BUILT only where code and tests exist, **UNAUDITED**; the status lines
  of
  ARCH-POS-0038 and CTR-GOV-0034, then `scripts/decisions_split.py`; G-docs.
- [x] **Step 6: Mutants** (`POOL_TASK=27`): `deploy-sink-unchecked` killed by
  `test_deployHelper_refusesWrongPointer`; `deploy-publish-before-schedule` killed by
  `test_publishOrder_refusedBeforeSchedule`; `deploy-publish-no-precompile-pointer-only` (a release whose env
  names a verifier published after the pointer alone where the precompile is absent or another set's, the rule
  before 2026-12-14) killed by `test_publishOrder_envVerifierNoPrecompile_refused`;
  `deploy-precompile-unread-read-as-absent` (a failed read taken for "none", e.g. the check made through
  `PqzSafety.selfTest`) killed by `test_publishOrder_precompileUnread_refused`, which asserts the refusal's name;
  `deploy-guard-approval-only` (the guard left out of the admin's own deploy) killed by
  `test_publishOrder_everyPath`; `deploy-precompile-asked-everywhere` (row 1 made to read the precompile, or
  refused without a verifier as `DeployBase` does today) killed by `test_publishOrder_envNoVerifier_pointerOnly`;
  `deploy-kind5-key-unchecked` killed by `test_publishOrder_kind5_needsProvenKey`; `deploy-kind5-key-own-list-only`
  (the env registry's own list read, no walk) killed by `test_publishOrder_kind5_keyOnTheLine`;
  `e2e-kind5-before-registration` killed by `test_e2e_registers_before_kind5`; `harness-env-unchecked` (the
  check's call removed from one on-chain publisher) and `publisher-off-the-list` (a script that deploys a kind 4
  release, in neither list) killed by `test_publishers_inventory`; `harness-env-accepts-verifier` killed by
  `test_harnessEnv_shape`; `mldsa-on-kind5-asked-first` and `mldsa-on-key-after-kind5` (the registry
  PQZ key stored and proven after the group's first kind 5 creation, as at `dev`) killed by
  `test_pqzkeys_kind5_after_registration`; `guard-entered-without-pool` (the `HAS_POOL` condition dropped: the op
  15 answer `…00` equals that set's zero constant, so the schedule check passes) killed by
  `test_publishOrder_noPoolSet_published`'s call count and its published kinds; `harness-helper-imported-only`
  (the check's call removed, its import kept) killed by `test_publishers_inventory`;
  `publisher-rust-off-the-list` (a Rust file under a client's `src/` that names the approval, in no list) killed
  by `test_publishers_inventory`;
  `closure-omits-hash-lib` killed by
  `test_closure_poolRelease_kinds_4_5_12_13`. **Commit** `pqz-pool L2 T27: pool release,
  LinkClosure pins, deploy scripts, component docs`.

Closes: PQP-0004 (the `LinkClosure` pins); PQP-0120 (the contract's parts: the catalogue release, the deploy scripts,
the size-gate rows, the publish order).

### Task 28: The round end: the deploy e2e, the gas rows, the review, then the matrix on CI

The order matters (review A-32): everything that makes a commit comes first; the CI matrix runs last, on the head
the report names.

**The verify-only library's sha256 pins** (`ExpectedLibrarySha256`, Task 4b's run record; its review A-3): before they
move, `pqz-core/nethermind/ffi-hashes.sh` at the base and at the head for the four sets, and every `SHF_ALLOC`
section of each library compared byte for byte, base against head, `.note.gnu.build-id` alone excepted (not only
`.text`, `.rodata`, `.data`, `.data.rel.ro`); the compare's lines recorded beside the moved pins.

- [ ] **Step 1: The deploy e2e on the local Nethermind copy** (`pqz-core/nethermind/chain/copy.sh`, the plugin with
  ops 8–15 and the calibrated schedule; Docker with `--memory`): deploy by the scripts of Task 27, then with **real
  proofs** over the statements the token's views return: the pool proofs (ops 8–12 and 14) from Task 9's `entries`
  stage, run on a fixture file the e2e writes from the deployed tokens' views in the schema of
  `entries-fixture.json` (`pqz-ffi`'s pool prove, a typed witness; no new prover; under `pqz-core/` only the
  `test-hooks` stage `entries` of `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` is edited, controller call 27);
  step 1's op-1 proof from `pqz_prove`.
  - **A `PRECOMPILE` kind 4 token created with `DEFAULT`, design set:** `poolOn()` true; step 1 and step 2; the
    hidden withdraw in the form `poolWithdrawForm()` returns (merged where the set's `POOL_MERGED_WITHDRAW` is true,
    as Task 0 recorded; else step A and step B), and the other form's entry `PoolWithdrawForm(uint8)`; a ragequit of each payout; **a public deposit is the named refusal**
    `PoolDenomination(d)` (the defaults have no denominations, PQP-0002, PQP-0024).
  - **A `PRECOMPILE` kind 4 token created with `CUSTOM` and one denomination** (every other field the default): a
    public deposit, then a public withdraw of its note (review A-28).
  - **A `PRECOMPILE` `CUSTOM` kind 13 token, `CHAIN_DERIVED` with the link** (`poolAssocStep() = 1`): step 1 (the
    association `APPEND`) and step 2 (the note `APPEND`), step A (the change's `APPEND`), the link, step B, an
    exclusion direct and one through the router (two `PATH` calls each, the 32 siblings built by the script from the
    deposit records), a deposit after each exclusion (the next `APPEND` reads the repaired frontier), the excluded
    depositor's ragequit; and one `PRECOMPILE` `CHAIN_DERIVED` token (`hashMatrix = 1`, PQP-0002)
    with `poolAssocStep() = 2`, on a registry whose `mldsa65` verifier is the cache path (Part U's ML-DSA flag off,
    Task U3: the `MlDsa` verifier with `PRECOMPILE` = 0, a zero `PRECOMPILE()` word, PQP-0003's read), deployed by
    Task 27's scripts on the same copy with the PQZ precompile and its pool schedule kept: `poolAssocStep() == 2`
    asserted first, then two deposits whose step 2s land out of order (one `PATH` each, the stored-node write) and an
    empty-path exclusion (one `PATH`); a required row (review of 2026-12-13, L-10).
  - **`APPEND` and `PATH` through the real token and the real plugin, every root rebuilt** (PQP-0007, PQP-0054). On
    every token above, after each transaction that writes a tree, the note root and, under `CHAIN_DERIVED`, the
    association root read from the token equal a root the e2e script rebuilds from the leaves (`poolLeaves`; the
    deposit records with their `excluded` flags) by the hash generator's reference permutation
    (`gen_pool_hash.py`), which is not the plugin's code; the same rows on a token of each `hashMatrix`. The chain
    spec of the copy holds the four op 13 prices (the complete schedule: a token that passed op 15 has both modes).
    No negative of op 13 goes through the token: its checks leave it no refused input to send, and the op's
    refusals through the real plugin are L1's tests.
  - **An `OFFCHAIN` token with a test verifier UA:** one deposit, withdraw and ragequit.
  - **Negatives on the real verifier; a negative counts only after its positive answered.** Through the token, per
    op: one named byte mutation of the entry's own proof and one of a statement input, each `ProofRejected()`. On a
    signed entry (step 1, the ragequit) the mutated call is **signed again by the fixture holder** first; the same
    mutation under the old signature is its own row and answers `AuthRejected()` (review A-30). Sent to the
    precompile directly, an `eth_call` whose input is the wire form `u8(op) ‖ be4(len(statement)) ‖ statement ‖
    proof` (CTR-PQZ's frame, `pq-zero-knowledge.md` §9.1; review A-29): first the `proofs/` positive of the op, which
    must answer `…01`; only then one row of `cheat.json` per op and `forced.json`'s four rows at the design set, each `…00`; the two
    `"reaches": "verify"` rows are the circuit-dispatch check (L0's rows are
    bound to L0's statements, which no token builds).
  - **A chain without the pool rows** (controller call 27 (1)): the kind 4 release's publish refused by the guard
    with `PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE` (PWR-0016), so no `CUSTOM` kind 4 token exists there; a `DEFAULT` token
    of a kind the deploy publishes there accepted, with `poolOn()` false.
  Progress lines per step (`ok N/M`, `FAIL`), addresses and transaction hashes only, full output in a git-ignored
  log.
- [ ] **Step 2: The gas rows from the receipts:** regular and state gas per entry of Step 1 beside Task 26's pin,
  each entry's op 13 price once per call of §10.1's table "The tree writes of each entry" in it
  (the Nethermind figure is the chain's; forge skips EIP-7825, Nethermind enforces it); a receipt over its pin's
  quote is a finding. Commit `runs/2026-12-05-pqz-pool-l2-e2e-summary.txt` (`step | commit | rc | counts`); the
  measured rows go into the release data, the chain's book `smartcontracts/evm/deployments/<chain-key>.json`
  (`ChainProfile.gas`; git-ignored, outside Step 6's diff check).
- [ ] **Step 3: Review:** a `scaas-review` round over the branch (one area per layer touched: the contract; the
  node rows; the vectors with the `entries` stage and `pool-ceilings.json`; operations, that is the deploy scripts,
  the gas rows and the SDK's gas data; a cross-layer, a cryptography and an adversarial area, ARCH-POS-0022), looped until no P0 – P2 is open;
  each fix is a commit. The code stays **UNAUDITED** until an AI audit round covers it at its commit (ARCH-POS-0014).
- [ ] **Step 4: What CI does not hold, locally, on the head to be dispatched** (ARCH-POS-0032; the forge
  directories at the four sets, the size gate, the format and docs checks are `ci-full`'s and are not run twice):
  `smartcontracts/evm/script/pqz/at-set.sh --clean others modules` (CI's non-default cells run `test --no-match-path
  'test/modules/*'`: the `modules` scope, with its pre-split side built at each set, is local, as at S-end); the
  opt-in anvil tests. The deploy e2e is Step 1's.
- [ ] **Step 5: The matrix on CI, last, on the final tree** ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)): after
  the last commit of Steps 1–4, the secret scan, then the push, as two steps (AGENTS.md "Security"), on the owner's
  word; then `gh workflow run ci.yml --ref pqz-pool-l2 -f full=ci-full`. A red caused by the runner is rerun; any
  other red is fixed, and **any commit after the dispatch restarts this step** (and the local-only runs of Step 4 where
  the fix touched a contract).
- [ ] **Step 6: Report** the branch, its head SHA, the CI run and the e2e summary to the owner, **only if** `gh run
  view <run id> --json headSha,conclusion` shows `conclusion = success` and `headSha` equal to `git rev-parse HEAD`
  of the branch, and the e2e summary's `commit` has no diff to the head under `smartcontracts/evm/src`,
  `smartcontracts/evm/script`, `smartcontracts/evm/foundry.toml`, `smartcontracts/vectors/pqz-pool`, `scaas-node`
  and `pqz-core`, `smartcontracts/evm/script/onchain` excepted (Task 29's and Task 30's files, which the e2e does not read)
  (otherwise Steps 1–2 run again); otherwise back to Step 5.
  No merge and no pull request without the owner's word.

Closes: PQP-0120 (the measured rows, the e2e); PQP-0119 (the forge and chain readers of every pool row); the
round-end matrix.

### Task 29: The pool group of the on-chain run (owner 2026-12-09, controller call 17)

Listed last, **run after Task 28 Step 2 and before Task 28 Step 3**: it calls the pool entries on the release Task 27's
scripts deploy, with proofs from the source Task 28 Step 1 uses, so the review of Task 28 Step 3 and the full CI run
(`ci-full`) of Step 5 cover its commits. It edits nothing under `src/`, no vector, gas pin, size row or
`selector_audit/` row, and nothing outside `smartcontracts/evm/script/onchain/` and `smartcontracts/evm/runs/`; a
change it needs elsewhere (`script/pqz/e2e.py`, a deploy script) runs Task 28 Steps 1–2 again (Step 6's check).

The on-chain run (`script/onchain/matrix.sh`) calls the exposed entries of every deployed contract on a real chain:
`matrix.sh local` (a fresh anvil, and the local Nethermind copy for the PQ groups `pq` and `pqoff`) and `matrix.sh
scaas-testnet` (its RPC, after a reset and deploy). At this plan's base no group calls a pool entry: the group
scripts create their PQZ tokens with `PqzPoolConfig(0, …)`, and the entry list the run seeds from
(`smartcontracts/evm/runs/2026-11-15-burner-wrap-caps-entries/coverage.json`) predates the pool rows. This task adds
the group `pqzpool` (not `pool`: PQZ ≠ Zether; the Zether pool's group is the Zether L2 plan's Task 36). A forge
script cannot carry it: forge simulates every call in its own EVM, which has no PQZ precompile (`matrix.sh`'s note
on `pqzkeys`), so the group is a Python driver on the copy, as `pq.py`.

**Files** (under `smartcontracts/evm/`): Create `script/onchain/pqzpool.py` (as `pq.py`: imports `script/pqz/e2e.py`
unchanged, sends without simulation at Nethermind's estimate as `pq.py` asks it, records every transaction in
`records-<net>-pqzpool.jsonl`, books its tokens in `deployments/onchain-<net>-pqzpool.json`, checks its negatives by
`eth_call`; refuses a missing or stale `pqz-pool-vectors` or `pqz_prove` build by name); Modify
`script/onchain/groups.json` (the pool libraries of Task 27's closure, the six pool libraries and both hash
libraries, under `libraries`, `via` the four PQZ kinds; the kinds' pool rows come from `entries.json`), `sched.py`
(`pqzpool` in `ALL`, after `pq` and `pqoff` in `AFTER`, its self-test rows), `matrix.sh` (the group in `GROUPS`
after `pqoff`, its case in `group()` beside `pq | pqoff`: not run where `ONCHAIN_PQZ=off` or no PQ node, only its
`OFFCHAIN` tokens where `ONCHAIN_PQZ=offchain`; its compile step under `capped`: `pqz-pool-vectors` with `prove,
test-hooks` at the copy's set, `pqz_prove`; the seed list below), `notrun.json`, `README.md` (the group's row;
"Before any target"); Create `runs/2026-12-09-pqz-pool-l2-onchain-entries/coverage.json` (`coverage.py gen` on the
branch's build: the seed list `matrix.sh` copies in place of the 2026-11-15 one; whichever of this branch and the
Zether L2 plan's merges second regenerates it over both) and `runs/2026-12-09-pqz-pool-l2-onchain-local.txt` (the
runs note: `coverage.py note --net local`, the summary rows).

**Interfaces:** Consumes Task 27 (the pool release, its libraries and the sink pointer, through `e2e.py`'s deploy on
the copy and its book `deployments/<key>-pqz.json`, which `pq` and `pqoff` write first); Tasks 6 … 21 and 24 (the
entries and views); Task 9's `entries` stage with the property Task 9 states (a fixture file written from the
deployed tokens' views in the schema of `entries-fixture.json`, into a temp dir made at run time, `mktemp -d`,
never into `smartcontracts/vectors/`), for the pool proofs of ops 8–12 and 14, as Task 28 Step 1; `pqz_prove` for
step 1's op-1 proof; Part S's router op `mtxPqzPoolExclude`. Produces: no contract, no vector, no prover.

**What the group calls**, on tokens it creates on `e2e.py`'s factory with every `PqzPoolConfig` field named, each of
kinds 4, 5, 12 and 13 where the configuration is allowed (`CHAIN_DERIVED` and bit 5: kinds 12 and 13 only, Task 18);
kinds 12 and 13 with a `ComplianceRegistry`, as `pq.py` creates them, and every `CUSTOM` token of theirs with `maxFee ≠ 0`
(PQP-0002's field 9 refuses 0 there; L-11). The kind 5 release is the local test release
of Task 27.

| Token | Mode and config | Calls |
|---|---|---|
| `D`, kinds 4 and 5 | `PRECOMPILE`, `DEFAULT` | `poolOn()` true; step 1 (`mtxPoolDepositHidden`) and step 2 (`mtxPoolDepositComplete`); the hidden withdraw in the form `poolWithdrawForm()` returns (`mtxPoolWithdrawHidden` where merged, else `mtxPoolWithdrawStepA` and `mtxPoolWithdrawStepB`); `mtxPoolWithdraw`; `mtxPoolRagequit` of each payout; direct and through a paid relayer |
| `D0`, kinds 12 and 13 | `PRECOMPILE`, `DEFAULT` | `poolOn()` false (PQP-0002: `DEFAULT` resolves to off on kinds 12 / 13), and a pool entry `PoolDisabled()` (review of 2026-12-13, L-11) |
| `R`, kinds 12 and 13 | `PRECOMPILE`, `CUSTOM`, every other field the default | the calls of `D` (L-11) |
| `C`, each kind | `PRECOMPILE`, `CUSTOM`, one denomination | `mtxPoolDepositPublic` and the public withdraw of its note |
| `L`, kinds 12 and 13 | `PRECOMPILE`, `CUSTOM`, `CHAIN_DERIVED` (`poolAssocStep() = 1`), the auditor link on, bit 5 held by one UA and granted once (one use) to another | step 1 and step 2, step A, `mtxPoolLink`, step B; `poolExclude` direct by the holder; `mtxPqzPoolExclude` through the deploy's `GovernanceRouter` at fee 0 by the grantee; the excluded depositor's ragequit; each note and association root compared with a rebuild from the leaves |
| `A`, each kind that takes it | `PRECOMPILE`, `NAMED_ASP`, `aspUA` a UA the driver's key signs for | `mtxPoolPostAspRoot`, then a withdraw against the posted root |
| `O`, each kind | `OFFCHAIN`, `CUSTOM`, a test verifier UA signing each verdict (as `pqoff`) | every pool-op entry of Task 24 with its verdict (step 1 under the token's own id, step 2, the public withdraw, step A, step B, the link, the ragequit) |

The `poolAssocStep() = 2` token runs on Task 28 Step 1's registry with the cache-path `mldsa65` verifier (F-5,
settled by Part U). After the writes, every pool view the plan builds (Task 21's list, the
creation views of Tasks 6 and 7, the statement views of Tasks 10–17) is read by `eth_call` on each token and
compared with what the group wrote: every record read back from state, never from an event; each statement view
read at the state its accepted call met (below) and equal to the statement the `entries` stage built for that call
(a step-1 statement read after the account's counters moved differs; review of 2026-12-13, L-12). The group reads the views itself on the copy:
locally the `views` group reads the anvil's contracts only.

**Negatives**, by `eth_call`, each beside the accepted call it changes in one thing, named as the run's records name
them, **at the state that accepted call met** (L-12): the driver sends each accepted call alone in its block on the
copy and checks its receipt's `transactionIndex` is 0 (else refuses by name), so the parent block's state is that
call's pre-state, and each negative and statement comparison runs at that block; on a signed entry the changed call is
signed again by the fixture holder first, as Task 28 Step 1. The replay (`NullifierSpent()`) alone runs on the final
state. The refusal classes the on-chain run already checks for other groups: a sibling chain word
(`ChainUidMismatch`) on an entry and on `poolExclude`; a signature by another key on a signed entry (`AuthRejected()`);
`poolExclude` by a stranger (`MissingRole`), on a token without bit 5 (`FeatureNotSet`), the one-use grant's second
exclusion (`GrantExhausted`); a replay (`NullifierSpent()`); an expired call (`PoolExpired()`); on kinds 12 and 13 a
frozen or denied depositor's deposit (`PoolNotAdmitted(ua)`) and `PAUSE` (each entry answering as its task's pause
test states), as the gov group freezes and pauses its regulated tokens. The pool's own: `PoolDisabled()` (a pool-off token, the form every other group creates),
`PoolDenomination(d)` (a public deposit on `D`, kinds 4 and 5), `PoolWithdrawForm(uint8)` (the other form's entry; the merged entry
on `O`), `ProofRejected()` (one byte of an accepted proof, and one of a statement input), `PqzVerdictMismatch(2)` (an
`O` verdict under the PQZL id), `PoolAlreadyExcluded()`, `PoolFieldForMode()` (`mtxPoolPostAspRoot` on a token that
is not `NAMED_ASP`), `PageTooLarge(101)` on a paged view (100 its control).

**Coverage:** every pool selector of the four faces (the pool rows of `entries.json`) and `mtxPqzPoolExclude` on the
router is called by a transaction of the group (state-changing) or answered (view), or is listed in `notrun.json` with
what stops the call. None is expected on `local`; a row added is named in the report, one signature per row, never a
glob over `mtxPool*`. The check is `coverage.py note --net local`'s count of state-changing entries `NO REASON
RECORDED`, read over the pool rows.

Gates per ARCH-POS-0043 (per task: red first, its own tests, its mutants, the build, the size gate; this task edits
no source a group end sweeps).

- [ ] **Step 1: Write the failing tests:** `sched.py self-test` gains `pqzpool` (its own key set in its wave, after
  `pq` and `pqoff`, `views` after it; a list naming `pqzpool` before `pqoff` refused `GROUP_ORDER`); the driver's
  refusals of a missing or stale `pqz-pool-vectors` and `pqz_prove`, each run once by hand (the lines in the
  commit); the seed list holds every pool row of the four kinds and `mtxPqzPoolExclude` (the count read from
  `entries.json`, not written as a number).
- [ ] **Step 2: Run**; expected red: `sched.py self-test` fails `GROUP_UNKNOWN pqzpool`; on the new seed list,
  `MATRIX_GROUPS="pq pqoff"` of `matrix.sh local` leaves every pool entry `NO REASON RECORDED` in the note: the count
  in the commit.
- [ ] **Step 3: Implement:** the driver, the group's rows in `groups.json`, `sched.py`, `matrix.sh`, the seed list,
  `notrun.json`, `README.md`.
- [ ] **Step 4: Green**, from `smartcontracts/evm`, foreground, outside `capped` (`matrix.sh` puts a local target under
  it; no `anvil` and no copy left): `RPC_SCAAS_TESTNET=http://127.0.0.1:9 COPY=$PWD/../../scratchpad/onchain-copy
  MATRIX_GROUPS="pq pqoff pqzpool" sh script/onchain/matrix.sh local`: the group's line `ok`, its negatives all
  refused as expected, no pool row without a reason; then the whole on-chain run on `local` once (every group), so
  that no other group's row moved. The build is the compile step; G-size (no `src/` change: unchanged); G-fmt;
  G-docs. The runs note committed (`step | commit | rc | counts`, no machine path).
- [ ] **Step 5: Mutants** (`POOL_TASK=29`, through `scripts/mutant_guard.py`; each mutant one `MATRIX_GROUPS="pq
  pqoff pqzpool"` run of `matrix.sh local` under the guard's deadline): `onchain-relayed-exclude-dropped` (the router
  call removed) killed by the note (`mtxPqzPoolExclude` `NO REASON RECORDED`); `onchain-neg-expects-other` (the
  `PoolDenomination(d)` negative expecting `PoolDisabled()`) killed by the negative check; `onchain-fixture-other-token`
  (`D`'s fixture written with `C`'s address) killed by the group's failing entry (`ProofRejected()`);
  `onchain-group-not-scheduled` (`pqzpool` dropped from `sched.py`'s `ALL`) killed by `sched.py self-test`.
- [ ] **Step 6: Commit** `pqz-pool L2 T29: the pool group of the on-chain run`; the record in `pqz-pool L2 T29:
  mutants`.

**Outside this round:** `matrix.sh scaas-testnet` with the group, after the next reset and deploy of the SCaaS testnet
(the owner's call): compiled under `capped`, broadcast under the remote scope as every remote group, its `FUND` row in
`sched.py` set from that run's measured spend (until then `FUND_MIN`). No pool release of kind 5 is published to a
shared chain before the public-wraps plan's B4 (Task 27), so that run lists kind 5's pool rows as not run with that
reason.

**Open items** (named here, not designed around):
1. **The proofs.** The group's pool proofs need Task 9's `entries` stage to take a fixture of the chain's tokens (the
   Codex re-review's open item C-1, "Execution notes") and its scripted calls to cover every call above (each kind,
   both relayer forms, both modes). A call outside its script stops this task at Step 3 with the list; no prover is
   written here.
2. **The copy's engine and image.** `matrix.sh` starts the copy with `engine-pqz-provisional-n2304.json` and
   `scaas/nethermind-pqz:2.2.0-pqz7` (`COPY_ENGINE`, `COPY_IMAGE`), which predate ops 8–15 and the pool schedule; the
   group needs the plugin and schedule Task 28 Step 1 runs. Until the defaults move (every PQ group on that copy, which
   Step 4's whole run checks), the two variables are set to Task 28's by hand, written in the runs note.

**Closes:** the on-chain run's coverage of the pool entries and views (owner 2026-12-09); no PQP row.

### Task 30: The ragequit's fit on a real chain, per depositor kind (owner 2026-12-13)

Listed last, **run after Task 29 and before Task 28 Step 3**, so the review of Task 28 Step 3 and the full CI run
(`ci-full`) of Step 5 cover its commits. It needs Task 17 (`mtxPoolRagequit`), Task 24 (the `OFFCHAIN` entry), Part
U (the deploy sets `mldsa-off` and `mldsa-on`), Task 27's release and Task 29's driver. Like Task 29 it edits nothing
under `src/`, no vector, gas pin, size row or `selector_audit/` row.

**Why.** L1's exit check ([PQP-0053](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053), "After the owner's run")
resolves the ragequit (op 12, [PQP-0030](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0030)) per depositor kind
from bounds: the depositor's authorization enters at the kind's verifier cap, and the typed digest, the key read and
the registry's call around the verifier are counted 0. By that check a hidden-payout ragequit that does not fit for a
depositor kind is refused by the SDK (`AnonExitUnfit`, zero sends) and that depositor exits by the public ragequit,
which fits for every admitted kind; at `n2304-kmax4096` an `msig` with `w` from 10,119,901 to 10,195,070 is over its
`7825-margin` figure and under 2^24, accepted by the owner. (Both are measured since 2026-12-19, PQP-0053: more kinds are
unfit, and the band is wider, from 9,621,129, the owner's since that date.) None of it has met a chain: forge and anvil do not enforce
EIP-7825's 2^24 transaction cap by default, Nethermind does (`eth_call` included). The owner's ruling: after
`mtxPoolRagequit` is built, the unfit cases are checked on a real chain. The SDK side is the L4 plan's Task 32.

**Where.** A local Nethermind chain, started and brought down by the run (Docker with `--memory`; no container left,
also after a failure); **never the live SCaaS testnet**. Two configurations, each its own deploy and its own record:

| Configuration | UA kinds | Node |
|---|---|---|
| `soft` | the deploy set `mldsa-off` (Part U): ML-DSA on the expanded-key cache, Falcon in Solidity | Nethermind without the plugin's precompiles for the kinds |
| `precompile` | the deploy set `mldsa-on`: the five kinds on their precompiles | the local `scaas/nethermind-pqz` copy (`pqz-core/nethermind/chain/copy.sh`), the plugin with ops 8–15 and the installed pool schedule |

The record's rows of a `PRECOMPILE` token price op 12, and a `PRECOMPILE` token has no pool on a node without the
pool rows (PQP-0002). So in `soft` those rows run on the copy with the pool ops and their schedule kept and both
kind flags off (the registry Task 28 Step 1 uses for `poolAssocStep() = 2`), and the node with no plugin at all
runs the `OFFCHAIN` tokens. Each figure set that has ragequit rows (`n2048-kmax1024`, `n2304-kmax4096`) runs on a
copy built at that set with that set's schedule of the record (`2026-12-13-t13-pool-<set>-engine-pqz.json`).

**Files** (under `smartcontracts/evm/`): Create a driver under `script/onchain/` beside Task 29's `pqzpool.py`, using
its deploy, proof source and record writer unchanged (the pool proofs from Task 9's `entries` stage on a fixture
written from the deployed tokens' views, into a `mktemp -d` directory); its self-test; Create
`runs/2026-12-13-pqz-pool-l2-ragequit-fit.txt` (the runs note, one table per configuration and set). The rows it
checks are read from `pqz-core/nethermind/pool-ceilings.json` (its per-kind ragequit rows) and the per-kind bounds
from `pqz-core/nethermind/pool_ceilings.py`; no list of shapes or kinds is kept by hand in the driver.

**Required properties:**
- **The unfit hidden ragequits are refused by the chain.** For every hidden-payout ragequit shape the record lists
  as unfit for a depositor kind (`mldsa87` on the cache in every hidden shape; `mldsa65` on the cache and `fndsa1024`
  in the shapes listed; an `msig` above the shape's limit), a depositor of that kind deposits, a valid proof is
  built at the verifier's maximum proof length for the shape, and the signed `mtxPoolRagequit` is offered to the
  node. The record names, per row, how the chain refused it: the estimate, the `eth_call`, or the send (not
  included), with the node's error, and that the nullifier is unspent after. A row whose transaction is over 2^24
  must be refused for the cap. A row the record lists as unfit that the chain accepts (a shape over its figure and
  under 2^24, whose real gas is below its bound) is recorded with its real gas and reported to the controller; the
  driver does not relabel it.
- **The public ragequit lands for each admitted depositor kind at its worst case:** `mldsa44`, `mldsa65` and
  `mldsa87` on the cache; `fndsa512` and `fndsa1024`; an `msig` at the largest `w` registration admits at the set
  (the `n2304-kmax4096` band 10,119,901 to 10,195,070 included, its upper end landing); in `precompile`, the five
  kinds on their precompiles. Each at the dearest public shape of its hash matrix, in a block of its own.
- **Real gas beside the bound.** For each landed ragequit the receipt's regular and state gas, and the gas of the
  depositor's authorization alone (the registry's capped verify call, read from the transaction's trace), are
  recorded beside the per-kind bound and the shape's figure. A real figure above its bound is a finding for the
  controller; the bound is then replaced by the measured figure (`pool_ceilings.py`'s per-kind figure and the
  regenerated `pool-ceilings.json`, old → new in the commit, `test_pool_ceilings.py`), and every row that moves from
  fit to unfit is named. The overhead counted 0 by the bound (the digest, the key read, the registry's call around
  the verifier) is recorded as measured. A kind the record holds no bound for (Falcon on its precompile) is recorded
  as measured and named as a new row.
- **Positive controls; a negative counts only after its positive answered.** In each configuration and set a fitting
  hidden ragequit lands first (`mldsa44` on the cache and `fndsa512` in `soft`; an ML-DSA kind on its precompile in
  `precompile`), on a token of its own of the refused rows' release, configuration and shape (controller call 31; the
  text here asked for the same token). A refusal counts for the cap only when the
  same call, by a depositor of a fitting kind, landed; a refusal for another reason (`ProofRejected()`,
  `AuthRejected()`, an unfunded sender) fails the row by name.
- **Coverage is counted, not assumed:** the number of rows checked per configuration and set equals the number of
  per-kind ragequit rows of `pool-ceilings.json` for that set (unfit hidden, fitting hidden controls, public); a row
  not run is listed with what stopped it.

Gates per ARCH-POS-0043 as Task 29 (red first, its own tests, its mutants, the build; no `src/` change, so G-size is
unchanged); G-fmt; G-docs. The run is the machine's (ARCH-POS-0032): compiled under `scripts/capped`, foreground,
progress lines per row (`ok N/M`, `FAIL`), addresses and transaction hashes only, full output in a git-ignored log.
Every run records the node image's identity (`docker image inspect`).

- [ ] **Step 1: Write the failing tests** (the driver's self-test, no node): the row list read from a fixture
  `pool-ceilings.json` equals its per-kind ragequit rows (a row added to the fixture appears; none kept by hand); a
  refusal classified for the cap only on the node's cap error (fixture answers: the cap error, `ProofRejected()`, an
  accepted call); an unfit row whose call lands classified `ACCEPTED_UNDER_BOUND`, never `ok`; a refused row
  without its landed control refused `NO_CONTROL`; the gas columns taken from the receipt and the trace, never the
  estimate.
- [ ] **Step 2: Run**; expected red: the driver does not exist.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Green:** the self-test; then the run in `soft` and in `precompile`, at each figure set: every unfit
  row refused and named, every public ragequit landed, every control landed, the gas table complete. The runs note
  committed (`config | set | kind | shape | payout | expected | chain's answer | regular | state | authorization |
  bound | figure`; `step | commit | rc | counts`; no machine path).
- [ ] **Step 5: Mutants** (`POOL_TASK=30`, through `scripts/mutant_guard.py`): `fit-any-revert-is-cap` (every
  refusal counted as the cap) killed by the `ProofRejected()` fixture row; `fit-accepted-unfit-ok` killed by the
  `ACCEPTED_UNDER_BOUND` row; `fit-control-not-required` killed by `NO_CONTROL`; `fit-gas-from-estimate` killed by
  the gas-column test; `fit-row-list-by-hand` (the list no longer read from `pool-ceilings.json`) killed by the
  added-row test.
- [ ] **Step 6: Commit** `pqz-pool L2 T30: the ragequit's fit per depositor kind on a real chain`; the record in
  `pqz-pool L2 T30: mutants`. A finding (a real figure above its bound, an unfit row accepted, a public ragequit not
  landing) stops before Task 28 Step 3 and goes to the controller with the table.

**Closes:** the owner's ruling of 2026-12-13 on the ragequit's unfit cases; PQP-0053's "L2's build replaces the
bound by its own measurement" for the depositor's authorization. No PQP row moves.

---

## Execution notes

- Order: **Part S** first and apart (2 and 3 in either order, then 25, S-end; merged
  into `dev`). Then Task 0, then **Part U** (U1 → U6), then 1 (a stop, and controller call 9's grouping), 4 → 9, with 4b after 4 and before the pqz gate that follows 9 (no task here needs 4b; the L3 plan's Task 1 does), 10 → 22 in order (11 needs 10;
  13 → 16 share the withdraw library; 18 needs 13 and 17), 23 and 24 after 22, 24b after 24, 24c after 24b, 26 after 24c, 27 after 26, 28 last; 29 after Task 28 Step 2, 30 after 29, both before Task 28 Step 3.
- **One pqz gate** (owner 2026-12-14): the full gate runs once, after Task 9, on the final core tree, and covers
  Task 4 (the generator's Solidity outputs, controller call 22), Task 4b (the pool hash of all three sets) and Task
  9's stage. Before it each of those tasks runs its affected steps only; a later edit to a path the gate reads
  restarts it (AGENTS.md "Gate once").
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open questions; it does not
  choose.
- Hand-offs to the public-wraps branch (its branch strategy item 3): B2 takes Task 3's commit (in `dev` with Part
  S); B1 takes Task 7's commit; B4 and B6 take Task 27's (B6 reuses its publish-order check).
- **Tracked, not done here:** the public-wraps plan still names "unplanned L2 tasks" and the L0 plans as the pool's
  state; its edit (the task numbers above, B2's remainder as the Prerequisites state it) is made on its own branch
  `public-wraps-plan`. The L0 / L1 plan's addition (Prerequisites: Task 4's flag) is made on its branch likewise.
  Both are open items of this plan until those branches carry them; Task 0 checks the flag in code.
- **Open items from the re-review of 2026-12-09** (adjudicated, not settled there): (1) the bounds file, settled as
  to its name: the Merkle hash plan's Task 12 is built (branch `pqz-anonymity-build`) and the file is
  `pqz-core/nethermind/pool-evm-bounds/bounds.json`, generated by `bounds.py` beside it from its forge harness and
  read by `pqz-core/nethermind/pool_ceilings.py`; Task 26's Files and Step 4b name it. What stays open is how L2's
  figures enter it: fix-round question 2. (2) F-5, settled by Part U (review of 2026-12-13,
  L-10): the `poolAssocStep() = 2` token runs on a registry whose `mldsa65` verifier is the cache path (the ML-DSA
  flag off, Task U3), whose zero `PRECOMPILE()` word gives 2; Task 28 Step 1 requires the row.
- **Open item from the Codex re-review of 2026-12-09** (C-1): whether Task 9's `entries` stage, written for the forge
  fixture, takes a fixture file of the chain's tokens with no change is known only once Task 9 exists; Task 9 states
  it as the stage's property. If it cannot, the fallback is an example beside `pqz_prove` (outside `ffi/src`, no gate
  step reads it), and Task 9's "the only file under `pqz-core/` this plan edits" then names it.

## Out of scope, with the reason

| Item | What this plan builds of it | What stays out, and why |
|---|---|---|
| PQP-0010, PQP-0011 | their Solidity side: the hash libraries and their KATs (Task 4); two core changes carried here: the generator's contract-only outputs (controller call 22) and the all-sets constants with the hash export (Task 4b, PQP-0126) | the rest of the generator, the constants and the Rust side: L0, the [L0 / L1 plan](2026-12-02-pqz-anonymity-l0-l1.md) |
| PQP-0040, PQP-0041 | their Solidity side: the 192-byte header and the 31 opTag constants, tested against `stmts.json` (Task 9); each relation's body in its entry's task | the statement builder and decoder in `pqz-stmt`: L0 |
| PQP-0012, PQP-0052, PQP-0111 | nothing | L0; PQP-0012 (the SIS hash) is PLANNED |
| PQP-0050, PQP-0051, PQP-0053 | nothing (consumed: ops 8–12 and 14, op 15, op 13, the prices) | L1, the same plan |
| PQP-0062, PQP-0063, PQP-0095 (D-V) | nothing | the verifier service, a side service with its own spec and round (ARCH-POS-0035, ARCH-POS-0039) |
| PQP-0094, PQP-0095 (D-N), PQP-0106 | the node rows its equality tests read: both `gov_router` rows (Task 2), the `TokenConfig` row with `mode` required (Task 3), the registration rows (Task 25), each pool entry's row (Tasks 10 … 22) | the job kinds, the relayer's checks, the pool services and the reads of NODE-JOB-0030: the node's own round |
| PQP-0064, PQP-0090, PQP-0112 … PQP-0115, PQP-0126 | the create-token and registration builders' byte moves in `ua-rs` (Tasks 3, 25) | L3 `ua-rs`, built after L2 |
| PQP-0091 … PQP-0093, PQP-0096 … PQP-0105, PQP-0116 … PQP-0118 | the SDK's create-token and registration builders' byte moves (Tasks 3, 25) | L4, the SDK |
| PQP-0121 … PQP-0123, PQP-0125 | nothing | L5 – L7 |
| PQP-0108 | nothing | other families: PLANNED, each in its own PQZ round |
| PWR-0001, PWR-0002 | the PQZ half, as PQP-0001 and PQP-0002 (Tasks 3, 6, 7); the node's `mode: missing` refusal (Task 3) | the SDK's request naming, `AUDITOR_BLIND_TO_POOL` and the SDK's read of `poolOn()`: public-wraps B2 |
| PWR-0016 | the publish order on-chain, in the release's `validateEnv` (Task 24b); the deploy script's publish-order check for kinds 4 / 5, the off-chain layer (Task 27) | its vectors (`public_wraps.json`, `public_wrap_config.json`) and the kind 3 side: the public-wraps plan |
| PWR-0003 … PWR-0015, PWR-0017 … PWR-0019 | nothing | the public-wraps plan; it waits for this release (PWR-0011) |
| ZAP-0001 | the field `zetherPool`, its struct and its rules on a release that builds no Zether pool, on every kind (Task 3) | the Zether pool's resolution and `poolOn()`: the Zether L2 plan |
| ZAP-0025's relay (CTR-GOV-0034) | `mtxZetherPoolExclude`, its vectors, gas rows and node row (Task 2) | the Zether token's `poolExclude` and its selector pin: the Zether L2 plan |
| ZAP-0054 | the whole contract part, both families (Task 25) | its seed path and wallet rules: L3 / L4 of each design |
| every other ZAP row | nothing | the Zether L2 plan; PQZ ≠ Zether |

## Appendix: every PQP row of the contract spec, and its task

| Row | Subject | Task |
|---|---|---|
| PQP-0001 | the property, three states, field order | 3 (field, encoding, both designs' fields; Part S), 6 (resolution, `poolOn()`) |
| PQP-0002 | creation checks, eligibility, the probe | 6; the sink and `poolAssocStep` rows 7 |
| PQP-0003 | fixed at `initialize`: `π`, sink pointer, `poolPsid`, form (`POOL_MERGED_WITHDRAW`), `poolAssocStep` (its read) | 7 (`π` 5); the flag checked in 0; the headroom condition 26 |
| PQP-0004 | namespace and code | 5 (namespace, layout pin); `closureLibs` with each library's first link (6, 9, 10, 13, 17, 21), the release pin 27; the library cut and the rows' groups measured in 1 |
| PQP-0005 | the sink, its key, reserved ids, sink records | 7 (key, check), 10 (records, reserved ids on op 1, op 7, `mtxShield`), 13 (payouts and fee recipients), 27 (the deploy's store) |
| PQP-0006 | the pool constant | 5 |
| PQP-0007 | the note tree, capacity, the lazy insert on both paths, `PoolMerkleHashFailed()` | 5 (`APPEND`, the differential, the stand-in); the path a token takes 11; the `PATH` uses 18; `TreeFull` per entry 10, 12, 13; the real op 28 |
| PQP-0008 | digests, salt words | 4; per entry 8 |
| PQP-0009 | records and accounting | 5 (layout); 10 … 19 (each record); 23 (the ledger) |
| PQP-0020 | hidden deposit, step 1 | 10; `OFFCHAIN` and opening rows 24 |
| PQP-0021 | hidden deposit, step 2 | 11 |
| PQP-0024 | public deposit | 12 |
| PQP-0026 | public withdraw | 13; with the link 16; with `A1` 18 |
| PQP-0027 | merged hidden withdraw; the packed wire form | 14 (the entry, the decoder); the form's other users 15, 16, 17 |
| PQP-0028 | two-step hidden withdraw | 15; the link 16; the regulated recheck 20 |
| PQP-0029 | the link transaction | 16 |
| PQP-0030 | ragequit, the cooperative exit | 17 |
| PQP-0032 | `LINEAGE` | 13 (withdraw fields), 17 (ragequit); the relation is L0's |
| PQP-0033 | `CREATOR` | 13 (`vMemo`, pass delivery), 17; the relation is L0's |
| PQP-0035 | the auditor on hidden outputs | 14 |
| PQP-0036 | the auditor link | 16 (contract); the auditor tool's read rule is L3's (PQP-0112) |
| PQP-0037 | exclusion | 18 |
| PQP-0038 | `NAMED_ASP` | 19 (contract); witness lists and wallet states are L4's |
| PQP-0039 | no on-chain resend | 21 (no selector); the off-chain resend is L3 / L4 |
| PQP-0042 | views and events | 21; the creation views 6, 7 |
| PQP-0124 | relay paths and allow-lists | each entry's row with its entry (10 … 19); the table both ways, the batch refusal and the node's equality 22 |
| PQP-0060 | who verifies | 9; per entry 24 |
| PQP-0061 | the verdict, statement views | 9 (verdict); each view in 10 … 17; the four views that take a packed field 14 … 17 |
| PQP-0070 | admission | 20; the association insert 18 |
| PQP-0071 | what the issuer keeps and loses | 20 (tests); its limits are stated text |
| PQP-0080 | payment KEM record, family 2 | 25 (Part S; both families) |
| PQP-0081 | the delivery record | 12 (record), 13 (a pass), 10 (step 1); sealing is L3's |
| PQP-0108 | other families | out of scope: PLANNED |
| PQP-0109 | type strings and typehashes | 8; `UAPqzPoolDepositHidden`'s typed-op row 10 |
| PQP-0110 | the exclusion through the router | 2 (router, both node rows; Part S), 18 (token, pins) |
| §10 | gas | 26, 28 |
| PQP-0119, PQP-0120 (overview) | vectors' forge reader; release, deploy, gas rows | 4 … 24 (readers); op 13's source 1 in 5, source 2 in 9; 26, 27, 28 |

## Open questions, each with its answer (2026-12-06)

Every question below is answered in the table under the list, by its number. Kinds: **(a)** a clarification written
into the spec at the rule named, marked "clarification 2026-12-06, from the L2 plan" (those that move a rule's text
are listed in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-06; controller, the owner may override);
**(b)** the owner's, still open, the spec unchanged; **(c)** answered by a ruling made after this plan was written. A
task follows the spec as it now reads.

1. **Sizes before the plan.** The overview's §2 says the libraries' and faces' bytecode "are measured before a plan
   is written". Nothing is measured. Is Task 1 (a sketch, then a stop) accepted as that measurement, or is the
   measurement wanted before this plan is approved?
2. **Who moves `ConfidentialConfig` in the other layers.** PQP-0001 says the node's STRUCTS row, the `ua-rs` and SDK
   builders and the create-token vectors "move once, with that release"; the public-wraps plan's Task B2 moves
   `mode` in those layers after its B1. This plan moves the encoding in Task 3 and leaves B2 the SDK's request
   naming and warning. Is that the split? And does the public-wraps B1 shrink to its tests (its own open point 2)?
3. **Shared with the Zether L2 plan:** the payment KEM record (PQP-0080 is ZAP-0054's), the router release with both
   ops (CTR-GOV-0034) and the `zetherPool` field's struct. Which round builds each? This plan builds each one if it
   is not in `dev` at Task 0.
4. **PQP-0002's eligibility lists both "its set has a pool (`PqzSet.HAS_POOL`)" and "the release publishes the pool
   verifier set (the set's pool ids in its `PqzSet`)".** At a set with a pool, can the second be false in a release
   that has the field? If not, is one read of `HAS_POOL` the whole check, or is a separate check of the two ids
   wanted?
5. **`ConfigFieldForOtherKind(uint8 field)` takes a number.** PQP-0001 names the error for `pqzPool` on another kind,
   for `mode = 2` in `zetherPool` on a PQZ kind, and for `CUSTOM` before the pool is built, but gives no number for
   either field.
6. **`PoolConfigInvalid(uint8 field)` numbers.** PQP-0002 gives the number for `mode` (1), for `CHAIN_DERIVED` with
   `LINEAGE` (4) and for the Cauchy case (2). For `CHAIN_DERIVED` on kinds 4 / 5, the three `aspUA` cases and
   `auditorLink` with `auditorMode = NONE` the plan assumes the 1-based position of the field named; confirm. The
   order between "`associationMode > 2`" (field 5) and the `LINEAGE` case reported as field 4 is taken as listed.
7. **How the merged form's set list is read.** PQP-0003 names two sets (`n2304-kmax4096`, `n2048-kmax1024`), and the
   calibration may remove one "before the first build"; PQP-0002 says a set is never read by its name. Is the list a
   generated `PqzSet` constant (a `gen_set.py` change, which moves `SET_DIGEST` and restarts L0's gate) or a
   comparison in the contract?
8. **Where the sink pointer sits in "the release's environment".** The env has `deps` with one PQZ entry today
   (`validateEnv` requires exactly one). The plan proposes `deps[1]`; the spec names no slot.
9. **`poolAssocStep()`:** which registry read tells "the ML-DSA precompile or the Solidity verifier" (PQP-0003 cites
   CTR-UA-0023 but names no view), and what does the view answer on a token that is not `CHAIN_DERIVED`?
10. **L0's proof fixtures and the token's state.** A forge test reproduces a statement byte for byte only if the
    token sits at the fixture's address and `chainUid` and its tree holds the fixture's leaves. The L0 / L1 plan does
    not say that its fixtures (Tasks 18, 20) describe a state reachable through the token's entries. Is that
    required of L0, or do the forge tests set state directly?
11. **The node's allow-list rows.** PQP-0124 and CTR-GOV-0034 give the node rows to the node's round; AGENTS.md asks
    that the node's lists equal `selector_audit/<Contract>.json` both ways. If the node's equality test goes red when Task 2 or
    Task 22 moves the JSON, which round adds the rows?
12. **The delivery record's sentinel.** PQP-0009 writes `leafIndex = 2^32 − 1` while a hidden deposit is in the sink;
    PQP-0007 makes `2^32 − 1` a valid leaf index. The two meet only at the tree's last leaf; is another marker wanted,
    or is the deposit record's `status` the stated disambiguation?
13. **PQP-0026 checks "the delivery well formed" after the proof**, PQP-0020 before the effects and before nothing
    costly. The order is followed as written; is the withdraw's order intended (a malformed delivery is refused only
    after the verification is paid for)?
14. **PQP-0120's catalogue release names "one hash library per set and `hashMatrix`"**; a token of one set links
    both matrices' libraries only if a single implementation serves both `hashMatrix` values. The plan links both
    into each kind's release (the matrix is a creation option, PQP-0001). Confirm, since it doubles the hash code in
    every kind's link closure.
15. **The `UARegistry` size against the payment KEM record** (237 B to its line, 542 B in `UARegistryAuxLib`; the
    sketch measured 1,721 B over on the face with every entry declared, in a fourth library). Which lever?
16. **Face or body module for the pool's entries** (review A-1). The faces and modules are generated from
    `entries.json`, where every entry has a group; CTR-TOK-0030 puts bodies in modules, PQP-0004 puts the pool's bodies in
    libraries. Which group does each pool row take?

### Answers

| # | Kind | Answer | Where | Tasks |
|---|---|---|---|---|
| 1 | (c) | Ruled (owner 2026-12-06): Task 1's sketch and stop is accepted as the measurement the overview's §2 asks for before a plan | [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) Change of 2026-12-06 (owner); overview §2 | 1 |
| 2 | (c) | This plan moves both pool fields of `ConfidentialConfig` in every layer, in Task 3's one commit (owner 2026-12-05: the shared pieces are built by the PQZ contract layer first). The public-wraps plan's B1 is left with its tests on the built release and B2 with the SDK's request naming, the warning and the SDK's read of `poolOn()` (the node's `mode: missing` refusal lands in Task 3; review X-7); B2 waits for Task 3's commit; that plan is edited on its own branch | [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) Change of 2026-12-05; [PQP-0001](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0001) | 3 |
| 3 | (c) | This plan builds all three: both pool fields (Task 3), the router release with both exclusion ops (Task 2) and the payment KEM record (Task 25). The Zether L2 plan consumes them. "If it is not in `dev` at Task 0" no longer decides who builds. They are Part S: their own branch, gate and merge ahead of Task 0, and that merge is the Zether plan's prerequisite (review X-1) | the same Change | 2, 3, 25 |
| 4 | (a) | One read of `HAS_POOL`; the ids are not compared. "A release without the pool ids" is the release that carries the field without building the pool | [PQP-0002](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0002) | 6 |
| 5 | (a) | `ConfigFieldForOtherKind(4)` in every case: the number is `TokenConfig`'s group, and 4 is `conf` | [PQP-0001](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0001) | 3, 6 |
| 6 | (a) | The field's 1-based position, as assumed: 5 for `CHAIN_DERIVED` on kinds 4 / 5, 6 for each `aspUA` case, 7 for `auditorLink`, 8 `denominations`, 9 `maxFee`; the two stated exceptions stay; the list's order is the checks' order | [PQP-0002](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0002) | 6 |
| 7 | (a) | A generated flag `PqzSet.POOL_MERGED_WITHDRAW` from `set.toml`, added in L0's `gen_set.py` change (L0 / L1 Task 4: Prerequisites); contract-only: inside `SET_DIGEST`, outside the id-digest rows and the Rust and C# outputs, so a later flip needs `gen_set.py --check` and the forge matrix, no pqz gate (review A-7); no comparison of names in the contract | [PQP-0003](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0003) | 0, 7 |
| 8 | (a) | `deps[ENV_PQZ_POOL_SINK]`, index 1, as controller call 3; `validateEnv` accepts one or two dependencies, under the cap (its move to 5 is the Zether plan's Task 13, owner 2026-12-06; no task here touches the cap) | [PQP-0005](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0005) | 5, 7 |
| 9 | (a) | `registry.verifierOf(mldsa65)`, then that verifier's `PRECOMPILE()`: 1 iff the verifier is non-zero and the call succeeds with exactly one non-zero word; every other outcome 2 (no verifier, no getter, a failed call, the zero word); `UAStore.noPrecompile` is not the read (review A-6); 0 on a token that is not `CHAIN_DERIVED`, nothing read | [PQP-0003](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0003) | 7, 18 |
| 10 | (a) | Not required of L0, and not read from L0: the entry-bound rows are made in two steps (controller call 5; review X-6): a forge test writes `entries-fixture.json` from the token's own state, the stage `entries` of `pqz-pool-vectors` (written in Task 9 under the `test-hooks` rule, its fixture a schema; review R2-6) writes `entries.json`, and the entry tests replay it through the token's entries | [PQP-0119](../specs/2026-11-30-pqz-anonymity.md#PQP-0119) | 9, 10–19, 24 |
| 11 | (a) | The commit that moves `selector_audit/<Contract>.json` or `typed_ops.json` adds the node rows the node's equality tests read (`typed.rs` row, `guard.rs` rule); the node's round keeps the job kinds and NODE-JOB-0030. So Task 2 adds both `gov_router` rows, each entry task its row, and Task 22 checks the table both ways; one rule for both designs (ZAP-0084, CTR-GOV-0034's Change of 2026-12-06; review X-5) | [PQP-0124](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0124) | 2, 22 |
| 12 | (a) | No other marker: a deposit's delivery reads its leaf from the deposit record (`status`, `leafIndex`); only a change's delivery (`depositNo = 2^64 − 1`) carries its own leaf index, `2^32 − 1` included | [PQP-0009](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0009) | 10–13, 21 |
| 13 | (a) | Changed: the delivery check runs before the statement and the proof, as in PQP-0020 and PQP-0024 | [PQP-0026](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0026), ARCH-POS-0031's Change of 2026-12-06 | 13 |
| 14 | (a) | Confirmed: both hash libraries of the set in each kind's link closure, deployed once per set and shared by the four kinds | [PQP-0004](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0004) | 4, 6, 27 |
| 15 | (c) | Ruled (owner 2026-12-06, after the sketch): a fourth registry library is allowed (a Change to the trio ruling); the registry code is rearranged and optimised so that `UARegistry` and its libraries fit their current lines, no line raised; `paymentKems` stays at registration, the full set, no field dropped. The views are not merged (a spec change ZAP-0054 does not allow) | `decisions.md`, the Change of 2026-12-06 under the registry-trio ruling (CTR-TOK-0024's entry); [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) | 25 |
| 16 | (c) | Ruled (owner 2026-12-06): every pool row is in group `O`, a body module of its own per kind (`<Kind>O`, id 13); the face keeps declared forwarders only; not N, not K. Task 1 measures that one shape; a face or an O module over a line goes to the owner with the numbers, no other lever | CTR-TOK-0030's Change of 2026-12-06; controller call 9 | 1, 6 … 22 |

**Nothing is left open with the owner.** Two stops remain in the tasks and go to the owner only with numbers: Task
1 (a face, an O module or a library over its line in the sketch) and Task 25-0 (the room is not found). One more rule moved with these answers, from the Zether
plan's question on paging: a paged view with `count > 100` reverts `PageTooLarge(uint256 n)`
([PQP-0042](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0042); Task 21).

## Open questions of the fix round (2026-12-12)

Two places where the spec is silent or differs from a built artefact; the first is closed by the owner, the second
is not answered here and names the task it stops. No ruling is reopened by either. A third, of the re-review of
2026-12-13 (R-1), is a sentence of an owner entry and stops no task. A fifth, of 2026-12-16, is closed by the owner the same day
(option (a)).

1. **Closed (owner 2026-12-13): option (a).** The unreachable per-view unused-bit test goes; an assertion over
   `PqzSet` replaces it (PQP-0027, PQP-0061; Task 14's property 2 and `packed_no_unused_bit_assert`), a forge assertion
   at every set with a pool since controller call T14-1 (b') (2026-12-14, under the owner's delegation), not a
   compile-time one.
   Tasks 14 to 17 no longer wait on it. The question as it stood:
   **The unused-bit check has no reachable case** ([PQP-0027](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027),
   [PQP-0061](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0061)). The spec has three checks on a packed field: its length, every coefficient `< q`,
   and "a bit of a field that belongs to no coefficient is zero (`PoolNotCanonical()`)", and it says the stream has
   no such bit at the three pool sets (`PACK_BITS` even, the counts multiples of 4). PQP-0061 still asks for the test
   of "a non-zero unused bit" at each of the four views. A field of exactly its stored length has no bit to set, so
   the test cannot be written and a mutant that drops the check survives. Options: **(a)** no run-time check; a
   compile-time assertion over `PqzSet` that `N·PACK_BITS` and `16·PACK_BITS` are multiples of 8, so a set with such
   a bit does not build, and the spec's test is that assertion's; **(b)** the check is written for any width and
   tested through a harness that calls the decoder with a synthetic width, the token's own calls never reaching it;
   **(c)** the spec's text drops the check and its test at these sets (a wording fix by the spec's writer), and a
   set that needs it brings it. Stops: Task 14 (the decoder), and with it the packed rows of Tasks 15 to 17.
2. **Closed (controller call 24, 2026-12-17, under the owner's auto-run grant; owner: no): options (a) and (i).**
   Task 26 Step 4b no longer waits. The question as it stood:
   **How L2's measurement replaces the bounds** ([PQP-0053](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053), "The codec before L2 exists": "L2's
   build replaces the bound by its own measurement"). The built file
   `pqz-core/nethermind/pool-evm-bounds/bounds.json` is generated: `bounds.py result` writes it from its own forge
   harness's figures, with the harness's commit, a `measured` part, an `allowance`, a `worst` case and a
   `justification` per item, at `n2048-kmax1024` and `n2304-kmax4096`; `bounds.py --check` requires every item
   `pool_ceilings.py` reads. Each item is an interval inside a transaction (from the entry's first check to its last
   storage write, without the intrinsic gas, the calldata and the op's price), which a pin of a whole transaction
   does not give. Nothing built or specified says how an L2 figure enters the file or how L2 measures the same
   intervals. Options for the entry: **(a)** `bounds.py` gains a mode that reads a figures file Task 26 writes and
   emits `bounds.json` with L2 as each item's source, the harness kept as the record before L2; **(b)**
   `pool_ceilings.py` reads an L2 file in place of `bounds.json` where one is present, and `bounds.json` stays the
   harness's; **(c)** Task 26 points the harness's subject at the built libraries, so `bounds.py run` measures L2's
   code and the file stays generated as it is. Options for the intervals: **(i)** Task 26's tests meter the same
   intervals around the tree library's and the decoder's calls, as the harness does; **(ii)** the figures are
   derived from the transaction pins by subtracting the intrinsic gas, the calldata and the prices. Under (a) and
   (c) Task 26 edits a second file under `pqz-core/`, which Task 9's "the only file under `pqz-core/` this plan
   edits" then names; no gate step reads either. Stops: Task 26's Step 4b only; its pins do not wait.
3. **Closed (owner rulings 2026-12-14): ARCH-POS-0038's sentence on the publish order.** The entry's Change of
   2026-12-14 and [PWR-0016](../specs/2026-12-04-public-wraps.md#PWR-0016) state the order by the release's env and
   the chain's precompile: an env that names no verifier, after the sink pointer check (a chain without the
   precompile publishes under the zero-dependency env, which keeps PQP-0060's offer and
   [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); an env that names a verifier on a chain with this set's
   precompile, after the pool schedule; the same env on a chain with no precompile or another set's, refused
   `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`; a precompile that could not be read, refused `PUBLISH_PRECOMPILE_UNREAD`.
   Since the owner ruling of the same day the precompile's rows are also enforced on-chain, by the release's
   `validateEnv` (Task 24b); the off-chain check binds the repository's harnesses (Task 27).
   Task 27's `test_publishOrder_noPrecompile_pointerOnly` became `test_publishOrder_envVerifierNoPrecompile_refused`.
   Asked by the re-review of 2026-12-13 (R-1), whose proposed Change (published after the sink pointer alone on a
   chain without the precompile) was not taken.
4. **Closed (controller call 22, 2026-12-14, under the owner's auto-run grant; owner: no): option (a).**
   `gen_pool_hash.py` writes `IV0` … `IV5` into both Solidity outputs at every set (zeros in the stub), a
   contract-only output; the Rust outputs, the pool ids and every vector stay byte-identical (`gen_set.py --all
   --check`, a byte compare before and after); a second `pqz-core` edit beside Task 9's `test-hooks` stage, so the pqz
   gate runs once, after Task 9, as a post-check. Task 5 met the same gap for PQP-0007's empty subtrees `z_0 … z_32`
   (code constants per set and matrix, read by the Solidity insert and by `nodeAt`): applied in the same class, the
   generator writes them into the same outputs as `bytes Z` (33 digests of 8 `be8` words; empty in the stub), every
   other output byte-identical, recorded here for the owner (controller call 22's class, not a new call). The question
   as it stood:
   **The sponge's IV has no Solidity output** (Task 4, 2026-12-14). PQP-0011's `H_tag` and `C_tag`
   put `IV + dom` in capacity words 10–15; the IV is per set and matrix, written by
   `pqz-core/params/sets/gen_pool_hash.py` into the Rust outputs (`pool_hash_{mds,p2}.rs`, `IV`) and the vectors
   (`hash-{mds,p2}.json`, `constants.IV`), but not into the Solidity libraries `PqzPoolPermMds` / `PqzPoolPermP2`
   (only `Q` and `permute`). Task 4's `sponge` and `tcompress` cannot be written without it: a hand-written copy per
   set is a reproducer of a generated row (PQP-0119), and the generator is read by the pqz gate (`gate.sh`'s rust
   step runs `gen_set.py --all --check`, which imports it), outside Task 9's "the only file under `pqz-core/` this
   plan edits". Options: **(a)** `gen_pool_hash.py` writes `IV` (six `uint256` constants) into both Solidity outputs at
   every set (zeros in the stub), a contract-only output like `POOL_MERGED_WITHDRAW`: the Rust outputs, the pool ids
   and every vector byte-identical; the pqz gate re-run once, a post-check, on the tree after Task 9's stage;
   **(b)** a generator outside `pqz-core/` reads `hash-*.json`'s `constants.IV` and writes a per-set Solidity file that
   `lanes.sh` installs beside the permutations; **(c)** the hash library reads the IV from storage set at deploy. Stops:
   Task 4's `sponge` and `tcompress`; with them Tasks 4 → 9 as ordered (Execution notes).
5. **Closed (owner 2026-12-16): option (a)**, recorded in
   [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md#verifier-kinds-2026-12-16)'s rulings (R1): `REST` is a per-set
   `set.toml` key generated into `PqzSet.sol` only, a contract-only output (every Rust and C output, id and vector
   byte-identical, proved by a byte compare before and after), the affected steps run, and one pqz gate run later as a
   post-check that blocks nothing. Task 24c's Step 3 no longer waits. The question as it stood:
   **How `REST` enters the build, and the pqz gate** (Task 24c;
   [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md#verifier-kinds-2026-12-16)'s Change). The verifier's bound needs
   one figure per parameter set, and the only per-set Solidity source is the generated `PqzSet.sol`, so the figure
   is a new `set.toml` key written by `gen_set.py`, as `debit_min_gas` is. That is an edit to set parameters and to
   a file the pqz gate reads, after the one gate of this round has run. Options: **(a)** controller call 22's class:
   a contract-only output, every Rust and C output, id and vector byte-identical (`gen_set.py --all --check` and a
   byte compare before and after), the affected steps run, and the pqz gate re-run once as a post-check that blocks
   nothing; **(b)** the full gate restarted and waited for, as for any set-parameter change; **(c)** no per-set
   figure: one figure for all sets, the largest set's, in the token's source (no generator edit, no gate; it
   refuses at the cheaper sets shapes that fit there, and the ruling's "per set if it differs" is not met).
   Recommended: (a). Stops: Task 24c's Step 3.
