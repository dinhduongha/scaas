# The lean PQZ verifier service (`scaas-pqz-verifier`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the lean verifier service of the [verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md)
(`VS-n`) in the crate `scaas-pqz-verifier`: the authenticated request in JSON and ABI, the nine checks, one durable
record per request, the direct routes, the mailbox behind one store interface, an `msig` member's part, the pool
entries; and the service's part of the [verdict wire fixture](../specs/2026-12-08-verdict-wire-fixture.md) (S5,
`VWF-n`): the one file the SDK and the node read.

**Architecture:** the service stays its own crate and binary, a side service
([ARCH-POS-0039](../../decisions/ARCH-POS-0039.md)), never linked into `scaas-node`. It verifies a proof and signs the
verdict; nothing else. The contract is the authority: the service checks only what, unchecked, would let it sign a
verdict the token accepts although it is wrong. Requests and results are plain named fields. A store is an adapter
behind one interface; the quota is a hook, none by default. The built pieces stay and are reused: the node list and
its two policies (`src/chain.rs`, `on_nodes`, `agree`), the token check (`Service::token`), the key checks
(`Service::check_key`, `rreg_message`), the disclosure's leg owner (`leg_owner`), the digests (`verdict_digest`,
`registry_domain`, `verdict_auth_digest`), the verdict keys behind the seam `VerdictSigner` (`src/key.rs`), the HTTP
bounds (`src/http.rs`), the probe.

**Tech Stack:** Rust 1.100.1 (root `rust-toolchain.toml`), alloy 2.6, axum 0.8, tokio, `scaas-rpc` (features `evm`,
`node-internal`), `pqz-ffi` and `pqz-offchain` (one `set-<set>` per build); Python 3 stdlib (the mutant runner);
anvil and forge for the opt-in local chain tests.

**Spec:** the [verifier-service spec](../specs/2026-11-30-pqz-verifier-service.md) (the authority; its lean rewrite
of 2026-12-01, the first form in [history](../../history/2026-11-30-pqz-verifier-service-v1.md));
[CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md) with its Changes; S5, the
[verdict wire fixture](../specs/2026-12-08-verdict-wire-fixture.md) (VWF-0001 … VWF-0005, VWF-0011, VWF-0012);
[attested-verify](../specs/2026-11-06-attested-verify.md) (today's `OFFCHAIN` mode and the built route);
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6, for the form of a refusal list). Read only to name what
they consume: the [PQZ L4 plan](2026-12-09-pqz-anonymity-l4.md) (Task 1, Part F), the
[PQZ L3 plan](2026-12-09-pqz-anonymity-l3.md) (Task 21) and the
[PQZ node spec](../specs/2026-12-08-pqz-anonymity-node.md) (§4, §7). The specs are not reopened here: a task cites a
rule by its id and restates only the values a test asserts.

**Status:** PLAN, not started; written 2026-12-09 and brought to the code of `dev` at `086167e43` on 2026-12-27
("State on 2026-12-27" below); not reviewed. Of the lean service only pieces compiled for tests exist; today's
`scaas-pqz-verifier` (the route `POST /v1/pqz-verdict`, unauthenticated, and its probe) is BUILT. Everything this plan
builds is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ only: Zether has no verifier service.

**Branch:** `pqz-verifier-service-build`, its own worktree from a `dev` that holds Zether L6 and the second part of
the PQZ pool's L4 round (owner 2026-12-27; `scripts/vendor.sh link <main checkout> core kat research`, then `check`).
Commits local, staged by explicit path, `git commit --only -- <paths>` (`rtk proxy git …` where the hook rewrites),
`git diff --cached --name-only` read before each commit, the session's attribution lines, no `Signed-off-by`. No push
and no merge: the owner says so.

**What it builds, and what it does not.**

| Builds | Does not build (who does) |
|---|---|
| S5's file for today's route, its generator with `--check`, the service's reader test (VWF-0001 … VWF-0005) | the SDK's and the node's readers (VWF-0006 … VWF-0010: L4 Task 1, the node's round) |
| the request and the result in JSON and ABI, the request row and the result row, strict and bounded (VS-0001, VS-0005, VS-0007, VS-0010) | a client's request builder, its bound on an answer (the SDK, the node) |
| `requestId`, the request digests (`PqzAuth`, `PqzTaxAuth`, `PqzVerifyRequest`), the service's reader of `smartcontracts/vectors/pqz/verify_request.json` (VS-0002, VS-0003, VS-0080) | the file and every row of it (`clientkeys`' vector script, its one writer); the pool-class `PqzVerifyRequest` rows and `requestId` in `clientkeys` and `ua-rs` (L3 Task 21, owner ruling Q4) |
| the nine checks and the record (VS-0011, VS-0018, VS-0023), the quota hook (VS-0024) | any check of what the token refuses by itself (VS-0018's last paragraph) |
| the direct routes (VS-0020 … VS-0022) | what a client asks, retries or keeps (PQP-0096 … PQP-0105: L4 Part F) |
| the store interface, two adapters and its conformance suite; the signer's mailbox (VS-0030 … VS-0036) | a backend of a third party (Cloudflare, Supabase, Arweave): later adapters, specified nowhere (VS-0036) |
| an `msig` member's part (VS-0050, VS-0051, VS-0055) | the assembly of k parts (L3 Task 21's function; its `eth_call` check, L4 Task 22) |
| the pool entries of VS-0003's map (ops 8 … 12, 14, 17, and step 1) | `pqz-offchain`'s pool verify (L1 Task 23), the views and the tokens (L2), the proofs (L0, L3) |
| the lean rows of S5's file in both encodings (VWF-0012) | the node's job API fixture (S5 §9: the node's to specify) |
| the old route's authenticated form (VS-0020, R11-2) | the two built callers' new body (`scaas-rpc` with `scaas-sdk`, `scaas-node`): open point 1 |
| a service that starts for a landing run: the binary, its example configuration, a signer with a mailbox on a `dir` store, an `msig` of members (Task 18) | the landing of `OFFCHAIN` pool tokens through the SDK, the service and the chain: the round "OFFCHAIN pool landing", right after this one ([its section](#the-next-round-offchain-pool-landing)) |
| as an option, the link proof store (Task 21) | the auditor's reader that may ask it (the payment-from-state plan) |

## State on 2026-12-27

Read at `dev` `086167e43`. **Order** (owner 2026-12-27): the lean routes are built, for the pool too, right after
Zether L6 is in `dev`; then `OFFCHAIN` pool tokens are landed through the SDK, the service and the chain on a local
copy, in a round of its own right after this one ([its section](#the-next-round-offchain-pool-landing)); this round
closes without it. The branch starts from a `dev` that also holds the second part of the PQZ pool's L4 round (PR #197,
merged since: `dev` `6044ce0a5`, where the review of 2026-12-27 read the code): it changes `SS/lean.rs` and
`SS/wire.rs`, adds a tenth lean request row to `V/verdict_wire.json` and adds `V/verify_request.json`. Task 0 reads
every line of this section again on that base; a line that no longer holds is corrected in the entry record, not
assumed.

**The layers this plan consumes are in `dev`:** L0 and L1, L2, L3, and the first part of L4. Part F waits for no layer
any more.

| Task | State | Left to build |
|---|---|---|
| 0 | not done | as written |
| 1 | built under other names: `V/verdict_wire.json` exists (18 requests, 9 request refusals, 3 answers, 34 error bodies); its generator and its reader are tests of `SS/wire.rs` (an environment switch writes the file, every test run compares its bytes); the vectors' README row and the refusal script's lines exist; the SDK's and `scaas-rpc`'s readers exist | Step 5's mutants; the tests of Step 1 that exist under no name (Task 0 lists them); no separate `--check` step is needed |
| 2 | partly, compiled for tests only (`SS/lean.rs`): the strict JSON head, the decimal strings, the result writer in JSON and ABI, the ABI encoder of step 2 | the ABI reader with its re-encode check, the `UASig` bounds, the depth bounds, the body bound with the pool's proof bound, the store rows; the module out of `cfg(test)` |
| 3 | partly: `requestId` of step 2 in the crate's tests; `ua-rs` and `clientkeys` hold `requestId` and the ABI form (L3); `V/verify_request.json` is in `dev`, written by `clientkeys`' vector script: three `payments` rows (ops 1, 7, 16) with the request, `requestId` and the ABI form, no digest | the digests in the service (`PqzAuth` with its three auditor words, `PqzTaxAuth`, `PqzVerifyRequest`; no `authDigest` there today), each held to a known answer that exists, and the service's reader of the file |
| 4 | not done; `CHAIN_MISMATCH` and `STATEMENT_LENGTH` exist on the old route | as written |
| 5 | not done: key ownership and the verified-key cache are in memory | as written |
| 6 | partly: one node and one block per request (pinned by number under failover, by hash under the majority), the token check, `leg_owner`, the taxed payment's owner and its ids and lengths by entry (the old route) | the subject, `requireAuthorized`, op 16 under `PqzTaxAuth` on the lean route, the pin by hash on both policies, the pool |
| 7 | partly: the view comparison, the proof, the keys with the named auditor's, the two auditor refusals (the old route), the signature (`verdict_at`); no proof-answer cache exists | the record, the hook, the claims, the answer cache with its bound, the same on the lean route |
| 8 | not done; the client is built in `scaas-rpc` (`/v1/pqz-verify`: POST in both encodings, GET by id) | the routes |
| 9 | not done | as written |
| 10 | partly: the client's trait in `scaas-rpc` with two of VS-0036's seven operations, test doubles only | the whole interface, `memory`, `dir`, the suite |
| 11, 12 | not done; the assembly of parts is built in `ua-rs` | as written |
| 13 | not done in the service; L3's rows exist at the three pool sets (`typed-signer.json`: 9 `verifyRequests`, 11 `verifyIds`, 3 `verifyRefusals`, 17 `verifyWire`) | as written, with op 17 |
| 13b | not done: `sink_seed` and `sink_key` stand in `pqzh-ligero`'s pool fixture module, compiled only under `test-hooks` or `ctgrind`; the expansion they call (`pool::hash::expand`) is in every build | the release export, new (controller, 2026-12-27) |
| 14 | not done | as written, with op 17, step A's keys and the linked withdraw's |
| 15 | not done: four local chain tests, none of the pool | as written, with op 17 |
| 16 | partly: the file's lean section exists (10 request rows: step 2, two withdraws, step A, the hidden withdraw, step B, the link, two disclosures, and the tenth that PR #197 added, which Task 0 names; 4 answers; 37 error bodies; the pending answer; a verdict), in ABI for step 2 only | the debits' and the ragequit's requests, op 17's, the request refusals, the store rows, ABI for every entry, the two auditor codes |
| 17 | not done | as written |
| 18 | not done: only the old route runs on a local chain | as written |
| 18b | moved | to the round "OFFCHAIN pool landing"; its Step 1, the service's start, is Task 18's |
| 19 | partly | as written |
| 20 | not done | as written |
| 21 | new, an option | the link proof store |

**Names and figures that moved since 2026-12-09:**

- `Service::on_nodes` is the function `on_nodes`, `Service::agreed` is `agree`, `Service::check_key` takes a scope.
  `Service::run` is the proof check alone: no answer of it is kept today. The built file's generator and reader are
  tests of `SS/wire.rs`, not a file under `ST/`. `VerdictKey` is the secp256k1 control behind the seam
  `VerdictSigner`; the PQ verdict key `PqVerdictKey` (`mldsa65` by default) is built
  ([CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md), Change of 2026-12-16).
- The old route serves the transfers (ops 1, 7), the two unshields (op 2), `mtxConfidentialPayWithTax` (op 16) and
  `verifyTransferAmount` (ops 4, 5). A payment names its auditor in three fields (`auditorUA`, `auditorKeyVersion`,
  `auditorCheck`): in JSON fields of `op` beside `args`, on both routes; in the ABI form inside `<Args>`, and so
  inside `requestId` (VS-0007's Change of 2026-12-26).
- `verify_offchain` serves the pool's ops 8 to 12, 14 and 17. Op 17 (`mtxPoolPayWithTax`, `poolPayWithTaxStatement`,
  `poolTaxPsid()`) has its own pair of proof ids; the other pool ops share the pool's. The set `n2816-kmax65536` has
  no pool.
- Bounds as built: `MAX_PROOF_PQZL` 98,304 B; `MAX_PROOF_PQZH` 327,680 B at the three pool sets; the pool's proof
  bound by op from `max_proof_len` (at `n2304-kmax4096`: op 8 208,408 B, op 9 222,088 B, op 10 239,368 B, ops 11 and
  14 206,248 B, op 12 170,248 B public and 210,568 B hidden, op 17 249,448 B). The old route's body bound is `2·(2·S +
  MAX_PROOF_PQZL) + 4096`, with no term for a pool proof, and its depth bound is 4.
- The service's CI job reruns on `vectors/pqz/` and, as a builder of `pqz-core/ffi/`, on `vectors/pqz-pool/`, which
  `SS/wire.rs` compiles in (`.github/ci_changes.py`, `VECTORS_READ`). Task 13 checks that row and edits nothing where
  it stands.
- Decisions since then that bind this build: CTR-PQZ-0081's Changes (the PQ verdict key; op 16 under `PqzTaxAuth`; the
  auditor's fields inside `requestId`), [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md) (the verifier's key kinds; the
  gas bound at registration), [CTR-PQZ-0010](../../decisions/CTR-PQZ-0010.md) (`PoolVerifierKindUnfit`),
  [ARCH-POS-0045](../../decisions/ARCH-POS-0045.md) (node and verifier in one compose bundle, two images, the verdict
  key in the verifier's only), [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (the crate's `Cargo.lock`).

## Prerequisites

**What it consumes, by source.** Task 0 checks each line in the merged code; none is assumed.

| Artefact | From | Used by |
|---|---|---|
| `PqzAuth` with `proofHash`; `PqzVerdict`; the statement views of the debits and `disclosureStatement` | round `gas-8037`'s release, in `dev` (`smartcontracts/evm/src/pqz/PqzCore.sol`) | Tasks 3, 6, 7 |
| `smartcontracts/vectors/pqz/n2304-kmax4096/verdict.json` (forge's known answers) | built (`PqzVerdictVectors.t.sol`) | Tasks 1, 16 |
| the set's vector rows the service's tests verify (`smartcontracts/vectors/pqz/<set>/`) | built | Tasks 6 … 9 |
| the registry's `requireAuthorized`, `msigOf`, `memberDigest`, `keyOwner`, the scoped key reads | built (`IUARegistry`) | Tasks 6, 7, 12 |
| `scaas-rpc`'s EVM node list, `strict_majority`, the bounded transport, the error classifier | built (CLI-RPC-0012) | Tasks 6, 7, 10 |
| `verify_offchain` over ops 8 … 12, 14 and 17 (op 17 with its own ids, the others with the pool's); the pool statement lengths per op; `max_proof_len` | **L0** Tasks 15 … 20, **L1** Task 23 of the [L0 and L1 plan](2026-12-02-pqz-anonymity-l0-l1.md) | Tasks 13 … 15 |
| the pool statement views, `poolPsid()`, `poolDeposit`, `poolStepA`, the nullifier record's reads; the sink seed and key (`derive.json`, `PoolSinkKey.sol`); the `OFFCHAIN` pool token; `vectors/pqz-pool/<set>/entries-fixture.json` | **L2** Tasks 7, 9, 10 … 17, 24 of the [L2 plan](2026-12-05-pqz-anonymity-l2.md) | Tasks 13 … 15 |
| the pool-class `PqzVerifyRequest` rows and the `PqzPoolRagequitAuth` rows of `vectors/pqz-pool/<set>/typed-signer.json` | **L3** Tasks 11, 21 | Tasks 13, 14 |
| pool proofs and statements (`vectors/pqz-pool/<set>/proofs/`, `stmts.json`) | L0 Tasks 18, 20 | Tasks 14, 15 |

**What waits, and what does not** (owner 2026-12-27; it settles controller call 7 and open point 2). The whole round
starts right after Zether L6 is in `dev`, from a `dev` that holds the second part of the pool's L4 round. Every source
of the table above is then merged: Part F starts with the other parts and waits for no layer. The landing of
`OFFCHAIN` pool tokens waits for this round and is not part of it. Task 21 is an option: nothing waits for it.
**The payment-from-state round** (branch `zether-credit-index`; its spec `2026-12-27-payment-from-state.md` is on that
branch until it is merged). Tasks 0 to 20 wait for nothing of it and read no `verifierAt`, no `verifierFeeAt` and no
link record. That round changes two things this crate reads: the tail of a PQZ op blob (the origin of its PFS-0003),
which `leg_owner` parses, and the words `taxedEntry` returns (the versions of its PFS-0011), which `TaxedBlobView`
decodes. Whichever of the two branches enters `dev` second updates `leg_owner` and `TaxedBlobView` and runs the tests
of Tasks 6, 7 and 14 again. Task 21 starts only when that spec's VS-0027 is in `dev`.


**What waits for this plan, and what it gets** (owner ruling Q14). Each line is the whole of what the round hands
that consumer; the consumer's plan names it the same way.

| Handed | By | To |
|---|---|---|
| `smartcontracts/vectors/pqz/verdict_wire.json` with today's two routes, its four sections and counts | Task 1 | L4 Task 1 (VWF-0006 … VWF-0008); the node's readers and its test endpoint (VWF-0009, VWF-0010) |
| the same file with the lean routes' rows: `POST /v1/pqz-verify` requests in JSON and ABI, each outcome's result in both, the error bodies, the request row and the result row | Task 16 (debits and the disclosure after Task 8; the pool entries after Task 13) | L4 Task 21 (`lean_request_equals_a_request_row`, `lean_answer_rows_read_to_their_values`), Tasks 22 … 25; the node (PQP-0132) |
| the store interface of VS-0036 as code both sides link, the adapters `memory` and `dir`, the conformance suite | Task 10 | L4 Tasks 21, 23, 25; the node (PQP-0132, PQP-0133) |
| the service's `requestId` and digests, each proven equal to a known answer of VS-0080's files (`verify_request.json`, the statement vectors' `auth_digest`, `typed_ops.json`, `typed-signer.json`) | Task 3 | any second implementation of `requestId` (L3 Task 21's reads the same rows; the node's, PQP-0132) |
| a service that runs locally: the binary, `pqz-verifier.example.toml`, a signer with a mailbox on a `dir` store, an `msig` of members | Tasks 8, 11, 12; its start as one recipe, Task 18 | the node's verdict tests "against a local verifier service" (node spec §7 item 7); the round "OFFCHAIN pool landing" |
| the pool entries served, each through its verdict | Tasks 13 … 15 | the round "OFFCHAIN pool landing" (every `OFFCHAIN` step of L4 Part G); the node's end-to-end on an `OFFCHAIN` token (node spec §7 item 11) |

L4 Part F and every `OFFCHAIN` step start when the lines they name are in `dev`; the `PRECOMPILE` steps of every
plan wait for nothing here.

## Global Constraints

- **Service only** ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)). No task states or builds what a client, a
  carrier or the node does. No edit under `scaas-node/`, `clients/scaas-sdk/`, `clients/ua-rs/`,
  `clients/clientkeys/`, `smartcontracts/evm/src/` or `pqz-core/`. The two edits outside the crate are the store
  interface in `clients/scaas-rpc` (controller call 2) and the sink key's release export in the core (Task 13b). No
  contract change (the spec's header).
- **Lean** (owner 2026-12-01). Compute only what is needed. **No pre-check of what the contract enforces:** the
  statement's `validUntilBlock` and `sendCounter`, a pool entry's consumed or missing record, the fee word against
  the configuration, `OFFCHAIN`, the pool switch, whether the token names this verifier, the epoch, the verifier's
  shape (VS-0018). A task that finds itself adding one of these stops. Stores are adapters; the quota is a hook
  whose default admits everything. A task adds no check, no state, no setting and no route the spec does not name.
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); VS-0062). The service holds no
  PQZ or Zether key and decrypts nothing: it verifies public bytes. Task 9 carries the tests: the only secret the
  process loads is its verdict key; the only functions of `pqz-ffi` and `pqz-offchain` it calls verify; for a
  ciphertext someone else chose, no answer, code, `detail`, record, log line, chain read or count of proof checks
  differs by what the ciphertext encrypts.
- **Every RPC consumer takes a list** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). `rpc_urls` is a named
  list; `failover` by default, one node and one pinned block per run, never mixing nodes; `strict_majority` as the
  option. The service discovers no node and has no setting that would: the decryption-read rule (a discovered node
  only under the majority option with at least three) has nothing to bind here, because no read feeds a decryption;
  Task 9 pins both halves (no discovery in the configuration, no decryption in the crate).
- **The verdict margin is not the service's** (owner ruling Q17: its default is 180 s; OPL-0003's Change of
  2026-12-09). It is a client value; no code here reads it. What follows here: `valid_max_secs` in the example
  configuration and every fixture row's times leave a verdict that outlives a 180 s margin (controller call 9).
- **Explicit parameters.** Named, typed fields in every request, result, row and configuration key; one typed ABI
  struct per object; only a statement, a proof, a key and a signature stay bytes. Every signed digest is over raw
  bytes and hashes, never an encoding (VS-0007).
- **Interfaces are stated as properties and their tests.** No task fixes a function signature or a type's layout
  beyond the spec's own type strings.
- **Fail closed.** A refusal is a named code and never a signature. Nothing is signed before step 8 answered
  `…01`. A discarded signature (`RESULT_TOO_LARGE`) is never kept, returned, published or logged.
- **Bounds before work.** Every body, row and collection reply is read within its byte bound and its JSON depth
  checked on the raw bytes before anything is materialised; every decode is bounded by length **and depth**.
- **Backup, not delete.** What the lean rewrite replaces moves to `scaas-pqz-verifier/legacy/` in the commit that
  replaces it (Task 17), not built, not formatted. No built route is dropped: `/v1/pqz-verdict` and its `/probe`
  stay.
- **One clock.** Every comparison with "now" (VS-0004, VS-0023, the marks of VS-0036) reads one clock the tests set;
  no test sleeps. No timing run and no calibration (AGENTS.md): Task 9's timing argument is by construction.
- Sets by name: `n2048-kmax1024`, `n2304-kmax4096` (the default build), `n2560-kmax16384`, `n2816-kmax65536`; the
  pool sets are the first three. One set per build (controller call 4).
- **Vectors.** `verdict_wire.json` is written by the service's generator; `verify_request.json` by `clientkeys`'
  vector script alone (VS-0080, controller call 3). Both are read in place and never edited by hand; a file that
  carries counts has them asserted by its reader. No row of another writer's file is written here: neither a row of
  `verify_request.json` nor a pool-class row (L3's file holds them).
- Heavy commands (`cargo`, `forge`, `anvil`) through `scripts/capped`, foreground, never inside `timeout`; no `sleep`
  or `until` loop; no background `anvil` left. `cargo deny`, `cargo audit`, `cargo tree` in `systemd-run --user
  --scope -p MemoryMax=1G`.
- Mutants: one runner, `runs/2026-12-09-pqz-verifier-service-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: a deadline per mutant, the restore on every exit, a dirty target refused;
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task in
  `runs/mutants/pqz-verifier-service/<task>.py` selected by `VS_TASK=<n>`, record
  `runs/2026-12-09-pqz-verifier-service-<n>-mutants.txt`. Each mutant names the test that must kill it; "killed
  elsewhere" counts as a survivor. One mutant per guard: every refusal code a task adds has one.
- **Order of Steps 5 and 6 in every task:** Step 6's commit (code, passing tests, the task's mutant list) is made
  first; the mutants run against that SHA; a survivor's fix is committed and the mutants run again; the last commit
  of the task holds the mutant record only.
- Negative tests can fail: the positive control first, one change per negative.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file; the configuration names files and variables, never a secret; full output in git-ignored `.log`,
  committed summaries `step | commit | rc | counts`.
- A new dependency follows [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (newest release at least 14 days old)
  and the crate's `deny.toml`; CI's two graph checks of the service job stay green (no `aws-lc-rs`, no
  `alloy-signer-local` in the normal graph).
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".

### Gate recipes

Sized to the change (AGENTS.md "Verify"; the round rule of 2026-11-18).

- **G-svc** (every task): from `scaas-pqz-verifier`, `../scripts/capped cargo test --offline --locked -j2 --test
  <the task's test files>` and `--lib`, then `../scripts/capped cargo clippy --offline --locked --all-targets -- -D
  warnings`.
- **G-old** (every task that edits `src/lib.rs`, `src/http.rs` or `src/chain.rs`): the built suites,
  `--test service --test bounds --test keystore --test verdict_key`.
- **G-sets** (Tasks 2, 6, 7, 13, 14, whose lengths or bytes differ per set) is the round end's, not a task's: the
  per-set cells of the CI matrix (Task 20 Step 4; the round rule of 2026-11-18,
  [ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)). A task that lists it runs the default set and names in its
  record which of its tests read the set.
- **G-fix** (Tasks 1, 16, 17): the generator of `verdict_wire.json` with its check (today: every test run compares the
  file's bytes), run twice, byte-identical.
- **G-rpc** (Task 10): from `clients/scaas-rpc`, `../../scripts/capped cargo test --locked --all-features`, the
  clippy line of the CI header, and the wasm32 check the SDK's job runs (the interface must not move that build).
- **G-anvil** (Tasks 15, 18; local only): `../scripts/capped cargo test --offline --locked -j2 --test anvil --
  --ignored --nocapture`.
- **G-deny** (every task that edits `Cargo.toml` or `Cargo.lock`): `cargo deny --locked check -D index-failure`,
  `cargo audit`, the two `cargo tree` checks of the CI job.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`.
- **G-round:** Task 20.

**The pqz gate: one core edit, Task 13b; no other.** Task 13b adds a release export of the pool's sink key to
`pqz-ffi` and changes no statement, relation, transcript or vector: it runs the affected gate steps itself, and the
full gate is CI's post-check after the merge (`pqz-gate.yml`, [ARCH-POS-0026](../../decisions/ARCH-POS-0026.md)),
which blocks nothing and whose table is recorded as AGENTS.md says. No other file of the gate's paths (`pqzl`,
`pqzh/ligero/src`, `stmt`, `ffi/src`, `ffi/offchain`, set parameters, the gate scripts and what they read) is edited.
A task that finds it needs something else there (a statement length by op, a proof bound, a second set in one build)
stops and reports it: that edit belongs to the core's plan and is pulled forward before its gate (AGENTS.md: gate
once, on the final core tree). The service's own job in CI and `ci_changes.py`'s row for `pqz-core/ffi/offchain`
already rerun the service when the core moves.

## Review Focus

1. **A verdict the token accepts although it is wrong.** A statement not rebuilt from the chain by entry, a key
   not checked or not claimed before the signature, a proof-check answer reused across op bytes or proof-system
   ids, the value id used for a pool entry: Tasks 7, 13, 14.
2. **Work before admission.** A record, a hook call, a proof check or a `202` before the subject's authentication
   passed; a repeat answered from the record without its own steps 1 to 4: Tasks 6, 7, 8.
3. **Two answers for one request.** Two endpoints of one signer finalising one record twice, a final record
   changed, a restart finalising work a live endpoint still does, two UAs claiming one key: Tasks 5, 7.
4. **A pre-check of the contract's rules** grown back (freshness, the fee, the epoch, the assignment): every task.
5. **A body that costs before it is bounded:** a JSON depth checked after parsing, a collection reply
   materialised whole, a `UASig` allocated before its counts are read: Tasks 2, 10.
6. **A disclosure on a store;** a refusal trusted as if signed; a result row published before the record's commit:
   Task 11.
7. **Anything that differs by a plaintext** (ARCH-POS-0013): Task 9.
8. **A signature that leaves when it must not:** kept after `RESULT_TOO_LARGE`, a member's part under another
   purpose, a probe verdict a token would take: Tasks 7, 12, 17.

## File Structure

`S` = `scaas-pqz-verifier/`, `SS` = `S/src/`, `ST` = `S/tests/`, `V` = `smartcontracts/vectors/pqz/`, `R` =
`clients/scaas-rpc/src/`. Module names under `SS/` are the implementer's; the table fixes responsibilities.

| Path | Responsibility | Task |
|---|---|---|
| `SS/lib.rs`, `SS/abi.rs`, `SS/chain.rs`, `SS/http.rs`, `SS/key.rs`, `SS/main.rs` | today's service; the probe unchanged; the built helpers reused by the new modules | 4, 6 … 8, 17 |
| new modules under `SS/` | the wire (both encodings, bounds, the fixed JSON form); `requestId` and the digests; the entry map; the record store and the key claims; the checks; the mailbox; the member's part | 2 … 14 |
| the generator (built: tests of `SS/wire.rs`, VWF-0004) | writes and checks `V/verdict_wire.json` from the service's own types | 1, 16, 17 |
| `V/verdict_wire.json` | generated by the service; read in place | 1, 16, 17 |
| `V/verify_request.json` | written by `clientkeys`' vector script; read in place, never written here | 3 |
| the readers of the two files (`SS/wire.rs`'s tests, built; a test file for `verify_request.json`) | the service's readers (VWF-0005, VS-0080) | 1, 3, 16 |
| `ST/lean_*.rs` (one file per task), `ST/no_oracle.rs` | the build tests of VS-0080, by its bullets | 2 … 14 |
| `ST/service.rs`, `ST/bounds.rs`, `ST/anvil.rs` | the built suites; they stay green until Task 17 moves the old route's rows; `anvil.rs` gains the lean route and the pool token | 15, 17, 18 |
| `R/verify.rs` (the built `VerifyStore` and, beside it, the whole interface), `R/` adapters, `clients/scaas-rpc/tests/`, `docs/clients/scaas-rpc.md` | the store interface of VS-0036, the adapters `memory` and `dir`, the conformance suite | 10 |
| `S/Cargo.toml`, `S/Cargo.lock`, `S/deny.toml` | the record store's dependency | 5 |
| `S/pqz-verifier.example.toml`, `S/README.md` | the configuration keys of VS-0019, names only; the routes; the operator rules | 4, 19 |
| `S/legacy/` | the unauthenticated verdict path and its tests as they were, not built | 17 |
| `.github/workflows/ci.yml`, `.github/ci_changes.py` | the service's job reruns when its files or L3's rows change (checked, edited only where a row is missing) | 1, 13 |
| `smartcontracts/vectors/README.md`, the verifier-service spec's status tags and §11, S5's status, `docs/decisions/` | the two files' rows; BUILT tags, **UNAUDITED**; the moved `VWF-n` rules | 19 |
| `runs/2026-12-09-pqz-verifier-service-*`, `runs/mutants/pqz-verifier-service/` | the entry record, the runner, the lists, the records | 0 … 20 |

## Controller calls (the owner may override each)

Each is the reading this plan builds; the ones a spec leaves open are also open points, with the other reading.

1. **The record store's first adapter is SQLite**, one file, through `sqlx` at the version and features `scaas-node`
   already pins (bundled, no extension loading), behind the record-store interface. Create-if-absent, finalise-once
   and claim-or-compare are one statement each. The endpoints of one signer share the file. Open point 5. **2026-12-27
   (owner):** `sqlx` is a dependency of the service's crate at the node's version, SQLite only.
2. **The store interface (VS-0036) is written once, in `clients/scaas-rpc`,** the crate the service, the SDK and the
   node already link, under a feature its wasm32 build does not take for the `dir` adapter. L4 Task 21's "the store
   interface of VS-0036 as a client" then consumes it instead of writing a second one. Open point 4. **2026-12-27
   (controller):** a client's trait is built there, `VerifyStore` (`R/verify.rs`), with two of the seven calls, and
   the SDK holds it. The interface is a second trait in that file with `VerifyStore` as its supertrait and the five
   missing calls: each call is defined once, there is one interface, and no built implementation breaks.
3. **`verify_request.json` has one writer, `clientkeys`' vector script; the service reads it** (controller call of
   2026-12-27, written into VS-0080; before it this plan had the service's generator write the file, open point 3).
   The service proves its own `requestId` equal to the file's rows. Owner ruling Q4 put the pool-class
   `PqzVerifyRequest` rows (and with Task 11 of L3, `PqzPoolRagequitAuth`) in
   `vectors/pqz-pool/<set>/typed-signer.json`; the service reads those rows too (Tasks 13, 14) and writes none of them
   again. **No new row is needed for this round:** every digest of Task 3 has a known answer in a file that exists
   (Task 3 names each). A row somebody still wants in `verify_request.json` is that writer's, by its generator's
   `payments` part, as an exception named to the controller; no task here edits `clients/clientkeys/`.
4. **One parameter set per build stays** (core-l0 CPZ-7, built): "the served sets" of VS-0005 is that one set, and
   a release of another set is refused at start as today. Open point 6.
5. **The production signer is today's native keystore key** (`VerdictKey`). Signing is reached through one seam so a
   test can supply a signer whose `UASig` is long (VS-0080's size pins); no other signer kind is built. Open point 7.
   **2026-12-27:** the seam is built (`VerdictSigner`), and so is the PQ verdict key (`PqVerdictKey`, `mldsa65` by
   default); `VerdictKey` is the secp256k1 control. The production signers are the built ones; the size pins run on
   them and on a test signer.
6. **`GET /v1/keys` is not built:** VS-0020 calls it optional and gives it no body. Open point 8.
7. **Parts A … E and G start now; Part F after L3.** Open point 2. **2026-12-27, settled by the owner:** the round
   starts right after Zether L6 is in `dev`; L3 is merged, so Part F waits for nothing.
8. **The old route's authenticated form is the last code task (17) and does not land alone** (VWF-0011): until the
   two built callers send the new body, `dev` keeps today's route as built, with the lean routes beside it. Open
   point 1.
9. **`valid_max_secs` has no default:** VS-0004 gives a range (60 to 3,600 s) and none. A configuration without it
   does not start. The example sets 1,200 s, which holds a request of the longest life (`request_max_secs` 600)
   with the widest verdict window a client draws (600 s past `expiresAt`, PQP-0105) and outlives the 180 s margin.
   Open point 9.
10. **Today's `valid_minutes` stays for the probe only** (`/probe` is "BUILT, unchanged" and chooses its own
    `validUntil`); no verdict of a request reads it (C2).
11. 11. **Credentials of a store** (2026-12-27, written into VS-0030, VS-0036 and VS-0060). Reading and listing take
    none; deleting a request row and putting or deleting a result row take one, where the store has credentials;
    `putRequest` is the one write open to a stranger, by name, bounded by the row's byte bound, by the window on its
    `expiresAt` and by `list_max` rows a listing. A credential belongs to an adapter's handle, never to a call.
12. 12. **One polling key** (2026-12-27, written into VS-0019): `poll_ms`, the pause between two passes over one
    store, default 2,000. One pass a store, the next that long after the last ended; nothing lists in between.

## Part A — entry

### Task 0: The entry gate

**Files:** Create `runs/2026-12-09-pqz-verifier-service-entry.txt`.

- [ ] **Step 1:** the base commit of `dev`; every artefact of "What it consumes" present or absent, one line per
  row with the file or symbol and the commit that added it. An absent row of Part F stops only Part F.
- [ ] **Step 2: Inventory, no decision.** (a) every refusal code today's `src/` answers, its HTTP status, and whether
  VS-0018 or VS-0020 names it (the codes the lean rewrite drops from the verdict path are listed for Task 17's
  backup); (b) where spec and code differ on a status today (S5's header names one: an unknown entry is
  `UNKNOWN_ENTRY` 400 in code); (c) whether L3 Task 21's rows and `scripts/vector_refusals.py` exist; (d) where the
  Rust expansion of the pool's sink key from the chain's seed lives and under which features (open point 10; Task 13b
  exports it), and the steps of `pqz-core/gate.sh` that build and test `pqzh-ligero` and `pqz-ffi`; (e) how `pqz-ffi`
  exposes the pool statement lengths and `max_proof_len` per proof system; (f) the open points, each recorded as ruled
  or open; (g) by name, the built tests of `ST/service.rs` that pin the taxed path (five) and the auditor's refusals
  and key (three), which Tasks 6 and 7 carry to the lean route, and the tenth lean request row of
  `V/verdict_wire.json`.
- [ ] **Step 3:** the baseline: G-svc over the whole crate, G-old, G-deny, G-fmt green on the base, their counts
  recorded.
- [ ] **Step 4: Commit** `pqz-verifier T0: entry record`.

## Part B — the fixture of the built route

### Task 1: `verdict_wire.json` for today's two routes (VWF-0001 … VWF-0005)

**State 2026-12-27:** built under other names (the table of "State on 2026-12-27"). Left: Step 5, the tests of Step 1
that exist under no name, and the file's header `statusDifference`, which records a difference that ended on
2026-12-27 (VS-0020 names `UNKNOWN_ENTRY` 400): the generator drops it and the file is regenerated (G-fix; S5's header
says so). The file, its generator and its reader are not created again.

**Waits for:** nothing. **Hands:** L4 Task 1; the node's readers.

**Files:** Create the generator, `V/verdict_wire.json` (generated), `ST/verdict_wire.rs`; Modify
`.github/workflows/ci.yml` (`--check` in the job `scaas-pqz-verifier`), `.github/ci_changes.py`,
`smartcontracts/vectors/README.md`.

**Interfaces:**
- Consumes: the service's own request types, entry table, serializer and HTTP door as built;
  `V/n2304-kmax4096/verdict.json`.
- Produces: one file for every set and configuration, four sections (requests, request refusals, answers, error
  bodies), each with its count. A request row's named typed values are read back from the decoded request; a
  refusal row's code and status are what the decode path answered; an answer row's text is the serializer's output
  for a verdict and signature of forge's row; an error-body row holds the code, the status and the keys, never
  `detail`'s text. The cases are VWF-0003's closed list. The generator holds no second description of the wire and
  **aborts** when a named case does not come out as named. The file's header names the one status where spec and
  code differ today.

- [ ] **Step 1: Write the failing tests:** `every_request_row_decodes_to_its_values`,
  `every_refusal_row_is_refused_with_its_code_and_status`, `every_answer_row_is_the_serializers_text`,
  `every_error_body_row_has_its_status_and_keys`, `section_counts_asserted`, `cases_are_vwf_0003s` (each entry in
  direct and signed form, `verifyTransferAmount`, the optional members of `op` once each, `binding` absent, the
  probe with and without `proposal`, the six refusal cases), `file_is_the_same_at_every_set` (G-sets),
  `check_refuses_a_stale_file`.
- [ ] **Steps 2–4:** red (no file); the generator; G-svc, G-old, G-fix, G-sets, G-fmt.
- [ ] **Step 5: Mutants** (`VS_TASK=1`; S5's §8): `request-field-renamed-file-not-regenerated` killed by
  `--check`; `op-drops-deny-unknown-fields` killed by the generator's abort; `row-removed-from-a-scratch-copy`
  killed by `section_counts_asserted`; `generator-skips-a-failed-case` (the abort turned into a skip) killed by
  `cases_are_vwf_0003s`.
- [ ] **Step 6: Commit** `pqz-verifier T1: verdict_wire.json for the built routes (VWF-0001 … VWF-0005)`. The
  file's refusal lists get their lines in RFP-0008's table in this commit if S6's script exists (Task 0 (c)); else
  the lines go to the entry record for S6's round.

## Part C — the lean service for the debits and the disclosure

### Task 2: The wire: both encodings, strict and bounded (VS-0001, VS-0005, VS-0007, VS-0010's forms; step 1)

**State 2026-12-27:** `SS/lean.rs` holds part of this, compiled for tests only. The task completes that module and
takes it out of `cfg(test)`; it starts no second one.

**Files:** Create a wire module under `SS/`, `ST/lean_wire.rs`, `ST/lean_bounds.rs`.

**Interfaces:**
- Produces: VS-0007's typed structs for the request, the result, the request row and the result row, one type
  string per entry (the debits' argument tuples and `verifyTransferAmount`'s; the pool entries' join at Task 13);
  the ABI reader that decodes `op.entry` at `Op`'s fixed head, then the whole object by that entry's type, and
  refuses bytes that do not re-encode to themselves; the JSON reader with unknown fields refused, a duplicate key
  refused, every integer of 64 bits or more a decimal string matching `0|[1-9][0-9]*`, `chainId`,
  `pqzVerifierEpoch`, `v` and `index` plain non-negative JSON numbers; a field the entry or the outcome does not
  name absent in JSON and zero in ABI, anything else `BAD_REQUEST`; `body_limit` from the build's `S`, `P` and `G`
  as VS-0005 computes them, the row bounds, the depth bounds (5 and 6) on the raw bytes; the `UASig` decode bounded
  before allocation (two levels, 16 slots each, `keyData` 256 B, a version tag 8 B, a leaf `sig_max`); the result
  writer in VS-0010's fixed JSON form and one canonical ABI form per outcome. A served chain id above 2^53 − 1
  refuses the start.

- [ ] **Step 1: Write the failing tests** (VS-0080's bullets "Bounds", "Results", "Results, ABI", "Errors and
  strict JSON", "Wire"): `json_depth_5_accepted_6_refused_before_materialising` (a row: 6 and 7);
  `body_one_byte_over_limit_refused_before_parsing`; `row_with_small_request_and_oversized_outer_body_refused`;
  `largest_uasig_accepted_one_byte_over_refused`; `g_pinned_at_sig_max_7857`;
  `nested_msig_auth_with_empty_key_data_decodes`; `bls_recipient_key_data_256_accepted`;
  `nonzero_slot_the_entry_does_not_name_is_bad_request`; `abi_that_does_not_reencode_is_bad_request`;
  `unknown_entry_is_unknown_entry_400`; one `strict_json_<case>` per case of R30-4 beside its valid twin;
  `amounts_above_2_pow_53_as_decimal_strings`, `json_number_there_is_bad_request`;
  `fixed_json_form_of_each_outcome_and_its_size`; `one_canonical_abi_result_per_outcome`;
  `member_result_with_nonzero_inactive_verdict_sig_refused`; `row_of_another_outer_version_skipped`;
  `chain_id_above_2_pow_53_refuses_the_start`.
- [ ] **Steps 2–4:** red; implement; G-svc, G-sets.
- [ ] **Step 5: Mutants** (`VS_TASK=2`): `depth-checked-after-parse`, `limit-checked-after-read`,
  `reencode-check-dropped`, `duplicate-key-last-wins`, `leading-zero-accepted`, `inactive-field-ignored`,
  `uasig-slots-unbounded` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T2: the request and result wire, JSON and ABI, bounded (VS-0001, 0005,
  0007)`.

### Task 3: `requestId`, the request digests, the reader of `verify_request.json` (VS-0002, VS-0003, VS-0006, VS-0080)

**State 2026-12-27:** `V/verify_request.json` is in `dev`, written by `clientkeys`' vector script (controller call 3):
three payment rows. This task builds the digests and the service's reader. It creates no file under `V/`, edits no
generator and writes no row.

**Files:** Create a module under `SS/` and a test file for the reader.

**Known answers, each in a file that exists** (VS-0080 names them):

| What | File | Rows |
|---|---|---|
| a payment's request, `requestId` and ABI form with its three auditor fields | `V/verify_request.json` | `payments`: ops 1, 7, 16 |
| the ids and ABI bytes of all 17 entries, the burns and the disclosure included | `vectors/pqz-pool/<set>/typed-signer.json` | `verifyWire` |
| `requestDigest` of `PqzVerifyRequest` (a withdraw, a disclosure) | the same file | `verifyRequests` |
| `authDigest` of `PqzAuth` for ops 1, 2 and 7, the auditor's words included | `V/<set>/statement_transfer.json`, `statement_burn.json`, `statement_transfer_multi.json` | `auth_digest` |
| `taxAuthDigest` of `PqzTaxAuth` (op 16) | `smartcontracts/vectors/typed/typed_ops.json` | `ops.PqzTaxAuth` |

**Interfaces:**
- Produces: `requestId` as VS-0002 states it, always recomputed, never read from a request; `authDigest` as the
  token's `PqzCore.authDigest`: the op byte from the map, the 20 header words, `bodyHash`, `proofHash`, then the three
  auditor words `auditorUA`, `auditorKeyVersion`, `auditorCheck` taken from `op` (VS-0003's Change of 2026-12-25), in
  the token's domain; `taxAuthDigest` as the token's `PqzTaxLib.authDigest` under `PURPOSE_PQZ_TAX_AUTH`: the op byte
  16, the 20 header words, the twelve block words under their names, `taxClass` from `op.args`, `bodyHash` from byte
  1,024, `proofHash`, then the same three auditor words (VS-0003's Change of 2026-12-22), its typehash pinned by a
  literal; `requestDigest` of `PqzVerifyRequest` with `PURPOSE_PQZ_VERIFY_REQUEST`, its typehash pinned by a literal;
  a reader of `verify_request.json` that recomputes every row's `requestId` from the row's request and its ABI form
  and refuses a row that differs, as `ua-rs` does. A payment's `<Args>` is the statement view's tuple without
  `binding` (VS-0007's Change of 2026-12-26).

- [ ] **Step 1: Write the failing tests:** `request_id_equal_in_json_and_abi`;
  `request_id_ignores_the_authentication_field`; `request_id_moves_with_<field>` for `expiresAt`, `verdictValidUntil`,
  `pqzVerifierEpoch`, `verifier` and a field of `op`; `request_id_moves_with_each_auditor_field` (each of the three
  fields, each of op 1, 7 and 16, JSON and ABI); `payment_request_rows_agree` (the same test name in `clientkeys` and
  `ua-rs`, over the same three rows; the count asserted); `request_ids_of_verify_wire_rows` (all 17 entries);
  `payment_without_an_auditor_field_is_bad_request`; `auditor_field_on_another_entry_is_bad_request`;
  `pqz_auth_digest_equals_the_statement_vectors` (ops 1, 2, 7, each with its op byte and its auditor words);
  `pqz_auth_digest_moves_with_each_auditor_word`; `single_transfer_auth_over_op_byte_7_is_another_digest`;
  `tax_auth_digest_equals_typed_ops_row`; `tax_auth_as_pqz_auth_is_another_digest` (the other purpose, a body from
  byte 640); `tax_auth_digest_moves_with_a_block_word_and_with_tax_class`; `verify_request_typehash_is_pinned`;
  `request_digest_equals_l3s_rows` (a withdraw and a disclosure).
- [ ] **Steps 2–4:** red; implement; G-svc.
- [ ] **Step 5: Mutants** (`VS_TASK=3`): `request-id-covers-auth-field`, `request-id-drops-expires-at`,
  `request-id-drops-an-auditor-field` (one mutant per field), `payment-args-without-the-auditor`,
  `auth-digest-drops-proof-hash`, `auth-digest-fixed-op-byte`, `auth-digest-drops-an-auditor-word` (one per word),
  `tax-auth-digest-drops-tax-class` (VS-0080 names it), `tax-auth-body-from-byte-640`,
  `request-digest-drops-verifier`, `reader-accepts-a-row-with-another-id` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T3: requestId and the request digests, held to the built rows (VS-0002, 0003,
  0080)`.

### Task 4: The configuration is a filter; step 2 (VS-0004, VS-0019; VS-0018 step 2)

**Files:** Modify `SS/lib.rs` (`Config`), `S/pqz-verifier.example.toml`; Create `ST/lean_admission.rs`.

**Interfaces:**
- Produces: VS-0019's keys, unknown keys refused, nothing in it a secret (the key and every credential by reference);
  the defaults the spec gives (`request_max_secs` 600, `sync_wait_ms` 2,000, `result_keep_secs` 86,400) and none it
  does not; step 2's refusals in the spec's order with zero RPC calls: `v`, `CHAIN_MISMATCH`, `NOT_THIS_VERIFIER`,
  `OP_NOT_SERVED`, exactly the field VS-0003 names, `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`, `PROOF_TOO_LARGE`,
  `REQUEST_EXPIRED` (a multiple of 60, within `request_max_secs`), `VALID_UNTIL_RANGE`. **Op 16 as served** (VS-0003's
  Change of 2026-12-22; the built `Plan::Tax` with its ids and lengths by entry is reused):
  `mtxConfidentialPayWithTax` is an entry of the map with the field `pqzAuth`; its statement's length is one of the
  eight taxed lengths of the served set, checked before the id; then word 1 is one of the set's two tax ids, and for
  every other entry none of them, else `STATEMENT_PROOF_SYSTEM`. The poll key of VS-0019 is Task 11's.

- [ ] **Step 1: Write the failing tests** (R30-8 and "Negatives"): `expires_at_not_a_multiple_of_60`,
  `expires_at_one_second_past_the_cap`, `valid_until_at_now`, `valid_until_one_past_the_cap`, `chain_mismatch`,
  `not_this_verifier_single`, `known_entry_not_served`, `debit_carrying_pool_auth_is_bad_request`,
  `taxed_length_with_pqzl_id_in_word_1_is_statement_proof_system`,
  `whole_op_1_statement_under_the_taxed_entry_is_statement_length`,
  `transfer_with_a_tax_id_in_word_1_is_statement_proof_system`, each beside the admitted control and each with a
  counting chain at zero; `config_without_valid_max_secs_does_not_start`, `config_unknown_key_refused`,
  `example_config_parses_and_holds_no_secret`.
- [ ] **Steps 2–4:** red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=4`): one per refusal code of step 2 (the comparison turned off), each killed by
  its test; `expiry-check-after-the-first-read` killed by the counting chain.
- [ ] **Step 6: Commit** `pqz-verifier T4: configuration as a filter, step 2 (VS-0004, VS-0019)`.

### Task 5: The record store and the key claims (VS-0011, VS-0023)

**Files:** Create a record-store module under `SS/` with its first adapter, `ST/lean_records.rs`; Modify
`S/Cargo.toml`, `S/Cargo.lock`, `S/deny.toml`.

**Interfaces:**
- Produces: one interface with exactly what VS-0011, VS-0023, VS-0031 and VS-0036 need of it: a record created
  `pending` only if absent (one winner across handles on one store); made final once, never changed after; its
  encoding fixed by the copy that created it; its destinations added durably; a destination marked done; a
  processed mark per `(store, rowId)` with its end; retention to `max(verdictValidUntil, expiresAt) +
  result_keep_secs`, then deletion; a `pending` record past `max(verdictValidUntil, expiresAt)` finalised
  `VERIFIER_FAULT` by any handle; the key claims `(pqzKeyHash, UA, version)` claim-or-compare, kept apart from
  retention, bounded by `key_claims_max` (`KEY_RECORD_FULL` for a new key at capacity, a claimed key still passing,
  nothing evicted). Durable: everything above holds across a close and a reopen. The in-memory ownership record of
  today's `Keys` is replaced by the claims at Task 7.

- [ ] **Step 1: Write the failing tests,** each run on two handles of one store: `create_if_absent_one_winner`;
  `final_once_second_finalise_refused`; `final_record_never_changes`; `record_keeps_its_creators_encoding`;
  `survives_a_reopen`; `retention_ends_then_unknown` (with `expiresAt` after `verdictValidUntil`);
  `pending_past_its_bound_finalised_verifier_fault_by_another_handle`, then kept for `result_keep_secs` (R30-5);
  `claim_or_compare_second_ua_refused`, `…_across_a_reopen`, `…_second_version_refused`;
  `full_claim_store_refuses_a_new_key_and_passes_a_claimed_one` (after a reopen too, R30-2);
  `processed_mark_gone_after_request_max_secs` (R27-2).
- [ ] **Steps 2–4:** red; implement; G-svc, G-deny.
- [ ] **Step 5: Mutants** (`VS_TASK=5`): `create-overwrites`, `finalise-twice-allowed`, `claim-last-writer-wins`,
  `claims-evicted-at-capacity`, `claims-dropped-with-retention`, `pending-bound-never-fires` each killed by its
  test.
- [ ] **Step 6: Commit** `pqz-verifier T5: the durable record store and the key claims (VS-0011, VS-0023)`.

### Task 6: Steps 3 and 4: the pinned block, the token, the subject, its authentication (VS-0003, VS-0006; ARCH-POS-0015)

**Files:** Create a checks module under `SS/`, `ST/lean_subject.rs`; Modify `SS/lib.rs`, `SS/abi.rs`.

**Interfaces:**
- Consumes: `on_nodes`, `agree`, `Service::token`, `leg_owner`, the scoped reads; for op 16 the built `Plan::Tax`,
  `proof_system` by entry, `taxed_entry` and `taxed_owner`; Task 3's digests. New: the registry's `requireAuthorized`
  as a read in `SS/abi.rs`; the entry reference of role 1 computed as the token's internal `PqzCore.entryRefOf`
  computes it (the token has no view of it), held to a value a landed entry gives.
- Produces: one pinned block per run and every later read at it, **pinned by its hash on both policies** (the head's
  header gives the number and the hash; every read names the hash, as the majority policy does today), so a node that
  changes fork under one number answers no read of the run; the token an EIP-1167 proxy of a configured release whose
  `ChainEnv` names the pinned registry and `chainUid` (today's four codes), then the statement length and proof size
  against the release's set; the subject by entry: statement word 160 for a `pqzAuth` entry; a disclosure's subject by
  `subjectRole` and the role fitting the kind, established without trusting the request (`entryRefOf` for role 1, the
  leg's receiver from the entry's blob for role 2, `auditorUAOf(entryRef)` only where the entry carries the auditor
  copies for role 3, an entry with no sender UA as VS-0003 states); a party absent at the pinned block
  `SUBJECT_MISMATCH`; then one `eth_call` of `requireAuthorized` under the purpose the field names, a revert
  `SUBJECT_SIG_INVALID`, a `UAVerifyGas` answer `RPC_UNAVAILABLE`. **Op 16:** the subject is statement word 160; the
  check is `requireAuthorized(subject, PURPOSE_PQZ_TAX_AUTH, taxAuthDigest, pqzAuth)`, never `PqzAuth`'s digest or
  purpose; at step 3 the length is one of the four of the token's opening flag (`STATEMENT_LENGTH`), then word 1
  equals the token's tax id of that flag, read from its tax-id view at the pinned block (`PROOF_SYSTEM`). **A
  disclosure of a leg of a taxed entry** takes its subject from the record (`taxedEntry(entryRef)`): for role 2 leg 0
  the payee, leg 1 the tax account, leg 2 the fee payee when the record has the fee leg, a leg the record lacks
  `SUBJECT_MISMATCH` (the built code answers `UNKNOWN_ENTRY` there); for role 3 the record's `auditorOn` set and the
  subject its `auditorUA`, else `SUBJECT_MISMATCH`, before the authentication. No record, no hook call and no proof
  check happen in this task's path.

- [ ] **Step 1: Write the failing tests** (VS-0080's "Authentication", "Step 3", "Disclosure", "Negatives", the RPC
  row R28-6): `admitted_then_only_the_proof_changed_is_subject_sig_invalid` (no proof check, no record);
  `foreign_registry`, `unknown_release`; `burn_of_each_sets_length_passes_step_2_other_set_refused_at_step_3` (as far
  as one set per build allows: open point 6); per disclosure pin of VS-0080 one test (`kind` 0 and 1 through op bytes
  4 and 5; the opening token's rows; the audited and the opt-out entry with one `auditorUAOf` answer; the pre-rotation
  entry after an auditor rotation; role 1 with a wrong `senderCounter`);
  `strict_majority_one_accepts_two_reject_is_subject_sig_invalid` with zero hook calls, zero signatures and `GET`
  `404`, beside the agreeing acceptance; `uaverifygas_answer_is_rpc_unavailable`;
  `every_read_of_a_run_is_at_one_block_of_one_node` (a recording chain: every read names the pinned hash);
  `node_that_changes_fork_under_one_number_gives_no_mixed_run` (a fake node that serves another block under the pinned
  number after the first read, on each policy). **Op 16** (VS-0080's `tax_*`): `tax_request_admission` with its cases
  one change each beside the control (a `pqzAuth` signed as `PqzAuth` under the other purpose; a `PqzTaxAuth` with
  `bodyHash` from byte 640; one block word and `op.args.taxClass` changed after signing: `SUBJECT_SIG_INVALID`, no
  proof check, no record; word 1 the other tax id against the pinned token: `PROOF_SYSTEM`; a whole split-form
  statement for a token without the opening: `STATEMENT_LENGTH` at step 3; a field the struct does not name:
  `BAD_REQUEST`); `tax_request_largest` (JSON and ABI under the unchanged `body_limit`, one byte over
  `BODY_TOO_LARGE`, the encoded `op.args` above 64,432 B); `tax_request_auth_on_the_direct_route` (an `msig` buyer
  with a member `msig`, depth 5, JSON and ABI; one level deeper `JSON_TOO_DEEP`; the mailbox half is Task 11's);
  `tax_disclose_auditor_by_record`; `taxed_leg_the_record_lacks_is_subject_mismatch`;
  `entry_ref_of_role_1_equals_a_landed_entrys`. The built tests of the taxed path in `ST/service.rs` (five; Task 0
  names them) are carried to the lean route here, before Task 17 moves the old path.
- [ ] **Steps 2–4:** red; implement; G-svc, G-old, G-sets.
- [ ] **Step 5: Mutants** (`VS_TASK=6`): `subject-taken-from-the-request`, `role-kind-fit-dropped`,
  `auditor-subject-on-an-opt-out-entry`, `sender-counter-ignored`, `revert-read-as-rpc-unavailable`,
  `second-read-at-the-head`, `pin-by-number`, `tax-entry-checked-with-pqz-auths-digest` (VS-0080 names it),
  `tax-id-not-read-at-step-3`, `taxed-leg-subject-by-leg-of` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T6: the pinned block, the token, the subject and its authentication (VS-0003)`.

### Task 7: Steps 5 to 9: the record, the hook, the statement, the keys, the proof, the signature (VS-0010, VS-0018, VS-0024, VS-0025)

**Files:** Modify the checks module, `SS/lib.rs`; Create `ST/lean_checks.rs`, `ST/lean_failover.rs`.

**Interfaces:**
- Consumes: Tasks 5, 6; `Service::check_key` (it takes a scope), `named_keys`, `auditor_refusal`, `rreg_message`,
  `Service::run` (the proof check; it keeps no answer today); the seam `VerdictSigner`.
- Produces: step 5 (a known `requestId` answered from its record after the copy's own steps 1 to 4; else created
  `pending`, and only the creator calls the hook, once, with the `requestId` it computed; a refusing hook's code
  finalises the record; a code outside `[A-Z0-9_]{1,64}` or any other output finalises `VERIFIER_FAULT`; the default
  hook admits everything); step 6 (the entry's statement view on `op` at the pinned block equal to `statement` byte
  for byte, else `STATEMENT_VIEW_REVERTED` or `STATEMENT_MISMATCH`; a payment's view takes the three auditor fields,
  and its revert is answered by the contract's name: `AUDITOR_REFUSED` for `AuditorNotListed` and
  `AuditorNotAssigned`, `AUDITOR_KEY_MOVED` for `AuditorKeyMoved`, any other `STATEMENT_VIEW_REVERTED`; a leg a taxed
  record lacks, for roles 1 and 3, `STATEMENT_VIEW_REVERTED`); step 7 (every named key through CTR-PQZ-0030 on its
  record at the token's scope; a nonzero `keyOwner` at the pinned block naming this UA; the claim made before step 9
  signs; **the named keys by entry:** with `auditorOn` a payment's auditor key is the **named** auditor's record at
  `auditorKeyVersion`, never the key of the token's auditor of the current epoch; op 16 names the sender's at
  `args.keyVersion`, the payee's, the tax account's and, with a fee leg, the fee payee's at their current versions,
  and the auditor's as above; a disclosure of a leg of a taxed entry takes the `AUDITOR` key at the record's
  `auditorEpoch`); step 8 (`pqz-offchain` over `u8(op) ‖ be32(len) ‖ statement ‖ proof`, its answer reused only under
  the key `(proofSystemId, op byte, statementHash, proofHash)`; the kept answers are in memory and bounded as the
  built verified-key cache is, a miss costing one proof check and never another answer); step 9 (the verdict with
  exactly VS-0010's sources, `proofSystemId` by entry and for op 16 the token's tax id, signed, then measured in the
  record's encoding: over 64 KiB the record is `RESULT_TOO_LARGE` and the signature discarded). Steps 5 to 9 end in
  the record's final state; a chain or service failure there finalises it with its code. Failover after step 5 re-runs
  the reads on the next node inside the creator's own run and never re-enters step 5. Nothing of VS-0018's "not
  checked" list is read.

- [ ] **Step 1: Write the failing tests** (VS-0080's "Records", "RPC", "Key ownership", "The quota hook", D-V11,
  R30-9): `valid_auth_over_an_invalid_proof_is_verdict_zero_nothing_signed`;
  `changed_statement_with_a_valid_auth_is_statement_mismatch`; `repeat_answered_from_the_record_after_its_own_step_4`;
  `repeat_with_an_invalid_auth_is_refused_not_answered_from_the_record`;
  `two_endpoints_race_a_refusal_and_a_verdict_one_final_record`;
  `two_copies_at_two_endpoints_one_record_one_hook_call`;
  `creator_stopped_before_the_hook_verifier_fault_zero_hook_calls` (R25-12);
  `restart_of_b_does_not_finalise_as_pending_work` with its lost-creator control (R29-4);
  `undecodable_view_return_then_a_valid_node_one_verdict_one_hook_call` (R28-5);
  `transport_failure_after_admission_finished_on_the_second_node` (R27-5);
  `majority_split_between_admission_and_later_reads_is_rpc_no_majority` with its control (R29-6);
  `key_owner_names_another_ua_refused`; `checked_none_key_under_two_uas_second_refused` (both orders, two endpoints,
  across a restart); `overlapping_requests_at_adjacent_blocks_at_most_one_verdict` (both completion orders, R27-1);
  `refusing_hook_finalises_with_its_code`; `hook_code_of_33_kib_or_lower_case_is_verifier_fault` (R26-10);
  `result_fits_abi_not_json_signed_for_abi_result_too_large_for_json` with the discarded signature absent from the
  record, the answer and the log; `json_then_abi_copy_one_record_in_the_first_encoding` and the reverse;
  `epoch_7_work_finishing_late_never_answers_the_epoch_9_request` (D-V11);
  `two_entries_with_two_op_bytes_never_share_a_proof_answer` (R30-9); `auditor_not_listed_is_auditor_refused`,
  `auditor_not_assigned_is_auditor_refused`, `auditor_key_moved_is_auditor_key_moved`,
  `another_view_revert_is_statement_view_reverted`; `named_auditors_key_at_its_version_checked_not_the_current_epochs`
  (ops 1, 7 and 16; after a rotation of the token's auditor); `tax_key_of_each_named_party_checked` (one failing key
  at a time: the sender's, the payee's, the tax account's, the fee payee's, the auditor's);
  `tax_verdict_carries_the_tax_id` (beside it, the same verdict under `proofSystemId()` is another digest);
  `proof_answer_cache_at_its_bound_checks_again`; the built auditor tests of `ST/service.rs` (three; Task 0 names
  them) carried to the lean route; `stale_valid_until_block_is_signed` and
  `fee_word_differing_from_the_configuration_is_signed` (the lean rule: the service does not pre-check them; each a
  verdict, beside `fee_word_differing_from_the_view_is_statement_mismatch`).
- [ ] **Steps 2–4:** red; implement; G-svc, G-old, G-sets.
- [ ] **Step 5: Mutants** (`VS_TASK=7`): `hook-called-on-a-repeat`, `record-created-before-authentication`,
  `statement-compared-by-length`, `key-claim-after-the-signature`, `key-owner-check-skipped-when-claimed`,
  `proof-cache-key-drops-the-op-byte`, `proof-cache-key-drops-the-psid`, `verdict-valid-until-from-the-clock`,
  `oversized-result-kept`, `failover-reenters-step-5`, `signature-before-the-proof-answer`,
  `auditor-key-of-the-current-epoch`, `auditor-revert-read-as-view-reverted`, `tax-key-list-is-op-1s` (VS-0080 names
  it), `tax-verdict-under-proof-system-id`, `proof-cache-unbounded` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T7: record, hook, statement, keys, proof, signature (VS-0018 steps 5 to 9)`.

### Task 8: The direct routes (VS-0020 … VS-0024)

**Files:** Modify `SS/http.rs`, `SS/main.rs`; Create `ST/lean_routes.rs`.

**Interfaces:**
- Produces: `POST /v1/pqz-verify` in `application/json` and `application/x-scaas-pqzv-abi` (`200` with the final
  record's result, its outcome inside, once final within `sync_wait_ms`; `202 {"status": "pending"}` in JSON
  whatever the request's encoding; a refusal at steps 1 to 4 as the JSON error body with VS-0020's status, kept
  nowhere); `GET /v1/pqz-verify/{requestId}` without authentication, also after `expiresAt`, `404 UNKNOWN_REQUEST`
  for an id never seen or past retention; a final result answered in its record's encoding; today's bounds in
  front (the body within `BODY_TIMEOUT` before a queue place, the per-address rate, `BUSY`, bounded concurrency);
  acknowledged work completes whatever the request's expiry. `/v1/pqz-verdict` and `/probe` are untouched here.

- [ ] **Step 1: Write the failing tests:** `post_200_within_sync_wait`, `post_202_then_get_pending_then_ok`;
  `abi_request_pending_answers_json_final_answers_abi` (R29-3); `abi_request_refused_at_step_2_and_at_step_4_
  answers_the_json_error_body` (R30-3); `refusal_at_step_4_kept_nowhere` (`GET` `404`); `get_after_expires_at`;
  `get_past_retention_is_404`; one `status_of_<code>` per row of VS-0020's status list; `slow_body_holds_no_queue_
  place` on the new route (the paused clock of today's test); `old_route_and_probe_unchanged` (G-old).
- [ ] **Steps 2–4:** red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=8`): `pending-answered-in-abi`, `step-4-refusal-recorded`,
  `get-requires-the-subject`, `final-refusal-as-an-http-error-on-the-new-route`, `sync-wait-unbounded` each killed
  by its test.
- [ ] **Step 6: Commit** `pqz-verifier T8: POST /v1/pqz-verify and the fetch by requestId (VS-0020 … VS-0023)`.

### Task 9: Never an oracle; custody (ARCH-POS-0013, ARCH-POS-0015; VS-0060, VS-0062)

**Files:** Create `ST/no_oracle.rs`.

**Interfaces:**
- Produces, as tests only (no mechanism): the properties of Global Constraints "Never a decryption oracle" and
  "Every RPC consumer takes a list".

- [ ] **Step 1: Write the tests, each with a control that fails when the property is broken:**
  `only_verify_functions_are_called` (a source scan of `SS/`: every path into `pqz_ffi` and `pqz_offchain` is on an
  allow-list of verifying functions and public constants; the control is a scratch copy that calls a decapsulation
  or an opening);
  `the_only_secret_loaded_is_the_verdict_key` (the configuration type has one key reference and no field that
  names a PQZ, Zether or KEM secret; the control is a scratch field);
  `same_public_validity_same_everything`: for two requests over valid proofs whose ciphertexts encrypt different
  amounts (two rows of the set's vectors), the outcome class, the status, the recorded sequence of chain reads
  (selector and target, on a recording chain) and the count of proof checks are equal;
  `refusal_carries_nothing_of_the_statement`: for a junk proof over a third party's ciphertext with a right and
  with a wrong amount guess (a disclosure and a transfer), the code, the status, `detail`, the reads and the count
  of proof checks are equal, and `detail` holds no byte of the statement, the proof or `op.args`;
  `log_line_of_a_refusal_is_the_same` (the tracing output captured: equal but for `requestId` and the hashes);
  `timing_by_construction`: step 8 runs the same verifier call for both members of each pair and no branch before
  it reads a ciphertext byte (asserted on the recorded call sequence; no wall clock, AGENTS.md);
  `config_has_no_node_discovery` (unknown keys refused; no key that would add a node not named in `rpc_urls`).
- [ ] **Steps 2–4:** each control red once; G-svc.
- [ ] **Step 5: Mutants** (`VS_TASK=9`): `detail-echoes-op-args`, `early-exit-on-a-statement-byte`,
  `log-prints-the-amount` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T9: no-oracle and custody tests (ARCH-POS-0013, VS-0060, VS-0062)`.

## Part D — the mailbox

### Task 10: The store interface, two adapters, the conformance suite (VS-0036)

**Hands:** L4 Tasks 21, 23, 25; the node.

**Files:** Modify `R/verify.rs`, `docs/clients/scaas-rpc.md` (the interface's paragraph); Create the adapters under `R/`
and `clients/scaas-rpc/tests/` files for the suite; the service's `Cargo.toml` takes the feature of `scaas-rpc` that
holds the interface (G-deny).

**Interfaces:**
- Produces: the seven calls of VS-0036 as one interface, no backend named in it: a second trait in `R/verify.rs` with
  the built `VerifyStore` as its supertrait and the five calls that one lacks (list the request rows of a verifier,
  get a request row, delete one, put a result row, delete one), each call defined once (controller call 2). The built
  implementations of `VerifyStore`, all of them tests (two in `scaas-rpc`, two in the SDK), compile unchanged, and the
  SDK's handle on `VerifyStore` stays; **credentials** (controller call 11): a credential belongs to an adapter's
  handle, never to a call; listing, reading a request row and reading results need none; deleting a request row and
  putting or deleting a result row are refused by name on a handle without one, where the adapter has credentials;
  `putRequest` is open to a stranger on every adapter; `memory` has a mode with credentials for the suite, `dir`
  relies on file permissions and says so; the adapters `memory` (tests, every target) and `dir` (rows as files in one
  directory two local processes share; native targets only; it can delete, and says so); a conformance suite generic
  over an adapter, which every later adapter must pass, pinning what an adapter guarantees: the bytes kept with their
  content type; a row read within its byte bound before parsing (a request row within VS-0005's row bound, a result
  row 64 KiB + 1 KiB, depth 6); a row past its `expiresAt` refused, never listed, never returned; a request row whose
  `expiresAt` is further ahead than the store's window refused; `putResult` create-if-absent; a collection reply read
  one element at a time within its own bound, at most `list_max` elements, its bytes with framing and whitespace
  counted against `list_max` times the element bound plus 1 KiB.

- [ ] **Step 1: Write the failing tests** (the suite, run on both adapters; VS-0080's "Collections", "Mailbox" R30-1,
  R26-9, R29-7): `bytes_and_content_type_kept`; `put_result_is_create_if_absent`;
  `expired_row_refused_never_listed_never_returned`; `request_row_a_year_ahead_refused_at_put`;
  `list_max_plus_one_rows_read_one_at_a_time_list_max_returned`;
  `list_reply_at_exactly_its_bound_read_one_byte_over_refused`;
  `element_of_160_b_accepted_one_more_byte_of_interior_whitespace_refused`;
  `leading_whitespace_past_the_reply_bound_refused_before_any_element` (both collection calls);
  `row_over_its_bound_refused_before_parsing`; `get_result_returns_every_row_of_a_backend_without_writer_auth`;
  **credentials, both directions** (on `memory` with credentials): `list_get_and_results_read_without_a_credential`,
  `put_request_by_a_stranger_accepted`, `delete_request_without_the_credential_refused`,
  `put_result_without_the_credential_refused`, `delete_result_without_the_credential_refused`, each of the three
  beside the same call accepted with the credential; `built_verify_store_implementations_compile_unchanged` (the four
  test doubles).
- [ ] **Steps 2–4:** red; implement; G-rpc, G-fmt.
- [ ] **Step 5: Mutants** (`VS_TASK=10`): `collection-materialised-whole`, `expired-row-listed`,
  `put-result-overwrites`, `whitespace-not-counted`, `content-type-dropped`, `delete-accepted-without-the-credential`,
  `result-put-accepted-without-the-credential`, `put-request-asks-a-credential` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T10: the store interface, memory and dir adapters, conformance (VS-0036)`.

### Task 11: The signer's mailbox: rows in, results out (VS-0030 … VS-0034, VS-0055)

**Files:** Create a mailbox module under `SS/`, `ST/lean_mailbox.rs`; Modify `SS/lib.rs` (`Config`: the stores, by
adapter name and the names of their credentials), `SS/main.rs`.

**Interfaces:**
- Consumes: Tasks 5, 7, 10.
- Produces: **one pass per store, as a call** the tests make with the clock they set: it lists once, processes what it
  listed and returns; the binary runs one loop a store, the next pass `poll_ms` after the last one ended (VS-0019;
  default 2,000), so a dead store delays only itself and nothing lists between two passes; **a pass of its own for the
  records** (the outbox's outstanding destinations, the `pending` bound, retention), which a service without a mailbox
  runs too. In a pass a signer lists the request rows naming it (or the `msig` it is a member of) in the store,
  processes a row once per store while its mark is live, and runs the same steps 1 to 9 as for a direct copy, the
  row's `verifier` and `expiresAt` equal to the request's; a row it cannot decode, of another outer `v`, or whose
  entry is `verifyTransferAmount` is skipped: no record, no work, no result row; a byte-identical row in a second
  store is a repeat that adds that store as a destination; `signedForm` decoded within the row's bounds and used for
  nothing; the outbox: the final outcome committed to the record store first, then one result row per store
  destination, create-if-absent, each destination marked done, the outstanding ones resumed after a restart in the
  background; an unavailable store delays only its own rows; a processed row deleted only when the request's
  `verifier` is the signer itself, a listed row naming it that it skipped or refused deletable, a row of an `msig`
  verifier never deleted; the result row's `expiresAt` the retention end rounded up to the hour; a refusal before the
  record exists never published; a disclosure's record published nowhere but the direct answer.

- [ ] **Step 1: Write the failing tests** (VS-0080's "Mailbox", "Records" outbox rows, R29-5):
  `single_verifiers_row_processed_published_deleted`; `msig_row_read_by_two_members_both_parts_row_not_deleted`;
  `identical_rows_in_two_stores_one_proof_check_a_result_row_in_each`; `json_and_abi_row_two_row_ids_one_record`;
  `disclosure_row_skipped_no_record_no_result_row`; `row_of_another_outer_version_skipped`;
  `list_max_junk_rows_then_a_valid_one_junk_deleted_valid_processed`;
  `stopped_between_commit_and_publication_publishes_after_the_restart`;
  `stopped_after_the_store_accepted_before_the_mark_one_copy_destination_cleared` (R29-5);
  `repeat_through_a_second_store_published_after_the_restart`; `unavailable_store_does_not_delay_a_direct_request`;
  `mailbox_row_served_to_the_retention_end_then_gone`; `signed_form_changes_nothing` (the same result with and without
  it; another `rowId`, the same `requestId`); `step_4_refusal_of_a_row_publishes_nothing`; `one_pass_lists_once` (a
  counting store); `next_pass_starts_poll_ms_after_the_last_ended` (the set clock, a pass that takes longer than
  `poll_ms`); `dead_store_delays_only_its_own_loop`; `record_pass_runs_without_a_mailbox` (a `pending` record past its
  bound finalised, a retained one deleted); `config_poll_ms_default_2000`; `tax_request_through_a_mailbox_row`
  (VS-0080's `tax_request_auth_both_transports`, its mailbox half: depth 6 admitted with and without `signedForm`, one
  level deeper a skipped row).
- [ ] **Steps 2–4:** red; implement; G-svc.
- [ ] **Step 5: Mutants** (`VS_TASK=11`): `publish-before-commit`, `disclosure-row-processed`, `msig-row-deleted`,
  `second-store-not-a-destination`, `signed-form-checked`, `pass-lists-twice`, `next-pass-timed-from-the-start`,
  `record-pass-only-with-a-mailbox`, `refusal-row-published-without-a- record` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T11: the mailbox, rows in and results out (VS-0030 … VS-0034)`.

## Part E — `msig`

### Task 12: A member's part (VS-0050, VS-0051, VS-0055)

**Files:** Create a member module under `SS/`, `ST/lean_msig.rs`; Modify `SS/lib.rs` (`Config`: the `msig` this
signer is a member of), `SS/abi.rs`.

**Interfaces:**
- Produces: a request naming an `msig` verifier this signer is a configured member of is served by the member on
  its own (its own node list, record store and records, one record per `(requestId, member)`); the outcome `part`:
  the `PqzVerdict` and `{index, members: [], sig}` over `md = memberDigest(verifier, uaMessage(MSIG,
  PURPOSE_PQZ_VERDICT, verdictDigest))` under `PURPOSE_MEMBER`, a native member's `UAAuth` in the domain of the
  registry that holds the `msig`; nothing else is signed; each member publishes its own result rows under
  `(member, requestId)`; `NOT_THIS_VERIFIER` for an `msig` the signer is no member of. The threshold rule of
  VS-0050 is an operator rule (Task 19's README); the service enforces none of it.

- [ ] **Step 1: Write the failing tests** (VS-0080's "`msig`", "Key ownership" last row):
  `member_part_digest_equals_the_registrys_member_digest` (against `IUARegistry`'s view on the fake chain; on anvil at
  Task 18); `part_signed_under_another_purpose_is_another_digest`;
  `generation_1_msig_through_generation_2_signs_in_generation_1s_domain`; `not_a_member_is_not_this_verifier`;
  `record_is_per_request_and_member`; `three_of_five_two_quorums_share_a_member_second_ua_below_three_parts`;
  `mldsa65_members_part_verifies_under_the_registrys_rule` (the production kind of VS-0014, `PqVerdictKey`, beside the
  secp256k1 control).
- [ ] **Steps 2–4:** red; implement; G-svc.
- [ ] **Step 5: Mutants** (`VS_TASK=12`): `member-signs-the-verdict-digest-directly`, `member-purpose-is-pqz-
  verdict`, `member-domain-of-the-checking-generation`, `part-index-fixed-0` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T12: an msig member's part (VS-0050, VS-0051, VS-0055)`.

## Part F — the pool entries

**Waits for** nothing more: L0, L1, L2 and L3 are in `dev` (State on 2026-12-27). Every type, length, id and row is
read from what those layers built; this part writes no relation, no statement layout and no pool row. **Nine entries,
not eight:** the taxed pool payment `mtxPoolPayWithTax` (op 17) is served as VS-0003's Change of 2026-12-22 states it:
class `poolNoteOut`, `requestSig`, subject `relayer` or the recipient of `poolStepA(nf)` at the pinned block, view
`poolPayWithTaxStatement`, `proofSystemId` `poolTaxPsid()`, step 7 on every key its statement names (the payee's, the
tax account's, the fee payee's, the auditor's). The row stands in VS-0003's table since 2026-12-27.

### Task 13: The pool entries in the map; L3's rows (VS-0003, VS-0005; D-V1, D-V13)

**Files:** Modify the wire, entry-map and digest modules, `SS/abi.rs`; `.github/ci_changes.py` only if its row for
`vectors/pqz-pool/` is missing (it is there today); Create `ST/lean_pool_map.rs`.

**Interfaces:**
- Consumes: L2's ABI of the nine pool entries and their statement views; `poolPsid()`, `poolTaxPsid()`; the pool
  statement lengths per op and `max_proof_len`; `vectors/pqz-pool/<set>/typed-signer.json`.
- Produces: VS-0003's nine pool rows (entry, op byte, class, authentication field, statement view, `proofSystemId` by
  entry: `proofSystemId()` for step 1, `poolPsid()` for ops 8 … 14, `poolTaxPsid()` for op 17), each entry's `<Args>`
  its statement view's arguments without `binding` (C23); step 2's and step 3's lengths and proof bounds for them; the
  verdict's `proofSystemId` by entry; for every pool-class row of L3's list, the service's own decode of the row's
  request giving the row's `requestId` and its `requestDigest` the row's digest; the list's refusal rows refused.

- [ ] **Step 1: Write the failing tests:** `pool_map_row_<entry>` (op byte, class, field, id) per entry;
  `l3_verify_request_rows` (`requestId`, `hashStruct`, digest, per pool class and subject; the count asserted);
  `l3_refusal_rows_refused`; `typehash_equals_l3s_row`; `pool_statement_of_another_ops_length_refused`;
  `pool_proof_one_byte_over_max_proof_len_refused`; `step_1_verdict_carries_the_value_id_op_8_the_pool_id`;
  `op_17_verdict_carries_the_pool_tax_id`.
- [ ] **Steps 2–4:** red; implement; G-svc, G-sets (the three pool sets).
- [ ] **Step 5: Mutants** (`VS_TASK=13`): `pool-entry-uses-the-value-psid`, `step-1-uses-the-pool-psid`,
  `withdraw-op-byte-8`, `ragequit-field-is-request-sig`, `op-17-uses-the-pool-psid` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T13: the pool entries of the map, L3's request rows (VS-0003, D-V1, D-V13)`.

### Task 13b: The sink key's release export (`pqz-ffi`; VS-0018 step 7)

**Why here** (controller, 2026-12-27). Without it the service has nothing to compare a sink key with: it would refuse
the pool's step 1 and step 2 deposits, and no hidden deposit could land on an `OFFCHAIN` token. It is the round's one
core edit. **Waits for:** nothing. **Hands:** Task 14.

**Files:** Modify `pqz-core/ffi/src/` and, since the two functions stand in a module of `pqzh-ligero` that a release
build does not compile, `pqz-core/pqzh/ligero/src/pool/` as far as making them reachable needs; a test in
`pqz-core/ffi/tests/`. No file under `smartcontracts/vectors/`, no generator.

**Interfaces:**
- Produces: a function of `pqz-ffi`'s release build (default features, no `test-hooks`) that, for a `chainUid`,
  returns the pool's sink key of the build's set: the seed `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid,
  keccak256(set name)))` and its expansion to the key's coefficients
  ([PQP-0005](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0005)), in the byte form the token stores a key in, so
  that the service compares bytes. It is the code the vector stage already runs, reached without `test-hooks`: no
  second implementation. It takes no secret and returns none: seed and key are public. At a set without a pool it
  refuses by name.
- Does not change: any statement, relation, transcript, proof, id, price or vector; the fixtures' own use of the two
  functions; what `test-hooks` and `ctgrind` compile.

- [ ] **Step 1: Write the failing tests** (in a build without `test-hooks`): `sink_key_equals_derive_json` (the `sink`
  rows of `smartcontracts/vectors/pqz-pool/<set>/derive.json`: `seed`, `keyKeccak`, the first and last coefficients;
  the row count asserted); `sink_key_moves_with_chain_uid`; `sink_key_at_a_set_without_a_pool_refused`;
  `release_build_exports_the_sink_key` (the symbol is present with default features).
- [ ] **Steps 2–4:** red; implement; the affected gate steps, each with its output kept: the steps that build and test
  `pqzh-ligero` and `pqz-ffi` (`rust`; Task 0 (d) names any other), `pqz-vectors --check`, `pqz_kat.py --check` and
  the pool vector stage's check, every existing file byte-identical; the `ctgrind` build still compiles; G-fmt.
- [ ] **Step 5: Mutants** (`VS_TASK=13b`, through `scripts/mutant_guard.py`): `sink-seed-without-the-set-name`,
  `sink-seed-with-another-label`, `sink-key-not-centred` each killed by `sink_key_equals_derive_json`.
- [ ] **Step 6: Commit** `pqz-ffi: the pool's sink key in a release build (PQP-0005; VS-0018 step 7)`. After the
  merge: the full gate on CI as the post-check, its table and URL in `runs/<date>-pqz-gate-<sets>-summary.txt`.

### Task 14: Pool subjects from state, `poolAuth`, the sink key (VS-0003, VS-0018 steps 4 and 7; D-V2, D-V4)

**Files:** Modify the checks module; Create `ST/lean_pool_checks.rs`.

**Interfaces:**
- Produces: the subject per pool entry as VS-0003's table: the depositor of `poolDeposit(n.depositNo)` at the pinned
  block (step 2); the struct's `relayer` as a native id or `recipient`, never the note's owner (the withdraws);
  `relayer` or the recipient of `poolStepA(nf)` (step B) or of the nullifier record (the link); `r.depositor` (the
  ragequit); an absent record `SUBJECT_MISMATCH`; `poolAuth` checked as the token checks `PqzPoolRagequitAuth(r,
  proofHash)` under `PURPOSE_PQZ_POOL`; the pool's keys `pk_R`, `pk_D`, `pk_a` through step 7 like every key; **step
  A's keys of its step B** (VS-0018 step 7; pool PQP-0028): op 9's statement names no recipient key, so before a step
  A gets a verdict the service checks, at the same pinned block, the keys its step B will name: the recipient's
  current scoped key, and where the token's `auditorMode()` is not `NONE` the current scoped key of the token's
  `auditorUA()`, the auditor of the epoch step A records. Both go through the built `check_key` at the token's scope,
  their bytes read from the key's record and not from the statement; a failed `R_REG` is `POP_INVALID`, and every
  other refusal of step 7 keeps its name. So a step A whose step B could get no verdict at that block gets none. **Who
  finishes after a change past that block.** A rotation of the recipient or of the auditor, or a replacement of the
  auditor, after the pinned block is not seen by step A's verdict: step A lands, and a step A that lands after a
  replacement records the new epoch, whose auditor's key nobody checked. Step B then waits, and the withdrawer's
  wallet proves it again and anyone sends it, once the recipient has rotated to a valid key, or once the auditor of
  the **recorded** epoch has. Replacing that auditor does not help: step B reads the auditor of the recorded epoch.
  **The linked withdraw, the same class** (controller, 2026-12-27): `mtxPoolWithdraw` on a token with the auditor link
  spends the note and pays only when `mtxPoolLink` lands; its op 9 statement names no key and the link's names the
  auditor's. So for `mtxPoolWithdraw` with a non-zero `linkCommit` (the token holds it non-zero exactly with the link)
  the current scoped key of `auditorUA()` at the pinned block passes the same `check_key` before the withdraw gets a
  verdict, `POP_INVALID` by name; no further read. New reads in `SS/abi.rs`: `auditorMode()` and `auditorUA()`; the
  sink key (op 1's sink leg at step 1, op 8) recomputed from the chain's sink seed by Task 13b's export, never read
  from a record (`KEY_SINK_MISMATCH`). A consumed or missing pool record, the pool switch and the fee word against the
  configuration are not checked.

- [ ] **Step 1: Write the failing tests** (VS-0080's "Pool"): `step_2_by_the_recorded_depositor_accepted`,
  `step_2_carrying_pool_auth_refused`; `step_b_and_link_by_the_recorded_recipient_accepted`, `…_by_another_ua`,
  `…_with_no_record` (both `SUBJECT_MISMATCH`); `public_withdraw_by_neither_relayer_nor_recipient`;
  `ragequit_auth_digest_equals_l3s_row`; `statement_differing_in_the_fee_word` and `…_in_the_context_word`
  (`STATEMENT_MISMATCH`); `sink_key_not_the_seeds_expansion_is_key_sink_mismatch`;
  `per_pool_entry_valid_auth_over_an_invalid_proof_is_verdict_zero`; `op_17_by_the_recorded_recipient_accepted`,
  `op_17_key_of_each_named_party_checked`; `consumed_deposit_is_signed` (the lean rule, beside its control). **Step A
  (VS-0080 "Pool", S-4, R-3):** `step_a_recipient_key_with_a_failing_r_reg_is_pop_invalid` (an `OFFCHAIN` token, the
  recipient's current scoped key stored `CHECKED_NONE` with a proof that fails: `POP_INVALID`, zero verdicts) beside
  `step_a_with_a_valid_recipient_key_signed`; the same pair for the epoch auditor's key;
  `step_a_on_a_none_token_reads_no_auditor_key`; `step_a_keys_read_at_the_pinned_block` (a recording chain); the
  rotation rows: a step A signed while the recipient's key was valid, the recipient then rotated to a version whose
  `R_REG` fails: the request for step B at the new version `POP_INVALID`, zero verdicts, the earlier step A's verdict
  unchanged; after a further rotation to a valid key step B's request is signed. **The linked withdraw:**
  `linked_withdraw_with_a_failing_auditor_key_is_pop_invalid` (an `OFFCHAIN` token with the link, the auditor's
  current scoped key stored `CHECKED_NONE` with a proof that fails: zero verdicts) beside
  `linked_withdraw_with_a_valid_auditor_key_signed`; `withdraw_with_a_zero_link_commit_reads_no_auditor_key`.
- [ ] **Steps 2–4:** red; implement; G-svc, G-sets.
- [ ] **Step 5: Mutants** (`VS_TASK=14`): `sink-key-read-from-a-record` (the expansion skipped; VS-0080 names this
  mutant), `note-owner-accepted-as-subject`, `step-b-subject-from-the-request`, `pool-auth-drops-proof-hash`,
  `op-9-checks-only-the-statements-keys` (VS-0080 names this mutant), `step-a-skips-the-auditors-key`,
  `step-a-key-bytes-from-the-request`, `linked-withdraw-skips-the-auditors-key` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T14: pool subjects, poolAuth, the sink key (VS-0018 steps 4, 7; D-V2, D-V4)`.

### Task 15: Every pool entry through its verdict on a local chain (VS-0080 "Pool")

**Files:** Modify `ST/anvil.rs`.

- [ ] **Step 1: Write the failing tests** (opt-in, local; L2's deploy script and `OFFCHAIN` pool token, L0's proofs):
  `pool_entry_<entry>_verdict_accepted_by_the_token` per entry, op 17's among them; `step_1_pqz_auth_with_op_byte_1`;
  `swapped_id_pair_refused_by_the_token` (`PqzVerdictMismatch(2)`).
- [ ] **Steps 2–4:** red; the fixtures; G-anvil. Gas is read from landed transactions only; no duration is
  recorded.
- [ ] **Step 5:** no mutant of its own (Tasks 13, 14 hold the guards); the run's summary in
  `runs/2026-12-09-pqz-verifier-service-15.txt`.
- [ ] **Step 6: Commit** `pqz-verifier T15: every pool entry through its verdict on a local chain`.

## Part G — the wire handed on

### Task 16: The lean rows of `verdict_wire.json` (VWF-0012)

**State 2026-12-27:** the file's lean section exists in part (the table of "State on 2026-12-27"); both steps add what
it lacks and move its counts, old → new.

**Hands:** L4 Task 21 and Tasks 22 … 25; the node.

**Files:** Modify `SS/wire.rs` (the generator and its reader), `V/verdict_wire.json` (regenerated).

**Interfaces:**
- Produces: under VWF-0002 to VWF-0005, the rows of `POST /v1/pqz-verify` and `GET /v1/pqz-verify/{requestId}` in
  both encodings (the JSON body as text, the ABI body as `0x` hex, the content type named): one canonical request
  row per served entry and authentication field; the request refusals of step 1 (an unknown field, a duplicate
  key, an inactive field present, each integer form the service does not take, an unknown entry, a body over the
  depth bound, an ABI form that does not re-encode); an answer row per outcome (`verdict`, `part`, `refusal`) and
  the pending answer; the error bodies with their statuses; one request row and one result row of a store (with
  and without `signedForm`). The answer rows' signature is forge's known answer; no signing key is needed. The
  generator aborts when a named case does not come out as named.

- [ ] **Step 1:** after Task 8: the debits' and the disclosure's rows, op 16's among them, and the two auditor codes
  of a payment (`AUDITOR_REFUSED`, `AUDITOR_KEY_MOVED`: ops 1, 7, 16), which the lean code list lacks and the
  generator misses today because it collects only codes written as literals: the payments ship with the first landing,
  so their codes are in its file. Failing tests first: `lean_request_rows_decode_to_their_values` (both encodings),
  `lean_refusal_rows`, `lean_answer_rows_are_the_ writers_bytes`, `lean_error_bodies`, `store_rows_decode`,
  `section_counts_asserted`.
- [ ] **Step 2:** after Task 13: the pool entries' rows, the same tests extended; the counts move, old → new in the
  commit. The file's lean section exists already (State on 2026-12-27): the step adds what it lacks, op 17's rows
  among them.
- [ ] **Steps 3–4:** G-fix, G-svc, G-sets (the file is the same at every set).
- [ ] **Step 5: Mutants** (`VS_TASK=16`): `result-writer-emits-valid-until-as-a-number` killed by `--check`;
  `abi-row-reencoded-by-the-generator` (the row's bytes not the reader's input) killed by
  `lean_request_rows_decode_to_their_values`; `refusal-case-skipped` killed by the generator's abort.
- [ ] **Step 6: Commit** `pqz-verifier T16: the lean routes' rows in verdict_wire.json (VWF-0012)`, once per step.

### Task 17: The old route's authenticated form; the backup (VS-0020, R11-2; VWF-0011)

**Does not land alone** (controller call 8; open point 1): its commit enters `dev` together with the commits that
make the two built callers send the new body.

**Files:** Modify `SS/lib.rs`, `SS/http.rs`, `ST/service.rs`, `ST/bounds.rs`, the generator, `V/verdict_wire.json`
(regenerated); Create `S/legacy/` (today's `Service::verdict` path with `verdict_at`, `offchain`, `served` as the
verdict path used them, the in-memory `Keys` record, and the tests that pin them, as they were; `served` stays in
`SS/` for the probe).

**Interfaces:**
- Produces: `POST /v1/pqz-verdict` takes today's body plus `verifier`, `verdictValidUntil`, `expiresAt`, `subject`,
  the entry's authentication field and, for `verifyTransferAmount`, `op.args.subjectRole` and
  `op.args.senderCounter`, all required (else `BAD_REQUEST` before any RPC; nothing filled from chain); `v` absent
  taken as 1 and today's spellings of integers taken as their typed values, so its `requestId` equals the same
  request's on `/v1/pqz-verify`; steps 1 to 9 and the record as on the new route; it waits for the final record and
  answers `{pqzVerdict, pqzVerdictSig}` in today's serialization or the error body, always JSON; an `msig` member
  answers `OP_NOT_SERVED`; `/probe` unchanged. The codes the lean rule drops from this route (Task 0 (a)) leave it;
  the probe keeps its own.

- [ ] **Step 1: Write the failing tests** (VS-0080's "The old route"): `body_without_the_required_fields_is_bad_
  request_before_any_rpc`; `body_without_v_has_the_canonical_request_id`; `unshield_fixture_with_json_numbers_for_
  p_and_key_version_has_the_canonical_request_id`, `anvil_transfer_with_valid_until_block_as_a_quantity_…` (R28-1);
  `json_created_and_abi_created_record_through_todays_success_assertions` (R28-2);
  `abi_created_record_answered_in_json_verdict_and_final_refusal`;
  `abi_created_ok_record_with_a_34_kib_assertion_answered_whole_in_json` (R27-4);
  `disclosure_fixture_with_role_and_counter_has_the_canonical_request_id`, `…_without_subject_role_is_bad_request`,
  `…_role_1_without_sender_counter_is_bad_request` (R27-3); `final_verifier_fault_is_503`;
  `msig_member_is_op_not_served`; `probe_unchanged`; `probe_verdict_refused_by_a_real_debit` stays green.
- [ ] **Steps 2–4:** red; move the old path to `S/legacy/`, implement; G-svc, G-old (the built tests that pinned the
  dropped pre-checks move with the code; every other built test stays and stays green; the taxed path's and the
  auditor's tests already run on the lean route since Tasks 6 and 7, so what moves is the old route's copy of them),
  G-fix (the old route's rows regenerated; the counts old → new in the commit), G-sets, G-fmt.
- [ ] **Step 5: Mutants** (`VS_TASK=17`): `old-route-fills-the-sender-counter-from-chain`,
  `old-route-skips-authentication`, `old-route-answers-abi`, `old-route-takes-validuntil-from-valid-minutes`,
  `probe-signs-a-request-statement` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T17: POST /v1/pqz-verdict authenticated; the old path to legacy/ (VS-0020)`.

## Part H — the landing, the docs, the round end

### Task 18: The lean service on a local chain (VS-0080's rows that need a registry and a token)

**Files:** Modify `ST/anvil.rs`.

- [ ] **Step 1: Write the failing tests** (opt-in, local): `transfer_through_pqz_verify_accepted_by_the_token` (JSON
  and ABI); `disclosure_verdict_answers_verify_transfer_amount`; `member_parts_assembled_accepted_by_require_
  authorized` and `part_under_another_purpose_refused` (VS-0051; the assembly made in the test by the registry's own
  rule); `native_member_of_a_generation_1_msig_through_generation_2`; `mailbox_on_a_dir_store_two_members`;
  `strict_majority_three_nodes` (today's `--load-state` recipe); `tax_row_lands` (VS-0080: an `OFFCHAIN` token with
  two live classes, one mailbox row with `signedForm` and its one verdict; a third party that holds only the row and
  the verdict lands the payment in the signed class; without `signedForm` it cannot be submitted; an envelope signed
  with `MODE_RESTRICT_RELAYER` for relayer A is `MetaTxUnauthorizedRelayer` for B and lands for A).
- [ ] **Steps 2–4:** red; the fixtures; G-anvil; the summary in `runs/2026-12-09-pqz-verifier-service-18.txt`.
- [ ] **Step 5: The service's start as one recipe,** for whoever runs a landing against it: the binary, its example
  configuration (names only), a signer with a mailbox on a `dir` store, an `msig` of members; written in `S/README.md`
  and used by this task's own tests. It is what the round "OFFCHAIN pool landing" starts from.
- [ ] **Step 6: Commit** `pqz-verifier T18: the lean routes, parts and the mailbox on a local chain`.

### Task 18b: moved

The landing of `OFFCHAIN` pool tokens through the SDK, the service and the chain is no task of this round (controller,
2026-12-27): it needs SDK code that no plan held, and this round edits nothing outside the crate. It is the round
["OFFCHAIN pool landing"](#the-next-round-offchain-pool-landing), right after this one. What stays here is the
service's start (Task 18 Step 5).

### Task 19: Docs

**Files:** Modify `S/README.md`, `S/pqz-verifier.example.toml`, `smartcontracts/vectors/README.md`, the status
tags of the verifier-service spec and of S5; Create the `docs/decisions/<ID>.md` entries the built rules need.

- [ ] **Step 1:** the README: the routes, the request and the result by reference to the spec, every configuration
  key, the record store and the stores as adapters, the quota hook, the operator rules (trusted nodes or a
  majority; one durable record store per signer; VS-0050's threshold rule and its limit; VS-0054's member
  changes), what moved to `legacy/`, **UNAUDITED**.
- [ ] **Step 2:** each built section of the spec tagged BUILT (only where code and tests exist); VS-0080's list
  marked by test file; S5's §4 rules moved to the spec's §11 under a new `VS-n` as S5's header states (a spec edit:
  Fable writes it, [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); the note for operators on the job-shape
  change of the old route.
- [ ] **Step 3:** G-docs, `python3 scripts/test_docs_check.py`, G-fmt.
- [ ] **Step 4: Commit** `pqz-verifier T19: docs`.

### Task 20: The round end: the review, then the matrix on CI

- [ ] **Step 1: The mutant ledger:** every task's record present, no survivor, no "killed elsewhere"; one summary
  `runs/2026-12-09-pqz-verifier-service-mutants-summary.txt` (`task | commit | mutants | killed`).
- [ ] **Step 2: The review** (the skill `scaas-review`; [ARCH-POS-0022](../../review.md#ARCH-POS-0022)): a fresh
  Fable agent, then Codex for cryptography; the verifier service as its own row of layer coverage
  (ARCH-POS-0039), an area for `scaas-rpc`'s store interface, a cross-layer area (the statement views and digests
  against L2; the rows against L3's; the two files against what L4 and the node read), a cryptography area (the
  digests, the key checks and claims, the member's part, the proof framing by entry) and an adversarial area
  (Review Focus 1 … 8). Each P0 – P2 is verified by a fresh Fable agent before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); the loop runs until no P0 – P2 is open.
- [ ] **Step 3: Local, what CI does not run:** G-anvil on the final tree (Tasks 15, 18).
- [ ] **Step 4: The full matrix on CI** ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)), on the final tree:
  `gh workflow run ci.yml --ref pqz-verifier-service-build -f full=ci-full`, dispatched when the owner says the
  branch may be pushed. Its table and URL go to `runs/2026-12-09-pqz-verifier-service-round.txt`. A red job is a
  finding, fixed, then the matrix again.
- [ ] **Step 5:** before any push: the outgoing diff scanned for secrets (`runs/` and the JSON included), the hits
  read, then the push as a separate step by explicit SHA, on the owner's word.
- [ ] **Step 6:** report to the owner: the SHAs, the matrix, what was handed (the table of Prerequisites, each line
  with its commit), the open points still open, and that the round "OFFCHAIN pool landing" may start. No merge.

## Part I — an option

### Task 21 (optional): The link proof store (VS-0027)

**Built** (`0b8f6e2a3`, `ST/lean_link_store.rs`, UNAUDITED), as written below. **Since 2026-12-28 VS-0027 is another
rule** (the owner's: kept by default, keys too): Part J changes this task's default, its settings' names and what a
full store does. The text below is the record of what was built.

**Nothing waits for this task,** and the round does not need it: it is built after Task 20, in a later round, or not
at all. VS-0027 is the rule of the verifier-service spec that the payment-from-state spec adds (owner 2026-12-27; on
that spec's branch until it is merged). **Depends on** Tasks 5, 8 and 13.

**Files:** Create a module under `SS/` and `ST/lean_link_store.rs`; Modify `S/pqz-verifier.example.toml`,
`S/README.md`.

**Required properties.**
- Off by default. With the setting off no item is kept, the route answers `404 UNKNOWN_LINK_PROOF`, and nothing else
  of the service differs.
- On: one item for each `mtxPoolLink` request whose record becomes final `ok`, holding public data only (the chain id,
  the token, the call's named arguments, the proof), served by token, the link's state key and the proof's hash. None
  is a normal answer, whatever its cause.
- Bounds are settings: the option does not start without its bound on all items together; an age bound is optional; a
  full store keeps no new item and changes no verdict and no kept item.
- The route is rate limited as the others, and makes no RPC call, no proof check and no signature. No key is near the
  store. VS-0023 is unchanged for every record.
- The README states the option as on or off and promises nothing: no backup, no warning, no guarantee.

**Tests:** VS-0027's build tests.

- [ ] **Steps 1–4:** the failing tests; red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=21`): `item-kept-for-a-refused-request`, `item-kept-with-the-option-off`,
  `full-store-drops-a-kept-item`, `fetch-runs-a-proof-check`, `item-served-past-its-age` each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T21: the link proof store, an option (VS-0027)`.

## Part J — what a signer keeps (VS-0027, owner 2026-12-28)

For one agent, after the pull request that brings this text. **Depends on** Tasks 5, 7, 8, 14 and 21, all built.
Every task: the failing tests first, red, then the code, G-svc and G-old; no file of the pqz gate's paths is edited; no
dependency moves. Cryptographic code stays UNAUDITED. The spec states the rule; a task states what must hold and how
it is tested, and the agent chooses every name and signature the spec does not give.

**Not built by this part, by the spec:** a route for a kept key; an age bound; a pinned form for a proof that no
route serves.

### Task 22: The kept store, its settings, every proof but the disclosure's

**Files:** Modify `SS/links.rs` (or a module that replaces it; the built one moves to `legacy/` only if it is
replaced whole), `SS/lib.rs` (the configuration), `SS/checks.rs`, `ST/lean_link_store.rs`; Create `ST/lean_keep.rs`.

**Required properties.**
- The six settings of VS-0027 exist, each with its default; a configuration that names none starts and keeps. A
  configuration that names `link_keep`, `link_keep_bytes` or `link_keep_secs` does not start.
- With `keep_proofs` on, each request whose record becomes final `ok` (a member: its part) leaves one item, whatever
  its entry, except `verifyTransferAmount`, which leaves none in any setting. A `refused` record leaves none.
- An item holds the chain id, the token, the entry, the call's named arguments and the proof, and nothing else of the
  request: no authentication field, no subject, no `requestId`, no verdict, no network address, no time.
- A link's item is found by `(token, linkKey, proofHash)` and served by the built route in the built form, byte for
  byte as before; an item of another entry is under `(token, zero, proofHash)` and no route answers it.
- `keep_proofs_bytes` counts the items' own bytes. A full store drops its oldest items, in the order kept, until the
  new one fits; an item larger than the whole bound is not kept. Two handles of one store never both take the last
  room.
- No record, key claim, result row or outstanding destination is counted, dropped, refused or delayed for an item. A
  fault of the store at keeping or at fetching changes no verdict: the item is not kept, or the route answers `404`.
- The route stays rate limited and makes no RPC call, no proof check and no signature.

**Tests:** VS-0027's build tests under "Proofs" and "Settings"; the built tests of `ST/lean_link_store.rs` keep
passing except the two the rule reverses (off by default; a full store keeps no new item), which are rewritten to the
new rule with the old figure and the new one named in the commit.

- [ ] **Steps 1–4:** the failing tests; red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=22`): `disclosure-kept`, `item-kept-for-a-refused-request`,
  `item-kept-with-the-switch-off`, `item-holds-the-subject`, `full-store-drops-the-newest`,
  `full-store-drops-a-record`, `other-entry-served-by-the-link-route`, `fetch-runs-a-proof-check`, each killed by its
  test. The mutants of `21.py` that the new rule reverses are removed there with a line saying so.
- [ ] **Step 6: Commit** `pqz-verifier T22: every checked proof kept by default (VS-0027)`.

### Task 23: The kept PQZ key: the passed check survives a restart

**Files:** Modify `SS/lib.rs` (`check_key`, the memory of passed keys), `SS/checks.rs` (`keys_held`), the kept store
of Task 22, `ST/lean_keep.rs`.

**Required properties.**
- With `keep_pqz_keys` on, a key that passed step 7 and was claimed leaves one item under `(UA, scope, version,
  pqzKeyHash)` with its bytes. Another version, or another scope, is another item; none is overwritten.
- **The version's record is read on every request, under either policy, for every kind of key** (a scoped key, the
  shared record, the registry's own key, an auditor's copy, the kept route). A hit is an item under exactly the key
  of the bytes in hand, the hash computed from those bytes, whose record at the pinned block gives a non-zero
  pointer and the pointer and `pqzPopHash` the item holds. Anything else is no hit: every read and check runs and
  the request gets the refusal it gets without an item.
- **The same rule for the memory of passed keys.** The built `check_key` returns on a hit before it reads the
  record; this task closes that gap there too, whatever `keep_pqz_keys` is.
- Under `failover` a hit spares exactly the reads VS-0027 lists and the R_REG check, before and after a restart.
  Under `strict_majority` a hit on a lean route spares no read, only the R_REG check.
- Under either policy `keyOwner` is read and refuses as before; the claim-or-compare runs as before; the statement
  view, the token, the scope and the subject's authentication are read as before. No verdict differs from the one the
  service gives with the switch off, for any request of the existing suites.
- `keep_keys_bytes` bounds signing, PQZ and KEM keys together and drops the oldest. A dropped item drops no claim.
  `KEY_RECORD_FULL` depends on `key_claims_max` alone.
- With the switch off the service behaves as built (the fact in memory, bounded as built).

**Tests:** VS-0027's build tests under "PQZ keys", with the reads counted by view name on the chain double the built
suites use.

- [ ] **Steps 1–4:** the failing tests; red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=23`): `hit-skips-the-version-record`, `hit-with-another-pop-hash`,
  `memory-hit-skips-the-version-record`, `hit-skips-key-owner`, `hit-skips-a-read-under-majority`,
  `hit-by-ua-and-version-without-the-hash`, `hit-skips-the-claim`, `dropped-item-drops-its-claim`,
  `full-key-bound-refuses-a-key`, `item-kept-for-a-key-that-failed`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T23: the kept PQZ key (VS-0027)`.

### Task 24: The signing key and the KEM key of a served UA

**Files:** Modify `SS/abi.rs` (the registry's views this task reads), `SS/checks.rs`, the kept store, `ST/lean_keep.rs`,
`ST/no_oracle.rs`.

**Required properties.**
- A served UA is the `subject` of a request whose record became final `ok`, and each UA whose key step 7 checked for
  it. Nothing else of a request names one: no envelope, ciphertext, payment reference or KEM version is read for it.
- For a served UA without an item of the kind, the signer reads the views VS-0027's table names at the request's
  pinned block, by its hash, under the configured policy, never mixing nodes within one UA's reads; under
  `strict_majority` an item is kept only where a strict majority agreed on its bytes.
- The answer of the request, a fetch of its record and its result rows do not wait for these reads; a failed read
  keeps nothing, changes nothing and is not repeated for that request.
- An endpoint reads a served UA's views again if it has not read them since it started or in the last 24 hours, and
  not before. That time is in the endpoint's memory only, bounded, never in the store; no setting. A UA that fell
  out of the memory is read again. A key or version not kept yet is another item beside the old one; bytes kept
  already write nothing.
- A kind that stores no key leaves no signing item. A UA with no KEM record leaves no KEM item. The PQZ pool's payment
  record is read only where the release lists that family; the Zether pool's family is never read.
- A kept key holds no `requestId`, entry or proof hash; keys and proofs are dropped in two orders of their own.
- The service still holds no key but its verdict key and calls nothing that opens a ciphertext (the scans of Task 9
  run on the new code).

**Tests:** VS-0027's build tests under "Signing and KEM keys"; `no_oracle.rs`'s scans extended to the new module.

- [ ] **Steps 1–4:** the failing tests; red; implement; G-svc, G-old.
- [ ] **Step 5: Mutants** (`VS_TASK=24`): `answer-waits-for-the-keeping-read`, `kem-key-kept-for-a-refused-request`,
  `kept-key-holds-the-request-id`, `ua-read-again-within-the-day`, `ua-never-read-again`,
  `rotated-key-overwrites-the-old-item`, `read-time-in-the-store`, `zether-family-read`,
  `item-kept-on-one-node-under-majority`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-verifier T24: the signing key and the KEM key of a served UA (VS-0027)`.

### Task 25: The operator's text, the local chain, the status

**Files:** Modify `S/README.md`, `S/pqz-verifier.example.toml`, `ST/anvil.rs`, the spec's VS-0027 and VS-0080 (the
status tags and the test files only).

**Required properties.**
- The README and the example file name the six settings with their defaults and the arithmetic's two figures, say
  what each switch keeps and that nothing is promised: no backup, no warning, no guarantee; that no route serves a
  key; that the disclosure is never kept. The example file holds no secret and no machine path.
- On a local chain (G-anvil, opt-in): after a restart of the service a payment naming a kept key gets the same verdict
  and lands; a kept link proof is fetched by the words of the landed link's record.
- VS-0027 reads BUILT, UNAUDITED for what Tasks 22 to 24 built, with the commits; VS-0080's table names
  `lean_keep.rs`.

- [ ] **Steps 1–3:** the texts; G-anvil locally; G-fmt, G-docs.
- [ ] **Step 4: Commit** `pqz-verifier T25: what a signer keeps, for the operator (VS-0027)`.

## The next round: OFFCHAIN pool landing

A round of its own, right after this one (controller, 2026-12-27, on the owner's order of that day: the lean routes
first, then `OFFCHAIN` pool tokens landed through the SDK, the service and the chain on a local copy). It is an SDK
round with the service as it stands: this round can close without it. Its full plan is written from this section when
its start condition holds; until then this section is its frame, and nothing here is built by Tasks 0 to 21.

**Start condition.** Tasks 8, 10 to 15 (13b among them) and 18 of this plan are in `dev` (the lean routes, the store
interface and its adapters, the mailbox, a member's part, the pool entries, the service's start). Task 17 is not
needed: the pool entries use the lean routes.

**What it must contain** (read at `dev` `6044ce0a5`; `pool/` = `clients/scaas-sdk/src/confidential/pqz_pool/`):

1. **The SDK stops refusing an `OFFCHAIN` pool.** Today a spend, a step 2 and a ragequit of such a token end in
   `VerdictRefused` with nothing sent, and a hidden deposit into one is refused before it is signed
   (`pool/complete.rs`, `pool/spend.rs` with its callers in `spend.rs`, `owed.rs` and `ragequit.rs`,
   `pool/availability.rs`). Required: each of them asks its verdict on the lean route and sends only with one.
2. **The operation's row carries what the request needs.** A `requestSig` is made at `submit`; a ragequit is committed
   at its request; step 2's machine (`pool/deposit.rs`), which has no caller today, is wired in. Required: a restart
   between the request and the landing resumes the same request, never a second one.
3. **The signer's configuration names stores.** `PqzSignerConfig` has endpoints only. Required: stores by adapter
   name, a `dir` store among them, credentials by reference.
4. **The taxed pool payment (op 17) as an operation**
   ([OPL-0010](../specs/2026-12-08-confidential-op-lifecycle.md#OPL-0010)), or, if that operation is not in the round,
   op 17's landing row is left out by name and reported, never counted as covered.
5. **The `OFFCHAIN` steps of the [L4 plan](2026-12-09-pqz-anonymity-l4.md)**: its Tasks 27 to 33, and Task 36's Steps
   2 and 3 whole and the `OFFCHAIN` half of its Step 4, with a runner that starts the service's binary by Task 18's
   recipe.

**End check** (the round's last task; record `step | commit | rc | counts`, both branches' commits named):

- The verifier of every row is this crate's binary, started with a configuration of names only: no fake verifier and
  no test double answers a verdict.
- L4 Step 2, the precompile profile on the local Nethermind copy: the 16-slot verifier registers; its worst list
  (seven EOAs, then one `mldsa65`) is assembled from parts that running members answered over a valid step-2 proof;
  `requireAuthorized` accepts it and it lands within the transaction cap and the block gas limit, the floor asserted
  from the landed transaction's encoded length; a flat 16-of-16 EOA verdict lands with its floor asserted; a signature
  beyond the threshold is refused.
- L4 Step 3, the software profile: that verifier is refused at registration; the registrable verifier of seven EOAs
  and one cached `mldsa65`, all required, lands the same signing list.
- L4 Step 4's `OFFCHAIN` half: on an `OFFCHAIN` pool token a hidden deposit with its step 2, a public withdraw, a
  two-step withdraw with its link and a ragequit each land, every verdict asked by the SDK from the running service on
  the lean route, once directly and once through the mailbox on a `dir` store; with item 4, a taxed pool payment the
  same way.
- A refusal is the service's or the token's, by name, and nothing is sent after one. Gas is read from landed
  transactions only; no duration is recorded; a figure that differs from L4's record stops the task. A row that fails
  in the service is fixed in the service with its test first; a row that fails in the SDK is the round's own.
- Not in that round, and still L4's: the runs through a gateway, `GasAboveTxCap` as an assertion of its own, Step 4b's
  shapes, a key rotation between a withdraw and its link.

## Execution notes

- **Order.** Task 0 first. Task 1 alone and early: L4 Task 1 and the node's readers wait for nothing else. Part C: 2 →
  3 → 4 → 5 → 6 → 7 → 8; 9 after 8. Part D: 10 beside Part C (another crate); 11 after 7 and 10. Part E: 12 after 7.
  Task 16 step 1 after 8. Part F: 13 → 14 → 15, after Task 8, with 13b any time before 14 (it waits for nothing); then
  Task 16 step 2. Task 17 after 12 and 16 step 1. Part H last. Task 21, if built, after 20.
- **Two landings.** The round can enter `dev` in two parts, each after its own review and matrix: (1) Tasks 0 … 12, 16
  step 1, 18, with the old route as built; (2) Part F, Task 16 step 2 and Task 17. L4 Part F needs both; the node's
  debit path needs nothing of (2) but Task 17, which it must follow.
- **In parallel** (separate agents, `git commit --only` in one worktree): {1}, {10} and {2 → … → 8}; {11} and {12}
  once 7 is in. Two tasks that edit `SS/lib.rs` or the generator do not run in parallel.
- **One capped slot per work tree.** No task runs another set locally (G-sets).
- A task that finds a spec rule it cannot follow as stated stops and adds it to the open points; it does not choose. A
  task that needs a change in a contract, `pqz-core`, `ua-rs`, the SDK or the node stops likewise.
- **Reports must not overstate:** a row of VS-0080 that could not be built as written (open point 6) is reported as
  not built, with its reason, never as covered.

## Out of scope, with the reason

| Item | Why |
|---|---|
| what a client chooses, sends, assembles, retries or keeps (VS-0026, VS-0052, VS-0053, VS-0070 … VS-0074) | client side: PQP-0096 … PQP-0105, L4 Part F |
| the node's verdict rules (PQP-0132 … PQP-0134), its readers of the file | the node's round; ARCH-POS-0035 |
| a store backend of a third party | VS-0036 specifies none; a later adapter passes Task 10's suite |
| a quota of any kind | VS-0024: a hook, none by default, no figures |
| a lease or heartbeat in the record store | VS-0011 defines none; the test R29-4 pins the one property |
| any pre-check of freshness, the fee, the epoch, the assignment, the pool switch | the contract enforces (VS-0018) |
| the second auditor (role 4): ops 18 to 21, step A's second-auditor entry, the four `AUD2` proof ids, disclosure kind 3 | SPECIFIED only ([second auditor's spec](../specs/2026-12-27-second-auditor.md)); no code until the owner says so |
| a store of link proofs that anything relies on | VS-0027 is an option without a promise (Task 21) |
| the landing of `OFFCHAIN` pool tokens through the SDK | SDK code; its own round, right after this one ([its section](#the-next-round-offchain-pool-landing)) |
| the Zether pool | no verifier service |
| other chain families | the spec's scope is EVM |
| a timing or gas calibration | AGENTS.md: not without asking |

## The spec's own open items (listed, not decided)

- **VS-0030 against VS-0036: who may list rows on a public store.** Settled as a controller call (2026-12-27), in
  VS-0036: reading and listing take no credential on any store, since a limit would rest on the store's word. Deleting
  a request row and putting or deleting a result row take one; `putRequest` is the one write that takes none, by name:
  a stranger writes the mailbox, bounded by the row's size, the window on its `expiresAt` and `list_max` rows a
  listing. Task 10's suite pins both directions.
- **S5 §10, item 1:** whether ARCH-POS-0035 allows a node test that depends on a file the service writes. This plan
  writes the file either way.
- **S5 §10, item 2:** where the built `VWF-n` rules live. Task 19 follows the header's proposal.
- **S5's header:** an unknown entry is `UNKNOWN_ENTRY` 400 in code; VS-0007 and VS-0020 say so too since 2026-12-27
  (open point 11). The file's header `statusDifference` is dropped by Task 1.
- **CTR-PQZ-0081's Q11** (verifier kinds without a KEM record) is moot since requests are plain; recorded only.

**Where the spec and the built code differed on 2026-12-27** (read at `086167e43`), and what became of each:

- Written into the spec on 2026-12-27: VS-0003's row of `mtxPoolPayWithTax` (op 17) and op 16's views; VS-0080's one
  writer of `verify_request.json`; VS-0010's signers (VS-0014's kinds, `mldsa65` as built); `UNKNOWN_ENTRY` as the one
  name for an entry outside the map.
- A gap of the code, closed by Tasks 2, 7 and 16 (step 1): `AUDITOR_REFUSED` and `AUDITOR_KEY_MOVED` of a payment are
  answered by the old route, and the lean code list (37 codes) and `verdict_wire.json` hold neither.
- The old route against the lean rules. **VS-0018 stands** (controller, 2026-12-27): the token decides those refusals,
  and Task 17 moves the old route, which stands as built until then. The route refuses `NOT_OFFCHAIN`,
  `NOT_THIS_VERIFIER` and `EPOCH_MISMATCH`, which VS-0018 does not check; it checks the proof before the keys
  (VS-0018: step 7, then step 8); it signs the time of its answer plus its configured validity (VS-0004: the request's
  `verdictValidUntil`); its depth bound is 4 and its body bound has no pool term (VS-0005); it keeps the key claims in
  memory, loses them at a restart and refuses new ones at 2^18, `KEY_RECORD_FULL` (VS-0011, VS-0023: durable).
- The sink key's expansion reaches no release build today; Task 13b exports it (open point 10).
- A difference the lean route ends (Tasks 6, 7): for a disclosure of a leg that a taxed record lacks the built code
  answers `UNKNOWN_ENTRY`; VS-0003 says `SUBJECT_MISMATCH` at step 4 for role 2 and `STATEMENT_VIEW_REVERTED` at step
  6 for the other roles.
- A limit the lean route ends (Task 6): under failover the built route pins its block by number, so a node that
  changes fork between two reads of one run is not seen; the lean route pins by hash on both policies.

## Open points for the owner

Each names the rule and two readings. The plan builds reading (a) as a controller call; nothing here is decided.

1. **VS-0020, "its callers move … in the build round"; VWF-0011; node spec PQP-0132, "the twelve debits keep
   today's `POST /v1/pqz-verdict`".** The old route's new body has required fields no built caller sends, and no
   plan holds the callers' edit. (a) Task 17 waits in its branch until the SDK's and the node's rounds each add the
   fields, and the three commits enter `dev` together. (b) This round also edits `scaas-rpc`, `scaas-sdk` and
   `scaas-node` for the debits, as "in the build round" reads literally.
2. **Owner ruling Q1 for a side service.** (a) Parts A … E and G start now, because they consume only merged code;
   Part F waits for L3. (b) The whole round waits for L3, as a layer above L3 would. **Settled (owner 2026-12-27):**
   the round starts right after Zether L6 is in `dev`; L3 is merged.
3. **VS-0080 against owner ruling Q4.** VS-0080 places "`PqzVerifyRequest` for a withdraw" and `PqzPoolRagequitAuth`
   in `verify_request.json`; Q4 places the pool-class rows at L3, in `pqz-pool/<set>/typed-signer.json`. (a) No row
   twice: the service reads L3's rows, and `verify_request.json` holds the debits and the disclosure, written by the
   service's generator (VS-0080 then needs a Change line). (b) `verify_request.json` holds every row VS-0080 lists,
   written by `clientkeys` beside L3's stage, and the service only reads. **2026-12-27:** the code went a third way
   for the debits: `clientkeys`' vector script writes `verify_request.json` (ops 1, 7, 16) in the pool's L4 round, and
   the service reads it (controller call 3). **Settled as a controller call (2026-12-27), in VS-0080:** one writer,
   `clientkeys`' script; the service reads and checks.
4. **VS-0036, "one interface".** (a) Written once in `clients/scaas-rpc`; L4 Task 21 consumes it (its "Produces" line
   changes). (b) The service keeps its own in its crate and each client writes its own. **Settled as a controller call
   (2026-12-27):** (a), as a second trait in `clients/scaas-rpc/src/verify.rs` with the built `VerifyStore` as its
   supertrait (controller call 2).
5. **VS-0011, "one durable record store per signer": no backend is named.** (a) SQLite, one file, the endpoints of a
   signer on one host or one shared volume. (b) A network database as the first adapter, so endpoints on several hosts
   share it from the start. **Settled (owner 2026-12-27):** (a), through `sqlx` at the node's version, SQLite only.
6. **VS-0005 and VS-0080, "with two releases of two sets served".** The build verifies one set (core-l0 CPZ-7).
   (a) One set per build stays; that pin is not built and VS-0005's "served sets" is one set. (b) One process
   serves several sets, which needs a `pqz-ffi` build of several sets: a core change, with its gate.
7. **VS-0010 and VS-0019, the signer's kinds** (`webauthn-p256`, `mldsa44`, `mldsa65`, an HSM handle). (a) This round
   ships the native keystore key only; the size pins run on a test signer. (b) The round also builds the named key
   kinds as production signers. **2026-12-27:** `mldsa65` is built as a production signer; the other kinds are as (a).
   **Settled (2026-12-27):** VS-0010 names VS-0014's kinds as the service's signers; no other kind is built in this
   round.
8. **VS-0020, `GET /v1/keys`, "optional", no body given.** (a) Not built. (b) Built, once the spec gives its body.
9. **VS-0004, `valid_max_secs`: a range, no default; owner ruling Q17 (the clients' margin is 180 s).** (a) No
   default, the configuration must set it; the example sets 1,200 s. (b) A default the owner names.
10. **VS-0018 step 7, the sink key "recomputed from the chain's sink seed".** No Rust expansion is in the tree today.
    (a) The service links the one the core or L3 builds (Task 0 (d) names it). (b) The service carries its own, pinned
    to `derive.json`. **2026-12-27:** an expansion exists in `pqzh-ligero`'s pool fixture and reaches `pqz-ffi` only
    under `test-hooks`; a production export is a core edit (reading (a)), with its affected gate steps. **Settled
    (controller, 2026-12-27):** (a), as a task of this round, Task 13b: a release function in `pqz-ffi` over the
    expansion `pqzh-ligero` holds, its known answer `derive.json`'s sink row, no statement, relation or vector
    changed; the affected gate steps in the task, the full gate as CI's post-check after the merge. Task 14 then
    builds `KEY_SINK_MISMATCH`.
11. **VS-0007 and VS-0020 against the code, an unknown entry.** (a) The lean routes answer `BAD_REQUEST` 400 from the
    start and the old route follows at Task 17 (a wire change, with the file). (b) The spec gains `UNKNOWN_ENTRY` and
    the code stays. **Settled (2026-12-27): (b).** One name, `UNKNOWN_ENTRY`, status 400, in VS-0020's list, on the
    lean routes too; the old route does not change.
12. **VS-0020's statuses for the codes the spec does not list** (`UNKNOWN_REQUEST` is 404 by its row; today's
    `KEY_*`, `POP_*` are "every other 422"). (a) As the sentence reads. (b) A full table in the spec before Task 8.

## Appendix: every rule of the spec, and its task

| Rule | Subject | Task |
|---|---|---|
| VS-0001, VS-0007 | the request, the encodings, the rows' types | 2 (debits, disclosure), 13 (pool) |
| VS-0002 | the request id | 3; L3's rows 13 |
| VS-0003 | entry → op byte, class, field, subject, view, id; the three checks; op 16 under `PqzTaxAuth`; a payment's three auditor fields | 3 (the digests), 4 (op 16 at step 2), 6 (debits, op 16, disclosure; a taxed entry's legs), 7 (the named keys, the two auditor codes, the tax id), 11 (op 16 in a row), 13, 14 (pool, op 17 with it), 18 (`tax_row_lands`) |
| VS-0004 | the two expiries | 4 |
| VS-0005 | bounds | 2; per release 6; pool lengths 13 |
| VS-0006 | the authentication binds the proof | 3, 6 |
| VS-0010 | the result; the verdict's sources; the fixed JSON form | 2 (forms), 7 (sources, the 64 KiB rule) |
| VS-0011 | one record per request; the claims | 5, 7 |
| VS-0018 | the nine checks; what is not checked | 2 (1), 4 (2), 6 (3, 4), 7 (5 … 9), 13b (the sink key's export), 14 (pool 4, 7; step A's keys of its step B; the linked withdraw's auditor key) |
| VS-0019 | the configuration | 4, 11 (`poll_ms`, the stores), 12 |
| VS-0020 … VS-0022 | routes, fetch, idempotency | 8; the old route 17 |
| VS-0023 | retention; the pending bound | 5, 8 |
| VS-0027 | what a signer keeps: public keys and checked proofs | 21 (the link's proof, built); 22 to 25 |
| VS-0024, VS-0025 | bounds, the quota hook; the fee | 7, 8 |
| VS-0030 … VS-0034 | the mailbox, destinations, the rows, the outbox | 11 |
| VS-0036 | the store interface; who needs a credential | 10 |
| VS-0050, VS-0051, VS-0055 | members, the part, parts in a mailbox | 12, 18 |
| VS-0054 | member keys | 19 (operator rule; no code) |
| VS-0060 … VS-0065 | custody, denial of service, privacy, replay, re-signing, availability | 9 (custody, privacy); 7, 8 (bounds); the rest are properties of the tasks above |
| VS-0080 | the known answers by file and the build tests | 3 and every task, by bullet; `tax_*` 3, 4, 6, 7, 11, 18 |
| VWF-0001 … VWF-0005 | the file, the generator, the service's reader | 1 |
| VWF-0011 | the service changes first | 17 |
| VWF-0012 | the lean routes' rows | 16 |
| VS-0012 … VS-0017, VS-0033, VS-0035, VS-0037 … VS-0044 | dropped | — |
| VS-0026, VS-0052, VS-0053, VS-0070 … VS-0074 | client side | — |
