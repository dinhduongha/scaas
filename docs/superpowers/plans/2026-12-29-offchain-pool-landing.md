# The landing of `OFFCHAIN` PQZ pool tokens (SDK, verifier service, chain) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, a frame written ahead of the code (2026-12-29). Reviewed (Fable, 2026-12-29: approve with fixes; five
P2 and eight P3, each verified, the fixes in). Nothing of it is built. Everything cryptographic is **UNAUDITED**. Zether
≠ PQZ: this plan is PQZ only.

**Order** (owner 2026-12-29): the landing of `OFFCHAIN` PQZ pool tokens, through the SDK, the verifier service and the
chain together, is done in the same round as [the second auditor](2026-12-27-second-auditor.md), right after the PQZ
pool's L6 is in `dev`. It is: pull request 226 (`79bb4c000`), with the SDK's gas table (pull request 225), and `dev`
is in `main` (pull request 228). This replaces the frame "The next round" of [the verifier service
plan](2026-12-09-pqz-verifier-service.md), whose five points are Tasks 3 to 11 and 16 to 18 here.

**Goal:** every pool operation of a token in verify mode `OFFCHAIN` lands through `clients/scaas-sdk` and
`clients/scaas-cli` with a verdict asked from the running `scaas-pqz-verifier`; the plain debits of such a token are
quoted by a row of their own; one run shows it on the local chain without the precompile and one on the SCaaS testnet.

**What it does not build:** nothing in `pqz-core` and no contract (the second auditor's plan has both); no screen (the
TUI shows the table of [what the verifier learns](#what-the-verifier-learns) later,
[CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) point 7); the node as the asker of a verdict for a relayer it runs
(named in "Left out, by name"); the Zether pool.

**Specs (the authority):** [the PQZ pool's SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md) (PQP-0096 to PQP-0105,
PQP-0116), [the verifier service](../specs/2026-11-30-pqz-verifier-service.md) (VS-0003, VS-0018, VS-0020, VS-0030 to
VS-0036, VS-0062), [the taxed pool payment](../specs/2026-12-22-pqz-pool-taxed-payment.md), [the taxed
payment](../specs/2026-12-22-pqz-taxed-payment.md), [the operation's
lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md),
[CLI-SDK-0009](../../decisions/CLI-SDK-0009.md). The rows these specs lack are Task 1; no spec is reopened.

**Read at:** `dev` `ed23abd9a`; the pool's L6 at `pqz-pool-l6-c` `22b5d51a4`; the verifier service at `verifier-keeps`
`b5d977364`, which is in `dev` since `75d21ea3f`. The pool's L6 was not in `dev` at that reading and is now (pull
request 226, `79bb4c000`): Task 0 reads every line of "Today" again on the base it starts from, and a line that no longer holds is corrected in the entry record, not assumed.

**Tech stack:** Rust 1.100.1, alloy 2.6; `scaas-rpc` (`verify.rs`, the store interface); the local chain kit
`pqz-core/nethermind/chain/local-chain.sh`; Python 3 stdlib (the mutant runner).

**Branches:** `offchain-pool-landing` for Parts B to F, its own worktree from `dev` once the start condition holds;
commits local, by explicit path; no push and no merge by an agent. Paths below: `P/` =
`clients/scaas-sdk/src/confidential/pqz_pool/`, `C/` = `clients/scaas-sdk/src/confidential/`, `O/` =
`clients/scaas-sdk/src/op/`, `V/` = `scaas-pqz-verifier/`.

## For the owner

Each has a default that is taken if nothing is said (controller call 2026-12-29; the owner may override).

1. **Tokens of the shared key with the sealed opening.** An `OFFCHAIN` token is of the token's own key, or of the shared
   key with the sealed opening (CTR-PQZ-0037). The SDK's debits serve neither scoped key today. Default: both classes
   are in the round, the opening class last (Task 13), so that the round's earlier tasks close on a token of its own
   key.
2. **The gas rows are measured** (AGENTS.md: no gas calibration without asking). The owner was asked on 2026-12-29 and
   has not answered: Task 15 waits for the word, and for the second auditor's contract tasks, so that one measurement
   serves both rounds.
3. **The run on the SCaaS testnet** needs an `OFFCHAIN` pool token created there and one verifier service process
   started beside the testnet, never inside its stack. Default: the controller creates the token and starts the service
   from this crate's binary with an `mldsa65` verdict key; an agent touches neither.

## Start condition

The pool's L6 is in `dev`. The verifier service's Part J (its Tasks 22 to 25) is there since `75d21ea3f`, code and text.
The rest of the service's round is in `dev`. The second auditor's Task 0 may run beside
every task here.

## Today, and after: one row per operation

Read at `pqz-pool-l6-c` `22b5d51a4`. "Before" means before a proof is made or anything is signed. No pool operation of
an `OFFCHAIN` token that needs a verdict completes today.

| Operation (entry) | Today | The name the caller gets | After this round |
|---|---|---|---|
| public deposit (`pqz_anon_deposit_public`) | has no proof and asks no verdict (`P/public.rs` builds it with no request); no refusal for the mode was found in that file, so it is taken to land today, not shown by a test | | lands as today; Task 0 shows it by a test or corrects this row, Task 16 runs it |
| hidden deposit, step 1 (`mtxPoolDepositHidden`) | refused before | `SignerPathUnconfigured`, else `AnonDepositUnavailable` (`P/hidden.rs`, `P/availability.rs`; the switch `P/complete.rs` `OFFCHAIN = false`) | lands with a verdict under `pqzAuth` (Task 7) |
| hidden deposit, step 2 (`mtxPoolDepositComplete`) | refused after the proof | `VerdictRefused` (`P/complete.rs`); its machine `P/deposit.rs` has no caller | lands; the depositor's `requestSig` (Tasks 4, 7) |
| public withdraw (`mtxPoolWithdraw`) | refused after the proof | `VerdictRefused` (`P/spend.rs`) | lands (Task 8) |
| two-step withdraw, step A (`mtxPoolWithdrawStepA`) | refused after the proof | `VerdictRefused` (`P/spend.rs`) | lands (Task 8) |
| step B, and the auditor's link (`mtxPoolWithdrawStepB`, `mtxPoolLink`) | refused after the proof | `VerdictRefused` (`P/owed.rs`) | land (Task 9) |
| merged hidden withdraw (`mtxPoolWithdrawHidden`) | never offered | the token's `PoolWithdrawForm(2)` if it were sent | **stays refused, and is meant:** the token's form is fixed at its creation and is two-step for every `OFFCHAIN` token (`PqzPoolInitLib`: merged only with `PRECOMPILE`). The user gets the hidden payout as the two-step withdraw, which the SDK chooses from `poolWithdrawForm()` without a word from the caller (PQP-0116) |
| ragequit, one party and two (`mtxPoolRagequit`) | refused after the proof | `VerdictRefused` (`P/ragequit.rs`; `ragequit_sign` the same) | lands; a token it cannot land on is refused before the proof (Task 10) |
| taxed pool payment (`mtxPoolPayWithTax`, with its step A and link) | refused before | `VerdictRefused` (`P/tax_pay.rs`) | lands (Task 11) |
| plain transfer, burn, unwrap | lands on a token of its own key without the opening; on the shared key or the opening refused before | `PqzOpeningUnsupported` (`C/pqz.rs`) | quoted by a row of their own (Task 6); the opening class lands (Task 13) |
| roll-over and refresh (`prepare_pqz_roll_over`, `C/pqz.rs`; the `refresh` class of `mtxUnshield`) | a plain debit's row: through the same read, so lands on a token of its own key without the opening, refused before on the other class | `PqzOpeningUnsupported` | as the plain debits: Tasks 6 and 13 |
| taxed payment (`mtxConfidentialPayWithTax`) | refused before on every `OFFCHAIN` token | `PqzOpeningUnsupported` (`C/pqz_tax.rs`: the payer's scoped key is held nowhere) | lands on a token of its own key (Task 12), of the opening (Task 13) |
| the link's proof as evidence (`pqz_anon_link_proof`) | works, sends nothing | | unchanged |
| disclosure (`verifyTransferAmount`) | no SDK call exists | | not in this round ("Left out, by name") |

The CLI has no rule of its own for an `OFFCHAIN` token: it prints the SDK's code (`clients/scaas-cli/src/main.rs`). It
keeps none after this round.

## The verdict flow

**As built** (`P/ask.rs`, `P/verifier.rs`, `O/submit.rs`, `clients/scaas-rpc/src/verify.rs`):

- Two routes exist. The lean route, `POST /v1/pqz-verify` and `GET /v1/pqz-verify/{requestId}`, asks when the operation
  is committed; the kept route, `POST /v1/pqz-verdict`, asks at the send and refuses an `msig` verifier. A plain debit
  takes one by its configuration, before its proof.
- The signers are `pqz_signers` of the chain's profile: for each signer its endpoints, tried in turn. A list of stores
  exists in the code (`Paths.stores`) and is filled only in tests.
- The operation's row keeps the request with its signature and the lives asked so far, written before and after each
  round. One round is made per call; a `202` leaves the row committed until `resume` or `resend`.
- `expiresAt` is at most the head's time plus the smaller of the signer's `request_max` and 600 s; a request that
  expired is made anew. A verdict that is attached is checked again before each send.
- Gaps: the pool operations' own `verdict` calls are stubs; a request can be renewed only where the operation's own
  signature authenticates it (`pqzAuth`, `poolAuth`), not under `requestSig`; `resume` reads the operation's last block
  only at `/args/validUntilBlock`, where a spend, a step B and a ragequit do not keep it.

**Required** (controller calls 2026-12-29 where the specs are silent; the owner may override):

- **One route for the pool:** every pool entry asks on the lean route. The kept route stays for a plain debit whose
  profile names verifiers and no signer, as built.
- **A list, always** (ARCH-POS-0015): a signer has one or more endpoints and zero or more stores. The same request
  bytes, so the same `requestId`, go to each; a result is taken from whichever answers first and is checked against the
  verifier the token names at the head before it is used (PQP-0098). An endpoint that fails or answers `503`, `429` or
  nothing is passed over for this round and asked again at the next; a refusal by name ends the request only where the
  spec says the name is final (PQP-0100: a refusal is a hint, the token decides).
- **Direct first, the mailbox as the second path:** a store is written only where no endpoint answered or the profile
  names stores alone; a request put in a store is never a disclosure's (VS-0030). An endpoint that took a request and
  answered nothing may still work on it, so a row can live on both paths: one `requestId`, the first verdict that passes
  the check is used, a later one is dropped, one landing.
- **What is kept to ask again:** the request as sent and its signature, never the `requestId` alone (it is recomputed,
  VS-0002); the lives; for an `msig` verifier the parts received so far, **kept under the digest of the verdict they
  sign**: a renewal that changes that digest (another `verdictValidUntil`, another epoch) drops them, and a signing list
  is assembled only from parts of one digest. Nothing of the verifier's answer is trusted from the row without the check
  above.
- **`requestSig` for every class:** the depositor's for step 2; for a withdraw, a step A, a step B, a link and a taxed
  pool payment, the signature of the party VS-0003 names, which is the caller where it is the recipient or relays
  itself, and otherwise comes by the built handoff (`pqz_anon_request_auth`) from the recipient. **The asker sets the
  times:** whoever builds the request (the caller) sets `expiresAt` and `verdictValidUntil` at its own head, and the
  handed party signs exactly those. A handed signature that returns after its request expired is refused by a name
  before anything is asked or sent, and the recipient signs anew over the new times; the proof is kept. A request under
  `requestSig` that expired is signed anew by the same party; no operation is proven twice for it.
- **Expiry and resume:** an operation's last moment is read from where its own message keeps it, for every class. Past
  it, `resume` asks nothing and the row ends by the lifecycle's rule. Before it, `resume` first fetches by `requestId`
  from every path, then asks. A restart between the request and the landing resumes the same request, never a second one
  while the first lives.
- **Never sent without a verdict:** an entry of an `OFFCHAIN` token is sent only with a verdict that the check above
  accepts for exactly its statement and proof; a refusal is the service's or the token's, by name, and nothing is sent
  after one.

## Gas rows of the `OFFCHAIN` forms

**As built:** `clients/scaas-sdk/gas/reference/PqzToken.json` holds 16 rows with `path=offchain` (hidden and public
deposit, one form of step 2, the public withdraw without the copy, step A, step B), each measured with a verdict signed
by a native EOA. The registry's verify rows by kind are in `gas/reference/UARegistry.json`; the admission adds the
verifier's row (`P/price.rs`), and a kind without one is `GasUnquoted`. A plain debit has one row whatever the token's
mode, so on an `OFFCHAIN` token it is quoted with the precompile's cost and without the check of its verdict.

**Required:**

- **A row is the entry without its verdict's check, plus the check of the verifier's own kind** (controller call): the
  entry's `path=offchain` row is taken with the verdict's check subtracted or measured apart, and the check is the
  registry's row of the verifier's kind, for an `msig` its own row and its slots' rows, cached or not as the registry
  holds the key. One composition for pool entries and plain debits.
- **Rows that are missing and are measured** (Task 15): the link; the ragequit; the withdraw with the copy; step A and
  step B with the association ring, with the link and with the second hash matrix; step 2 in its other forms; a
  populated delivery; the taxed pool payment; every form of an opening token; **the plain debits on the `offchain`
  path** (transfer of one and of several legs, burn, unwrap, taxed payment); and on a chain without the precompile the
  verify rows of the kinds checked in software, ML-DSA first, cached and uncached.
- **No kind is switched off** (ARCH-POS-0018). A check that does not fit the chain's transaction cap uncached (forge
  does not enforce that cap, the chain does) is quoted cached and refused uncached by `GasAboveTxCap` with the figures;
  only a check that fits neither way goes to the owner, with numbers.
- **Test:** no debit that fits is refused by a dearer row, and none that does not fit is sent; a profile without a
  kind's row answers `GasUnquoted` and sends nothing.

## The meeting with the second auditor

**Which forms with two auditors reach the service** ([SAU-0073](../specs/2026-12-27-second-auditor.md#SAU-0073)): the
transfer (op 18), the taxed payment (op 19), step B (op 20), the taxed step B (op 22), step A in its form with the
second auditor (op 9, a new context word), and the second auditor's disclosure. The merged payout with a second auditor
(op 21) never reaches it: an `OFFCHAIN` token has no merged form.

**The same files, and the one order:**

| Files | This plan | The second auditor's plan | Order |
|---|---|---|---|
| `pqz-core`, vectors of the core, `PqzSet.sol` | none | Tasks P1 to P6 | beside everything here |
| `smartcontracts/evm/src/pqz` | none | Tasks P8 to P12 | beside Parts B to E here; **before Task 15**, since the bytecode moves every gas row |
| `clients/scaas-sdk/gas/reference`, the gas pins | Task 15 | PC, the pins of P8 to P12, X2 (one measured row per entry and form) | one measurement, after P8 to P12, Task 15 and X2 together |
| `clients/ua-rs` (the `pqz3k` handles of the scoped key and the opening) | Tasks 12 and 13, only if Task 0 finds they do not serve both classes | P13 | Tasks 12 and 13 first; Task 0 records which |
| `P/spend.rs`, `P/owed.rs`, `P/tax_pay.rs`, `P/ask.rs`, `P/verifier.rs`, `C/pqz_debit.rs`, `C/pqz_tax.rs` | Tasks 4 to 13 | P14 | **this plan first**: P14 adds the second auditor's fields to operations that already land |
| `V/` | Task 2 | V1 | Task 2 first; V1 after P14, as its plan says |
| `clients/scaas-cli` | Task 14 | C1 | Task 14 first |
| `smartcontracts/vectors/pqz/verify_request.json`, `verdict_wire.json` | none (read) | X1 | X1 alone writes |
| the landing run | Tasks 16 to 18 | its rows are added to the same runner | one runner; the second auditor's forms run after V1 |

**In parallel:** the second auditor's Zether stream and its PQZ core and contract streams (Z1 to Z9, P1 to P12) with
Parts A to E of this plan; within this plan, Task 2 with Part C, and Tasks 7 to 11 with one another once Part C is in:
the shared `verdict` of the pool's operations, which today is a stub in `P/spend.rs` that `P/owed.rs`, `P/ragequit.rs`
and `P/tax_pay.rs` import, is made by Task 4, so Tasks 8 to 11 only call it and each keeps to its own files. **In
sequence:** Part C before Part D; Tasks 7 and 12 before Task 13 (`P/complete.rs`, the debits); P8 to P12 before Task 15;
Parts D and E before P14, P14 before V1; Task 15 before Tasks 16 to 18; the round's review and CI matrix once, for both
plans, at the end.

## What the verifier learns

One table for the service's operator, for a store that holds a request row, and for the TUI's review (CLI-TUI-0035 point
7). It is VS-0062 by operation: the verifier sees the whole request before inclusion, with the time and the network
address it came from. "Later public" is what the landed call shows to everyone anyway.

| Operation | The UA that asks | Whose device sends the request | Named in the clear | Hidden from the verifier too | Learned beyond the landed call |
|---|---|---|---|---|---|
| plain transfer, taxed payment | the sender | the sender's | sender, receivers, the tax's parties and `payId`, the auditor, the fee; all later public | the amounts | the operation before it lands, and one that never lands |
| burn, unwrap, refresh, roll-over | the sender | the sender's | sender, recipient, the amount (a refresh: none); all later public | the remaining balance | the same |
| public deposit | nobody: no request | none | | | nothing |
| hidden deposit, step 1 | the depositor | the depositor's | depositor, the commitment, the delivery; later public | the amount, the note | the same as the first row |
| hidden deposit, step 2 | the depositor | the depositor's | the deposit's number, the leaf | the amount, the note | the same |
| public withdraw | the relayer, or the recipient | the spender's, unless a relayer or a store asks | recipient, the amount, the nullifier, `relayer`, `feeRecipient`, the fee, the root and the association root (which set), the change leaf, the delivery; later public | which deposit the note came from, in the request's bytes | the same; and the address joins it to the spender's deposit (below) |
| step A | the relayer, or the recipient | the same | recipient, the nullifier, `relayer`, `feeRecipient`, the fee, the two roots, the change leaf, the delivery; later public | the amount; which deposit, in the bytes | the same |
| step B, taxed pool payment | the relayer, or the recipient of the step-A record | the recipient's, unless a relayer or a store asks | the nullifier, the recipient's key version; for the taxed payment the tax account, the fee payee, the terms and `payId`, which joins the payment to its invoice; later public | the amounts; which deposit, in the bytes | the same |
| link | the relayer, or the recipient the link pays | the same | the nullifier, the auditor's ciphertext; later public | what the ciphertext holds | the same |
| ragequit | the depositor | the depositor's | depositor, the deposit, the amount; later public | nothing of this deposit | the same |
| disclosure (`verifyTransferAmount`; no SDK call in this round) | by `subjectRole`: the sender, the leg's receiver or the entry's auditor | the asker's | the entry, the leg, **the amount** | | **everything: a disclosure never lands**, so the verifier, and nobody else, learns the amount |

**One network address joins a deposit and a spend.** "Which deposit" is hidden in the request's bytes only. Every
request leaves a device, and the verifier, and a store that holds the row, see the network address and the time it came
from. A depositor sends step 1 and step 2 under its own UA from its device; if the same device later sends the request
of a spend of that note, the one address joins the spend to the deposit, whatever the proof hides. What exists against
it, and nothing new is built: a relayer asks in the spender's place (the request's subject is then the relayer,
PQP-0101), or the request goes through a store, which the verifier reads without learning who put the row (the store's
operator then sees the address instead). The review of a spend says which of the three holds for it.

In every row the verifier holds no key that opens a ciphertext and decrypts nothing (ARCH-POS-0013). What it keeps at
rest is VS-0027's.

The table was written from VS-0003's map and the entries' arguments, not from a run: Task 1 checks each row against the
request's own fields before it enters the spec, and Task 14's test turns the check round: every field of the built
request (`op.args`, the statement the view builds, `subject`) stands in "named" or in "hidden" of its row, else the test
is red, one case for each class of entry.

## Global constraints

- AGENTS.md in full; heavy commands through `scripts/capped`, foreground; one fixed slot for the work tree.
- Per task: its own suites at the default set, its mutants, every pin it moves with old and new figures. The full matrix
  runs once at the round's end, on CI, for this plan and the second auditor's together (Task 20).
- A task states what must hold and how it is tested; the agent chooses every name and signature the specs do not give.
  No option is left open: where a spec is silent the simple, safe default is taken and recorded as a controller call.
- No file of the pqz gate's paths is edited. No dependency moves.
- A fix of a signature, statement or transcript fault is checked in the same class everywhere (the kept route, the lean
  route, the mailbox).
- The verifier of every landing test is this repository's `scaas-pqz-verifier` binary, started with a configuration of
  names only. No fake verifier answers a verdict in Part F.
- Mutants go through `scripts/mutant_guard.py`; each task's are `runs/mutants/offchain-pool-landing/<task>.py`.

## Part A: the entry

### Task 0: The entry gate

**Required.** On the base the round starts from, a record (`runs/<date>-offchain-pool-landing-entry.txt`, no absolute
path) of: every row of "Today" with the file and the test that shows it, or its correction; the verdict flow's gaps,
each still open or closed; the 16 gas rows and the list of missing ones; which of the second auditor's tasks are in the
base; whether the public deposit lands on an `OFFCHAIN` token, by a test; whether `ua-rs`'s `pqz3k` handles serve the
token's own key and the shared key with the opening for every debit, or what they lack.

- [ ] **Step 1:** read; write the record. **Step 2:** G-docs. No code.

### Task 1: The spec rows (a Fable task, reviewed by a fresh agent before Part C)

Written on the base of Task 0, not on today's `dev`: the three specs differ between `dev` and the two branches by
several hundred lines, so a row written today would be written into text that is being replaced.

**Rows.** Each is a rule of this plan's sections above, moved to its spec with its status SPECIFIED:

- PQZ pool SDK spec: the route by entry; the list of endpoints and stores with the order direct first; what a row keeps
  to ask again; `requestSig` by class and its renewal; the last moment read from the operation's own message; the merged
  withdraw's row for an `OFFCHAIN` token (PQP-0116); the two key classes of an `OFFCHAIN` token in the debits.
- CLI-SDK-0009, one Change: the composition of an `OFFCHAIN` row, plain debits included.
- Verifier service spec, VS-0062: the table "What the verifier learns", and the one line of VS-0019 the local chain
  without the precompile needs if Task 2 finds one.
- The taxed pool payment and the taxed payment: the row of the payer's scoped key on an `OFFCHAIN` token, where each
  says "not built in the SDK".

- [ ] **Step 1:** the rows; `docs_check`, `decisions_split`. **Step 2:** the review; its findings ruled, then fixed.

## Part B: the service

### Task 2: The service on a chain without the precompile

**Files:** `V/README.md`, `V/pqz-verifier.example.toml`, `V/tests/anvil.rs`; code only where a test below is red.

**Required.**
- The service starts against the local chain `scaas-testnet-noprecompile` (22781) with a configuration of names only,
  checks proofs in software, and its own UA is usable there: an `mldsa65` verifier whose check the registry runs from
  the cached key, within the chain's transaction cap.
- A `dir` store is configured by name and serves a request row and its result row.
- Every pool entry of VS-0003 gets its verdict on that chain; a fault found here is fixed in the service with its test
  first, in the same class on both routes and the mailbox.

**Tests:** the opt-in local suite extended to the chain without the precompile; the uncached check refused by the chain
with its figure recorded, the cached one landing.

- [ ] **Steps 1–4:** the failing tests; red; implement; the service's suites. **Step 5:** mutants
  `uncached-verifier-registered`, `store-credential-in-config`. **Step 6:** commit.

## Part C: the SDK's base

### Task 3: A signer's configuration names stores

**Files:** `clients/scaas-sdk/src/config.rs`, `clients/scaas-cli/src/config.rs`, `P/verifier.rs`.

**Required.** A signer has endpoints and stores, each store by its adapter's name with a `dir` adapter among them,
credentials by reference and never by value; a profile with neither for the token's verifier is `SignerPathUnconfigured`
before any proof; the example configuration holds no secret and no machine path. The order of the flow section holds:
direct first.

**Tests:** a profile of stores alone lands an operation through the mailbox; of both, the store is not written while an
endpoint answers, and is written when every endpoint is silent; a credential's value in the file is refused at load.

- [ ] **Steps 1–4**, **Step 5:** mutants `store-written-while-an-endpoint-answers`, `credential-by-value`. **Step 6:**
  commit.

### Task 4: `requestSig` for every class, and its renewal

**Files:** `P/ask.rs`, `P/verifier.rs`, `P/handoff.rs`, `P/spend.rs` (the shared `verdict` only), `P/complete.rs` (its
`verdict` only).

**Required.** **The pool's shared `verdict` is made here**, in place of the two stubs: one function that every pool
operation calls to ask, renew and take its verdict; Tasks 7 to 11 call it and do not edit it. Every entry whose request
VS-0003 authenticates by `requestSig` is asked: the signer is the party VS-0003 names; where that party is not the
caller its signature comes by the handoff and the operation waits for it by name. A request that expired is signed anew
by the same party with the same statement and proof. The signature binds the proof (VS-0006): a changed proof needs a
new one. No key but the party's own signs.

**Tests:** per class, the request's digest against the row of `verify_request.json` or the typed-signer vectors; a
renewal keeps the proof and changes `requestId`; a caller that is neither party is refused before the proof; a handed
signature over another proof is refused; a handed signature that returns after `expiresAt` is refused by its name with
nothing asked or sent, and a second handoff over new times lands the same proof; `msig` parts of a request and of its
renewal with another verdict digest are never in one list.

- [ ] **Steps 1–4**, **Step 5:** mutants `request-signed-by-the-notes-owner`, `renewal-proves-again`,
  `handed-signature-not-checked`, `late-handoff-asked`, `parts-of-two-requests-assembled`. **Step 6:** commit.

### Task 5: The committed row: expiry, resume, the same request

**Files:** `O/submit.rs`, `O/state.rs`, `P/ask.rs`.

**Required.** The flow section's "Expiry and resume" and "What is kept", for every class. In particular: the last block
of a spend, a step B and a ragequit is read from their own message; `resume` after a `202` fetches by `requestId` before
it asks; a restart never leaves two live requests of one operation; a burn whose proof's last block passed ends then,
not at its envelope's end.

**Tests:** per class, kill between each two writes of the row and resume: one request, one landing; a row past its last
block asks nothing; the `202` then `200` sequence on two endpoints; an endpoint silent, the store written, then the
endpoint's late `200`: one verdict used, one landing; **one shared test over the seven fields of `PqzVerdict`** (token,
chain, proof-system id, statement hash, proof hash, epoch, `validUntil`), each changed alone and `validUntil` passed at
the send, for one entry of every class: nothing is sent.

- [ ] **Steps 1–4**, **Step 5:** mutants `resume-asks-past-the-last-block`, `second-request-while-one-lives`,
  `request-id-read-from-the-row`, `verdict-of-another-token`, `verdict-of-another-epoch`,
  `verdict-past-valid-until-sent`, `two-verdicts-two-landings`. **Step 6:** commit.

### Task 6: The `OFFCHAIN` row: the entry and the verifier's kind

**Files:** `P/price.rs`, `P/availability.rs`, `O/gas.rs`, `O/quote.rs`, `C/pqz_debit.rs`.

**Required.** The gas section's composition and test, for pool entries and plain debits, in the admission and in the
self-relay quote; the figures come from the reference files and the chain's profile, none from code (CLI-SDK-0009).
Until Task 15 the tests use rows of their own.

**Tests:** the gas section's; a plain debit on an `OFFCHAIN` token quoted without the precompile's cost and with the
verdict's check, per verifier kind, `msig` included.

- [ ] **Steps 1–4**, **Step 5:** mutants `offchain-debit-quoted-as-precompile`, `verdict-check-left-out`,
  `msig-slots-not-counted`. **Step 6:** commit.

## Part D: the operations

Each task: the operation lands on an `OFFCHAIN` token of its own key with a verdict of the lean route, by a verifier of
one key and by an `msig`; it is refused before the proof where no path or no fit exists, by the built names; nothing is
sent without a verdict; a restart resumes it (Task 5); the second attempt and the next relayer follow the pool's built
rules. Tests run on the SDK's chain double with the verifier's wire rows; the real service is Part F's.

### Task 7: The hidden deposit, both steps
**Files:** `P/hidden.rs`, `P/complete.rs`, `P/deposit.rs`, `P/availability.rs`. **Required:** `AnonDepositUnavailable`
only where the availability rule says so, no longer for the mode itself; step 2's machine is wired in, with its renewal
paths and the recovery from the seed. **Mutants:** `deposit-sent-without-step-2-fit`, `step-2-request-by-another-ua`.

### Task 8: The public withdraw and step A
**Files:** `P/spend.rs`, `P/withdraw.rs`. **Required:** the form is the token's; the merged entry is never built for an
`OFFCHAIN` token. **Mutants:** `merged-form-on-offchain`, `spend-sent-without-a-verdict`.

### Task 9: Step B and the link
**Files:** `P/owed.rs`, `P/link_again.rs`. **Required:** an owed step is asked and landed by whoever VS-0003 admits; the
link's verdict names the proof hash the token then keeps. **Mutants:** `step-b-asked-by-the-spender`,
`link-hash-not-compared`.

### Task 10: The ragequit, one party and two
**Files:** `P/ragequit.rs`. **Required:** committed at its request; `poolAuth` authenticates and renews it; refused
before the proof where it cannot land. **Mutants:** `ragequit-proven-before-the-fit`, `ragequit-sign-without-verdict`.

### Task 11: The taxed pool payment
**Files:** `P/tax_pay.rs`, `P/tax.rs`. **Required:** its step A, its payout under the pool's tax id and its link each
land; the fit counts the verdict's size and check. **Mutants:** `tax-payout-under-the-pool-id`,
`tax-fit-without-the-verdict`.

### Task 12: The payer's scoped key: the taxed payment on a token of its own key
**Files:** `C/pqz_tax.rs`, `C/pqz.rs`, `C/pqz_debit.rs`. **Required:** the debits read, hold and name the key of the
token's scope where the token is `OFFCHAIN` of its own key; `PqzOpeningUnsupported` is no longer answered for that
class. **Mutants:** `registry-key-on-a-scoped-token`, `scope-of-another-token`.

### Task 13: Tokens of the shared key with the sealed opening
**Files:** `C/pqz.rs`, `C/pqz_debit.rs`, `C/pqz_tax.rs`, `P/lines.rs`, `P/complete.rs`. **Required:** every row of
"Today" on a token of this class: the debits under the opening's proof system, step 1's read for step 2, the pool
operations; `PqzOpeningUnsupported` is left only where a row of this plan names it. **Mutants:**
`opening-token-under-the-plain-id`, `shared-key-read-as-the-tokens`.

For each of Tasks 7 to 13:
- [ ] **Steps 1–4:** the failing tests; red; implement; the SDK's suites of the files touched. **Step 5:** its mutants,
  each killed by its test. **Step 6:** commit.

## Part E: the caller's side

### Task 14: The CLI, and what the verifier learns in a prepared operation

**Files:** `clients/scaas-cli/src/calls.rs`, `clients/scaas-cli/src/config.rs`, the CLI's tests; the SDK's review of a
prepared operation.

**Required.** Every operation of "Today" is a command that lands on an `OFFCHAIN` token and can be resumed; the
request's handoff and the two-party ragequit are commands. A prepared operation of an `OFFCHAIN` token carries, as data,
its row of "What the verifier learns", and the CLI prints it before it signs; nothing is asked of the verifier before
that. The CLI adds no rule of its own.

**Tests:** per command against the chain double; for one entry of every class, every field of the built request is in
"named" or "hidden" of the printed row, and a field added to a request without a place in its row turns the test red;
the row says whose device sends and whether a relayer or a store asks; a mutant that asks before the review is killed.

- [ ] **Steps 1–4**, **Step 5:** mutants `verdict-asked-before-the-review`, `review-row-of-another-operation`,
  `request-field-missing-from-the-row`. **Step 6:** commit.

## Part F: gas and the runs

### Task 15: The rows are measured (waits for the owner's word and for the second auditor's Tasks P8 to P12)

**Required.** Every missing row of the gas section, by the reference files' own generator, under `isolate`; on the chain
without the precompile the software verify rows from landed transactions. Each pin moves with its old and new figure in
the commit. No duration is recorded.

- [ ] **Step 1:** ask. **Step 2:** measure; **Step 3:** the size gate and the gas pins; **Step 4:** commit.

### Task 16: The local run on the chain without the precompile (22781)

**Required.** `local-chain.sh scaas-testnet-noprecompile` up; an `OFFCHAIN` pool token of its own key and one of the
opening; the service started by its README's recipe; then through the CLI alone: a public deposit, a hidden deposit with
its step 2, a public withdraw, a two-step withdraw with its link, a ragequit, a taxed pool payment, a plain transfer, a
burn, a roll-over and a taxed payment, each that asks a verdict once directly and once through a `dir` store. A refusal
is the service's or the token's by name, and nothing is sent after one. Gas is read from landed transactions and
compared with the rows of Task 15; a figure outside the row stops the task. The runner prints short progress lines and
no key; its record is `step | commit | rc | counts`.

- [ ] **Step 1:** the runner. **Step 2:** the run. **Step 3:** the record committed.

### Task 17: The `msig` verifier and the precompile profile

**Required.** The two steps the L4 plan left for this round ([its Task 36](2026-12-09-pqz-anonymity-l4.md)): on the
local copy with the precompile, the 16-slot verifier registers and its worst signing list, assembled from parts that
running members answered, lands within the transaction cap and the block limit; on the chain without the precompile that
verifier is refused at registration and the registrable one of seven EOAs and one cached `mldsa65` lands the same list.
A signature beyond the threshold is refused.

- [ ] **Step 1:** the runner's rows. **Step 2:** the run. **Step 3:** the record.

### Task 18: The run on the SCaaS testnet (the controller's; "For the owner" 3)

**Required.** Task 16's list on the SCaaS testnet against a service process beside it; every deployed contract verified
on its explorer; the record as Task 16's, with addresses and transaction hashes and no key.

### Task 19: Docs

**Required.** The specs' rows of Task 1 read BUILT, UNAUDITED with their commits where built;
`docs/clients/scaas-sdk.md`, the CLI's page and the service's README name the configuration and the flow; an operator's
note on the changed row shape.

### Task 20: The round end, with the second auditor's

**Required.** The review by the skill `scaas-review` (a fresh Fable agent, then Codex for cryptography), every dimension
of `docs/review.md`; each finding verified before it is fixed; then the full matrix once on CI on the final tree, for
both plans.

## Left out, by name

- **The disclosure** (`verifyTransferAmount`): the service serves it, the SDK has no call for it, and this round adds
  none. Its row in "What the verifier learns" stands for the service's operator; its request never goes to a store.
- **The node asks for a relayer it runs** (PQP-0102): a payout to another UA through a named relayer lands in this round
  by the recipient's handed `requestSig` or by a caller that relays itself. The node as asker is its own task after this
  round, bottom-up.
- **The runs through a gateway, `GasAboveTxCap` as an assertion of its own, a key rotation between a withdraw and its
  link:** the L4 plan's, still.
- **The forms with a second auditor:** the second auditor's plan, P14 and V1, on the operations this round lands.
