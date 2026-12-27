# A payment is found from contract state Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** every party to a confidential payment finds it from contract state alone
([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)): a credit leads to its payment's reference, sender and counter
on Zether and on PQZ (Part A); a taxed payment leads to the exact terms it was proven against, at any later time
(Part B); an order record names its order (Part C); the auditor of an `OFFCHAIN` token has a proof store to ask
when a link's transaction is no longer served (Part D).

**Architecture:** three contract parts that do not depend on each other, each built, tested and committed alone
on branch `zether-credit-index`, bottom-up inside a part: the contract, then the readers (`zether-prover`, `ua-rs`,
`clientkeys`, the verifier service), then the SDK with its CLI and binding rows, then the node where it reads the
object. Gas, size and layout are measured once, after the three contract parts (Task M). Part D changes no
contract and waits for its inputs.

**Tech Stack:** Foundry 1.9.0 with solc 0.8.38; Rust 1.100.1 (`ua-rs`, `zether-prover`, `scaas-sdk`, `scaas-cli`,
`scaas-pqz-verifier`, `scaas-node`); Node (`clientkeys`); anvil.

**Spec:** [2026-12-27-payment-from-state.md](../specs/2026-12-27-payment-from-state.md), rules PFS-0001 to
PFS-0034. No spec is reopened here: a task cites a rule by its id and restates only what a test asserts. Code
facts below were read at `086167e43`.

## Prerequisites and merge order

- **Parts A, B and C start now,** from `dev` at `086167e43`, in any order. None waits for another; each ends with
  its own contract tests green at the default set.
- **A stored layout and its readers land together.** Nothing is live, so no reader keeps an old layout
  (PFS-0004). A contract task's commit may leave client tests red on the branch; the branch is merged only with
  the readers' tasks of the same part done, since CI's cross tests read the same vectors.
- **Task M** runs after the contract tasks of the three parts (A1, A2, B1, B2, C1) and before the branch's review.
- **Part D** waits for the PQZ pool's auditor reader (`pqz_pool/audit.rs`, the pool's L4 round) in `dev`, and its
  Task D1 for the proof store's task of the [verifier service's plan](2026-12-09-pqz-verifier-service.md).
- **The second auditor** (role 4) is not built by this plan. Its spec takes PFS-0001 and PFS-0003 at its next
  change; if its code is built before this plan's, Tasks A1 and A2 replace its own index and its `ref(32)`.
- **The round's end** is the full CI run dispatched on the branch (`ci-full`), the local chain runs CI does not
  do, and the review (AGENTS.md "Verify").

## Global Constraints

The Global Constraints and the gate recipes (**R-forge**, **R-size**, **R-node**, **R-node-eq**, **R-ua**,
**R-sdk**, **R-ck**, **R-zp**, **R-cross**, **R-fmt**, **R-docs**) of the
[Zether taxed payment's plan](2026-12-22-zether-taxed-payment.md) hold here as written, with these additions:

- **No ciphertext, statement, relation, proof, transcript, typehash or `proofSystemId` changes,** and no `R`. A
  task that finds it must change one stops. Nothing of `pqzl`, `pqzh/ligero/src`, `stmt` or `ffi/src` is touched,
  so no full gate; a regenerated vector file that a gate step reads runs that step's check.
- **Interfaces are properties and their tests** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)). The names of
  views, fields and client calls are the spec's; the layouts are the builder's, within the spec's bytes.
- **Pins:** a contract task runs its own tests and the size gate (a crossed line: finish the code, then move
  functions to a linked library, never a `fallback()` route). The gas rows, the layout pin and the size baseline
  move once, in Task M, old → new. Until then the pin tests a task turns red are listed in that task's record and
  touched by no one.
- **Mutants:** one runner per part on `runs/mutants_lib.py` (`scripts/mutant_guard.py`,
  [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), one list per task; each mutant names the test that kills it
  and its failure text. The code commit first, the mutants against that SHA, the record in a commit of its own.
- **Never a decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): every client task orders all
  node reads before the first key use and counts key uses in a test. **Every read takes a list of nodes**
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)).
- No secret, seed, opening or view key on a command line or in a log: a CLI row takes it from the unlocked store,
  as the built rows beside it do.
- Every report on this code: **UNAUDITED**.

## Review Focus

1. A credit of another origin answering a reference, or a transfer's credit answering 0 (PFS-0001).
2. An origin that resolves to another payment: the counter after its increment, a fee blob without one, a pool
   payout marked as a balance payment (PFS-0003); a reader that still accepts the old tail (PFS-0004).
3. A version taken at the wrong moment: the stored one where a waiting change had matured, a number written after a
   later call, a row rewritten after it was in force (PFS-0010, PFS-0011).
4. A reader that still takes terms from calldata, a log, or the words in force now (PFS-0012).
5. A zero `documentHash` shown as a hash, or its word written (PFS-0021).
6. A key used before the last node read, or a failed opening reported as an amount (PFS-0005, PFS-0032).

## File Structure

Names this plan gives; none is an interface.

| Path | What |
|---|---|
| `smartcontracts/evm/test/zether/ZetherCreditIndex.t.sol` | Task A1: the index and the record over every transfer entry |
| `smartcontracts/evm/test/pqz/PqzBlobOrigin.t.sol` | Task A2: the origin over every crediting op |
| `smartcontracts/evm/test/as/confidential/ConfTaxVersions.t.sol` | Tasks B1, B2: versions, rows, the four taxed forms |
| `smartcontracts/evm/test/as/Record.t.sol` | Task C1 (existing) |
| `smartcontracts/evm/runs/2026-12-27-payment-from-state-mutants.py`, `runs/mutants/payment-from-state/<task>.py` | the runner and its lists |
| `smartcontracts/evm/runs/2026-12-27-payment-from-state-pins.txt` | Task M: every pin, old → new |

## Task 0: The entry record

- [ ] Record, on the branch's base: the figures today of every pin Task M will move (PFS-0006, PFS-0013,
  PFS-0022); the size rows of every contract this plan edits; by search, every reader of `taxedCredits`,
  `taxedEntries`, the two pointer words, a PQZ blob's tail and `order(recordId)`, in contracts and clients, against
  the spec's lists (PFS-0001, PFS-0004). A reader the spec does not name is added to its task and told to the
  controller.
- [ ] **Commit** `payment-from-state 0: the entry record`.

## Part A — credit references

### Task A1: Zether: one index and one record for every transfer (L2)

**Closes** PFS-0001 and PFS-0002 in the contract.

**Required properties.** Every leg a transfer entry credits writes the index word at the `pendingSeq` its credit
produced; every transfer entry writes its sender and its counter before the increment under its `entryRef`; a
credit of another origin writes neither. `creditAt` and `entryOrigin` are declared on kinds 2, 3, 10 and 11;
`taxedEntry` keeps its fields on kinds 10 and 11. The two storage fields are renamed in place: no slot or offset
moves. The reference of a transfer is known before its credits are made.

**Tests:** the spec's for PFS-0001 and PFS-0002: every transfer entry (single; multi-recipient in both storage
modes; taxed; direct and signed) and each leg; shield, wrap-shield and each pool payout answer 0; a rollover keeps
every word; `entryOrigin` hashes to its key; `test_reads_recoverWithoutEvents` with the ordinary transfers. The
tests that change with the rule, named: `test_creditIndex_eachLeg` (its plain transfer now answers the reference;
its shield stays 0), `test_taxedEntry_record` (a plain transfer: `taxClass = 0` and its `fromUA`);
`test_creditIndex_poolPaymentHasNone` stays as it is.

- [ ] **Red / Green:** R-forge on the files above and `test/zether/`; R-size.
- [ ] **Mutants:** the spec's four of PFS-0001 and three of PFS-0002.
- [ ] **Commit** `payment-from-state A1: the Zether credit index and origin for every transfer`.

### Task A2: PQZ: the origin in every blob a slot can name (L2)

**Closes** PFS-0003 and the contracts' part of PFS-0004.

**Required properties.** PFS-0003's layout, kinds and invariant for op 1, op 7, op 16 (main and fee blob), the
pool deposit from a balance, and the pool payouts (op 10, op 11, op 12 with payout 2, op 17 with its fee blob); no
origin where the count byte is 0; `R`, `ownTag`, the slot's word and its offsets unchanged. Every contract reader
of PFS-0004's list reads the new tail.

**Tests:** the spec's for PFS-0003 over each op and each pending slot, with `R` compared byte for byte against
the vectors of today for the same inputs; `transferCiphertextHash` of each entry unchanged; the signed rollover
lands over the new blobs; both `test_blobSize_underCeiling` with the origin in their sums.

- [ ] **Red / Green:** R-forge on the file above, `test/pqz/` and `test/as/confidential/`; R-size.
- [ ] **Mutants:** the spec's five of PFS-0003; `rOf` reading the old tail length.
- [ ] **Commit** `payment-from-state A2: the origin of a PQZ credit in its blob`.

### Task A3: The readers and the vectors (L0, L3)

**Closes** PFS-0004 outside the contracts, and PFS-0001's readers. **Depends on** A1, A2.

**Required properties.** `zether-prover` (its layout rows, the record and credit readers and their commands) and
`ua-rs` read the index and the record under their new labels and return the sender and the counter for every
transfer. Every PQZ tail reader of PFS-0004's list (`ua-rs`, `clientkeys`, the verifier service's leg reader)
parses the origin from the end, returns it, checks the invariant's hash where it holds the entry, and refuses a
blob of the built layout or an unknown kind by name before any secret is used. The opening credit's reference in
`ua-rs` comes from the origin, not from `Credited`. The stored-blob vectors are regenerated by their generators and
read by every language.

**Tests:** each reader over the regenerated rows; one refusal row of the old layout per reader; `clientkeys` and
`ua-rs` agree on the origin of every row; the cross tests (R-cross, the PQZ state tests of `ua-rs`).

- [ ] **Red / Green:** R-zp, R-ua, R-ck, the verifier service's tests, the vectors' `--check`.
- [ ] **Mutants:** a reader taking the origin after the count byte; the old layout accepted; the kind ignored.
- [ ] **Commit** `payment-from-state A3: the readers of the credit index and the blob origin`.

### Task A4: The SDK: the payments a UA received, from state (L4)

**Closes** PFS-0005. **Depends on** A3.

**Required properties.** PFS-0005's two calls, their bounds and their resumed walk; `zether_tax_credits` and
`pqz_tax_received` are those walks filtered, and the PQZ one needs no log; reads under the spec's read rules
(storage and code only, one final block, the list of nodes, the mark that they feed a decryption); the new source
files are in the SDK's source-order test. Binding rows with their blocking forms and one CLI row each.

**Tests:** the spec's for PFS-0005 against a local chain whose node serves no logs and no old transactions, for
each origin of the spec's §2; the lying-node and discovered-node rows; the counted key uses.

- [ ] **Red / Green:** R-sdk; the CLI's and the bindings' list tests.
- [ ] **Mutants:** the spec's four of PFS-0005.
- [ ] **Commit** `payment-from-state A4: received payments from state in the SDK`.

## Part B — tax terms

### Task B1: The versions of every tax word (L2, the regulated configuration)

**Closes** PFS-0010 and PFS-0014.

**Required properties.** PFS-0010's version number, row and views for a class's terms, `minAmt`, the fee floors
and the public rate; a row written by its setter only and never rewritten once in force; a waiting change's row
rewritten when the change is replaced or cancelled; the version in force computed with no write; the 65,536th
change refused by name. The built views also return the numbers. The setters' events, rules and notice periods do
not change.

**Tests:** the spec's for PFS-0010, on each of the four subjects, on every regulated kind that has the subject.

- [ ] **Red / Green:** R-forge on `ConfTaxVersions.t.sol` and the configuration's existing tests; R-size.
- [ ] **Mutants:** a row rewritten after it was in force; the number not advanced by a matured change; a waiting
  row kept after its change was cancelled; the time of a waiting row taken at the call.
- [ ] **Commit** `payment-from-state B1: versions of the tax words and the public rate`.

### Task B2: A taxed payment records its versions (L2, the four taxed entries)

**Closes** PFS-0011. **Depends on** B1.

**Required properties.** PFS-0011's table: the three numbers in the pointer word (Zether from a balance, PQZ op
16), in the pool's tax record (Zether pool), nothing added on PQZ op 17; the fee floors' number 0 without a fee
leg; the record views return them by name; every contract reader of a pointer word reads its address part; no
taxed payment writes a slot it does not write today.

**Tests:** the spec's for PFS-0011 on each form; the state gas of each form's landing equal to today's.

- [ ] **Red / Green:** R-forge on `ConfTaxVersions.t.sol`, `test/zether/`, `test/as/confidential/`,
  `test/pqz/pool/`; R-size.
- [ ] **Mutants:** the spec's four of PFS-0011; a pointer word read whole as an address.
- [ ] **Commit** `payment-from-state B2: the taxed entries record the versions of their terms`.

### Task B3: The readers take the terms from state (L3, L4)

**Closes** PFS-0012. **Depends on** B2; A4 for the PQZ seller's walk.

**Required properties.** `ua-rs`, `zether-prover` and `clientkeys` read the numbers and the versions' rows; the
SDK's seller readers and matches, both schemes, from a balance and from the pool, take the landing's words from
state; no call's data and no proof log is a source of terms; "terms not read" is no outcome of missing history;
the Zether match checks the invoice's rate.

**Tests:** the spec's for PFS-0012; `test_reads_recoverWithoutEvents` with the words of the landing.

- [ ] **Red / Green:** R-zp, R-ua, R-ck, R-sdk.
- [ ] **Mutants:** the spec's two of PFS-0012; the fee floors' row read for a payment without a fee leg.
- [ ] **Commit** `payment-from-state B3: the terms of a landing read from state`.

## Part C — the order record

### Task C1: The record stores what the order named (L2)

**Closes** PFS-0020 and PFS-0021 in the contract.

**Required properties.** `orderId` stored always, `documentHash` when not 0, `reasonRef` at the revocation;
`order(recordId)` returns the three; a zero `documentHash` records the order and writes no word; `orderId = 0` is
still `RefRequired`; `recordId`, the events, the signed structs and their typehashes unchanged.

**Tests:** the spec's for PFS-0021 on every kind that has the order record, direct and through the router.
`test_recordOrderRefusals` changes with the rule, named: its two zero-`documentHash` cases (kinds 8 and 9) now
record the order; its `orderId = 0` and `OrderExists` cases stay.

- [ ] **Red / Green:** R-forge on `test/as/Record.t.sol` and the router's order tests; R-size (module R of the two
  PQZ regulated kinds first).
- [ ] **Mutants:** the spec's first three of PFS-0021; `reasonRef` written at the record's creation.
- [ ] **Commit** `payment-from-state C1: the order record stores its order`.

### Task C2: "None given" in the node, the SDK, the CLI and the router's shown fields (L4, node)

**Closes** PFS-0021 outside the contract. **Depends on** C1.

**Required properties.** A reader of an order record from state in the SDK, with its CLI and binding rows; the
node's decoded order and every output show "none given" (a JSON `null`) for a zero `documentHash`; the hash is an
optional input of the SDK's and the CLI's recording call, signed as 0 for none.

**Tests:** the known-answer rows with and without the hash, read in each language; a recorded order with no hash
through the SDK against a local chain, then force-transferred and revoked, each read back from state.

- [ ] **Red / Green:** R-sdk, R-node, the CLI's tests.
- [ ] **Mutants:** the spec's fourth of PFS-0021; a missing input signed as a non-zero default.
- [ ] **Commit** `payment-from-state C2: order records read from state, a missing document hash shown as none`.

## Task M: One measurement of gas, size and layout

**Depends on** A1, A2, B1, B2, C1. **Closes** PFS-0006, PFS-0013, PFS-0022.

- [ ] Measure and move, each old → new in `runs/2026-12-27-payment-from-state-pins.txt` and in the commit: the
  layout pin (`test/v2/layout/namespaces.json`, keys `zether`, `pqz`, `zetherPool`, `regulated`, and its readers
  in the prover and the SDK); the gas rows of `test/vectors/sdk_gas/` and the SDK's reference tables;
  `ZetherGasLimit`'s edges and the prover's `gas_limits` table; `PqzStateGas`, `PqzTaxGas`, `PqzPoolTaxGas`,
  `test/vectors/pqz-pool-gas/`; the router's rows of the order's two calls; the size baseline.
- [ ] **The largest number of payees:** the prover's edge tests settle every cell of its table again; a cell that
  loses a payee is reported to the controller with its figures before any pin of it moves.
- [ ] Every forge directory at the default set; R-size; R-cross; R-node-eq. The other sets and the full matrix run
  on CI at the round's end. No timing or gas calibration beyond these rows without asking.
- [ ] **Commit** `payment-from-state M: gas, size and layout after the three parts`.

## Part D — the proof of a pool link outside state

No contract task. The sealed opening in the link is not built (PFS-0030).

### Task D1: The auditor's reader asks a proof store (L4)

**Closes** PFS-0031 to PFS-0034 in the SDK. **Depends on** the pool's auditor reader in `dev` and the proof
store's task of the [verifier service's plan](2026-12-09-pqz-verifier-service.md).

**Required properties.** PFS-0032's order of sources, the store asked last and only for links with no evidence;
one request a link by chain, token, state key and ciphertext hash, unsigned, for every such link in state order;
the answer bounded in length and depth and verified by the built reader before any key use; an item kept in the
device's store once verified; PFS-0033's report when no source has it. The stores are a list in the caller's
settings, the verifier services of the token's metadata first.

**Tests:** the spec's for Part D.

- [ ] **Red / Green:** R-sdk with the pool's feature.
- [ ] **Mutants:** the spec's four.
- [ ] **Commit** `payment-from-state D1: the auditor's reader asks a proof store`.

## After the code

- [ ] The component docs (`docs/contracts/`, `docs/clients/`, `docs/node/`) move with each task's built code, by
  its writer. ZTX-0023, PTX-0034, ZPX-0012 and CTR-AS-0004 are rewritten as built by the spec's writer, with
  their status; the second auditor's spec takes PFS-0001 and PFS-0003 at its next change.
- [ ] The rows of the spec's §7 are the owner's: none is built by this plan.
