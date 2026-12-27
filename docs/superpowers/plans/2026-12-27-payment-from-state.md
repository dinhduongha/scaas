# A payment is found from contract state Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** every party to a confidential payment finds it from contract state alone
([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)): a credit leads to its payment's reference, sender and counter on
Zether and on PQZ (Part A); a taxed payment leads to the exact terms and fee it was proven against, at any later time
(Part B); an order record names its order (Part C); on an `OFFCHAIN` token a pool link's record holds the hash of its
proof (Part E), and the auditor's reader may ask a verifier service that keeps proofs (Part D).

**Architecture:** three contract parts that do not depend on each other, each built, tested and committed alone on the
code branch `payment-from-state` (this text is on branch `zether-credit-index`), bottom-up inside a part: the
contract, then the readers (`zether-prover`, `ua-rs`, `clientkeys`, the verifier service), then the SDK with its CLI
and binding rows, then the node where it reads the object. Gas, size and layout are measured once, after the three
contract parts (Task M). Parts D and E touch the PQZ pool's auditor reader and its link, and wait for the pool's L4
round in `dev`.

**Tech Stack:** Foundry 1.9.0 with solc 0.8.38; Rust 1.100.1 (`ua-rs`, `zether-prover`, `scaas-sdk`, `scaas-cli`,
`scaas-pqz-verifier`, `scaas-node`); Node (`clientkeys`); anvil.

**Spec:** [2026-12-27-payment-from-state.md](../specs/2026-12-27-payment-from-state.md), rules PFS-0001 to
PFS-0031. No spec is reopened here: a task cites a rule by its id and restates only what a test asserts. Code
facts below were read at `086167e43`.

## Prerequisites and merge order

- **Parts A, B and C start now,** from `dev` at `086167e43`, in any order. None waits for another; each ends with
  its own contract tests green at the default set.
- **A stored layout and its readers land together.** Nothing is live, so no reader keeps an old layout
  (PFS-0004). A contract task's commit may leave client tests red on the branch; the branch is merged only with
  the readers' tasks of the same part done, since CI's cross tests read the same vectors.
- **Task M** runs after the contract tasks of the three parts (A1, A1p, A2, B1, B2, B4, C1) and before the branch's
  review.
- **Parts D and E** wait for the second part of the PQZ pool's L4 round (the auditor's reader, `pqz_pool/audit.rs`,
  and the link as it then stands) in `dev`. Task E1 touches the pool's contract, E2 its readers, D1 the auditor's
  reader; D1 follows E2. The link proof store of the [verifier service's plan](2026-12-09-pqz-verifier-service.md) is
  an option of that service: nothing here waits for it, and D1 is tested against a local stand-in of its route until
  it is built.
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

1. A credit answering another payment's word, or a transfer's or a pool payout's credit answering 0 (PFS-0001,
   PFS-0007); a nullifier taken for a reference by its look.
2. An origin that resolves to another payment: the counter after its increment, a fee blob without one, a pool
   payout marked as a balance payment (PFS-0003); a reader that still accepts the old tail (PFS-0004).
3. A version taken at the wrong moment: the stored one where a waiting change had matured, a number written after a
   later call, a row rewritten after it was in force (PFS-0010, PFS-0011).
4. A reader that still takes terms from calldata, a log, or the words in force now (PFS-0012).
5. A zero `documentHash` shown as a hash, or its word written (PFS-0021).
6. A key used before the last node read, or a failed opening reported as an amount (PFS-0005, PFS-0030).
7. A fee word of a landing taken from the fee in force now, or a reader that still admits `proofStore` 2 (PFS-0015).
8. An asked item with another hash verified; an imported replacement refused, or taken without verification, or
   written over landed evidence; the hash taken for the verification; a hash written on a `PRECOMPILE` token or by
   another operation; a verifier's row missing for an epoch (PFS-0031).

## File Structure

Names this plan gives; none is an interface.

| Path | What |
|---|---|
| `smartcontracts/evm/test/zether/ZetherCreditIndex.t.sol` | Task A1: the index and the record over every transfer entry |
| `smartcontracts/evm/test/zether/pool/PoolCreditIndex.t.sol` | Task A1p: the index over every pool payout |
| `smartcontracts/evm/test/pqz/PqzBlobOrigin.t.sol` | Task A2: the origin over every crediting op |
| `smartcontracts/evm/test/as/confidential/ConfTaxVersions.t.sol` | Tasks B1, B2: versions, rows, the four taxed forms |
| `smartcontracts/evm/test/as/Record.t.sol` | Task C1 (existing) |
| `smartcontracts/evm/test/pqz/pool/PoolLinkProofHash.t.sol` | Task E1: the link's proof hash |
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

**Tests:** the spec's for PFS-0001 and PFS-0002: every transfer entry (single; multi-recipient in both storage modes;
taxed; direct and signed) and each leg; shield and wrap-shield answer 0; a rollover keeps every word; `entryOrigin`
hashes to its key; `test_reads_recoverWithoutEvents` with the ordinary transfers. The tests that change with the rule,
named: `test_creditIndex_eachLeg` (its plain transfer now answers the reference; its shield stays 0),
`test_taxedEntry_record` (a plain transfer: `taxClass = 0` and its `fromUA`).

- [ ] **Red / Green:** R-forge on the files above and `test/zether/`; R-size.
- [ ] **Mutants:** the spec's four of PFS-0001 and three of PFS-0002.
- [ ] **Commit** `payment-from-state A1: the Zether credit index and origin for every transfer`.

### Task A1p: Zether: a pool payout's credit writes its nullifier (L2, the pool)

**Closes** PFS-0007 in the contract. **Depends on** A1 (the index's name and view).

**Required properties.** The four payouts that credit a Zether account write the index word at the `pendingSeq`
the credit produced, each leg of a taxed pool payment its own; a payout in public units writes none; a ragequit's
spend record names its deposit's index and its view returns it; a spend with nullifier 0 is refused by name before
the proof on every entry that spends a note. No statement, proof or public input changes; the pool's pages and
views answer as before for every other field.

**Tests:** the spec's for PFS-0007. Named, changing with the rule: `test_creditIndex_poolPaymentHasNone` now reads
the nullifier.

- [ ] **Red / Green:** R-forge on the file above and `test/zether/pool/`; R-size (the pool's libraries first).
- [ ] **Mutants:** the spec's for PFS-0007, one per payout for the missing word.
- [ ] **Commit** `payment-from-state A1p: pool payouts in the Zether credit index`.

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

**Closes** PFS-0004 outside the contracts, and PFS-0001's and PFS-0007's readers. **Depends on** A1, A1p, A2.

**Required properties.** `zether-prover` (its layout rows, the record and credit readers and their commands) and
`ua-rs` read the index and the record under their new labels, return the sender and the counter for every transfer,
tell a nullifier from a reference by PFS-0007's rule, and read a ragequit's deposit index. Every PQZ tail reader of
PFS-0004's list (`ua-rs`, `clientkeys`, the verifier service's leg reader) parses the origin from the end, returns it,
checks the invariant's hash where it holds the entry, and refuses a blob of the built layout or an unknown kind by
name before any secret is used. The opening credit's reference in `ua-rs` comes from the origin, not from `Credited`.
The stored-blob vectors are regenerated by their generators and read by every language.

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

**Required properties.** PFS-0010's version number, row and views for a class's terms, `minAmt`, the fee floors and
the public rate; a row written by its setter only and never rewritten once in force; a waiting change's row rewritten
when the change is replaced or cancelled; the version in force computed with no write; the 65,536th change refused by
name. A built view of the words in force also returns the version in force; a waiting change's is that plus 1.
`taxRateAt` stands in `IRegulatedToken`: its interface id moves and the node's pin of it follows. The setters' events,
rules and notice periods do not change.

**Tests:** the spec's for PFS-0010, on each of the four subjects, on every regulated kind that has the subject.

- [ ] **Red / Green:** R-forge on `ConfTaxVersions.t.sol` and the configuration's existing tests; R-size.
- [ ] **Mutants:** a row rewritten after it was in force; the number not advanced by a matured change; a waiting
  row kept after its change was cancelled; the time of a waiting row taken at the call.
- [ ] **Commit** `payment-from-state B1: versions of the tax words and the public rate`.

### Task B2: A taxed payment records its versions (L2, the four taxed entries)

**Closes** PFS-0011. **Depends on** B1. **Merged with B3 only:** `ua-rs`'s `entry_at` and `zether-prover`'s `state.rs`
refuse a pointer word with anything above its low 20 bytes, so the contract's change and those two readers reach the
branch's merge together (B2's commit may leave their tests red, as the prerequisites say).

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

**Required properties.** `ua-rs`, `zether-prover` and `clientkeys` read the numbers and the versions' rows; every
reader of a pointer word of PFS-0011's list takes its low 160 bits as the address; the SDK's seller readers and
matches, both schemes, from a balance and from the pool, take the landing's words from state; the readers of the
terms' views of PFS-0012's list (the SDK's `tax/terms.rs`, the node's `TaxConfig`, the two scripts) move with the
views; no call's data and no proof log is a source of terms; "terms not read" is no outcome of missing history; the
Zether match checks the invoice's rate.

**Tests:** the spec's for PFS-0012; `test_reads_recoverWithoutEvents` with the words of the landing.

- [ ] **Red / Green:** R-zp, R-ua, R-ck, R-sdk.
- [ ] **Mutants:** the spec's two of PFS-0012; the fee floors' row read for a payment without a fee leg.
- [ ] **Commit** `payment-from-state B3: the terms of a landing read from state`.

### Task B4: The verifier fee's versions; `NONE_FEE` removed (L2, then L3 and L4)

**Closes** PFS-0015 and PFS-0016. **Depends on** B1 (the rows' form) and B2 (the pointer word).

**Required properties.** `setVerifierFee` and a creation with a fee write the fee's version and row; op 16's pointer
word holds the fee's version and the flag beside B2's three numbers; `taxedEntry` returns the two fee words of the
landing; `proofStore` 2 is refused at creation and in the setter; `taxedFees`, `taxedFeeOf` and the constant leave the
contract, and their code and tests move to `legacy/`, not deleted. Every reader of PFS-0015's list refuses 2 again in
this task, and the rebuild's fee comes from state under every mode. The fee's row holds the block of its setter's
call, and the rebuild of a transfer or a bundle places its fee by the credit's block, a row of the same block decided
by the proof (PFS-0016). **Checked first:** no typehash and no vector row of any op moves (`UASetProofStore`, the
creation config, `state.json`, `create_config.json`); if one does, the task stops and the controller is told.

**Tests:** the spec's for PFS-0015 and PFS-0016.

- [ ] **Red / Green:** R-forge on `ConfTaxVersions.t.sol`, `PqzProofStore.t.sol`, `GovProofBit.t.sol`, `PqzTax.t.sol`,
  `test/modules/`, the layout test; R-size; R-ua, R-sdk; R-node-eq.
- [ ] **Mutants:** the spec's four of PFS-0015 and three of PFS-0016.
- [ ] **Commit** `payment-from-state B4: the verifier fee by version, NONE_FEE removed`.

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

**Required properties.** A reader of an order record from state in the SDK, with its CLI and binding rows (they have
none today); the node's copy of the record's struct (`abi.rs`) takes the new fields; the node's decoded order (its
indexer shows a zero hash as a hash today) and every output show "none given" (a JSON `null`) for a zero
`documentHash`; the hash is an optional input of the SDK's and the CLI's recording call, signed as 0 for none.

**Tests:** the known-answer rows with and without the hash, read in each language; a recorded order with no hash
through the SDK against a local chain, then force-transferred and revoked, each read back from state.

- [ ] **Red / Green:** R-sdk, R-node, the CLI's tests.
- [ ] **Mutants:** the spec's fourth of PFS-0021; a missing input signed as a non-zero default.
- [ ] **Commit** `payment-from-state C2: order records read from state, a missing document hash shown as none`.

## Task M: One measurement of gas, size and layout

**Depends on** A1, A1p, A2, B1, B2, B4, C1. **Closes** PFS-0006, PFS-0013, PFS-0022 and PFS-0015's pins.

- [ ] Measure and move, each old → new in `runs/2026-12-27-payment-from-state-pins.txt` and in the commit: the layout
  pin (`test/v2/layout/namespaces.json`, keys `zether`, `pqz`, `zetherPool`, `regulated`, and its readers in the
  prover and the SDK); the gas rows of `test/vectors/sdk_gas/` and the SDK's reference tables; `ZetherGasLimit`'s
  edges and the prover's `gas_limits` table; `PqzStateGas`, `PqzTaxGas`, `PqzPoolTaxGas`,
  `test/vectors/pqz-pool-gas/`; the Zether pool's gas rows; the router's rows of the order's two calls; the pins of
  `ProofStoreInvalid`; the interface ids of `IRegulatedToken` and `IPqzTaxedPayment` where a test or the node pins
  one; the size baseline. Task E1's layout row (key `pqzPool`), size row and the link's gas rows are measured here
  when E1 is in the tree by then; else E1 moves them itself, old → new, by the same recipes.

## Part D — a verifier service's store as one more source

No contract task. The sealed opening in the link is not built (PFS-0030).

### Task D1: The auditor's reader may ask a verifier service's store (L4)

**Closes** PFS-0030's source. **Depends on** E2. Nothing waits for it.

**Required properties.** A list of verifier services in the caller's settings, empty by default; one unsigned request
a link by VS-0027's key (token, the link's state key, the record's proof hash), for every landed link the reader holds
no evidence of, in state order, never for a chosen one; none, an error of the service and an unreachable service are
the same normal "none"; an answer bounded in length and depth; the item compared with the record's hash (E2), then
verified by the built reader before any key use, then kept as the reader keeps evidence; a link still without evidence
reported unread, as built.

**Tests:** the spec's for PFS-0030, against a local stand-in of the route.

- [ ] **Red / Green:** R-sdk with the pool's feature.
- [ ] **Mutants:** the spec's four of PFS-0030.
- [ ] **Commit** `payment-from-state D1: the auditor's reader may ask a verifier service for a link's proof`.

## Part E — the hash of a pool link's proof in state

### Task E1: The link's record keeps the hash of its proof; the verifier of every epoch (L2)

**Closes** PFS-0031 in the contract. **Depends on** the pool's L4 round in `dev`.

**Required properties.** On an `OFFCHAIN` token `mtxPoolLink` writes into its record the proof hash its verdict was
required for, and the verifier's epoch in the word the link writes already; one new word a link and no other new slot;
on a `PRECOMPILE` token nothing is written and both read 0; no other operation writes either; `poolLink` returns both;
the record's built fields do not move (the new ones are appended). The token writes the verifier's row at the creation
of an `OFFCHAIN` token and at each change of verifier, never elsewhere, and `verifierAt` returns it; a revocation
writes none.

**Tests:** the spec's contract tests of PFS-0031, in `PoolLinkProofHash.t.sol`.

- [ ] **Red / Green:** R-forge on `test/pqz/pool/`, `test/pqz/` and the layout test; R-size. The pins: Task M, or here
  when M has run (old → new).
- [ ] **Mutants:** the hash written on `PRECOMPILE`; the statement's hash stored for the proof's; the hash written by
  another pool operation; the view returning 0 for a stored hash; no row written at a transfer of the verifier; the
  row of the epoch in force returned for an earlier one.
- [ ] **Commit** `payment-from-state E1: a pool link's record keeps the hash of its proof`.

### Task E2: The readers of the link's record (L3, L4)

**Closes** PFS-0031 in the clients. **Depends on** E1.

**Required properties.** Every decoder of `poolLink`'s record takes the two new fields (`ua-rs`, `clientkeys`, the
SDK's pool pages, the node and the verifier service where one reads the record: found by search on the merged tree and
recorded, as Task 0 does). On an `OFFCHAIN` token the auditor's reader tells PFS-0031's three cases: the hash equal,
the landed proof, verified, then the key; the hash different in an item asked for by the hash or offered as the
landing transaction's, discarded with no verification run; the hash different in an item the caller imports on
purpose, a replacement, fully verified before the key, kept marked as not the landed one, never reported as misconduct
and never written over kept landed evidence. A landed link whose hash reads 0 is refused; on a `PRECOMPILE` token
nothing is compared. The verification before the key is used does not change; a misconduct report takes its proof hash
from state; a report names the verifier of the link's epoch by `verifierAt`.

**Tests:** the spec's reader tests of PFS-0031, and its prover test: the shipped link prover called twice on one
statement and witness gives two proof hashes (a `ua-rs` test; nothing of `pqz-core` is edited).

- [ ] **Red / Green:** R-ua, R-ck, R-sdk with the pool's feature.
- [ ] **Mutants:** an asked item with another hash verified; an imported replacement refused by its hash; one taken
  without verification; one reported as misconduct; one written over landed evidence; the comparison skipped when the
  hash reads 0.
- [ ] **Commit** `payment-from-state E2: the landed proof of a link is recognised by the record's hash`.

## After the code

- [ ] The component docs (`docs/contracts/`, `docs/clients/`, `docs/node/`) move with each task's built code, by
  its writer. ZTX-0023, PTX-0034, ZPX-0012, PQP-0036 and CTR-AS-0004 are rewritten as built by the spec's writer, with
  their status; the second auditor's spec takes PFS-0001 and PFS-0003 at its next change.
- [ ] The rows of the spec's §7 are the owner's: none is built by this plan.
