# A payment is found from contract state

**Status:** SPECIFIED, nothing built. Date 2026-12-27. The rules PFS-0001 to PFS-0034 are defined here. Ruling:
[ARCH-POS-0049](../../decisions/ARCH-POS-0049.md) (owner 2026-12-27). Plan:
[2026-12-27-payment-from-state.md](../plans/2026-12-27-payment-from-state.md). What the owner ruled and what is a
controller call the owner may override is listed in §1; what is left as built, with its cost, in §7.

**Goal.** A node may truncate logs and history. So a party to a payment finds it from contract state alone: the
payee of a transfer reaches the payment's reference, its sender and its counter from its own credit; a reader of a
taxed payment reaches the exact tax terms it was proven against, at any later time; an order record names its
order. An event stays an index aid: every value in one is also in state.

**What does not change.** No ciphertext, statement, relation, proof, transcript, typehash or `proofSystemId`. The
bytes of a stored record that a hash or a commitment covers (`R`) do not change. Nothing is live, so stored layouts
change in place and every reader moves with them in one round; no reader keeps an old layout.

**Four parts, separable.** A: credit references (§3). B: tax terms (§4). C: the order record (§5). D: the proof of
a pool link, for the auditor of an `OFFCHAIN` token (§6). Each is built, tested and committed alone; gas, size and
layout are measured once, at the end.

## 1. Rulings

| # | Ruling | Source | Rules |
|---|---|---|---|
| F1 | A payment is found from contract state, never only through an event or log | owner 2026-12-27 | all |
| F2 | An ordinary Zether transfer records in state which payment each credit came from | owner 2026-12-27 | PFS-0001, PFS-0002 |
| F3 | The same for PQZ: from its pending slot a payee, the tax account's holder, a fee payee and the auditor reach the payment's reference, sender and counter | owner 2026-12-27 | PFS-0003, PFS-0004 |
| F4 | The terms of an earlier taxed payment stay in state after its class changed; the cost falls on the setter's change, not on each payment; a payment landing around a scheduled change gets the version in force at its landing; the public rate follows the same rule. **This reverses Z-R13 of 2026-12-22** | owner 2026-12-27 | PFS-0010 to PFS-0014 |
| F5 | An order record stores `orderId`, `documentHash` and the `reasonRef` of its revocation, and its view returns them | owner 2026-12-27 | PFS-0020 |
| F6 | `documentHash` is optional: 0 means none was given; `orderId` stays required | owner 2026-12-27 | PFS-0021 |
| F7 | A proof, and only a proof, may live outside state where no other way exists; never a ciphertext | owner 2026-12-27 | PFS-0030 to PFS-0034 |

Controller calls (2026-12-27; owner: no, the owner may override), each a choice of this spec:

1. One index and one record for every Zether transfer, the taxed payment's generalised, not a second and a third
   (PFS-0001, PFS-0002).
2. On PQZ the blob holds what the reference is the hash of (the sender and the counter, or a pool payout's
   nullifier), not the reference: no slot, and the reference follows from it (PFS-0003).
3. Three version numbers per taxed payment, one per setter's subject, of 16 bits each (PFS-0010); where they are
   written per form (PFS-0011).
4. The names of the views, storage fields and client calls in this spec.

## 2. What state gives today

Read from the code at `086167e43`. "State" means: reachable by views or storage reads from what the party already
holds in state, with no event.

**Zether credits** (`ZetherLib._credit` is the one writer: it adds into the one `pending` ciphertext of the account
and advances `pendingSeq` by 1 a credit; a rollover keeps `pendingSeq`).

| Credit | From state today | After this spec |
|---|---|---|
| Transfer, single and multi-recipient, both storage modes (`BUNDLE` inline, `HASH` by SSTORE2) | **no**: the record is under `entryRef`, and nothing leads from `(ua, pendingSeq)` to it; `ConfidentialTransfer[Multi]` names it | yes (PFS-0001, PFS-0002) |
| Taxed payment from a balance | yes: `taxedCreditAt`, `taxedEntry` (ZTX-0023) | the same index and record, under their general names |
| Shield, wrap-shield | **no**: the credit and `totalShielded` only; the payer and the amount of that shield are in `Shielded` | as built (§7, row 3) |
| Pool withdraw with a hidden amount | yes: the pool's pages, `poolCredits[nullifier]` holds the recipient's key | as built |
| Pool taxed payment | yes: the pool's pages, `poolTaxRecords[nullifier]` | as built |
| Pool withdraw with a public amount to a Zether account (leg `ZETHER`) | **no**: the nullifier's word holds the amount, the fee and the change index; the recipient is in `PoolWithdrawn` only | as built (§7, row 1) |
| Ragequit of a deposit made from a balance (credit to the depositor) | **no** from the credit; the depositor holds its deposit (`deposits[label]`), the nullifier's word does not name the label | as built (§7, row 2) |

An operator transfer, a forced transfer, a DEX settlement, a refund and every fee move public units and credit no
Zether account.

**PQZ credits** (one pending slot a credit, never deleted: the blob's address, two offsets and the block).

| Credit | From state today | After this spec |
|---|---|---|
| Transfer (op 1, op 7) | the ciphertext yes; the reference, the sender and the counter **no** (`Credited` and `ConfidentialTransfer[Multi]` only) | yes (PFS-0003) |
| Taxed payment (op 16), each leg | the record, `payId` and the parties yes (`taxedBlob`); the reference, the sender and the counter **no**; `taxedEntry` takes the reference | yes (PFS-0003) |
| Pool payouts (op 10, op 11, op 12 with payout 2, op 17) | the ciphertext yes; the nullifier and the payout's reference **no**: state keys the spend by a hash of the nullifier and stores the nullifier nowhere | yes (PFS-0003) |
| Shield, wrap-shield | the amount and the block yes (the slot's word; shields of one block merged); the payer **no** | as built (§7, row 3) |

A forced transfer moves the public balance only. An unshield, a refresh and an unwrap credit no pending slot.

**Terms and records.**

| Object | From state today | After this spec |
|---|---|---|
| The tax terms of an earlier taxed payment (a class's words, `minAmt`, the fee floors) | **no** once a setter changed them; Zether and PQZ op 16 keep the class id only. PQZ op 17 keeps the words in its blob | yes (PFS-0010 to PFS-0013) |
| The tax account of a taxed payment's landing | yes, every form: Zether, leg 1's key in the stored `R`; PQZ op 16 and op 17, `taxAccount` in the main blob; the Zether pool's record | as built |
| An earlier public tax rate | **no**: the rate in force and one pending | yes (PFS-0014) |
| An order record's `orderId`, `documentHash`; a revocation's `reasonRef` | **no**: `OrderRecorded`, `OrderRevoked` only | yes (PFS-0020, PFS-0021) |
| The proof of a pool link on an `OFFCHAIN` token | **no**: the link's calldata only | §6 |

## 3. Part A: credit references

<a id="PFS-0001"></a>**PFS-0001 — Zether: one credit index for every transfer.** The taxed payment's index (ZTX-0023)
becomes the index of every transfer entry. Every leg credited by a transfer entry (the single transfer, the
multi-recipient transfer in both storage modes, the taxed payment, and the second auditor's forms when built)
writes one word: `(ua, pendingSeq)` → the `entryRef` of that transfer, with the `pendingSeq` the credit produced.
Decoy legs are legs: they are credited and indexed.

- **View:** `creditAt(ua, pendingSeq)` returns that `entryRef`, on every Zether kind (2, 3, 10, 11). It returns 0
  for a credit of another origin, and its documentation names them: a shield, a wrap-shield, every pool payout
  (withdraw, hidden-amount withdraw, ragequit, taxed pool payment), and a `pendingSeq` the account has not reached.
- **The leg.** One transfer's legs go to distinct UAs (`DuplicateRecipient`), so the leg of the credit is the one
  leg of the record whose key's UA is `ua`. No leg number is stored.
- **Storage:** the field `taxedCredits` is renamed `creditRefs` in place (the same slot, 19); `taxedCreditAt` is
  replaced by `creditAt`, moved from the tax interface to the token's. No second mapping: SAU-0034's index of its
  own (`secondAuditorCreditAt`) is not built, its entries write this one.
- **Its readers today.** No client calls the view: each reads the mapping by its slot. They move with the label
  and lose nothing: the SDK's seller reader (the slot's name), `zether-prover` (its layout row, its `taxedCredit`
  command and `readTaxedCredit`), `ua-rs` (`read_taxed_credits`); the bindings and the CLI keep their rows. What
  changes for them is the meaning of a word for a transfer that is no taxed payment: it was 0, it is the
  reference, and the record says `taxClass = 0` (PFS-0002).
- **Written once:** `pendingSeq` only grows, so a word is written at its credit and never again.

*Tests:* over every transfer entry (single; multi `BUNDLE`; multi `HASH`; taxed; direct and signed) and each of its
legs, `creditAt` at the `pendingSeq` the credit produced is the entry's `entryRef`, and the record's leg for that UA
is the leg credited; a shield's, a wrap-shield's and each pool payout's credit give 0; a `pendingSeq` above the
account's gives 0; after a rollover every earlier word still answers. `test_creditIndex_eachLeg` changes with the
rule: its plain transfer now gives the reference (it pinned 0). Mutants: the write left out of the single transfer;
out of `_creditLegs`; the index written with the `pendingSeq` before the credit; a pool payout writing a word.

<a id="PFS-0002"></a>**PFS-0002 — Zether: the sender and the counter of every transfer.** `entryRef` is a hash of
the sender and its `sendCounter`, and the stored record `R` holds the receivers' keys and no sender. So the taxed
payment's record (ZTX-0023's three words) becomes the record of every transfer entry: each writes `fromUA` and
`sendCounter` (the counter before its increment) under its `entryRef`; a transfer that is no taxed payment leaves
the class, the flags, the envelope address and `payId` zero.

- **View:** `entryOrigin(entryRef)` returns `fromUA` and `sendCounter`, on every Zether kind; both 0 for an unknown
  reference. `taxedEntry(entryRef)` keeps its named fields on kinds 10 and 11; for a transfer that is no taxed
  payment it returns `taxClass = 0` as before, and now that transfer's `fromUA` and `sendCounter`.
- **Storage:** `taxedEntries` is renamed `entryRecords` in place (slot 18), its struct `EntryRecord`.
- **A reader's path, all in state:** its `pendingSeq` → `creditAt` → `entryRef` → `entryOrigin` (the sender, the
  counter; the reader may recompute `entryRef` from them) → `transferEntry` → its leg. For a taxed payment the rest
  of ZTX-0023's table is unchanged.

*Tests:* for every transfer entry `entryOrigin` returns the sender and the counter before the increment, and they
hash to the `entryRef` they are stored under; `test_reads_recoverWithoutEvents` gains a single and a
multi-recipient transfer in each storage mode: with no log read, each receiver starts from its own key and the
token's address, and names the sender, the reference and its leg. Mutants: `fromUA` unwritten on the single
transfer; the counter after the increment; the record written under another entry's reference.

<a id="PFS-0003"></a>**PFS-0003 — PQZ: every blob a pending slot can name carries its origin.** A PQZ payee has a
slot per credit and the slot names a blob, but no state path leads from a blob to the payment
([PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034)). The token therefore writes, in every op blob with at least
one reader's key version (count byte `n > 0`) and in a taxed payment's fee blob, an **origin** directly before the
count byte. It is read from the end: the count byte, then the kind, then a body whose length the kind fixes.

```text
origin = body ‖ kind(1)
tail   = [ownTag(32)] ‖ kv(8·n) ‖ origin ‖ u8(n)        (ownTag as built: not in a fee blob)
```

| `kind` | Written by | `body` | Bytes | The payment's reference |
|---|---|---|---|---|
| 1 | a payment from a balance: op 1, op 7, op 16 (main and fee blob), a pool deposit from a balance | `fromUA(32) ‖ be8(sendCounter)`, the counter before its increment | 41 | `entryRef`, recomputed from the two by the built rule |
| 2 | a pool payout: op 10, op 11, op 12 with payout 2, op 17 (main, and its own fee blob) | the nullifier, its two words | 65 | the pool's entry reference, recomputed from the nullifier by the built rule; the nullifier also gives the key of the spend's record (`poolNullifier`) |

- **Why the preimage and not the reference.** The reference is a hash; storing it would need one more word in state
  for the sender and the counter, or for the nullifier, which no state holds today. The preimage is 9 bytes more
  than the hash (33 more for a pool payout) in a blob that is written anyway. For a pool payout the payer is
  hidden by design: the origin names the spend, not a sender. A nullifier is public: the payout's call carried it.
- **A blob with `n = 0`** (an unshield, a refresh, an unwrap) has no reader but its sender and no origin. The
  presence of the origin is read from the count byte, never from a length; any other kind is refused by a reader.
- **What does not move:** `R`, so `transferCiphertextHash`, `transferEntry` and a disclosure answer as before;
  `ownTag`; the credit offsets in the slot's word; the slot's word itself. What moves: the tail's length (41 or 65
  more where `n > 0`), every such blob's length and code hash.
- **Invariant, held by the token:** for every pending slot that names a blob, `entryPtr` of the reference
  recomputed from the origin is that blob, or for a fee blob the main blob that names it as `other`.
- **The second auditor's forms** (SAU-0038) take this origin where they have `ref(32)`: one rule for every blob.

*Tests:* for every crediting op at the default set (op 1 with and without the auditor and on an opening token; op 7
at `M` = 1, 2 and the largest; op 16 in every form, main and fee blob; op 10, 11, 12, 17) and each of its pending
slots: the origin parsed from the blob gives the sender and counter of the landed call (or its nullifier), the
recomputed reference equals the one in the entry's event, and the invariant holds; an op 2 blob has `n = 0` and no
origin; `R` of each blob is byte-identical to today's for the same inputs. Mutants: the counter after the
increment; `kind` 1 on a pool payout; one word of the nullifier; the origin after the count byte; the origin left
out of the fee blob.

<a id="PFS-0004"></a>**PFS-0004 — Every reader of a blob's tail moves at once.** The readers of the built layout,
by name, so that none is left on it:

- **Contracts:** `rOf`, `_vfOf`, `_tailLen` (the tail's length), `_legOf`, `_taxedLeg`, `_window`, `_bundleShape`
  (it takes op 7's shape from the length of `R`, which does not change), `PqzPoolTaxLib.entryR`, the pool's payout
  blob builders, the signed rollover's `entryHash` (it covers the blob's code hash: the values change, the rule
  not).
- **`ua-rs`:** `opening_blob`, `check`, `check_entry`, `check_with`, `read_sink_credit`, `check_tax`, `audit_tax`,
  `read_sent_tax`, `tail`, `bundle_shape`, `MainBlob::parse`, `FeeBlob::parse`, the pool's `sink` and `tax_read`,
  `bin/pqz-read`.
- **`clientkeys`:** `pqzBlobTailOf`, `pqzOpeningBlobOf`, `poolTaxBlob`. The other `ua-*` libraries read through
  `ua-rs`'s facade.
- **SDK and verifier service:** the slot and blob readers of `confidential/pqz.rs`, `tax_seller.rs`,
  `pqz_tax_sent.rs`, `pqz_pool/tax.rs` and the pool's pages; `leg_owner` in `scaas-pqz-verifier`.
- **Vectors:** every stored-blob row of `smartcontracts/vectors/` is regenerated by its generator and read by each
  language; no reproducer is edited alone.

A reader refuses a blob whose tail is not exactly the layout its count byte names; none accepts both layouts.
*Test:* each reader above, on a blob of the built layout (no origin), refuses by name before any secret is used.

<a id="PFS-0005"></a>**PFS-0005 — Clients: the payments a UA received, from state.** One call per scheme lists a
UA's received credits, oldest first, from a place the caller gives (0: the first) up to a bound per call, and
returns where it stopped and whether it reached the end.

- **Zether** (`zether_received`): for each `pendingSeq` the index word; 0 is returned as a credit of another origin
  (PFS-0001's list), not opened; otherwise the reference, the sender, the counter, the leg, the taxed class (0:
  none) and the amount of its own leg, opened from the stored record. `zether_tax_credits` returns what it returns
  today and is this walk filtered to taxed payments.
- **PQZ** (`pqz_received`): for each pending slot of each of the UA's key versions, the block; a shield's amount;
  otherwise the origin (the sender and counter, or the nullifier of a pool payout), the reference, the leg and the
  amount, and for a taxed payment its role, `payId` and class. `pqz_tax_received` **starts from this walk**: the
  event `ConfidentialPaymentTaxed` may shorten the search and decides nothing; with no log served the list is the
  same. The opening credit's reference in `ua-rs` (today from `Credited`) comes from the origin.
- **Reads** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): storage and code only, at one final block, from
  the caller's list of nodes, never mixing nodes in one answer; marked as feeding a decryption, so a discovered
  node serves only under the majority option with at least three nodes. The answer says which nodes served it.
- **No oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): every node read is done before any key is
  used; a leg is opened only by the opener the scheme's balance reader uses today, on a credit the token
  credited to this UA; a credit that does not open is reported with its place and never guessed, and the walk goes
  on; nothing returned to the caller depends on a key use except the amounts themselves.
- **Surface:** the two calls with their blocking forms in the bindings, and one CLI row each beside
  `zether-tax-credits` and `pqz-tax-received`; no secret on a command line.

*Tests, by property:* against a local chain that serves no logs and no old transactions, each call returns every
received transfer of a UA with its sender, reference, counter and amount, equal to what was sent, for each origin
of §2; a resumed walk returns the rest and no credit twice; a credit sealed to another key is reported unopened;
with one lying node of three under the majority option the answer is the honest one, and with a discovered node
alone the call refuses. Mutants: the event read made a requirement; a node read after the first key use; a failed
opening returned as amount 0; the taxed filter reading a second mapping.

<a id="PFS-0006"></a>**PFS-0006 — Cost, and the pins that move (part A).** A new slot is 97,920 state gas and a
stored code byte 1,530 (EIP-8037); neither counts against the regular cap of 2^24.

| Entry | Added | Today (execution: regular + state, or total) |
|---|---|---|
| Zether transfer, per transfer | two words (`fromUA`, the counter's word): 195,840 state | single 5,477,000 total; multi base 2,420,000 (`BUNDLE`) and 2,684,000 (`HASH`) |
| Zether transfer, per leg | one word: 97,920 state | 3,108,195 (`BUNDLE`) and 2,935,294 (`HASH`) a leg |
| Zether taxed payment | nothing: it writes the three already | 9,564,000 and 12,131,000 |
| PQZ, per blob with an origin | 41 B: 62,730 state (a pool payout's 65 B: 99,450); twice with a fee blob | op 1: 5,989,927 + 21,808,620 |

- **The regular part** is a cold write a word and the hashing of 41 bytes [estimate: about 5,000 regular gas a
  word, so about 10,000 a Zether transfer and 5,000 a leg, under 1 % of a leg's 734,987 to 876,186; to measure].
- **The largest number of payees under 2^24.** What the tree pins is the prover's table (`zether-prover`
  `gas_limits`, BLS12-381, measured 2026-10-27; the edge tests settle each cell): 8 payees, or 7 for a `BUNDLE`
  with the auditor. At those cells the room under the cap less the prover's margin is 353,665 gas at the least
  (`BUNDLE`, no auditor, relayed, `M = 8`) [computed from the table]; eight legs add about 50,000 [estimate]. So no
  cell is expected to lose a payee; the table and the edge tests are measured again and decide.
- **Blob size:** the largest blob (about 35 KB at `n2816-kmax65536` [computed from the test's sum]) stays under
  the stored blob's 64 KiB line and the slot's 16-bit offsets; both `test_blobSize_underCeiling` sums gain the
  origin.
- **Pins to move, each old → new in its commit:** the layout pin `test/v2/layout/namespaces.json` (key `zether`:
  two labels, no offset; its readers `Layout.t.sol`, `ZetherStateVectors.t.sol`, `zether-prover`'s layout rows and
  the SDK's slot name); the gas rows `test/vectors/sdk_gas/ZetherToken.json` and `PqzToken.json` with the SDK's
  reference tables, `ZetherGasLimit`'s edges and the prover's `gas_limits`, `PqzStateGas`, `PqzTaxGas`,
  `PqzPoolTaxGas` and `test/vectors/pqz-pool-gas/`; the size baseline (the tightest rows today:
  `WrappedPqzRegulatedTokenO` 51 B and `NormalPqzRegulatedTokenO` 65 B under their line, `ZetherLib` 32,258 B of
  35,694); the stored-blob vectors.

## 4. Part B: tax terms

<a id="PFS-0010"></a>**PFS-0010 — Every word a tax setter can change keeps its versions in state.** Four subjects,
each with its setter: a class's terms (`setConfTaxClass`, per class id: `mode`, `taxRateLo`, `taxFloor`,
`taxRateHi`, `taxCap`), `minAmt` (`setConfMinAmt`), the hidden fee's floors (`setConfFeeFloors`: `feeRateLo`,
`feeFloor`), and the public tax rate (`setTaxRate`, PFS-0014). For each subject:

- **A version number,** 16 bits: 0 before the first words, 1 for the first, one more with each change that comes
  into force.
- **A row per version,** written by the setter and never by a payment: the words of that version and the time from
  which they are in force. A row whose version has been in force is never written again. The row of a change that
  is still waiting its notice period is the next version's; a setter that replaces or cancels a waiting change
  (a change that applies at once cancels it, as built) rewrites that one row.
- **The version in force at a time** is the stored one, or the next when a waiting change's time has passed: the
  comparison the built code makes for the words themselves. A payment computes it from the words it already reads
  and writes nothing for it.
- **Views:** `confTaxClassAt(taxClass, version)`, `confMinAmtAt(version)`, `confFeeFloorsAt(version)`: the words
  and the time; all zero for a version that never was in force. The built views of what is in force and pending
  also return the version numbers.
- **The end of the numbers.** A setter whose change would need version 65,536 of its subject is refused by name; no
  payment is ever refused for it.
- A class's retirement is not a word of a statement and keeps no version: a payment after it is refused.

*Tests:* after any sequence of setter calls (immediate changes, waiting changes, a waiting change replaced before
its time, a waiting change that matured with no call in between), for every version that was in force its row
gives the words and the time, and equals what the built view of the words in force returned during that time; a row
is never changed once in force (a mutant that rewrites one turns the test red); the setter's 65,536th change is
refused and the earlier rows stand.

<a id="PFS-0011"></a>**PFS-0011 — A taxed payment records the versions it was proven against.** At its landing the
entry compares the call's words with the words in force (as built) and records the version of each subject whose
words its statement held: the class's, `minAmt`'s, and with a fee leg the fee floors' (0 without one: the
statement's two fee words are 0 then). The numbers go into bytes the payment writes already, so no payment pays a
new slot:

| Form | Room in what it writes | Where the three numbers go |
|---|---|---|
| Zether, from a balance | the tax record's first word has 16 bits free: **not enough** for three; the record's pointer word (`entryPtrs[entryRef]`, an address) has 96 | the pointer word, beside the address |
| Zether, from the pool | the pool's tax record's first word has 80 bits free | that word |
| PQZ op 16 | the blob record's first word is full; the entry's pointer word (`entryPtr[entryRef]`, an address) has 96 bits free | the pointer word, beside the address |
| PQZ op 17 | its main blob holds the seven words themselves after `payId`, as built | nothing added: the property holds already |
| The second auditor's taxed form | it is the built taxed entry with one more copy | it inherits the row of its twin |

- **A payment landing around a scheduled change** gets the version in force in its own block: a change whose time
  has passed counts, one whose time has not does not, and two payments in one block on either side of a setter's
  call get different numbers.
- **Views:** `taxedEntry` (both schemes) and the Zether pool's tax record return the three numbers as named fields.
- **The tax account** needs none: every form keeps the account of its landing (§2).
- **A reader of a pointer word** takes its low 160 bits as the address; the two schemes' readers of it are named
  in the plan.

*Tests:* a payment in a class before a change, one after a change that applied at once, one before and one after a
waiting change's time with no call in between, and two in one block around a setter's call: each record's numbers
lead through PFS-0010's views to exactly the seven words its call carried, on each form of the table, read after
two more changes and the class's retirement; no new slot is written by a taxed payment beyond today's (the state
gas of each form equals today's). Mutants: the stored version where the next was in force;
the class's number in `minAmt`'s place; the floors' number written without a fee leg; a number taken after the
credit of a later call.

<a id="PFS-0012"></a>**PFS-0012 — The readers take the terms from state.** The seller's reader and the match
(`pqz_tax_received`, `pqz_tax_seller_match`, `zether_tax_credits`, `zether_tax_match`, their pool forms) read the
landing's words through the record's numbers and PFS-0010's views, under PFS-0005's read rules; the transaction's
calldata and the proof log are no source of terms any more, and "the terms of the landing were not read" is no
outcome of a node that serves no history. The Zether match checks the invoice's rate against the landing's class
words, as the PQZ match does; before, it had no words to check.

- **Rebuilding a past statement** ([PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034),
  [ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023)): the source of the terms' words is state, by the
  record's numbers. The other inputs of a rebuild are as those rules have them: the proof is still the call's
  calldata or the proof log, and on PQZ the fee of the landing is still R28's (§7, row 7).

*Tests:* the two matches against a chain that serves no logs and no old transactions, after the class was changed
twice and retired: a rate invoice and an amount invoice match the payment they describe and differ by name on
another rate; `test_reads_recoverWithoutEvents` (both schemes) gains "the words of the landing" as a sixth object
read by views alone. Mutants: the words in force now taken for the landing's; calldata read when it is served.

<a id="PFS-0013"></a>**PFS-0013 — Cost and pins (part B).** A setter's change writes one more word (97,920 state
gas; the widest row, a class's five words and a time, fits one word with a 48-bit time [computed]); a taxed payment
writes no new slot and reads at most one more word it did not read before [estimate: 2,100 regular gas; to
measure]. Pins: the layout pin (key `regulated`: the version numbers in the free bytes of the class's third word,
of the fee floors' word and of the public rate's word, and four appended mappings; keys `zether` and `pqz`: the
pointer word's new fields; key `zetherPool`: the tax record's); the taxed gas rows; the size baseline of the
regulated modules. A view that does not fit a module goes to a linked library
([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)).

<a id="PFS-0014"></a>**PFS-0014 — The public tax rate keeps its versions.** `setTaxRate` follows PFS-0010: a
version number, a row per version with the rate and the time from which it is in force, `taxRateAt(version)`. A
public payment with tax writes no record of its own (§7, row 5), so no payment records a number; a reader places a
payment by its time against the rows' times. *Test:* PFS-0010's, on the rate.

## 5. Part C: the order record

<a id="PFS-0020"></a>**PFS-0020 — An order record stores what the order named.** `recordOrder` stores `orderId`
and, when one was given, `documentHash` in the record; `revokeOrder` stores `reasonRef` in it. `order(recordId)`
returns the three beside the built fields. This replaces "both only in the event" of
[CTR-AS-0004](../../contracts/asset-suite.md#CTR-AS-0004). The events keep their fields. `recordId`, the signed
structs and their typehashes do not change.

- **Storage:** three words appended to the record's struct (a mapping's value: no other field moves); the hash's
  word is written only when it is not 0, the reason's at the revocation.
- **Cost:** `mtxRecordOrder` 607,530 gas today (four new slots); one more word 97,920, two with a document hash;
  a revocation one more word [computed; to measure].

<a id="PFS-0021"></a>**PFS-0021 — `documentHash` is optional.** 0 means no document hash was given: the order is
recorded, the word is not written, and the view returns 0 for none. `orderId` stays required (`RefRequired`):
`recordId` is its hash with the two parties and tells two orders between the same parties apart. A forced transfer
runs against a record with or without the hash. The node, the SDK, the CLI and the router's shown fields say "none
given" for 0 and never show a zero hash as a hash; the SDK and the CLI take the hash as an optional input and sign
0 for none.

*Tests:* an order recorded with the hash and one without, each read back by `order` (the id, the hash or 0), each
force-transferred against, each revoked with its `reasonRef` read back; `orderId = 0` refused, with and without a
hash; the same order with another hash is still `OrderExists`. `test_recordOrderRefusals`' case of a zero
`documentHash` (kinds 8 and 9) changes with the rule: it now records. Through the router: `mtxRecordOrder` with
`documentHash = 0` lands, its typehash pin unchanged. Clients: the node's decoded record and the SDK's and CLI's
output hold no `documentHash` value for none (a JSON `null`), by one known-answer row of a stored record with the
hash and one without, read in each language.
Mutants: the hash's word written when 0; `orderId` optional; the view returning the event's hash from another
record; "none given" rendered as 66 hex zeros.

<a id="PFS-0022"></a>**PFS-0022 — Cost and pins (part C).** The layout pin (key `regulated`, three labels after
`orders[A].executed`), the gas rows of `mtxRecordOrder` and of the revocation in the router's table and the SDK's
reference, and the size baseline of module R of the two PQZ regulated kinds (32,652 B and 33,484 B of 35,570).

## 6. Part D: the proof of a pool link, for the auditor of an `OFFCHAIN` token

**The need** (read from the PQZ pool's L4 work, not yet in this tree). A pool link (`mtxPoolLink`, op 14) stores a
ciphertext of the deposit number for the auditor; its proof is calldata only. On a `PRECOMPILE` token the chain
verified that proof and the auditor reads the stored ciphertext. On an `OFFCHAIN` token the chain took a verifier's
verdict, so the auditor's reader verifies the proof itself before its key touches the ciphertext
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); with no proof the link stays unread ("history unavailable",
PQP-0036). What the auditor loses then is the deposit number behind that withdraw, nothing else: the withdraw's
amount is public or in its own copy.

<a id="PFS-0030"></a>**PFS-0030 — The other way first: a sealed opening for the auditor in the link. Not taken.**
An opening as opening tokens have it (1,648 bytes: an ML-KEM-1024 and X25519 seal of the encryption seed to the
reader's opening KEM key) would let the auditor re-encrypt, compare with the stored ciphertext and read the deposit
number without its PQZ key and without the proof. Weighed:

| | |
|---|---|
| Bytes and gas | 1,648 B more in the link's stored blob: 2,521,440 state gas a link (20,987,010 today at the default set); about 1,824 B of calldata, about 116,736 gas of the floor (13,937,560 today) [computed from the built rows] |
| Statement | No relation can prove an opening (the contract cannot check one). Bound without proof, as a payout's openings are, it enters the op's context word: op 14's statement input changes, so new vectors in every client and, read strictly, a new pool `proofSystemId` and a full gate. Proven, it needs ML-KEM in the circuit: not considered |
| What it does not cover | (1) **A withdrawer that seals a wrong opening.** Nobody but the auditor can check a link's opening; a payout's has the payee as a second checker, a link's has none. The auditor would then need the proof after all, against exactly the party the link exists for. This is why it was set aside before (the pool overview's controller call 28). (2) The deposit number against `linkCommit`: a standard opening does not open the commitment; its secret would have to be sealed too. (3) **An `OFFCHAIN` token with its own key and the opening off**: its auditor has no opening KEM key |
| Tokens that would still need the proof | every `OFFCHAIN` token for case (1); own-key tokens without the opening for every link |

So the opening buys an honest withdrawer's links at 2.5 M state gas each and a gate, and leaves the auditor's
guarantee where it is. The proof stays the evidence; the owner's exception applies (F7).

<a id="PFS-0031"></a>**PFS-0031 — The proof lives outside state; no source is trusted.** The evidence of one link
is public data: the link call's named arguments and its proof (at most `MAX_PROOF_PQZH`, 327,680 B; 206,248 B at
`n2304-kmax4096`). The reader verifies every item against words of current state before the key is used, wherever
the item came from (PQP-0036, as built); an item that does not verify is discarded and another source is asked.
A ciphertext is never evidence and never leaves state.

<a id="PFS-0032"></a>**PFS-0032 — The sources, in this order.**

| # | Source | Written by, when | Found by |
|---|---|---|---|
| 1 | The auditor's device: its sealed store of verified evidence | its own SDK, when it first reads a link (built) | the link's state key |
| 2 | An export of another device (`pqz_anon_audit_export`, `_import`; built) | the auditor or its predecessor, at will | the item names its link |
| 3 | The link's transaction, from a node of the caller's list that serves it (built) | the chain | the `PoolLinked` log, then the call |
| 4 | **A proof store** (new): first the verifier service, which receives the named arguments and the proof of every link of an `OFFCHAIN` token with its verdict request | the service, when it answers a link's request `VALID` | the link's state key (the hash of the nullifier that keys the link's record) and the hash of its ciphertext, so a later request for the same link does not displace the one that landed |
| 5 | A store on a cheap chain (PLANNED; no format here) | whoever holds an item, the auditor's operator first | the same key |

- **A log is no source of its own.** Emitting the proof (206,248 B at the default set: about 1.65 M regular gas at
  8 gas a byte, of 2,839,656 left under 2^24 today) buys nothing: a node that no longer serves the call no longer
  serves its receipt either.
- **The cooperative case:** the withdrawer can make a new valid proof for a landed link from its seed, since the
  link's ciphertext is derived from it [inferred from the prover's derivation; no call does it today]. No source
  of this list depends on that.
- **What a store is asked** (source 4): one request per link, by chain, token, state key and the hash of the
  stored ciphertext, all read from state; unsigned, naming no reader. The answer is one item or "none". The SDK
  asks for every landed link it holds no evidence for, in state order, never for a chosen one: the request shows
  nothing the link's public record does not, and which link interests the auditor is not shown either. The answer
  is taken before any key use and its outcome is not sent back; no answer depends on a decryption.
- **Bounds:** an answer above the proof bound plus 4 KiB is refused unread; the item is decoded with a bound on
  length and depth.
- **A store's rule is its own:** how long it keeps an item, and whether it serves the public, is the operator's
  setting, stated in its metadata. The verifier service's part is a rule of its spec and a task of its plan.

<a id="PFS-0033"></a>**PFS-0033 — When no source has it.** The link is reported **unread, history unavailable**,
with its public record (state key, epoch, whether it landed), the sources asked and how each answered; it is no
misconduct and no error of the scan, and the next scan asks again. The auditor's result says how many links are
unread. Nothing is decrypted and nothing guessed.

<a id="PFS-0034"></a>**PFS-0034 — Recommended: source 4, and reading early.** Simplest first: (a) nothing in a
contract; (b) the verifier service keeps each link's item it answered `VALID` and serves it by state key; (c) the
auditor's SDK, when it runs, reads new links while their transactions are still served and keeps them (built), so
a store is needed only by an auditor that starts late or replaces another. Source 5 waits for a need.

*Tests, by property:* an auditor's scan against a chain that serves no logs and no old transactions reads every
link whose item a proof store returns, and equals the scan against full history; a store that returns an item of
another link, a proof that does not verify, an over-long answer or nothing leaves that link unread with the reason
and uses no key (the key's use is counted); the requests of one scan are the same whichever link the caller
wanted; with every source empty the result lists the unread links and their count. Mutants: a store's item used
without verification; the key used before the fetch ends; one link requested alone; a refused item reported as
misconduct.

## 7. Left as built: for the owner, with the cost

None of these is added by this spec. Each is a credit or a reference still found only through an event.

| # | What | Today | Cost of keeping it in state |
|---|---|---|---|
| 1 | Zether pool withdraw with a public amount to a Zether account | the recipient is in `PoolWithdrawn` only | one word a payout (97,920 state gas): the nullifier in the credit index at that credit. Done for every pool payout it would give a receiver one walk instead of ZTX-0023's two; it changes ZPX-0012's "no index keyed by a receiver" |
| 2 | Zether ragequit of a deposit made from a balance | the depositor holds the deposit; nothing leads from its credit or from the nullifier's word to the label | the same word, or the label in the nullifier's record: one word a ragequit |
| 3 | Shield and wrap-shield, both schemes | the payer (an address), and on Zether each shield's amount, are in `Shielded` only; PQZ keeps the amount and the block, merged per block | one word a shield (97,920): the payer, and on Zether the amount beside it |
| 4 | When a Zether credit landed | no block or time in state (a PQZ slot holds its block) | 64 bits; no free word on a credit: with row 1's and row 3's word, or one more |
| 5 | A public transfer of any kind, a forced transfer and an operator transfer among them | balances, and for a forced transfer the record's total; the transfer itself in its event, as on any token | one word a transfer; not proposed |
| 6 | The references of a freeze, an unfreeze, a pause, an unpause, an operator transfer, a pool exclusion (both pools) and `disableWrap`'s reason | each in its event only | one word each time it is kept as the latest (a freeze's beside its record, an exclusion's beside the deposit); a history of pauses or operator transfers is one word an event |
| 7 | PQZ: the fee word of a taxed payment's landing under `NONE` (R28, owner 2026-12-22) | the event, or one word a payment under the token's option | by PFS-0010's rule a version of `verifierFee` would give it with no word a payment and no option: 16 bits beside the three, one word a change of the fee. It would change R28 |
| 8 | PQZ op 17 keeps the seven words in its blob | 44 B a payment, 67,320 state gas | 6 B by PFS-0011's numbers: 58,140 less a payment; one more blob layout and reader change |
| 9 | Zether: the counter's word of a transfer that is no taxed payment | written by PFS-0002 | 97,920 less a transfer if only the sender were stored; the reader could then not recompute the reference |

## 8. Other chain families

No family but the EVM has a classical Zether or a PQZ token today (Soroban's is SPECIFIED, the others have
feasibility notes only), and none has an order record of the regulated kinds. The rule
([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)) holds for each when it is built: PLANNED, one rule on every
chain, no text here.

## 9. What this changes in other texts

| Text | Change |
|---|---|
| [ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023), Z-R13 | the terms of an earlier payment are kept (PFS-0010, PFS-0011); the credit index and the record are the general ones (PFS-0001, PFS-0002) |
| [PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034) | the blobs' tails carry an origin (PFS-0003); the main blob's `R` holds the three numbers after `payId` (PFS-0011); the terms' source in a rebuild and in the seller's match is state (PFS-0012) |
| ZPX-0012 (the Zether pool's taxed payment) | its record holds the three numbers (PFS-0011) |
| [CTR-AS-0004](../../contracts/asset-suite.md#CTR-AS-0004) | the record stores `orderId`, an optional `documentHash` and `reasonRef` (PFS-0020, PFS-0021) |
| The second auditor's spec (SAU-0034, SAU-0035, SAU-0038) | **at its next change, not here:** no credit index of its own (PFS-0001); the blob's `ref(32)` becomes the origin (PFS-0003); its Zether credit index is the owner's rule (F1), no longer a controller call |
| The PQZ pool's specs (PQP-0036) and the verifier service's | the proof store of §6: in the verifier service's spec and plan |

The component docs (`docs/contracts/`, `docs/clients/`) move with the built code.
