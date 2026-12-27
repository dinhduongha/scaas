# A payment is found from contract state

**Status:** SPECIFIED, nothing built. Date 2026-12-27. The rules PFS-0001 to PFS-0031 are defined here. Ruling:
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

**Four parts.** A: credit references (§3). B: tax terms (§4). C: the order record (§5). Each of these is built, tested
and committed alone; gas, size and layout are measured once, at the end. D: where the proof of a pool link is, for the
auditor of an `OFFCHAIN` token (§6): its hash in the link's record, and one more source a reader may ask.

## 1. Rulings

| # | Ruling | Source | Rules |
|---|---|---|---|
| F1 | A payment is found from contract state, never only through an event or log | owner 2026-12-27 | all |
| F2 | An ordinary Zether transfer records in state which payment each credit came from; so does every pool payout that credits a Zether account, which F1 covers | owner 2026-12-27; the payouts by F1 (controller call 2026-12-27) | PFS-0001, PFS-0002, PFS-0007 |
| F3 | The same for PQZ: from its pending slot a payee, the tax account's holder, a fee payee and the auditor reach the payment's reference, sender and counter | owner 2026-12-27 | PFS-0003, PFS-0004 |
| F4 | The terms of an earlier taxed payment stay in state after its class changed; the cost falls on the setter's change, not on each payment; a payment landing around a scheduled change gets the version in force at its landing; the public rate follows the same rule. **This reverses Z-R13 of 2026-12-22** | owner 2026-12-27 | PFS-0010 to PFS-0014 |
| F5 | An order record stores `orderId`, `documentHash` and the `reasonRef` of its revocation, and its view returns them | owner 2026-12-27 | PFS-0020 |
| F6 | `documentHash` is optional: 0 means none was given; `orderId` stays required | owner 2026-12-27 | PFS-0021 |
| F7 | A proof, and only a proof, may live outside state where no other way exists; never a ciphertext. What an auditor or an operator keeps of it is its own business; a verifier service may keep and serve it as an option, without any promise | owner 2026-12-27 | PFS-0030, VS-0027 |
| F8 | `verifierFee` keeps its versions as the tax words do, and a taxed payment records the one of its landing: the fee of every landing comes from state on every token. **This changes R28 of 2026-12-22:** the option `NONE_FEE` and `taxedFeeOf` are removed | owner 2026-12-27 | PFS-0015 |
| F9 | On an `OFFCHAIN` token a pool link's record keeps the hash of its proof and the epoch of its verifier, and the token keeps the verifier of every epoch: the landed proof is recognised by its hash, which is also the key a proof is looked up by | owner 2026-12-27 | PFS-0031 |

Controller calls (2026-12-27; owner: no, the owner may override), each a choice of this spec:

1. One index and one record for every Zether transfer, the taxed payment's generalised, not a second and a third
   (PFS-0001, PFS-0002).
2. On PQZ the blob holds what the reference is the hash of (the sender and the counter, or a pool payout's
   nullifier), not the reference: no slot, and the reference follows from it (PFS-0003).
3. One version number per setter's subject, of 16 bits each (PFS-0010); where a taxed payment writes them
   (PFS-0011).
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
| Shield, wrap-shield | **no**: the credit and `totalShielded` only; the payer and the amount of that shield are in `Shielded` | as built (§7, row 1) |
| Pool withdraw with a hidden amount | by the pool's pages only (`poolCredits[nullifier]` holds the recipient's key); **no** from the credit | yes, from the credit (PFS-0007) |
| Pool taxed payment | by the pool's pages only (`poolTaxRecords[nullifier]`); **no** from the credit | yes, from the credit (PFS-0007) |
| Pool withdraw with a public amount to a Zether account (leg `ZETHER`) | **no**: the nullifier's word holds the amount, the fee and the change index; the recipient is in `PoolWithdrawn` only | yes (PFS-0007) |
| Ragequit of a deposit made from a balance (credit to the depositor) | **no** from the credit; the depositor holds its deposit (`deposits[label]`), the nullifier's word does not name the label | yes (PFS-0007) |

An operator transfer, a forced transfer, a DEX settlement, a refund and every fee move public units and credit no
Zether account.

**PQZ credits** (one pending slot a credit, never deleted: the blob's address, two offsets and the block).

| Credit | From state today | After this spec |
|---|---|---|
| Transfer (op 1, op 7) | the ciphertext yes; the reference, the sender and the counter **no** (`Credited` and `ConfidentialTransfer[Multi]` only) | yes (PFS-0003) |
| Taxed payment (op 16), each leg | the record, `payId` and the parties yes (`taxedBlob`); the reference, the sender and the counter **no**; `taxedEntry` takes the reference | yes (PFS-0003) |
| Pool payouts (op 10, op 11, op 12 with payout 2, op 17) | the ciphertext yes; the nullifier and the payout's reference **no**: state keys the spend by a hash of the nullifier and stores the nullifier nowhere | yes (PFS-0003) |
| Shield, wrap-shield | the amount and the block yes (the slot's word; shields of one block merged); the payer **no** | as built (§7, row 1) |

A forced transfer moves the public balance only. An unshield, a refresh and an unwrap credit no pending slot.

**Terms and records.**

| Object | From state today | After this spec |
|---|---|---|
| The tax terms of an earlier taxed payment (a class's words, `minAmt`, the fee floors) | **no** once a setter changed them; Zether and PQZ op 16 keep the class id only. PQZ op 17 keeps the words in its blob | yes (PFS-0010 to PFS-0013) |
| The tax account of a taxed payment's landing | yes, every form: Zether, leg 1's key in the stored `R`; PQZ op 16 and op 17, `taxAccount` in the main blob; the Zether pool's record | as built |
| An earlier public tax rate | **no**: the rate in force and one pending | yes (PFS-0014) |
| An order record's `orderId`, `documentHash`; a revocation's `reasonRef` | **no**: `OrderRecorded`, `OrderRevoked` only | yes (PFS-0020, PFS-0021) |
| The fee word of a PQZ taxed payment's landing (its `verifierFee` part has a setter) | only on a token created with the option `NONE_FEE`; else the event | yes, every token (PFS-0015) |
| The proof of a pool link on an `OFFCHAIN` token | **no**: the link's calldata only; its hash in the event `PqzVerified` and the call | the hash yes (PFS-0031); the proof itself stays outside state (PFS-0030) |

## 3. Part A: credit references

<a id="PFS-0001"></a>**PFS-0001 — Zether: one credit index for every transfer.** The taxed payment's index (ZTX-0023)
becomes the index of every transfer entry. Every leg credited by a transfer entry (the single transfer, the
multi-recipient transfer in both storage modes, the taxed payment, and the second auditor's forms when built)
writes one word: `(ua, pendingSeq)` → the `entryRef` of that transfer, with the `pendingSeq` the credit produced.
Decoy legs are legs: they are credited and indexed.

- **View:** `creditAt(ua, pendingSeq)` returns that `entryRef`, on every Zether kind (2, 3, 10, 11). For a credit of a
  pool payout it returns the spend's nullifier (PFS-0007). It returns 0 for a shield, a wrap-shield and a `pendingSeq`
  the account has not reached, and for nothing else; its documentation says so.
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
is the leg credited; a shield's and a wrap-shield's credit give 0; a `pendingSeq` above the account's gives 0; after a
rollover every earlier word still answers. `test_creditIndex_eachLeg` changes with the rule: its plain transfer now
gives the reference (it pinned 0). Mutants: the write left out of the single transfer; out of `_creditLegs`; the index
written with the `pendingSeq` before the credit; a shield writing a word.

<a id="PFS-0002"></a>**PFS-0002 — Zether: the sender and the counter of every transfer.** `entryRef` is a hash of
the sender and its `sendCounter`, and the stored record `R` holds the receivers' keys and no sender. So the taxed
payment's record (ZTX-0023's three words) becomes the record of every transfer entry: each writes `fromUA` and
`sendCounter` (the counter before its increment) under its `entryRef`; a transfer that is no taxed payment leaves
the class, the flags, the envelope address and `payId` zero.

- **View:** `entryOrigin(entryRef)` returns `fromUA` and `sendCounter`, on every Zether kind; both 0 for an unknown
  reference. `taxedEntry(entryRef)` keeps its named fields on kinds 10 and 11; for a transfer that is no taxed
  payment it returns `taxClass = 0` as before, and now that transfer's `fromUA` and `sendCounter`.
- **Storage:** `taxedEntries` is renamed `entryRecords` in place (slot 18), its struct `EntryRecord`. Its readers
  move with the label: `zether-prover` (its layout row and record parser), `ua-rs`, the SDK's `zether_tax_seller.rs`
  and `zether_tax_sent.rs`.
- **A reader's path, all in state:** its `pendingSeq` → `creditAt` → `entryRef` → `entryOrigin` (the sender, the
  counter; the reader may recompute `entryRef` from them) → `transferEntry` → its leg. For a taxed payment the rest
  of ZTX-0023's table is unchanged.

*Tests:* for every transfer entry `entryOrigin` returns the sender and the counter before the increment, and they
hash to the `entryRef` they are stored under; `test_reads_recoverWithoutEvents` gains a single and a
multi-recipient transfer in each storage mode: with no log read, each receiver starts from its own key and the
token's address, and names the sender, the reference and its leg. Mutants: `fromUA` unwritten on the single
transfer; the counter after the increment; the record written under another entry's reference.

<a id="PFS-0007"></a>**PFS-0007 — Zether: a pool payout's credit writes its nullifier in the index.** Every pool
payout that credits a Zether account writes PFS-0001's index word at the `pendingSeq` its credit produced, and the
word is the spend's nullifier: the withdraw with a public amount to a Zether account (leg `ZETHER`), the withdraw
with a hidden amount, each leg of a taxed pool payment (the payee, the tax account, the fee payee), and the
ragequit's credit to the depositor of a deposit made from a balance. A payout in public units credits no account
and writes none.

- **Nullifier or `entryRef`: by the record that exists, never by its look.** A word under which the pool holds a spend
  record (`poolNullifier(word)` has a kind) is a nullifier; a word under which the token holds a transfer's record
  (`entryOrigin(word)` has a sender) is an `entryRef`. Both are 32-byte hashes with no free bit, so no kind is put in
  the word. A word with both records (a collision of the pool's hash with `keccak256`) or with neither is reported as
  such, with what was read, and is never resolved by a guess; the walk goes on.
- **The word is never 0:** a spend whose nullifier is 0 is refused by name before its proof, on every pool entry that
  spends a note (no honest wallet's note has it), so `creditAt = 0` is a shield or a wrap-shield and nothing else.
- **From the nullifier to the payment, all in state.** The spend's record gives its kind. Kind 1: the public amount.
  Kind 3: the credit record (`poolCredit`). Kind 4: the tax record, the credit record and the envelopes (`poolTaxed`).
  Kinds 3 and 4 name each receiver's key, so a receiver finds its leg by its key. Kind 2: the public amount and **the
  deposit**: a ragequit's spend record names the index of its deposit, in the 32 bits a withdraw uses for its change
  index (no new slot), and `poolDeposits` at that index gives the label and the deposit's record.
- **What the word shows: nothing the call and state do not.** The pair (receiver, nullifier) is public for each payout
  already: the taxed payment's record and the hidden withdraw's credit record hold the receiver's key in state under
  the nullifier, and both calls name the recipient; the public-amount withdraw's and the ragequit's call and event
  name the receiver and the nullifier. The word holds no amount, no key and nothing of the note: a hidden amount stays
  hidden, and the spender stays as hidden as the pool makes it. The order of an account's credits is public already
  (`pendingSeq`).
- **Reads.** The receiver's further reads are keyed by a nullifier found in its own UA's public index: they show a
  node that the reader follows that UA, which the index read showed already, and nothing about who spent the note. The
  pool wallet's own scan is unchanged: it reads the pages and never a record keyed by a nullifier it holds (ZPX-0012,
  ZAP-0056).
- **One walk.** A receiver walks its `pendingSeq` once and finds transfers and pool payouts alike; the second walk
  over the pool's pages (ZTX-0023, ZPX-0012) is no longer a receiver's. The pool's pages, records and views stay. "No
  index keyed by a receiver's UA" (ZPX-0012) no longer holds.

*Tests:* for each of the four payouts, `creditAt` at the credit's `pendingSeq` is the spend's nullifier, for each
leg of a taxed pool payment; the record under it leads the receiver to its leg and amount with no log read (the
pool's `test_reads_recoverWithoutEvents` gains the receiver's walk from its own key); a ragequit's record names its
deposit's index and `poolDeposits` at that index returns its label; a ragequit of a public deposit and a withdraw
in public units write no word; a spend with nullifier 0 is refused on each entry, the state hash unchanged.
`test_creditIndex_poolPaymentHasNone` changes with the rule: it now reads the nullifier. Mutants: the word left out
of a payout (one mutant per payout); the tax leg indexed at the payee's `pendingSeq`; a ragequit's record without
its deposit's index; the zero nullifier admitted.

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

- **Contracts:** `rOf`, `_vfOf`, `_tailLen` (the tail's length), `_legOf`, `_taxedLeg`, `_window`, `_bundleShape` (it
  takes op 7's shape from the length of `R`, which does not change), `PqzPoolTaxLib.entryR`, the pool's payout blob
  builders, the signed rollover's `entryHash` (it covers the blob's code hash: the values change, the rule not); the
  forge tests that parse a tail, `PqzOwnTag`, `PqzStateVectors` and `PqzState` among them.
- **`ua-rs`:** `opening_blob`, `sink_blob`, `check`, `check_entry`, `check_with`, `read_sink_credit`, `check_tax`,
  `audit_tax`, `read_sent_tax` and the rest of `handle/tax.rs`, `tail`, `bundle_shape`, the facade's `entry_at`,
  `entry_of` and its own-part reader, `MainBlob::parse`, `FeeBlob::parse`, `facade/pqz/tax_rebuild.rs`, the pool's
  `sink` and `tax_read`, `bin/pqz-read`; its `fuzz/seeds.py` and `tests/pqz_chain`.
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

- **Zether** (`zether_received`): one walk over `pendingSeq`. A word 0 is returned as a shield or wrap-shield, not
  opened. A transfer's word: the reference, the sender, the counter, the leg, the taxed class (0: none) and the amount
  of its own leg, opened from the stored record. A pool payout's word (PFS-0007's rule tells them apart): the
  nullifier, the spend's kind, the public amount or the amount of its own leg opened from the pool's record, and for a
  ragequit the label. `zether_tax_credits` returns what it returns today plus the taxed pool payments, and is this
  walk filtered to taxed payments.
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
| Zether pool payout, per credited leg | one word: 97,920 state (a taxed pool payment: up to three) | the pool's gas rows; to measure |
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
- **Views:** `confTaxClassAt(taxClass, version)`, `confMinAmtAt(version)`, `confFeeFloorsAt(version)`: the words and
  the time; all zero for a version that never was in force. A built view of the words in force also returns the
  version in force; a waiting change's is that plus 1.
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
| PQZ op 16 | the blob record's first word is full; the entry's pointer word (`entryPtr[entryRef]`, an address) has 96 bits free | the pointer word, beside the address: these three, and the fee's number and flag of PFS-0015 (65 of the 96 bits) |
| PQZ op 17 | its main blob holds the seven words themselves after `payId`, as built | nothing added: the property holds already |
| The second auditor's taxed form | it is the built taxed entry with one more copy | it inherits the row of its twin |

- **A payment landing around a scheduled change** gets the version in force in its own block: a change whose time
  has passed counts, one whose time has not does not, and two payments in one block on either side of a setter's
  call get different numbers.
- **Views:** `taxedEntry` (both schemes) and the Zether pool's tax record return the three numbers as named fields.
- **The tax account** needs none: every form keeps the account of its landing (§2).
- **A reader of a pointer word** takes its low 160 bits as the address. Its readers today: the contracts' own; `ua-rs`
  `entry_at` and `zether-prover`'s `state.rs`, which both refuse a word with anything above its low 20 bytes, so the
  contract's change and these two land together; `bin/pqz-read`, the SDK's `pool_read.rs`, `zether_tax_seller.rs` and
  `zether_tax_sent.rs`. A PQZ pool payout's pointer word holds an address and no number, and the pool's spend record
  copies the address alone (`outBlob`).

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
  calldata or the proof log; on PQZ the fee of the landing is PFS-0015's.

Readers of the terms' views that move with them: the SDK's `src/tax/terms.rs`, the node's `TaxConfig`,
`script/onchain/pqztax.py` and `ZetherTax.s.sol`.

*Tests:* the two matches against a chain that serves no logs and no old transactions, after the class was changed
twice and retired: a rate invoice and an amount invoice match the payment they describe and differ by name on another
rate; `test_reads_recoverWithoutEvents` (both schemes) gains "the words of the landing" as a sixth object read by
views alone. Mutants: the words in force now taken for the landing's; calldata read when it is served.

<a id="PFS-0013"></a>**PFS-0013 — Cost and pins (part B).** A setter's change writes one more word (97,920 state gas;
the widest row, a class's five words and a time, fits one word with a 48-bit time [computed]); a taxed payment writes
no new slot and reads at most one more word it did not read before [estimate: 2,100 regular gas; to measure]. Pins:
the layout pin (key `regulated`: the version numbers in the free bytes of the class's third word, of the fee floors'
word and of the public rate's word, and four appended mappings; keys `zether` and `pqz`: the pointer word's new
fields; key `zetherPool`: the tax record's); the taxed gas rows; the size baseline of the regulated modules; the
interface id of `IRegulatedToken` (it gains `taxRateAt`) and the node's pin of it. A view that does not fit a module
goes to a linked library ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)).

<a id="PFS-0014"></a>**PFS-0014 — The public tax rate keeps its versions.** `setTaxRate` follows PFS-0010: a
version number, a row per version with the rate and the time from which it is in force, `taxRateAt(version)`. A
public payment with tax writes no record of its own (§7, row 3), so no payment records a number; a reader places a
payment by its time against the rows' times. *Test:* PFS-0010's, on the rate.

<a id="PFS-0015"></a>**PFS-0015 — The verifier fee keeps its versions; `NONE_FEE` is removed** (owner 2026-12-27; it
changes R28 of 2026-12-22). `setVerifierFee` follows PFS-0010: a 16-bit version, a row per version with the fee and
the block and time from which it is in force, written by the setter, and `verifierFeeAt(version)`. The fee changes
only inside a setter's call (a higher one is confirmed by a call after its notice), so the version in force is the
stored one and a landing computes nothing; a creation with a fee writes version 1.

- **A taxed payment records it** in the word it already writes: op 16's pointer word holds, beside PFS-0011's three
  numbers, the fee's version and one flag, whether the public fee was charged (a beneficiary was named). So the two
  fee words of every landing follow from state on every token, with no word a payment and no option: `verifierFee` is
  the row's, and `fee = verifierFee + confidentialFee` with the flag, `verifierFee` alone without it
  (`confidentialFee` is a creation word without a setter). `taxedEntry` returns `fee` and `verifierFee` of the
  landing.
- **Op 17** needs nothing: a pool spend's statement has no verifier fee word (no pool spend reads `verifierFee`), and
  its public fee is the spend's own, in its record in state as built.
- **One source for one fact: the option goes.** `proofStore` value 2 `NONE_FEE`, the mapping `taxedFees` and the view
  `taxedFeeOf` are removed; the removed code moves to `legacy/`. The fee's version rows take the mapping's slot, so no
  later field moves. By layer, PTX-0034's list read back:
  - *contract:* the range check at `init` and in `setProofStore` refuses 2 again (`ProofStoreInvalid`); the constant,
    the struct and the write of the taxed entry go; `taxedFeeOf` leaves `IPqzTaxedPayment`, the tax layer, the two PQZ
    regulated tokens and their modules, the module entry list and its generator's row; the comments of
    `IFactoryToken`, `GovernanceBits` and `IPqzToken` name two values again;
  - *`ua-rs`:* the debit-record decoder and `pqz-read`'s release check refuse a `proofStore` above 1 again; the
    rebuild's fee has one source, state, under every mode, and its mode-2 branch goes;
  - *SDK:* the token check refuses a `proofStore` above 1 again (`TokenUncatalogued`); *node:* no code moves (two
    comments); *`clientkeys`, the verifier service:* nothing.
- **What the removal moves, and what it does not.** No typehash and no vector row of any op: `UASetProofStore` and the
  creation config keep `uint8`, and no row of `state.json`, `create_config.json` or the gas tables holds the value 2.
  It moves: the pins of `ProofStoreInvalid` (3 back to 2, `PqzProofStore.t.sol`, `GovProofBit.t.sol`); the layout pin
  (key `pqz`: the three `taxedFees` labels out, the fee's version and its rows in); the modules' view list
  (`Groups.t.sol`); the interface id of `IPqzTaxedPayment` where it is pinned; the size baseline; the tests of the
  option in `PqzTax.t.sol`, the SDK's and `ua-rs`'s.

*Tests:* a taxed payment before and after a fee change, direct and relayed, with and without a beneficiary:
`taxedEntry` returns the two fee words the landed statement held, read after two more changes, on a token of either
`proofStore`; a proposal that is not confirmed moves no version; `proofStore = 2` is refused at creation and in the
setter; no taxed payment writes a slot it did not write before the option existed. Mutants: the version not
advanced by a confirming call; the flag set without a beneficiary; the row rewritten by a
later change; value 2 admitted.

<a id="PFS-0016"></a>**PFS-0016 — PQZ: the fee of a transfer that is no taxed payment is placed by its block.** Its
rebuild under `NONE` takes "the token's fee" (CTR-PQZ-0035), which on an `OFFCHAIN` token a `setVerifierFee` since
replaced. No word is added to a debit. A transfer (ops 1 and 7) credits a pending slot of each payee, and the slot's
word holds the block of the credit; the blob names each payee's UA and key version. The reader takes the block from
the slot of the blob's first payee that points at the blob, and the fee's version in force at that block from
PFS-0015's rows: the last row whose block is lower. A row of the same block leaves two candidates, the fee before and
after that change; the reader rebuilds the statement with each, and the proof verifies against one.

- **Not covered:** an unshield, a burn or a refresh (op 2) credits no slot, and its debit record holds no block or
  time (§7, row 7).

*Tests:* on an `OFFCHAIN` token a transfer and a bundle before and after a fee change rebuild from state alone, read
after two more changes; a change in the debit's block, before it and after it: the reader returns the statement the
proof verifies against, both ways. Mutants: the fee in force now taken; with a row of the debit's block, that row
always taken, or never.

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
given" for 0 and never show a zero hash as a hash (the node's indexer shows one today; the node's `abi.rs` holds a
copy of the record's struct; the SDK and the CLI have no reader of a record today); the SDK and the CLI take the hash
as an optional input and sign 0 for none.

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

<a id="PFS-0030"></a>**PFS-0030 — The proof is in the link's transaction; who audits keeps what it needs.** A pool
link (`mtxPoolLink`, op 14) stores, for the auditor, a ciphertext of the deposit number behind a withdraw; its proof
is calldata only. On a `PRECOMPILE` token the chain verified that proof. On an `OFFCHAIN` token the chain took a
verifier's verdict, so the auditor's reader verifies the proof itself before its key touches the ciphertext
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).

- **Where the proof is:** the link's transaction. A copy in an event or a log, off chain, or in the store of another
  chain is allowed, for a proof only, never a ciphertext (F7).
- **Who keeps it:** the auditor decides what it keeps, and so does every operator (of a node, a relayer, a verifier
  service). Nothing binds any of them to keep a proof.
- **One more source, an option:** a verifier service whose operator turned its link proof store on
  ([VS-0027](2026-11-30-pqz-verifier-service.md#VS-0027)). The auditor's reader may ask the services the caller
  configured: one unsigned request a link, by token, the link's state key and the proof hash of its record (PFS-0031),
  for every landed link it holds no evidence of, in state order, never for a chosen one. A store that is off, empty or
  has lost the item answers none: a normal answer, no error. An answer above the proof's bound plus 4 KiB is refused
  unread, and an item is decoded with a bound on length and depth.
- **Every source is untrusted:** wherever an item came from, the reader verifies it against words of current state
  before the key is used; one that does not verify is discarded.
- **A link without its proof is reported unread,** by name, with its public record; it is no misconduct and nothing is
  decrypted or guessed. What the auditor then lacks is the deposit number behind that withdraw, nothing else. **The
  withdrawer can make a replacement:** its wallet derives the link's commitment randomness and encryption seed from
  its pool seed, the spend and the auditor's key, so it makes the same ciphertext again and a new valid proof of it
  with nothing kept, for the key version the record names, also after that auditor's rotation (`ua-rs`'s link prover
  takes the record's words and the auditor's key at a version the caller names, and does not read whether the link
  landed; read at `086167e43`). The auditor imports it (PFS-0031).
- **As built in the PQZ pool's L4 round (PQP-0036), unchanged:** the reader keeps what it verified, sealed; its export
  and import (`pqz_anon_audit_export`, `_import`), the report of an unread link.
- **Why no sealed opening for the auditor in the link** (it would need no proof): nobody but the auditor can check a
  link's opening, so a withdrawer could seal a wrong one and the auditor would need the proof after all; an `OFFCHAIN`
  token with its own key and the opening off has no opening key for its auditor; it costs 1,648 B a link in state
  (2,521,440 state gas beside 20,987,010 today at the default set [computed]); and binding it changes op 14's context
  word, so new vectors in every client and a full gate.

<a id="PFS-0031"></a>**PFS-0031 — On an `OFFCHAIN` token a pool link's record keeps the hash of its proof** (owner
2026-12-27). The link (`mtxPoolLink`, op 14) writes into its record `proofHash = keccak256(proof)`, the value the
token computes from the calldata proof for the verdict (the `proofHash` of `PqzVerdict` and of the event
`PqzVerified`), and beside it the verifier's epoch of that verdict (`pqzVerifierEpoch`, 32 bits). Today both are in
the event and the call only.

- **Scope: op 14 alone,** on an `OFFCHAIN` token. On a `PRECOMPILE` token the chain checked the proof: nothing is
  written and both read 0. No other operation stores a proof hash, because no other read needs a proof (read in the
  code at `086167e43`): the link's is the one ciphertext the auditor reads after verifying the operation's proof
  itself (PQP-0036). The public withdraw and step A (op 9), a public ragequit, the public deposit, the deposit's step
  2 (op 8) and a burn (op 2) store no ciphertext for the auditor. The hidden withdraw (op 10), step B (op 11), a
  hidden ragequit (op 12), the taxed pool payment (op 17), the hidden deposit's step 1 and the payments outside the
  pool (ops 1, 7, 16) store an auditor copy that is read by its sealed opening, the PQZ key never applied, or, on an
  own-key token without the opening, under [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)'s one accepted exception:
  neither read takes the proof.
- **Anonymity.** The hash is of public calldata and stands beside words the same call wrote (the record's key from the
  nullifier, the ciphertext, `feeL`), so it ties nothing together that the call did not. It shows no more than the
  proof, and it can confirm no guess of the deposit number: a proof takes 32 fresh bytes of the host's randomness
  ([PQP-0052](2026-11-30-pqz-anonymity-core.md#PQP-0052); native from the OS, on wasm32 `prove_with_host_randomness`),
  so two proofs of one statement and witness differ and a hash cannot be made again from them. **That is a condition
  of this rule:** no shipped path proves a link from a fixed or repeated seed. Read at `086167e43`: every product path
  of `ua-rs` draws fresh bytes for each proof; a fixed seed exists only behind `test-hooks` and in the vector
  generator, which no default release build enables. Two things the code does not enforce and the condition covers: a
  wasm32 host whose source returns a constant other than zero is not caught (PQP-0052: the host's source must be a
  CSPRNG; no wasm32 caller of the link's prover is shipped), and the Ligero crate's own pool prover takes its caller's
  bytes.
- **After nodes drop history** state holds the hash for good. Someone with an archive of proofs learns from it which
  archived proof landed for which link, which the archived call says already (it names the nullifier); for a bare
  proof without its call the hash saves the verification that would match it to its link. It learns nothing of the
  deposit number, the depositor or another link. A lookup at a proof store by this hash names the link asked for: the
  reader asks for every landed link without evidence, in state order, never for a chosen one (PFS-0030).
- **Storage and view:** the hash is one new word of the link's record, appended; the epoch stands in the free part of
  the word the link writes already (`linked`, `keyVersion`: 72 of 256 bits used), at no further slot. `poolLink`
  returns both, 0 for none.
- **The verifier of every epoch stays in state.** The token keeps a row by verifier epoch that holds the verifier's
  UA, written by the creation of an `OFFCHAIN` token (epoch 0) and by each change of verifier, with a view
  `verifierAt(epoch)`. The epoch moves only with the UA: a transfer refuses the UA in force and writes the next
  epoch's row, a revocation ends an epoch and its next row reads 0 (no write). So a record's epoch names its verifier
  for good: one word a change of verifier, none a link. The verifier's shape word of that epoch is not kept: it would
  be a second word a change.
- **Use.** The hash recognises the landed proof and is the key a proof is looked up by, with the link's state key
  (VS-0027). It replaces nothing and refuses no valid proof: PQP-0036 stands, any proof that verifies against the
  state inputs shows the stored ciphertext well formed, and the full verification before the key is used stays as it
  is (PFS-0030). On an `OFFCHAIN` token the auditor's reader tells three cases:
  - *the hash is equal:* the landed proof. It is verified, then the key is used; if it does not verify it is
    PQP-0036's verified invalid landed proof, its proof hash now from state;
  - *the hash differs, in an item a source was asked for by the hash (a verifier's store) or that is offered as the
    landing transaction's:* discarded before the costly verification; not misconduct; another source is tried;
  - *the hash differs, in an item the caller imports on purpose:* a replacement proof. It is fully verified against
    current state before the key is used, then the link is read; the evidence is marked as not the landed one, is
    never evidence of misconduct, and never replaces kept landed evidence.
  A landed link of an `OFFCHAIN` token whose hash reads 0 is refused by the reader, unread: no such record can exist.
- **Cost and pins:** one word a link (97,920 state gas) and one word a change of verifier, on an `OFFCHAIN` token
  only; the layout pins (key `pqzPool`: the two fields of `links`; key `pqz`: the verifier's rows), the link's gas
  rows, the gas rows of the creation and of the verifier's change, `IPqzToken`'s interface id where one is pinned and
  the size baseline move, old → new. No statement, proof, ciphertext, typehash or vector of an op moves.

*Tests:* contract: on an `OFFCHAIN` token a landed link's record holds the hash, equal to the verdict's `proofHash`
and to the event's, and the token's verifier epoch; a refused link leaves none; on a `PRECOMPILE` token both read 0
and the link's state gas equals today's; no other pool operation writes either; `verifierAt` of a link's epoch is the
verifier that signed its verdict, after two transfers and a revocation, and the creation's verifier is the row of
epoch 0. Reader: the landed proof is taken and then verified; a verifier's store or a transaction that offers another
proof of the same link is refused by its hash, with no verification run (counted) and no key use; a proof with the
right hash that does not verify leaves the link unread, the key unused, and is reported as the landed proof; a
replacement proof made again by the withdrawer's wallet, after the auditor's rotation, is imported, verified and read,
is marked as not the landed one, and does not replace landed evidence kept before; an imported replacement that does
not verify is discarded with no key use and no misconduct report; a landed link with hash 0 on an `OFFCHAIN` token is
refused. Prover: two link proofs of one statement and one witness, made by the shipped path, have different hashes.
Mutants: the hash written on `PRECOMPILE`; the statement's hash stored for the proof's; a row written for an epoch
that did not change the verifier, or not written at a transfer; an asked item with another hash verified; an imported
replacement refused by its hash, taken without verification, reported as misconduct, or written over landed evidence;
the comparison skipped when the hash reads 0.

*Tests of PFS-0030 (the SDK, against a chain that serves no old transaction and a service with the option on):* a link
whose item the store returns is read, and the scan equals the scan against full history; the key is not used before
the item verified (its uses are counted): an item of another link or with another hash, a proof that does not verify,
an over-long answer and none each leave the link unread, by name, with no key use and no error; every link without
evidence is asked, in state order, and none that has evidence; the requests of one scan are the same whichever link
the caller wanted. Mutants: an item used without verification; the key used before the fetch ends; one link requested
alone; none reported as an error.

## 7. Left as built: for the owner, with the cost

None of these is added by this spec. Each is a credit or a reference still found only through an event.

| # | What | Today | Cost of keeping it in state |
|---|---|---|---|
| 1 | Shield and wrap-shield, both schemes | the payer (an address), and on Zether each shield's amount, are in `Shielded` only; PQZ keeps the amount and the block, merged per block | one word a shield (97,920): the payer, and on Zether the amount beside it |
| 2 | When a Zether credit landed | no block or time in state (a PQZ slot holds its block) | 64 bits; an index word is a full hash: one more word a credit, or beside the payer in row 1's word for a shield |
| 3 | A public transfer of any kind, a forced transfer and an operator transfer among them | balances, and for a forced transfer the record's total; the transfer itself in its event, as on any token | one word a transfer; not proposed |
| 4 | The references of a freeze, an unfreeze, a pause, an unpause, an operator transfer, a pool exclusion (both pools) and `disableWrap`'s reason | each in its event only | one word each time it is kept as the latest (a freeze's beside its record, an exclusion's beside the deposit); a history of pauses or operator transfers is one word an event |
| 5 | PQZ op 17 keeps the seven words in its blob | 44 B a payment, 67,320 state gas | 6 B by PFS-0011's numbers: 58,140 less a payment; one more blob layout and reader change |
| 6 | Zether: the counter's word of a transfer that is no taxed payment | written by PFS-0002 | 97,920 less a transfer if only the sender were stored; the reader could then not recompute the reference |
| 7 | PQZ: the fee word of an unshield, a burn or a refresh (op 2) on an `OFFCHAIN` token | its rebuild under `NONE` takes the token's fee in force (CTR-PQZ-0035), which a `setVerifierFee` since replaced; it credits no slot and its record holds no block or time, so PFS-0016 cannot place it (O13 of the PQZ taxed spec names the gap) | the block in the debit record's second word (64 bits free), which is written only for a wide record: one word (97,920 state gas) such a debit that is not wide |
| 8 | PQZ pool: an SDK call that proves a landed link again | `ua-rs`'s link prover does it (its `poolLink` command); the SDK makes a link's proof only inside the send of a link that has not landed, and reads the auditor's current key | no state; one SDK call with its CLI and binding rows: the record and the auditor's key at the record's version read from state, the item written for the auditor's import, nothing sent |

## 8. Other chain families

No family but the EVM has a classical Zether or a PQZ token today (Soroban's is SPECIFIED, the others have
feasibility notes only), and none has an order record of the regulated kinds. The rule
([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)) holds for each when it is built: PLANNED, one rule on every
chain, no text here.

## 9. What this changes in other texts

| Text | Change |
|---|---|
| [ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023), Z-R13 | the terms of an earlier payment are kept (PFS-0010, PFS-0011); the credit index and the record are the general ones (PFS-0001, PFS-0002) |
| [PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034), R28 | the blobs' tails carry an origin (PFS-0003); the entry's pointer word holds the numbers (PFS-0011, PFS-0015); the terms and the fee of a rebuild and of the seller's match come from state (PFS-0012); `NONE_FEE` and `taxedFeeOf` are removed (PFS-0015). `R` does not change |
| [CTR-PQZ-0035](../../decisions/CTR-PQZ-0035.md), the rebuild of a transfer | the fee word of ops 1 and 7 is placed by the credit's block against the fee's rows (PFS-0016) |
| The verifier service's spec | the link proof store, an option, keyed by the link's state key and proof hash: [VS-0027](2026-11-30-pqz-verifier-service.md#VS-0027); VS-0023 unchanged |
| [PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036), PQP-0009's link record | the record gains `proofHash` and the verifier's epoch on an `OFFCHAIN` token; the reader recognises the landed proof by the hash, still reads by any proof that verifies (an imported replacement), and may ask a verifier service's store (PFS-0030, PFS-0031) |
| ZPX-0012 (the Zether pool's taxed payment) | its record holds the three numbers (PFS-0011); each credited leg writes the credit index, so "no index keyed by a receiver" no longer holds and a receiver has one walk (PFS-0007) |
| ZAP-0021, ZAP-0023, ZAP-0063 (the Zether pool's payouts) | a credit to a Zether account writes the credit index; a ragequit's record names its deposit's index; a zero nullifier is refused (PFS-0007) |
| [CTR-AS-0004](../../contracts/asset-suite.md#CTR-AS-0004) | the record stores `orderId`, an optional `documentHash` and `reasonRef` (PFS-0020, PFS-0021) |
| The second auditor's spec (SAU-0034, SAU-0035, SAU-0038) | **at its next change, not here:** no credit index of its own (PFS-0001); the blob's `ref(32)` becomes the origin (PFS-0003); its Zether credit index is the owner's rule (F1), no longer a controller call |

The component docs (`docs/contracts/`, `docs/clients/`) move with the built code.
