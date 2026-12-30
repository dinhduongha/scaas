# A payment is found from contract state

**Status:** BUILT, UNAUDITED, on the EVM (the contracts, `zether-prover`, `ua-rs`, `clientkeys`, the SDK with its CLI, the
verifier service and the node, as [ARCH-POS-0049](../../decisions/ARCH-POS-0049.md) lists them; in `dev`); no other chain
family has a credit or a record the rule speaks of yet (§8). Date 2026-12-27. The rules PFS-0001 to PFS-0031 are defined here. Ruling:
[ARCH-POS-0049](../../decisions/ARCH-POS-0049.md) (owner 2026-12-27). Plan:
[2026-12-27-payment-from-state.md](../plans/2026-12-27-payment-from-state.md). What the owner ruled and what is a
controller call the owner may override is listed in §1; what is left as built, with its cost, in §7.

**Goal.** A node may truncate logs and history. So a party to a payment finds it from contract state alone: the payee
of a transfer reaches the payment's reference, its sender and its counter from its own credit; a reader of a taxed
payment reaches the exact tax terms it was proven against, at any later time; an order record names its order; a
shield names who paid it; an administrative act leaves its latest reference. An event stays an index aid; the few
values still found only through one are listed in §7, each with its cost.

**What does not change.** No ciphertext, statement, relation, proof, transcript, typehash or `proofSystemId`. The
bytes of a stored record that a hash or a commitment covers (`R`) do not change. Nothing is live, so stored layouts
change in place and every reader moves with them in one round; no reader keeps an old layout.

**Five parts.** A: credit references (§3). B: tax terms and fees (§4). C: the order record and the references of
administrative acts (§5). Each of these is built, tested and committed alone; gas, size and layout are measured once,
at the end. D and E (§6): where the proof of a pool link is, for the auditor of an `OFFCHAIN` token: one more source a
reader may ask (D), and the proof's hash in the link's record (E).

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
| F10 | A shield and a wrap-shield, both schemes, every kind: state gives the payer of each shield, and on Zether its amount, found by the receiver from its own account as every other credit, at one new word a shield | owner 2026-12-27 | PFS-0008, PFS-0009 |
| F11 | The latest reference of a freeze, an unfreeze, a pause, an unpause, an operator transfer, a pool exclusion (both pools) and `disableWrap` is kept in state, one word a subject, beside the record it belongs to; no history | owner 2026-12-27 | PFS-0023 to PFS-0025 |

Controller calls (2026-12-27; owner: no, the owner may override), each a choice of this spec:

1. One index and one record for every Zether transfer, the taxed payment's generalised, not a second and a third
   (PFS-0001, PFS-0002).
2. On PQZ the blob holds what the reference is the hash of (the sender and the counter, or a pool payout's
   nullifier), not the reference: no slot, and the reference follows from it (PFS-0003).
3. One version number per setter's subject, of 16 bits each (PFS-0010); where a taxed payment writes them
   (PFS-0011).
4. The names of the views, storage fields and client calls in this spec.
5. On an `OFFCHAIN` token the fee word of a PQZ debit that is no taxed payment (ops 1, 2 and 7) takes no word in
   state: whoever rebuilds one holds its proof, and the reader tries the fee's rows (PFS-0016).
6. A Zether taxed payment records whether its public fee was charged, in a free flag bit of the record it writes
   (PFS-0017).
7. The shield's layouts: on Zether one word, payer, amount and block, and a second word only for a payer that is a
   derived UA (PFS-0008); on PQZ a list of one word a shield under a slot whose merge does not change, its length in
   the slot's free bits (PFS-0009).
8. One word a subject and a byte for the act where one record serves several acts; an operator transfer's word is
   keyed by the account debited (PFS-0023).

## 2. What state gives today

Read from the code at `086167e43`. "State" means: reachable by views or storage reads from what the party already
holds in state, with no event.

**Zether credits** (`ZetherLib._credit` is the one writer: it adds into the one `pending` ciphertext of the account
and advances `pendingSeq` by 1 a credit; a rollover keeps `pendingSeq`).

| Credit | From state today | After this spec |
|---|---|---|
| Transfer, single and multi-recipient, both storage modes (`BUNDLE` inline, `HASH` by SSTORE2) | **no**: the record is under `entryRef`, and nothing leads from `(ua, pendingSeq)` to it; `ConfidentialTransfer[Multi]` names it | yes (PFS-0001, PFS-0002) |
| Taxed payment from a balance | yes: `taxedCreditAt`, `taxedEntry` (ZTX-0023) | the same index and record, under their general names |
| Shield, wrap-shield | **no**: the credit and `totalShielded` only; the payer and the amount of that shield are in `Shielded` | yes: the payer, the amount and the block (PFS-0008) |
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
| Shield, wrap-shield | the amount and the block yes (the slot's word; shields of one block merged); the payer **no** | yes: each shield's payer and amount under its slot (PFS-0009) |

A forced transfer moves the public balance only. An unshield, a refresh and an unwrap credit no pending slot.

**Terms and records.**

| Object | From state today | After this spec |
|---|---|---|
| The tax terms of an earlier taxed payment (a class's words, `minAmt`, the fee floors) | **no** once a setter changed them; Zether and PQZ op 16 keep the class id only. PQZ op 17 keeps the words in its blob | yes (PFS-0010 to PFS-0013) |
| The tax account of a taxed payment's landing | yes, every form: Zether, leg 1's key in the stored `R`; PQZ op 16 and op 17, `taxAccount` in the main blob; the Zether pool's record | as built |
| An earlier public tax rate | **no**: the rate in force and one pending | yes (PFS-0014) |
| An order record's `orderId`, `documentHash`; a revocation's `reasonRef` | **no**: `OrderRecorded`, `OrderRevoked` only | yes (PFS-0020, PFS-0021) |
| The reference of a freeze, an unfreeze, a pause, an unpause, an operator transfer, a pool exclusion, `disableWrap` | **no**: each in its event only | the latest of each subject (PFS-0023) |
| The fee word of a PQZ taxed payment's landing (its `verifierFee` part has a setter) | only on a token created with the option `NONE_FEE`; else the event | yes, every token (PFS-0015) |
| The fee word of a PQZ debit that is no taxed payment (ops 1, 2, 7) on an `OFFCHAIN` token | **no**: the fee in force now, which a `setVerifierFee` since replaced | the fee's rows are in state and the proof decides which (PFS-0016); no word a debit |
| The fee word of a Zether taxed payment's landing (`confidentialFee` with a beneficiary, else 0) | **no**: the call or the event | yes (PFS-0017) |
| The proof of a pool link on an `OFFCHAIN` token | **no**: the link's calldata only; its hash in the event `PqzVerified` and the call | the hash yes (PFS-0031); the proof itself stays outside state (PFS-0030) |

## 3. Part A: credit references

<a id="PFS-0001"></a>**PFS-0001 — Zether: one credit index for every transfer.** The taxed payment's index (ZTX-0023)
becomes the index of every transfer entry. Every leg credited by a transfer entry (the single transfer, the
multi-recipient transfer in both storage modes, the taxed payment, and the second auditor's forms when built)
writes one word: `(ua, pendingSeq)` → the `entryRef` of that transfer, with the `pendingSeq` the credit produced.
Decoy legs are legs: they are credited and indexed.

- **View:** `creditAt(ua, pendingSeq)` returns that `entryRef`, on every Zether kind (2, 3, 10, 11). For a credit of a
  pool payout it returns the spend's nullifier (PFS-0007). It returns 0 for a shield, a wrap-shield and a `pendingSeq`
  the account has not reached, and for nothing else; its documentation says so. A shield's own record answers beside
  it (PFS-0008).
- **The leg.** One transfer's legs go to distinct UAs (`DuplicateRecipient`), so the leg of the credit is the one
  leg of the record whose key's UA is `ua`. No leg number is stored.
- **Storage:** the field `taxedCredits` is renamed `creditRefs` in place (the same slot, 19); `taxedCreditAt` is
  replaced by `creditAt`, moved from the tax interface to the token's. No second mapping: SAU-0034's index of its
  own (`secondAuditorCreditAt`) is not built, its entries write this one.
- **Its readers today.** No client calls the view: each reads the mapping by its slot. They move with the label and
  lose nothing: the SDK's seller reader (the slot's name), `zether-prover` (its layout row, its `taxedCredit` command
  and `readTaxedCredit`), `ua-rs` (`read_taxed_credits`); the bindings and the CLI keep their rows. What changes for
  them is the meaning of a word for a transfer that is no taxed payment: it was 0, it is the reference, and the record
  says `taxClass = 0` (PFS-0002). Two scripts call the view and move with its name: `script/onchain/ZetherTax.s.sol`
  and the module generator's row (`script/modules/add_zether_tax.py`, with the entry list).
- **Written once:** `pendingSeq` only grows, so a word is written at its credit and never again.

*Tests:* over every transfer entry (single; multi `BUNDLE`; multi `HASH`; taxed; direct and signed) and each of its
legs, `creditAt` at the `pendingSeq` the credit produced is the entry's `entryRef`, and the record's leg for that UA
is the leg credited; a shield's and a wrap-shield's credit give 0; a `pendingSeq` above the account's gives 0; after a
rollover every earlier word still answers. `test_creditIndex_eachLeg` changes with the rule: its plain transfer now
gives the reference (it pinned 0). Mutants: the write left out of the single transfer; out of `_creditLegs`; the index
written with the `pendingSeq` before the credit; a shield writing a word.

<a id="PFS-0002"></a>**PFS-0002 — Zether: the sender and the counter of every transfer.** `entryRef` is a hash of the
sender and its `sendCounter`, and the stored record `R` holds the receivers' keys and no sender. So the taxed
payment's record (ZTX-0023's three words) becomes the record of every transfer entry that credits an account: each
writes `fromUA` and `sendCounter` (the counter before its increment) under its `entryRef`; a transfer that is no taxed
payment leaves the class, the flags, the envelope address and `payId` zero.

- **View:** `entryOrigin(entryRef)` returns `fromUA` and `sendCounter`, on every Zether kind; both 0 for an unknown
  reference. `taxedEntry(entryRef)` keeps its named fields on kinds 10 and 11; for a transfer that is no taxed
  payment it returns `taxClass = 0` as before, and now that transfer's `fromUA` and `sendCounter`.
- **Storage:** `taxedEntries` is renamed `entryRecords` in place (slot 18), its struct `EntryRecord`. Its readers
  move with the label: `zether-prover` (its layout row and record parser), `ua-rs`, the SDK's `zether_tax_seller.rs`
  and `zether_tax_sent.rs`.
- **A reader's path, all in state:** its `pendingSeq` → `creditAt` → `entryRef` → `entryOrigin` (the sender, the
  counter; the reader may recompute `entryRef` from them) → `transferEntry` → its leg. For a taxed payment the rest
  of ZTX-0023's table is unchanged.
- **A hidden pool deposit writes none.** It is a transfer entry whose one leg goes to the pool's sink and credits no
  account, so no credit leads to it; its deposit record names the depositor and the counter (`deposits[label]`, as
  built). It writes no origin and pays no word for this spec; `entryOrigin` reads 0 for its reference, by rule.

*Tests:* for every transfer entry that credits an account `entryOrigin` returns the sender and the counter before the
increment, and they hash to the `entryRef` they are stored under; `test_reads_recoverWithoutEvents` gains a single and
a multi-recipient transfer in each storage mode: with no log read, each receiver starts from its own key and the
token's address, and names the sender, the reference and its leg. A hidden pool deposit's `entryOrigin` is 0 and it
writes no slot it did not write before. Mutants: `fromUA` unwritten on the single transfer; the counter after the
increment; the record written under another entry's reference; an origin written by a hidden pool deposit.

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
  deposit**: a ragequit's spend record names the index of its deposit (`depositIndex`, the label's place in the list
  of deposits, not its leaf index) in 32 of the word's free bits (the word uses 168 of 256: no new slot and no second
  write), and `poolDeposits` at that index gives the label and the deposit's record. The record's view returns it as a
  field of its own, `depositIndex`; `changeIndex` keeps its one meaning and reads 0 for a ragequit, so no built reader
  of the record changes.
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

*Tests:* for each of the four payouts, `creditAt` at the credit's `pendingSeq` is the spend's nullifier, for each leg
of a taxed pool payment; the record under it leads the receiver to its leg and amount with no log read (the pool's
`test_reads_recoverWithoutEvents` gains the receiver's walk from its own key); a ragequit's record names its deposit's
index and `poolDeposits` at that index returns its label, in a fixture where the deposit's leaf index and its deposit
index differ (a change leaf stands before it), and its `changeIndex` reads 0; a ragequit of a public deposit and a
withdraw in public units write no word; a spend with nullifier 0 is refused on each entry, the state hash unchanged.
`test_creditIndex_poolPaymentHasNone` changes with the rule: it now reads the nullifier. Mutants: the word left out of
a payout (one mutant per payout); the tax leg indexed at the payee's `pendingSeq`; a ragequit's record without its
deposit's index; the leaf index stored for the deposit's; the index written into `changeIndex`'s bits; the zero
nullifier admitted.

<a id="PFS-0008"></a>**PFS-0008 — Zether: a shield's credit records its payer, its amount and its block** (owner
2026-12-27). Every shield and wrap-shield, on every Zether kind, writes one record at the `pendingSeq` its credit
produced, in a mapping of its own beside the credit index.

- **One word when the payer is an address:** `payer (160) ‖ amount (56) ‖ block (40)`. The amount is in shielded units
  and fits (`maxShielded ≤ 2^54`: 55 bits). The block is the landing's `block.number`; one that does not fit 40 bits
  is written as 0, which reads "not kept", and the shield lands all the same: nothing is refused for this field and no
  word is added for it. So a shield also says when it landed: §7's row 2 is closed for shields.
- **Two words when the payer is a derived UA** (a signer whose id has non-zero top 96 bits and pays from its UA-ledger
  balance): the id fills a word. The first word then holds `UA_POOL` in the payer field, as the event does, with the
  amount and the block; the second holds the UA. Which form a record has is told by that field. A wrap-shield's payer
  is always an address.
- **Whom the record names:** the id whose public balance, or for a wrap whose underlying, was debited. On a direct
  call that is the caller, also when the caller is a contract (a smart account, a mandate wallet, a relay-fee
  executor): the contract itself, never whoever instructed it. On a signed shield it is the signer, never the relayer.
  No pool is ever a shield's payer: a pool's payout credits by its own path, is indexed by its nullifier (PFS-0007)
  and writes no shield record; a shield writes no pool storage. So a shield into an account says nothing about the
  pools.
- **Told apart by the record that exists, never by a word's look.** `creditAt(ua, pendingSeq)` stays 0 for a shield
  and a wrap-shield; `shieldAt(ua, pendingSeq)` returns the payer as an id, the amount and the block, and all zero for
  every other credit. For each `pendingSeq` an account has reached, exactly one of the two answers. The receiver's one
  walk reads the second where the first is 0.
- **What it shows: nothing the call does not.** The call names the receiver, the amount and its sender or signer (a
  derived UA in the signed envelope), and `Shielded` carries the receiver, the amount and the index.
- **Cost:** one word a shield, 97,920 state gas; two, 195,840, for a payer that is a derived UA.

*Tests:* on each Zether kind, for `mtxShield` direct, signed by an address and signed by a derived UA, and for
`mtxWrapShield` direct and signed: `shieldAt` at the credit's `pendingSeq` gives the payer's id, the amount in
shielded units and the landing's block, and `creditAt` gives 0; a derived UA's record holds `UA_POOL` in its first
word and the signer's UA in its second; a contract that calls is the payer; a relayed shield names its signer and
never its relayer; `shieldAt` is all zero for a transfer's credit and for each pool payout's, the ragequit's and the
public-amount withdraw's among them (their state has a shield's shape); a shield changes no word of the pool's
storage; the receiver of `test_reads_recoverWithoutEvents` names the payer and amount of each shield with no log read;
at block `2^40 − 1` the record holds the block, at `2^40` it holds 0 and the shield lands with its payer and amount.
Mutants: a block number cut to its low 40 bits; a shield refused for its block; the relayer recorded; `UA_POOL`
recorded with no second word; the amount in public units; the record written at the `pendingSeq` before the credit; a
pool payout writing a shield record.

<a id="PFS-0009"></a>**PFS-0009 — PQZ: each shield writes its payer and its amount under its slot** (owner
2026-12-27). A PQZ shield's slot holds the amount and the block already, merged per block. **The merge's rule does not
change:** one shield slot an account and block is what the flood row of the threat table and the inline window's
accepted residual count on (`docs/contracts/pq-zero-knowledge.md`: row T7 of its threat table, and residual (a) of the
inline window). Today that is strict: the merge's other branch, a sum at 2^64, cannot be reached (`totalShielded ≤
maxShielded ≤ 2^62 < VALUE_BOUND`). The list makes a second shield slot in one block reachable, at its end only
(below), so T7 and residual (a) hold in substance and no longer to the letter. A slot's word has 112 free bits, too
few for a payer, so each shield writes a record of its own.

- **One word a shield,** in a list under the slot, keyed by the UA, the key version, the slot's index and a place `k`:
  `payer (160) ‖ amount (64)`. A payer that is a derived UA is a record of two words, as in PFS-0008: the second
  stands in a mapping of its own under the same key, so a place `k` is one record whatever its payer, and the length,
  the view's `from` and `max` and the 65,536 below all count records. Whom it names: PFS-0008's rule.
- **The list's length** stands in the slot's own word, in the 16 bits of `uOff`, which are 0 in a shield's slot today:
  the number of records less one, so a slot with one shield keeps the word it has today. The merge's one write adds it
  with the amount. Read at `086167e43`: no reader refuses or uses those bits of a shield's slot (the contract's window
  and rollover, `ua-rs`, `clientkeys`, the SDK); the core, the precompile and the node's plugin never see a slot's
  word, only the total built from amounts; the one hash over the word, the signed rollover's entry hash, covers the
  whole word already and already moves with a merge's amount. No statement, no core file and no pinned vector row
  changes.
- **The same payer again** adds its amount to its own record and writes no new one, but only when that record is the
  slot's last: nothing searches the list. Two payers in turn write a record each, paid by the shielder. A record's
  amount cannot overflow: it is at most its slot's, which the merge keeps below 2^64 (`VALUE_BOUND`), and
  `totalShielded ≤ maxShielded ≤ 2^62` bounds every sum of shields. A record once followed by another is never written
  again.
- **No shield is ever refused because of the list.** At 65,536 records the next shield of that block by another payer
  opens a new slot, by the branch the merge has for a sum at 2^64. Its price is 65,536 shields by alternating payers
  in one block: about 9.8 G gas a slot [computed: 65,536 × (97,920 state + 51,774, the merge as last measured)],
  against 73,940 for the shield that waits a block and opens a slot anyway. Nobody gains a slot by it.
- **The reader's bound.** A walk over one slot's records is at most its length, read from the slot's word; a scan that
  wants balances reads none of them. For a slot flooded with 65,535 one-unit shields a wallet reads the slot's word
  (the amount, the block, the length) and as many records as its caller's bound allows, and shows "more payers" with
  the length for the rest. The flooder paid a word for each and gave each unit to the receiver.
- **View:** `pqzShieldPayers(ua, keyVersion, index, from, max)` returns records from place `from`, at most `max`. The
  length needs no view: `pqzPending` returns the slot's word.
- **Not a shield:** the public units a debit pulls in the same call (`shieldIn`) open no slot and emit no `Shielded`;
  their amount is in the debit's record and their payer in the call only (§7, row 9).
- **Cost:** one word a shield, 97,920 state gas (195,840 for a derived UA), also for a shield that merges; none for
  the same payer again. A merge with a new payer reads the last record first [estimate: 2,100 regular gas, 4,200 for a
  derived UA; to measure].

*Tests:* a first shield, a second by the same payer in the same block, a third by another payer, a fourth by the first
again, and one in the next block: the slots are today's (one a block, the summed amount), the first slot's length
reads 3 records, the records are (payer 1, the sum of its first two), (payer 2, its amount), (payer 1, its third), and
their amounts sum to the slot's; a derived UA's record between two others has its second word, and the places and the
length count it once; today's merge test (`PqzState.t.sol`) still passes; the signed rollover lands over a merged slot
whose length is not 0, its entry hash equal in the contract, `ua-rs` and `clientkeys` (one new known-answer row with
such a word); a debit's statement and the window's total over a merged slot are byte-identical to today's for the same
amounts; at 65,536 records (the length set by a stored word, not by that many shields) the next shield opens a slot
and lands; `shieldIn` writes no record. Reader: a balance scan over a slot with many records reads none of them (reads
counted); `pqz_received` with a bound of `n` reads `n` records and reports "more payers" with the length. Mutants: the
length left out of the slot's word; the payer of the previous record credited with another payer's shield; a merge
that rewrites an earlier record; a record written by `shieldIn`; the length carried into the amount's bits.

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
  forge tests that parse a tail, `PqzOwnTag`, `PqzStateVectors` and `PqzState` among them; the scripts that parse a
  tail or an account's slots: `script/pqz/e2e.py` (`tail_of`, `acc_of`), `pool_e2e.py` and the on-chain runners
  (`gas_rows.py`, `mldsa_on.py`, `pqztax.py`, `ragequitfit_chain.py`).
- **`ua-rs`:** `opening_blob`, `sink_blob`, `check`, `check_entry`, `check_with`, `read_sink_credit`, `check_tax`,
  `audit_tax`, `read_sent_tax` and the rest of `handle/tax.rs`, `tail`, `bundle_shape`, the facade's `entry_at`,
  `entry_of` and its own-part reader, `MainBlob::parse`, `FeeBlob::parse`, `facade/pqz/tax_rebuild.rs`, the pool's
  `sink` and `tax_read`, `bin/pqz-read`; the two places that build a tail by hand (`facade/pqz/proven.rs`,
  `facade/pqz/tax_blob.rs`); its `fuzz/seeds.py` and `tests/pqz_chain`.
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

- **Zether** (`zether_received`): one walk over `pendingSeq`. A word 0 is a shield or wrap-shield: its payer, amount
  and block come from its own record (PFS-0008), with no key used. A transfer's word: the reference, the sender, the
  counter, the leg, the taxed class (0: none) and the amount of its own leg, opened from the stored record. A pool
  payout's word (PFS-0007's rule tells them apart): the nullifier, the spend's kind, the public amount or the amount
  of its own leg opened from the pool's record, and for a ragequit the label. `zether_tax_credits` returns what it
  returns today plus the taxed pool payments, and is this walk filtered to taxed payments.
- **PQZ** (`pqz_received`): for each pending slot of each of the UA's key versions, the block; a shield's amount, with
  its payers and their amounts up to a bound the caller gives and "more payers" beyond it (PFS-0009); otherwise the
  origin (the sender and counter, or the nullifier of a pool payout), the reference, the leg and the amount, and for a
  taxed payment its role, `payId` and class. `pqz_tax_received` **starts from this walk**: the event
  `ConfidentialPaymentTaxed` may shorten the search and decides nothing; with no log served the list is the same. The
  opening credit's reference in `ua-rs` (today from `Credited`) comes from the origin.
- **Reads** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): storage and code only, at one final block, from
  the caller's list of nodes, never mixing nodes in one answer; marked as feeding a decryption, so a discovered
  node serves only under the majority option with at least three nodes. The answer says which nodes served it.
- **No oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): every node read is done before any key is used; a
  leg is opened only by the opener the scheme's balance reader uses today, on a credit the token credited to this UA;
  a credit that does not open is reported with its place and never guessed, and the walk goes on; what a key use
  decides (an amount, or the mark that a credit did not open) goes to the caller alone, the key's holder: never into a
  request, a log, or an error that a node or a service sees.
- **Surface:** the two calls with their blocking forms in the bindings, and one CLI row each beside
  `zether-tax-credits` and `pqz-tax-received`; no secret on a command line.
- **The auditor** has no credit of its own. It starts from the account it audits: that account's credits by these
  walks, and its debits by its counter (a debit's reference is the hash of the UA and a counter, as built); in the
  pools, from the pool's pages, as built. No list keyed by an auditor is added.
- **The app cores** above the SDK hold no reader of a token's layout: a payment reaches them through these calls. Task
  0's search confirms it.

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
| Zether shield, wrap-shield | one word: 97,920 state; two for a payer that is a derived UA | the rows `zether_mtxShield_*`, `zether_mtxWrapShield_*` of `sdk_gas/ZetherToken.json` |
| PQZ shield, wrap-shield | one word a shield: 97,920 state (two for a derived UA); none for the same payer again in its block | first, append, merge: 88,219 / 73,940 / 51,774 as last measured; the rows `pqz_mtxShield_*`, `pqz_mtxWrapShield_*` and `PqzStateGas` |

- **The regular part** is a cold write a word and the hashing of 41 bytes [estimate: about 5,000 regular gas a
  word, so about 10,000 a Zether transfer and 5,000 a leg, under 1 % of a leg's 734,987 to 876,186; to measure].
- **The largest number of payees under 2^24.** What the tree pins is the prover's table (`zether-prover` `gas_limits`,
  BLS12-381, measured 2026-10-27; the edge tests settle each cell): 8 payees, or 7 for a `BUNDLE` with the auditor. At
  those cells the room under the cap less the prover's margin is 353,665 gas at the least (`BUNDLE`, no auditor,
  relayed, `M = 8`) [computed from the table]; a transfer of eight legs adds about 50,000 (its two words and eight)
  [estimate]. So no cell is expected to lose a payee; the table and the edge tests are measured again and decide.
- **Blob size:** the largest blob (about 35 KB at `n2816-kmax65536` [computed from the test's sum]) stays under
  the stored blob's 64 KiB line and the slot's 16-bit offsets; both `test_blobSize_underCeiling` sums gain the
  origin.
- **Pins to move, each old → new in its commit:** the layout pin `test/v2/layout/namespaces.json` (key `zether`: two
  labels, no offset; its readers `Layout.t.sol`, `ZetherStateVectors.t.sol`, `zether-prover`'s layout rows and the
  SDK's slot name); the gas rows `test/vectors/sdk_gas/ZetherToken.json` and `PqzToken.json` with the SDK's reference
  tables, `ZetherGasLimit`'s edges and the prover's `gas_limits`, `PqzStateGas`, `PqzTaxGas`, `PqzPoolTaxGas` and
  `test/vectors/pqz-pool-gas/`; the size baseline (the tightest rows today: `WrappedPqzRegulatedTokenO` 51 B and
  `NormalPqzRegulatedTokenO` 65 B under their line, `ZetherLib` 32,258 B of 35,694); the stored-blob vectors;
  `IZetherToken`'s interface id (`test/merge/ZetherPairs.t.sol`: it gains `creditAt` and `entryOrigin`); the module
  entry lists and `Groups.t.sol`, for every new view; the per-set gas files `test/vectors/pqz-gas/<set>.json` and
  `pqz-pool-gas/<set>.json`, which move at each set; and the figures of the table `pqz-unsupported` of
  `docs/contracts/pq-zero-knowledge.md`, whose limits are 60 M and 64 M a transaction and not only 2^24. The nearest
  row of that table stays a fit: `n2560-kmax16384`, op 7 with `M = 8`, direct, `NONE`, 63,577,647 + 62,730 =
  63,640,377 under 64 M [computed]. Op 16 and op 17 with a fee blob at the two largest sets are not computed: Task 0
  records their totals. The shields move the layout pin (key `zether`: the shield records; key `pqz`: the list under a
  slot), `IZetherToken`'s interface id (`shieldAt`), `IPqzToken`'s (`pqzShieldPayers`; pinned in
  `test/merge/PqzPairs.t.sol`, and moved again by the fee's views of PFS-0015 and by `verifierAt` of PFS-0030), and
  one known-answer row of the entry hash over a merged slot (`ua/pqz3k_kat.json`, by `clientkeys`' script, read by
  `ua-rs`).

## 4. Part B: tax terms

<a id="PFS-0010"></a>**PFS-0010 — Every word a tax setter can change keeps its versions in state.** Four subjects,
each with its setter: a class's terms (`setConfTaxClass`, per class id: `mode`, `taxRateLo`, `taxFloor`,
`taxRateHi`, `taxCap`), `minAmt` (`setConfMinAmt`), the hidden fee's floors (`setConfFeeFloors`: `feeRateLo`,
`feeFloor`), and the public tax rate (`setTaxRate`, PFS-0014). For each subject:

- **A version number,** 16 bits: 0 before the first words, 1 for the first, one more with each change that comes
  into force.
- **A row per version,** written by the setter and never by a payment: the words of that version and the time from
  which they are in force. A row whose version has been in force is never written again. The row of a change that is
  still waiting its notice period is the next version's; a setter that replaces or cancels a waiting change (a change
  that applies at once cancels it, as built) rewrites that one row. A setter called with the words in force takes no
  version and writes no row; where it cancels a waiting change, that row reads zero again.
- **The version in force at a time** is the stored one, or the next when a waiting change's time has passed: the
  comparison the built code makes for the words themselves. A payment computes it from the words it already reads
  and writes nothing for it.
- **Views:** `confTaxClassAt(taxClass, version)`, `confMinAmtAt(version)`, `confFeeFloorsAt(version)`: the words and
  the time; all zero for a version that never was in force, a waiting change's and a cancelled one's among them: a
  view never returns words that were not in force. A built view of the words in force also returns the version in
  force; a waiting change's is that plus 1.
- **The end of the numbers.** A setter whose change would need version 65,536 of its subject is refused by name; no
  payment is ever refused for it. Spending a subject's 65,535 versions costs about 6.4 G state gas (65,535 × 97,920 =
  6,417,187,200) and closes that setter for good, since nothing deployed is upgraded; payments go on under the last
  words. Whoever holds the setter's governance bit can do it: an accepted limit, since that holder sets the terms
  anyway. One change a day takes 179 years.
- A class's retirement is not a word of a statement and keeps no version: a payment after it is refused.

*Tests:* after any sequence of setter calls (immediate changes, waiting changes, a waiting change replaced before its
time, a waiting change that matured with no call in between), for every version that was in force its row gives the
words and the time, and equals what the built view of the words in force returned during that time; a row is never
changed once in force (a mutant that rewrites one turns the test red); the setter's 65,536th change is refused and the
earlier rows stand; a setter called with the words in force leaves the version and every row as they were; the view of
a waiting version and of a cancelled one answers zero until it is in force. Mutants: a version taken by a call with
the words in force; the waiting row returned by its view.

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
  contract's change and these two land together; `bin/pqz-read`, the SDK's `pool_read.rs`, `pqz_tax_sent.rs`,
  `zether_tax_seller.rs` and `zether_tax_sent.rs`. A PQZ pool payout's pointer word holds an address and no number,
  and the pool's spend record copies the address alone (`outBlob`).

*Tests:* a payment in a class before a change, one after a change that applied at once, one before and one after a
waiting change's time with no call in between, and two in one block around a setter's call: each record's numbers lead
through PFS-0010's views to exactly the seven words its call carried, on each form of the table, read after two more
changes and the class's retirement; no new slot is written by a taxed payment: the set of slots each form writes
equals the parent commit's, asserted on recorded writes and not on a gas figure (part A's origin moves the gas on the
same branch). Mutants: the stored version where the next was in force; the class's number in `minAmt`'s place; the
floors' number written without a fee leg; a number taken after the credit of a later call.

<a id="PFS-0012"></a>**PFS-0012 — The readers take the terms from state.** The seller's reader and the match
(`pqz_tax_received`, `pqz_tax_seller_match`, `zether_tax_credits`, `zether_tax_match`, their pool forms) read the
landing's words through the record's numbers and PFS-0010's views, under PFS-0005's read rules; the transaction's
calldata and the proof log are no source of terms any more, and "the terms of the landing were not read" is no
outcome of a node that serves no history. The Zether match checks the invoice's rate against the landing's class
words, as the PQZ match does; before, it had no words to check.

- **Rebuilding a past statement** ([PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034),
  [ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023)): the source of the terms' words is state, by the record's
  numbers. The other inputs of a rebuild are as those rules have them: the proof is still the call's calldata or the
  proof log; the fee of the landing is PFS-0015's on PQZ and PFS-0017's on Zether.

Readers of the terms' views that move with them: the SDK's `src/tax/terms.rs`, the node's `TaxConfig`,
`script/onchain/pqztax.py`, `ZetherTax.s.sol` and `Tokens.s.sol` (`taxConfig`), and the module generators' rows
(`add_conf_tax.py`, `add_zether_tax.py`, the entry list).

*Tests:* the two matches against a chain that serves no logs and no old transactions, after the class was changed
twice and retired: a rate invoice and an amount invoice match the payment they describe and differ by name on another
rate; `test_reads_recoverWithoutEvents` (both schemes) gains "the words of the landing" as a sixth object read by
views alone. Mutants: the words in force now taken for the landing's; calldata read when it is served.

<a id="PFS-0013"></a>**PFS-0013 — Cost and pins (part B).** A setter's change writes one more word (97,920 state gas;
the widest row, a class's five words and a time, fits one word with a 48-bit time [computed]); a taxed payment writes
no new slot. **Where the five numbers in force stand,** each in free bits of a word its setter writes already, but
`minAmt`'s, whose setter rewrites one more word for it [estimate: 5,000 regular gas; to measure]: a class's in the
class's third word (128 bits free beside its two times); `minAmt`'s and the fee floors' together in the fee floors'
word (its 32 free bits, which the two fill: `minAmt`'s own word is full, and `setConfMinAmt` does not write the
floors' word today); the public rate's in the rate's word (128 free); the verifier fee's (PFS-0015) in the word that
holds the fee proposer's generation (128 free: the fee's own word is four full 64-bit fields). A taxed payment
therefore reads at most one word it did not read before, and op 16 on an `OFFCHAIN` token a second, the fee's number
[estimate: 2,100 regular gas a word; to measure]. Pins: the layout pin (key `regulated`: the version numbers in those
free bytes and four appended mappings; keys `zether` and `pqz`: the pointer word's new fields and the fee's number;
key `zetherPool`: the tax record's); the taxed gas rows; the size baseline of the regulated modules; the interface id
of `IRegulatedToken` (it gains `taxRateAt`) with the node's own copy of that interface and its pin of the id
(`scaas-node` `abi.rs`). The node's copy moves in the task that adds the view: a node left on the old id no longer
takes a new token for a regulated leg. A view that does not fit a module goes to a linked library
([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)).

<a id="PFS-0014"></a>**PFS-0014 — The public tax rate keeps its versions.** `setTaxRate` follows PFS-0010: a
version number, a row per version with the rate and the time from which it is in force, `taxRateAt(version)`. A
public payment with tax writes no record of its own (§7, row 3), so no payment records a number; a reader places a
payment by its time against the rows' times. *Test:* PFS-0010's, on the rate.

<a id="PFS-0015"></a>**PFS-0015 — The verifier fee keeps its versions; `NONE_FEE` is removed** (owner 2026-12-27; it
changes R28 of 2026-12-22). `setVerifierFee` follows PFS-0010: a 16-bit version, a row per version with the fee and
the block and time from which it is in force, written by the setter, and `verifierFeeAt(version)`. The fee changes
only inside a setter's call (a higher one is confirmed by a call after its notice), so the version in force is the
stored one and a landing computes nothing; a creation with a fee writes version 1. The version in force is returned by
a view of its own, `verifierFeeVersion()`: `pqzVerifyConfig()` does not change (13 words: the UA registry reads two of
them by position, and `clientkeys` and the verifier service decode the tuple). The rows end at the first version whose
row has block 0, so a reader of the rows needs no count.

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
`proofStore`; a proposal that is not confirmed moves no version; `verifierFeeVersion()` is the version of the fee
`pqzVerifyConfig()` returns, and that tuple is 13 words as before (the registry's two word indexes pinned by a test);
`proofStore = 2` is refused at creation and in the setter; no taxed payment writes a slot it did not write before the
option existed. Mutants: the version not advanced by a confirming call; the flag set without a beneficiary; the row
rewritten by a later change; value 2 admitted.

<a id="PFS-0016"></a>**PFS-0016 — PQZ: the fee word of a debit that is no taxed payment comes from the fee's rows, and
the proof decides** (controller call 2026-12-27). The rebuild under `NONE` of a transfer, a bundle, an unshield, a
burn or a refresh (ops 1, 2 and 7) takes "the token's fee" (CTR-PQZ-0035), which on an `OFFCHAIN` token a
`setVerifierFee` since replaced. No word is added to a debit, and no slot is walked.

- **Whoever rebuilds holds the proof.** Nobody needs the past fee word of such a debit without its proof: the own tag,
  the memo key and the migration's read take no fee, and under `NONE` the proof comes from outside state (the call, or
  what the caller kept). So the rebuild has the proof and the call's fields as CTR-PQZ-0035 has them, and only the
  verifier-fee word is in question.
- **The reader tries the fee's rows** (PFS-0015): the fee of each version, and 0 where no row precedes (a debit made
  before the token's first fee). Where the source of the call gives its block it starts at the row in force at that
  block. Rows are few: one a setter's change.
- **What decides a try** is the statement hash of the call's verdict (`pqzVerdict.statementHash`, which the token
  required equal at the landing): a try costs one statement and one hash. The one that matches is then fully verified,
  once. If none matches, or the match does not verify, the reader says so by name and guesses nothing.
- **No try** on a `PRECOMPILE` token, where no verifier fee is charged, nor for a debit made under `LOG`, whose
  rebuild is unchanged.

*Tests:* on an `OFFCHAIN` token a transfer, a bundle and a burn, each before and after a fee change, and one made
before the token's first fee: the rebuild takes the fee word from state (the proof and the call's fields as
CTR-PQZ-0035 has them), read after two more changes; with the call's block given, the first try is the row in force at
it; exactly one full verification runs, whatever the number of tries (counted); a proof that matches no row is
reported by name. On a `PRECOMPILE` token and for a `LOG` debit no row is read. Mutants: the fee in force now taken;
the fee 0 never tried; a full verification run for each try; a try on a `PRECOMPILE` token.

<a id="PFS-0017"></a>**PFS-0017 — Zether: a taxed payment records whether its public fee was charged** (controller
call 2026-12-27). The fee word of a Zether taxed payment's statement is `confidentialFee` when a beneficiary was named
and 0 without one. `confidentialFee` is a creation word without a setter; the beneficiary is in the call only. The tax
record's flags byte has four free bits: the payment sets one, "the public fee was charged", in the word it writes
already, and `taxedEntry` returns the fee word of the landing. No slot. The bit is the lowest free one (value 16). The
Zether pool's taxed payment has no fee word of this kind, and its record never holds the bit. **The readers:**
`zether-prover`'s parser of this record (`state.rs`, `taxed`), through which the SDK's seller and sent readers go,
refuses a flags byte above 15 today: it takes the new bit, and every bit above it stays refused. The parser of the
pool's record beside it (`pool_taxed`) keeps its limit. The contract's change and the parser reach the branch's merge
together (plan B2 with B3).

*Tests:* a taxed payment with and without a beneficiary, direct and relayed: `taxedEntry`'s fee is the word the landed
statement held, and the set of slots written equals the parent commit's; a landed payment with a beneficiary is read
by the prover and by the SDK's seller and sent readers, and one known-answer row of a taxed payment's record with the
bit is read by every language that parses it; a record with a bit above it, and a pool's record with this bit, are
refused. Mutants: the flag set without a beneficiary; the token's fee returned without the flag; the parser left at
the old limit; every flag bit accepted.

## 5. Part C: the order record and the references of administrative acts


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

<a id="PFS-0023"></a>**PFS-0023 — The latest reference of an administrative act stays in state** (owner 2026-12-27).
Each act below takes a reference, 32 bytes, which is in its call and its event only. The token keeps the latest one of
each subject, one word, beside the record the act writes, and a byte that names the act where one record serves
several. There is no history: the next act on the same subject writes over it.

| Act | Subject | Where the word stands | The act's byte | Read by |
|---|---|---|---|---|
| freeze, unfreeze, and the end of a record-backed freeze by a revoked order (kinds 8 to 13) | the account | appended to the account's freeze record | in the record's first word (56 bits free): 1 a freeze, 2 an unfreeze, 3 ended by a revocation | `freezeOf`: `ref`, `refAct` |
| pause, unpause (kinds 8 to 13) | the token | one word appended to the regulated storage | in the word that holds `pausedUntil` (24 bits free): 1 a pause, 2 an unpause | `regulatedConfig()`: `pauseRef`, `pauseAct` |
| operator transfer (kinds 8 to 13) | the account debited | a mapping by account, appended: the act has no record of its own | none | `operatorRefOf(account)` |
| exclusion of a deposit, Zether pool (kinds 10, 11) | the deposit's label | appended to the deposit's record | none: written once, an exclusion is permanent | `poolDeposit`, `poolDeposits`: `excludeRef` |
| exclusion of a deposit, PQZ pool (kinds 12, 13) | the deposit's number | appended to the deposit's record | none: written once | `poolDeposit`, `poolDeposits`: `excludeRef` |
| `disableWrap` (the wrapped kinds) | the leg, by its underlying | appended to the leg's record | none: written once, a leg is disabled for good | `legOf`: `disableReason` |

- **Required or optional exactly as today.** Every reference above is required by its call (`RefRequired`) but
  `disableWrap`'s reason, which may be 0: a zero reason writes no word and reads 0, "none given".
- **What ends without an act writes nothing.** A freeze or a pause that runs out leaves the word and the byte of the
  act that set it. A revoked order that ends a freeze writes the revocation's `reasonRef` with byte 3; the order's
  record holds it too (PFS-0020).
- **An operator transfer** names the account whose balance it took. The receiver's side, the amount and any earlier
  transfer of that account are in the events, as every public transfer is (§7, row 3).
- **What it shows: nothing the call does not.** Each reference is in the act's public call and in its event. Kept by
  none of this: who called `disableWrap` (the event's `guardian`; §7, row 10). A forced transfer has no reference of
  its own: it names its order's record (PFS-0020).
- **No signed struct, typehash or event changes.** An exclusion sets its flag in the deposit's record as today; the
  reference is a new word beside it.

*Tests:* for each act of the table, direct and through the router: the view returns the call's reference and the act's
byte; a second act on the same subject writes over the first (a freeze, then an unfreeze: byte 2 and the unfreeze's
reference); a freeze that ran out still reads its reference and byte 1; a revoked order that ends a freeze leaves its
`reasonRef` and byte 3, equal to the order record's; an operator transfer's reference reads under the account debited
and not under the receiver; an exclusion's reference reads in the excluded deposit's record and in no other, in each
pool; `disableWrap` with a reason reads it, with 0 writes no word (the written slots counted); a zero reference is
still refused wherever it is today, the state unchanged; every typehash pin of these acts unchanged. Mutants: the
reference of an unfreeze not written; the act's byte left at the earlier act's; an operator transfer's reference keyed
by the receiver; an exclusion's reference in the next deposit's record; a zero reason written; a reference made
optional where it is required.

<a id="PFS-0024"></a>**PFS-0024 — The readers of the changed records.** Every decoder of a record or a word PFS-0023
changes moves with it: the node's copies of the freeze record and the configuration (`abi.rs`; it holds no copy of a
deposit record, `mark.rs` declares the exclusion calls without their returns) and its venue's reads of the
configuration and of `isFrozen` (`dex/venue.rs`); the SDK's raw reads of the pause word and of the Zether pool's
deposit record (`confidential/pool_read.rs`, by the prover's layout rows), its leg reader (`wallet/public_wraps.rs`),
its ABI copy of the PQZ pool's deposit record with the decode of `poolDeposits` (`confidential/pqz_pool/pages.rs`: an
appended field changes the size of each element of the returned array, and the SDK's own tests answer from the same
copy), and the prover's layout rows themselves; `ua-rs`'s readers of a PQZ pool deposit (`facade/pqz_pool/read.rs`,
`wallet/pool/recover.rs`); `clientkeys`' model of the freeze state (`regulated.js`) with its known answers
(`vectors/governance/regulated_kat.json`, `RegulatedKat.t.sol`); the scripts that take `legOf`'s values
(`PublicWrapsE2E.s.sol`, `public_wraps_e2e.py`). In every returned struct the new fields are the last. A reader of the
pause word takes `pausedUntil` by its field, never the word whole. **New readers:** the SDK returns the reference and
the act with each record it reads (a freeze record, the token's pause, an account's operator reference, a deposit of
either pool, a leg), each with a CLI row and a binding row where none exists; the node's decoded record of each
carries them. A zero `disableReason` is shown as "none given", never as a zero hash. Reads under PFS-0005's read
rules; none feeds a decryption.

*Tests:* one known-answer row of each changed record, with and without a reference, read in each language; against a
local chain that serves no logs, the SDK names the latest reference of each subject after two acts. Mutants: the pause
word read whole as `pausedUntil`; the event read when the record is there; "none given" rendered as 66 hex zeros.

<a id="PFS-0025"></a>**PFS-0025 — Cost and pins (the references).** The first act on a subject writes one new word
(97,920 state gas); a later act on it rewrites the word [estimate: 5,000 regular gas; to measure]; a zero reason
writes none. Pins: the layout pin (keys `regulated`, `zetherPool`, `pqzPool`, `underlying`); the router's gas rows of
the eight acts (`gov_router_mtxFreeze`, `mtxUnfreeze`, `mtxPause`, `mtxUnpause`, `mtxOperatorTransfer`,
`mtxDisableWrap`, `mtxPqzPoolExclude`, `mtxZetherPoolExclude`) and the direct ones (`zether_poolExclude_direct`,
`pqz_pool_poolExclude_*`, `test/vectors/pqz-pool-gas/`, `GAS_EXCLUDE` of `PoolExclude.t.sol`); `IRegulatedToken`'s
interface id (it gains `operatorRefOf`; the node's pin with it; the id moves in part B too, PFS-0013); the size
baseline. The tightest rows: module O of the two PQZ regulated kinds, which holds the PQZ pool's `poolExclude` and
both deposit views, is 51 B and 65 B under its line, so the deposit view's new field goes to a linked library first
([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)); `ZetherPoolLib` has 2,129 B, module R of the wrapped PQZ
regulated kind 2,086 B, which parts B and C share with this one: the three are not 2,086 B each.

## 6. Parts D and E: the proof of a pool link, for the auditor of an `OFFCHAIN` token

<a id="PFS-0030"></a>**PFS-0030 — The proof is in the link's transaction; who audits keeps what it needs.** A pool
link (`mtxPoolLink`, op 14) stores, for the auditor, a ciphertext of the deposit number behind a withdraw; its proof
is calldata only. On a `PRECOMPILE` token the chain verified that proof. On an `OFFCHAIN` token the chain took a
verifier's verdict, so the auditor's reader verifies the proof itself before its key touches the ciphertext
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).

- **Where the proof is:** the link's transaction. A copy in an event or a log, off chain, or in the store of another
  chain is allowed, for a proof only, never a ciphertext (F7).
- **Who keeps it:** the auditor decides what it keeps, and so does every operator (of a node, a relayer, a verifier
  service). Nothing binds any of them to keep a proof.
- **A proof made again** (["A landed link proved again"](2026-11-30-pqz-anonymity-sdk.md#link-again)) comes in this
  form with one item that names neither the auditor's UA nor its key version: both are read from the record in state.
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
- **As built in the PQZ pool's L4 round (PQP-0036):** the reader keeps what it verified, sealed, with its export and
  import (`pqz_anon_audit_export`, `_import`) and the report of an unread link. **The kept evidence changes form**
  (PFS-0031): an item names its link in a field of its own (today the landing place holds it); the landing place (the
  transaction, its block and block hash, the call) becomes optional, since an item from a store and a replacement have
  none; whether an item is the landed proof is not stored, it is told each time by comparing the item's proof hash
  with the record's; the export's version goes up and an export of the older form is refused by name (nothing is live:
  no reader of the old form is kept).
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

- **Change (owner 2026-12-30; SPECIFIED, nothing built).** Every proof landing of every PQZ token writes its proof's hash to
  state ([CTR-PQZ-0083](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0083)): the link's `proofHash` is then written on a
  `PRECOMPILE` token too, the verifier's epoch stays `OFFCHAIN` only, and the scope below is the built one.
- **Scope as built: op 14 alone,** on an `OFFCHAIN` token. As built, on a `PRECOMPILE` token nothing is
  written and both read 0, and no other operation stores a proof hash (both end with the Change above), because no other read needed a proof (read in the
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
  of `ua-rs` draws fresh bytes for each proof; a fixed source exists only in a build with feature `vectors` (the pool
  facade's switch), behind `test-hooks` in the core and in the vector generator, none of which a release build
  enables. Three things the code does not enforce and the condition covers: natively the facade's own draw is dropped
  and the core draws again from the OS, refusing a failure but not an all-zero buffer; a wasm32 host whose source
  returns a constant other than zero is not caught (PQP-0052: the host's source must be a CSPRNG; no wasm32 caller of
  the link's prover is shipped), and the Ligero crate's own pool prover takes its caller's bytes.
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
  is (PFS-0030). **The hash alone never proves misconduct:** op 14's statement takes a context word from the call's
  own fields (`relayer`, `feeRecipient`, `validUntilBlock`), which no record keeps, so the landed proof handed over
  with other arguments has the right hash and does not verify. On an `OFFCHAIN` token the auditor's reader tells four
  cases:
  - *the hash is equal and the item verifies:* the landed proof; the key is used and the link is read;
  - *the hash is equal and the item does not verify:* mismatched evidence. It is discarded and another source is
    tried; it is not misconduct. **A misconduct report (PQP-0036's verified invalid landed proof) needs both** the
    landing call's own arguments, read from its transaction in the canonical block, **and** the statement rebuilt from
    them hashing to the statement hash of the landed verdict (the event `PqzVerified` of that receipt: one transaction
    can hold several link calls, one of them failed). With the transaction or its receipt gone the link stays unread
    and nothing is reported. No further word goes into state for this;
  - *the hash differs, in an item a source was asked for by the hash (a verifier's store) or that is offered as the
    landing transaction's:* discarded before the costly verification; not misconduct; another source is tried;
  - *the hash differs, in an item the caller imports on purpose:* a replacement proof. It is fully verified against
    current state before the key is used, then the link is read; it is shown as not the landed one (its hash differs
    from the record's: told by comparing, not by a stored mark), is never evidence of misconduct, and never replaces
    kept landed evidence.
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
proof of the same link is refused by its hash, with no verification run (counted) and no key use; the landed proof
with one word of its call's arguments altered (the right hash, a failing verification) is discarded as mismatched, the
link unread, the key unused, no report, the next source tried; a misconduct report is made only from the landing
transaction's own arguments with the rebuilt statement's hash equal to the landed verdict's, and with that receipt not
served nothing is reported; a replacement proof made again by the withdrawer's wallet, after the auditor's rotation,
is imported, verified and read, is shown as not the landed one, and does not replace landed evidence kept before; an
export of the kept evidence is imported again with every item, landed and replacement, and an export of the older form
is refused by name; an imported replacement that does not verify is discarded with no key use and no misconduct
report; a landed link with hash 0 on an `OFFCHAIN` token is refused. Prover: two link proofs of one statement and one
witness, made by the shipped path, have different hashes. Mutants: the hash written on `PRECOMPILE`; the statement's
hash stored for the proof's; a row written for an epoch that did not change the verifier, or not written at a
transfer; an asked item with another hash verified; an equal hash with a failed verification reported as misconduct; a
report made without the landed verdict's statement hash; an imported replacement refused by its hash, taken without
verification, reported as misconduct, or written over landed evidence; "landed" read from a stored mark; the
comparison skipped when the hash reads 0.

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
| 2 | When a Zether credit that is no shield landed | no block or time in state (a shield's record holds its block, PFS-0008; a PQZ slot holds its block) | 64 bits; an index word is a full hash: one more word a credit |
| 3 | A public transfer of any kind, a forced transfer and an operator transfer among them | balances, and for a forced transfer the record's total; the transfer itself in its event, as on any token | one word a transfer; not proposed |
| 4 | The history of the references of administrative acts | the latest of each subject is in state (PFS-0023); an earlier one in its event only | one word an act; not proposed (owner 2026-12-27: no history) |
| 5 | PQZ op 17 keeps the seven words in its blob | 44 B a payment, 67,320 state gas | 6 B by PFS-0011's numbers: 58,140 less a payment; one more blob layout and reader change |
| 6 | Zether: the counter's word of a transfer that is no taxed payment | written by PFS-0002 | 97,920 less a transfer if only the sender were stored; the reader could then not recompute the reference |
| 9 | PQZ: who paid the public units a debit pulled in its own call (`shieldIn`) | the amount is in the debit's record; the payer (the caller or the signer, who on a direct call need not be the debiting UA) is in the call only; no event names it | the debit record's second word has 64 bits free, too few for an id: one word such a debit (97,920 state gas), two for a derived UA |
| 10 | Who called `disableWrap` | the event's `guardian` only; the leg's record holds the reason (PFS-0023) | one word a leg, once |

Closed (2026-12-27): former row 1, the payer and amount of a shield, is built (PFS-0008, PFS-0009); row 4's latest
reference is built (PFS-0023) and what stays of it is the history; former row 7, the fee word of a PQZ op 2 on an
`OFFCHAIN` token, needs no state (PFS-0016); former row 8, an SDK call that proves a landed link again for the
auditor's import, is on the PQZ pool's L6 list: it needs no state, and `ua-rs`'s link prover does it today.

## 8. Other chain families

No family but the EVM has a classical Zether or a PQZ token today (Soroban's is SPECIFIED, the others have
feasibility notes only), and none has an order record of the regulated kinds. The rule
([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)) holds for each when it is built: PLANNED, one rule on every
chain, no text here.

## 9. What this changes in other texts

| Text | Change |
|---|---|
| [ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023), Z-R13 | the terms of an earlier payment are kept (PFS-0010, PFS-0011); the credit index and the record are the general ones (PFS-0001, PFS-0002); the record's flags say whether the public fee was charged (PFS-0017) |
| [PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034), R28 | the blobs' tails carry an origin (PFS-0003); the entry's pointer word holds the numbers (PFS-0011, PFS-0015); the terms and the fee of a rebuild and of the seller's match come from state (PFS-0012); `NONE_FEE` and `taxedFeeOf` are removed (PFS-0015). `R` does not change |
| [CTR-PQZ-0035](../../decisions/CTR-PQZ-0035.md), the rebuild of a debit | on an `OFFCHAIN` token the fee word of ops 1, 2 and 7 comes from the fee's rows, and the proof decides which (PFS-0016) |
| The verifier service's spec | the link proof store, an option, keyed by the link's state key and proof hash: [VS-0027](2026-11-30-pqz-verifier-service.md#VS-0027); VS-0023 unchanged |
| [PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036), PQP-0009's link record | the record gains `proofHash` and the verifier's epoch on an `OFFCHAIN` token; the reader recognises the landed proof by the hash, still reads by any proof that verifies (an imported replacement), and may ask a verifier service's store; an equal hash that does not verify is mismatched evidence, and a misconduct report still needs the landing call's arguments and the landed verdict's statement hash; the kept evidence changes form (PFS-0030, PFS-0031) |
| ZPX-0012 (the Zether pool's taxed payment) | its record holds the three numbers (PFS-0011); each credited leg writes the credit index, so "no index keyed by a receiver" no longer holds and a receiver has one walk (PFS-0007) |
| ZAP-0008, ZAP-0021, ZAP-0023, ZAP-0063 (the Zether pool's nullifier record and payouts) | a credit to a Zether account writes the credit index; a ragequit's record names its deposit's index in a field of its own, in the word's free bits; a zero nullifier is refused (PFS-0007) |
| [CTR-AS-0004](../../contracts/asset-suite.md#CTR-AS-0004) | the record stores `orderId`, an optional `documentHash` and `reasonRef` (PFS-0020, PFS-0021) |
| [CTR-ZTH-0035](../../decisions/CTR-ZTH-0035.md), [CTR-PQZ-0006](../../decisions/CTR-PQZ-0006.md) (the shield) | a shield records its payer, and on Zether its amount and block; a PQZ slot's free bits hold the length of its list (PFS-0008, PFS-0009). The PQZ merge's rule does not change; T7 and the inline window's residual hold in substance, a second shield slot in one block being reachable only after 65,536 records |
| [CTR-AS-0005](../../decisions/CTR-AS-0005.md), [CTR-AS-0006](../../decisions/CTR-AS-0006.md), [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md); the operator transfer; `disableWrap` | the latest reference of each subject is kept beside its record (PFS-0023) |
| The second auditor's spec (SAU-0034, SAU-0035, SAU-0038) | **taken in by its revision of 2026-12-27** (SAU-0034, SAU-0038, its §13): no credit index of its own (PFS-0001); the blob's `ref(32)` is the origin (PFS-0003); its Zether credit index is the owner's rule (F1), no longer a controller call |

The component docs (`docs/contracts/`, `docs/clients/`) move with the built code.
