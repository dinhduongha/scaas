# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, not reviewed, nothing ruled and nothing built. It
changes no other text: the rules it would move are listed in §8 and stay as written until the owner rules.
**UNAUDITED** design. Date 2026-12-23. PQZ only: the Zether pool has no two-step withdraw and no such question
(PQZ ≠ Zether).

**Goal.** A wallet that owes a step B or a link must hold the keys that operation encrypts to, without a read that
tells its RPC node which pending record is its own, and without a read whose size grows with the records other
people left pending.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A
step-A record has no deadline, so that read is not bounded by what the chain appended (Codex W2-2, 2026-12-23). A
first answer, a refresh of all records apart from the scan, was written and withdrawn the same day: the third
reading found a P0, a P1 and two P2 in it (W3-1, W3-2, W3-4, W3-5). This note starts again from the requirements.

## 1. What the two operations read (BUILT in the contract; read 2026-12-23)

- **Step A** (`PqzPoolWithdrawLib.checkStepA`, `spendStepA`) fixes the recipient and the auditor epoch in its
  record (`PqzPoolStore.StepA`: `cw`, `recipient`, `wMemo`, `feeB`, `auditorEpoch`, `consumed`). It checks that the
  recipient holds a registered key of the token's class; it records no key version.
- **Step B** (`checkStepB`, `spendStepB`) encrypts to the recipient's key and, with the auditor copy, to the key of
  the record's epoch auditor. `recipientKeyVersion` must be the recipient's **current** version at the token's
  scope, else `StaleKeyVersion` ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028);
  [CTR-PQZ-0031](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0031): credits go to `current`). The auditor's key is
  the current one of the epoch's auditor; after its rotation an older statement no longer verifies.
- **The link** ([PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036)) encrypts to the epoch auditor's key
  alone. A linked public withdraw to a native address uses no recipient key at all.
- **On an opening scope** step B also seals to the recipient's and the auditor's opening KEM keys. The contract
  checks an opening's length and hash only ([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)), so
  a substituted opening KEM key destroys the credit for its recipient and shows it to the substitute.
- **A rotation is also a remedy.** Two refusals of step B are cleared only by the recipient's new key:
  `KeyReused` (its key bytes equal the auditor's) and, on `OFFCHAIN`, a key the verifier refuses (PQP-0028).

## 2. Requirements

| | Requirement | From |
|---|---|---|
| R-a | A key entry (PQZ key, opening KEM key, version, scope) carries its own authenticated block and source evidence and is used only while its source is eligible under the current decryption-read policy | W3-1 |
| R-b | What is asked, when and how often depends on public inputs alone, a failed attempt included | W3-2 |
| R-c | With an honest source it always finishes: bounded steps, a fixed upper cursor for each pass, a minimum block fixed when a continuation starts to wait | W3-4 |
| R-d | Each operation waits only for the keys it uses | W3-5, W3-6 |
| R-e | A wallet restored from its seed between step A and step B still gets there | PQP-0028 |

## 3. The ways compared

`N` is the number of pending records. One **key read** is the reads for one UA's entry: three on an opening scope
(the version and pointer word, the key's code, the opening KEM key), two on a registry-key token; the figures use
three. `E` is the number of auditor epochs that still have a pending record, a handful.

| Way | R-a | R-b | R-c | R-d | R-e |
|---|---|---|---|---|---|
| **A. Every record at every incremental read** (today's text) | needs the rule | yes | no: `3N` in one final pass | no: one failure holds all | yes |
| **B. A pass over every record apart from the scan**, on a public schedule, in steps | needs the rule | yes, when a stale attempt waits for the next pass | yes, slowly | with the rule | yes, after a pass |
| **C. No refresh; the build reads a fixed public set** that holds the wallet's record | needs the rule | **no** | yes | yes | yes |
| **D1. The keys fixed at step A in the wallet's kept data** | yes, the kept entry | yes | yes | yes | **no**: a restored wallet holds none |
| **D2. The key version fixed at step A in the record** (recommended) | yes, with the page's evidence | yes | yes: bounded by the appends | yes | yes |

Reads that repeat, for 100, 10,000 and 1,000,000 pending records:

| Way | per incremental read | to cover every record once |
|---|---|---|
| A | 300 · 30,000 · 3,000,000, each plus `3E` | the same, every time |
| B, steps of 64 | 192 at every `N` | 300 · 30,000 · 3,000,000 a pass; a pass takes 2 · 157 · 15,625 incremental reads |
| C, sets of 128 | 0; 384 at each build | never: only the set of the wallet's own record |
| D1 | 0 | never |
| D2 | `3E` plus 3 for each step-A record the tail added | 300 · 30,000 · 3,000,000 **once**, with the pages of a scan from position 0, in that scan's runs |

**Why C fails R-b whatever the set.** The set can be chosen so that repeated attempts do not intersect: a fixed
partition of the step-A records by their ordinal in the spend log, 64 to a bucket, read together with the bucket
before it, so that a record's set never changes and none stands alone. That answers the intersection. It does not
answer the timing. A wallet without a pending record reads no set, so the read itself says "this client owes a
step B in these 128", and the step B that lands a moment later says which. A second read of the same set after
one of its recipients rotated, a public fact, says it again (W3-2). Only reads that every wallet makes on the same
schedule are silent, and that is way B.

**Why B is not enough.** Its cost is still `3N` a pass for every wallet, and `N` is not the wallets' own: whoever
leaves records pending, on purpose too (a step A costs a deposit and a withdraw), makes every wallet read them
again each pass, and a stale payout then waits for a whole pass. B is the best that can be had with no change to
the contract (§7).

**Why D1 is not enough.** The spender had the recipient's key when it built step A (the payout-key bundle of
"Which keys"), but a wallet restored from its seed has no kept data, and a recipient that rotated makes the kept
key stale under today's `StaleKeyVersion`.

## 4. Recommendation: the key version of step A, in the record

One word more in the step-A record makes every key step B uses a fact fixed at step A and named by public state.
Every reader then takes it once, with the page that shows the record, as it takes every other word of that page.
Nothing is refreshed, no read is keyed by a match, and the cost follows the appends.

**The contract change, plainly** (the owner decides; the pool is deployed with no value):

1. `PqzPoolStore.StepA` gains `recipientKeyVersion` (`uint64`): the recipient's current version at the token's
   scope when step A lands, read where `checkStepA` already reads that key. It fits the slot that holds `wMemo`,
   `feeB`, `auditorEpoch` and `consumed` (21 of 32 bytes used today), so no new storage slot and no state gas; the
   layout pin and step A's gas pin move.
2. Step B accepts `recipientKeyVersion` equal to **the record's version or the current one**, anything else
   `StaleKeyVersion`. At the record's version the credit lands under a version that may be superseded.
3. That is an exception to CTR-PQZ-0031's "credits go to `current`", an owner rule, for this one path. The state
   is kept per `(ua, version)`, so the payout is not lost and the recipient reads it with a key its seed still
   derives; what it takes to spend it is the first cost below.

**What it costs.** One owner rule gains an exception. **Every recipient that rotated between step A and step B
pays one more operation.** A balance under a superseded version pays no one but its holder: `PqzCore._receiver`
allows a debit from a version other than the current one only with `from == to`, the credit going to
`(from, current)`, and refuses every other receiver with `StaleKeyVersion`; a multi-recipient transfer and a burn
with an amount from a stale version are refused the same way. So such a payout is spendable only after a
rollover, which reads no key (CTR-PQZ-0031), and one migration to the current version, with its own proof and its
own fee. Under today's rule the spender carries the rotation (a stale attempt and a rebuild); under this one the
recipient does. A recipient that rotated because its old PQZ key leaked has
that one payout's amount readable by whoever holds the old key; nothing can be moved with it, since a debit needs
the UA's signature. The spender cannot tell that case from a routine rotation, so the note recommends the record's
version always, and the current one only for the two remedies of §1.

**What it still reveals.** That the client scans this pool, as today. The step B itself, which is public. The time
between a client's scan and the step B it sends, at whatever node or gateway sees both; no key read changes that.
In the remedy case of [PKR-0005](#PKR-0005), nothing to a node, and to the recipient what it already knows.

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A pending record's recipient key is read once, with its page.** For every
step-A record a page shows as not consumed, matched or not, the reader takes the key entry of
`(recipient, recipientKeyVersion)` at the token's scope, on the page's own schedule and under its read policy.
*Premise: a registered version never changes.* `setPqzScopedKey` accepts `version == latest + 1` only
(`UARegistryAuxLib._scopedNext`, `UAPqzKeyVersion`), writes the key and the opening KEM key once as SSTORE2
pointers, and no entry of the registry rewrites or removes a stored version; so the bytes at
`(ua, scope, version)` are the same at every later block of the same chain, and one read is enough. A reorg below
the pin is the one case that can change them: then the pin's checkpoint is no longer canonical, PKR-0002 refuses
the entry, and the scan's reread brings the record's page and its entry again. It
replaces "the current key record of the recipient it names … at every incremental read while the obligation
pends" of "Which keys"; the rest of that rule stands. No later read asks for a recipient's key again.
*Test:* a recording node, two wallets over the same pages, one owning a pending record and one not: the two
request traces are equal, at the first scan, at ten incremental reads with nothing appended (no key read at all)
and after the recipient rotated; a mutant that reads the current version on a stale attempt differs in the trace.

<a id="PKR-0002"></a>**PKR-0002 — A key entry carries its evidence, and is used only under it** (R-a). An entry
is the registry generation, the scope, the UA, the version, the key bytes with `pqzKeyHash` and, on an opening
scope, the opening KEM key with `openKemHash`, bound by an authenticated local record to the chain, the final
block hash of the pin it was read at and the sources that returned it
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form). Before anything is sealed or
proven with it: its pin's checkpoint is canonical; its sources are eligible under the **current** decryption-read
policy ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); and the bytes hash to the recorded hashes. An entry
that fails one is not used and is read again by the read-policy case of the scan, from position 0, never by a
read of its own.

*What this evidence is, and is not (for now).* It is the source's word: a named or default node alone, or the
agreeing group of the majority option, as [PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) accepts a build
read today. It is not the UA's signature. `setPqzScopedKey` checks the UA's signed scoped record, which covers
`openKemHash`, and then keeps in state the key's pointer, `scopedPopHash` and the opening KEM key's pointer; the
record's signature and its `validUntilBlock` go to the event `UAPqzScopedKeyAdded` only. A wallet that reads state
cannot recompute and check that record, so **it cannot tell a substituted opening KEM key by itself**. What a
lying eligible source (the one node, or every member of the agreeing group) can do:

- return its own opening KEM key for a recipient or an auditor: the token checks an opening's length and hash
  only, so step B lands, the liar opens that payout's opening and the recipient cannot; not detected by the
  spender, and not recoverable by it;
- return its own PQZ key: the statement then names a key the registry does not hold and the token refuses it, but
  the ciphertexts built for it are already with a relayer or a verifier, and the liar reads the amount there;
- withhold or delay an entry: the operation waits, nothing is revealed.

A source that is not eligible, or one node of three under the majority option, can do none of the first two.
This is the trust every read that feeds a decryption already has; the note adds none and removes none.

*The three ways to close it.* (i) Keep the source's word, as above. (ii) Read the event as well: a node that
pruned its logs cannot serve it, a missing log cannot be told from a withheld one, state holds no registration
block so the query is a range scan from the registry's deployment or a topic filter many nodes cap, and the
entry of every pending record then costs a log query beside its three reads; R-c and R-d would hang on log
retention. Not recommended. (iii) The registry keeps in state what the check needs, the stored signature bytes
and `validUntilBlock` of each scoped version, as `setPqzKey` already keeps `pqzKeySig` for the registry key: one
more SSTORE2 write of the signature's length (set by the holder's kind; an `msig` holder's is the longest) and
one word per registration, gas to be measured. A reader then recomputes `pqzScopedKeyRecordDigest` from the
entry and checks the UA's signature; a lying source is left with withholding. It serves every payment that seals
an opening, not the pool alone.

**Recommended: (i) now, (iii) as the end state**, built with the registry's pre-freeze changes; when (iii) lands,
the signature check joins the list above and the first two bullets close. The check needs the holder's
verification key authenticated by the UA itself, as `_portableOk` has it on chain: to confirm in the review for
each holder kind.

*Test (for now, way (i)):* the W3-1 case: source B returns the genuine PQZ key and its own opening KEM key, then
leaves the eligible list: nothing is sealed, the entry is discarded, and the reread is the scan's from 0; the
control with B eligible and an honest key seals. Under the majority option with three nodes, B alone substituting
the opening KEM key is outvoted or the read ends `EndpointNoMajority`, and nothing is sealed to B's key. The
stated limit, pinned as a test so that nobody reads more into the rule: B as the single eligible node
substituting the opening KEM key is **not** refused. Mutants: eligibility checked at read time only; the opening
KEM key left out of the hash comparison; the agreement taken per field instead of over the whole entry.
*Test (end state, way (iii), with the registry change):* a substituted opening KEM key under a genuine scoped
record is refused by the signature check with B still eligible and alone; a genuine record of another version or
scope is refused the same way.

<a id="PKR-0003"></a>**PKR-0003 — Step B uses the record's version; the link uses no recipient key** (R-d). Step
B is built with the entry of PKR-0001 and names the record's `recipientKeyVersion`; a later rotation of the
recipient neither stales it nor is looked for. A link, and a public payout to a native address, wait for no
recipient entry.
*Test:* step A, the recipient rotates twice, step B at the record's version lands and the credit is under that
version; the control without a rotation lands the same way; a linked public withdraw to a native address
completes with no recipient entry read; a mutant that waits for both entries blocks it.

<a id="PKR-0004"></a>**PKR-0004 — The epoch auditors' keys, at each incremental read** (R-c, R-d). The current key
entry of the active auditor and of each epoch auditor that still has a pending record is read at every
incremental read: `E + 1` entries, a count the issuer's replacements set and no user can raise. An operation uses
the entry of the last committed scan. When the token refuses it for the auditor's key (the statement or the proof
no longer verifies; `StaleKeyVersion` is the recipient's case only), the operation waits for a scan committed at
a pin after the block of that refusal. That minimum is fixed when the wait starts and is not raised by later
scans; a scan that shows the obligation consumed or discarded ends the wait.
*Test:* the auditor rotates between the wallet's scan and its step B: the attempt is refused, no read follows it,
the next scheduled incremental read brings the key and step B lands; the W3-4 case, a scan committing while the
wait runs, does not move the minimum; equal traces for a wallet with and without the obligation.

<a id="PKR-0005"></a>**PKR-0005 — The two remedies take the recipient's bundle, not a read** (R-b). When step B at
the record's version is refused for the key itself (`KeyReused`, or on `OFFCHAIN` the verifier's refusal), the
recipient has to rotate, as today. The spender then builds at the current version from a payout-key bundle the
recipient hands it, checked as "Which keys" checks a destination's bundle and under PKR-0002's hashes; the chain
binds it at landing. Without a bundle the payout waits, with no deadline and no loss. No read keyed by the
recipient is made.
*Test:* `KeyReused` at the record's version; the recipient rotates and hands a bundle; step B at the current
version lands; the trace holds no read keyed by the recipient; a bundle whose hashes differ from its bytes is
refused with nothing built.

<a id="PKR-0006"></a>**PKR-0006 — A restored wallet** (R-e). A scan from position 0 reads every page and, by
PKR-0001, the entry of every record still pending at its pin, its own among them; it then builds step B as any
wallet. The cost is `3N` once, inside the scan's bounded runs.
*Test:* step A, the wallet's store deleted, a restore from the mnemonic, the recipient rotated in between: step B
lands at the record's version; the trace equals that of a restored wallet that owns no pending record.

## 6. Open points for the review

1. **The exception to CTR-PQZ-0031** (§4): is a credit under a superseded version acceptable on this path, with
   the leak case and the recipient's extra migration named there? The owner's.
2. **PKR-0002's evidence**: for now the source's word, with the limit stated there; the end state needs the
   registry to keep each scoped version's signature and `validUntilBlock` in state (way (iii)), the owner's with
   the pre-freeze registry changes. To confirm in the review: that a reader can authenticate the holder's
   verification key from the UA for every holder kind.
3. **The remedy case without a channel** (PKR-0005): a recipient that rotates and cannot reach the spender. Way
   B's slow pass could serve it at `3 × 64` reads an incremental read; left out as long as nobody needs it.
4. **The taxed step B** ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions
   and has the same question for each; if this note is ruled, that spec takes the same word for each leg.
5. **`3N` once at a scan from 0** is still paid for records other people left pending. Cutting it needs a deadline
   on step-A records, a different change; not proposed here.

## 7. If the owner declines the contract change

Way B, with W3's corrections, and its limits stated:

- every wallet reads, at each incremental read, the entries of the 64 newest pending records and of the next 64
  of a pass over all pending records in spend-log order; the pass has a fixed upper cursor, the pending count at
  the pin where it started, and the next pass starts when it ends (R-c);
- each entry under PKR-0002 (R-a), with the same limit: the source's word until the registry keeps the scoped
  record's signature in state, so the fallback closes nothing of that gap and reads the current entries far more
  often through it; the link and a native payout wait for no recipient entry (R-d);
- a stale attempt reads nothing; it waits for the entry to be read at a pin after the refusal's block, a minimum
  fixed when the wait starts (R-b, R-c);
- the limits: 384 reads at every incremental read for every wallet, whatever it owns; a stale payout outside the
  newest 64 waits up to `⌈N / 64⌉` incremental reads; whoever leaves records pending lengthens that wait for all.

## 8. What a ruling would move (not edited by this note)

- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause, by PKR-0001
  and PKR-0004; and the open point that [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change
  names for the final pass (on its own branch today), closed.
- [PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028) and PQP-0009: the record's new word and step B's
  version rule; CTR-PQZ-0031: the exception; the layout and gas pins of the pool.
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys" and step B's continuation.
