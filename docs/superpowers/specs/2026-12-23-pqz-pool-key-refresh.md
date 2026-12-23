# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, nothing ruled and nothing built. It changes no other
text: the rules it would move are listed in §8 and stay as written until they are taken into those texts.
**UNAUDITED** design. Date 2026-12-23. PQZ only: the Zether pool has no two-step withdraw (PQZ ≠ Zether; §7).

**Goal.** A wallet that owes a step B or a link must hold the keys it encrypts to, without a read that tells its RPC
node which pending record is its own, and without a read that other people's pending records make heavy.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A
step-A record has no deadline, so that read is not bounded by what the chain appended: the open point of
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change.

**The recommendation.** No contract changes. At each scheduled read the wallet asks the **current word** of every UA
that public state says a pending obligation may need, through the token's own registry view, about 1,024 UAs in one
stateless `eth_call` that answers 33 B; it reads key bytes only where a word names an entry it does not hold.
Nothing is asked of the owner but the choice between this and the feed that was set aside (§4).

## 1. What the two operations read (BUILT in the contract; read 2026-12-23)

- **Step A** (`PqzPoolWithdrawLib.checkStepA`, `spendStepA`) fixes the recipient and the auditor epoch in its
  record. It checks that the recipient holds a usable key of the token's class; it records no key version.
- **Step B** (`checkStepB`, `spendStepB`) encrypts to the recipient's key and, with the auditor copy, to the key of
  the record's epoch auditor. `recipientKeyVersion` must be the recipient's **current** version at the token's
  scope, else `StaleKeyVersion` ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028); CTR-PQZ-0031: credits
  go to `current`). The auditor's key is the current one of the epoch's auditor.
- **The link** ([PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036)) encrypts to the epoch auditor's key
  alone. A linked public withdraw to a native address uses no recipient key at all.
- **On an opening scope** step B also seals to the recipient's and the auditor's opening KEM keys. The contract
  checks an opening's length and hash only ([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)), so
  a substituted opening KEM key destroys the credit for its recipient and shows it to the substitute.
- **Refusals of step B that only a registry write clears:** `KeyReused` (the recipient's current key bytes equal
  the epoch auditor's; a new key of either clears it) and, on `OFFCHAIN`, a key the verifier refuses, the
  recipient's or the auditor's (PQP-0028; a new key of that party clears it, or, at version 0, its proof once
  stored).
- **One view answers what the token reads.** Every current key read of a token goes through `PqzCore._keyOf`: its
  registry's `pqzKeyOf(ua)` (`PRECOMPILE`) or `pqzScopedKeyOf(ua, scope)` (`OFFCHAIN`, scope 0 or the token). The
  answer is the **word**: version, pointer, proof hash, proven flag, 128 B. The registry forwards it itself to the
  generation that holds the UA's key, its home or its holder where it has none (`_pqzWhere`). A stored version's
  bytes are written once (`_scopedNext` and `_pqzNext` accept `latest + 1` only), `current` never goes down, the
  first auditor of an own-key token may have no key when the token is created (`PqzStateLib.sol:161-164`), and
  every PQZ key is 16,384 B or more (`_pqzKeyHash`).

## 2. Requirements

| | Requirement |
|---|---|
| R-a | Every answer a build uses carries its own authenticated block and source evidence and is used only under the decryption-read policy in force |
| R-b | What is asked, when and how often depends on public inputs alone, a failed attempt included; the app calls the scan at times that do not follow what the wallet owes |
| R-c | With an honest source in the list that serves one pin's word pass (PKR-0006) it always finishes: bounded steps, none that grows without a public count |
| R-d | Each operation waits only for the keys it uses |
| R-e | A wallet restored from its seed at any point between step A and step B still gets there |

## 3. The ways compared

`N` pending records, taken as `N` distinct recipients; 3 auditors. Key bytes are kept by version and read once in
every row but the first (PKR-0001), so what repeats is the words. One **entry** is 3 calls and 20,033 B of key
payload on an opening scope at `n2304-kmax4096` (key 18,432 B). The figures are calls and answer bytes for one quiet
read; RPC encoding, the token's own state read and local hashing are left out of every row. Arithmetic only.

| Way | N = 100 | N = 10,000 | N = 1,000,000 | Verdict |
|---|---|---|---|---|
| Today's text as written (entries of all, every read) | 309 calls, 2.06 MB | 30,009 calls, 200 MB | 3,000,009 calls, 20.0 GB | grows with N, heavily |
| Today's text, words only, one call a UA | 103 calls, 13.2 KB | 10,003 calls, 1.28 MB | 1,000,003 calls, 128 MB | the fallback of PKR-0002 |
| A pass of 1,024 words a read over fixed ordinals | 103 calls, 13.2 KB | 1,027 calls, 131 KB | 1,027 calls, 131 KB | a rotation seen after up to 1 / 10 / 977 reads |
| **Words in batches of 1,024, one hash each (recommended)** | 1 call, 33 B | 10 calls, 330 B | 977 calls, 32.2 KB | meets R-a to R-e; no contract change; the request carries 32 B a UA (3.3 KB, 320 KB, 32 MB) |
| A rotation list in the registry, read by its tail | 1 call, 32 B | 1 call, 32 B | 1 call, 32 B | set aside (§4): a registry change |
| Version fixed in the step-A record | 0 | 0 | 0 | **refused**: can lose a payout |

In every row but the first: **plus 3 calls and 20,033 B for each entry not yet held**, a rotation's or that of a UA
new to the set (and, in the recommended row, the words of each batch whose hash moved: 131 KB, in 8 calls where
EIP-170 holds, §4), and **once, at a first scan or a restore, the entries of all**: 309 calls and 2.06 MB, 30,009
calls and 200 MB, 3,000,009 calls and 20.0 GB (§6).

**The rejected ways.** A fixed public set read at build time fails R-b whatever the set: the read and its time say
that a build is under way. Keys kept only in the wallet's data fail R-e. The version fixed in the step-A record can
lose a payout: an `msig`'s key version is fresh output held by an operator, not derived from a seed, so a credit
under a superseded version can be lost for good; it also needs an exception to an owner rule.

## 4. The batch, and the feed set aside

**The call.** A stateless `eth_call` at the pin's block hash with no `to`: creation code that holds the batch's UAs,
calls the token's registry view of §1 for each, requires each call to succeed with 128 B, and returns **one zero
byte**, then the `keccak256` of the words in order; with a flag, the zero byte, then the words themselves. A node
takes what such a call returns as a contract's code, and without the zero byte EIP-3541 refuses a hash that begins
`0xEF`: one batch state in 256, at every honest node. Nothing is deployed or signed. The request holds the token's
registry, its key class and scope and the UAs of the followed set (PKR-0002): public state only.

**Its gas and sizes** [computed from the code at 2,100 gas a cold slot; no fit is claimed, and the plan measures
them, the call run on a real EVM]. On a registry with no predecessor the view reads three slots: about 8,000 gas a
UA, 8.2 M for 1,024, and about 0.6 M for the creation code (32 B a UA, 33 KB, under EIP-3860's 49,152 B). Each
generation the walk crosses adds calls and a slot, and a home may walk the line again (`_pqzWhere`, `_pqzAt`): some
60,000 to 110,000 a UA on a line of 16, against an `eth_call` cap of 50 M or 100 M, or 2^24 where EIP-7825's bound
is applied to calls. The words form answers 128 B a UA as code: it pays the code deposit (200 gas a byte; 1,530
under EIP-8037) and meets the code-size limit (24,576 B by EIP-170: 191 UAs), so it runs in smaller batches.

**A node that refuses.** When a node answers a batch with any error of the call (out of gas, the code or the answer
too large, invalid code, creation-code calls refused as such, any other), the reader halves the batch and asks that
node again, by that answer alone, each form apart; a refused batch of one UA is asked of the view plainly, and a
refused plain call is a failed call (PKR-0003). The size a node accepted holds for it for the rest of the read.

**What it reveals.** That the client scans this pool, as today. Step B, which is public; a rebuild after a
rotation is a second public attempt, as today, and a node that served the scan sees it one proof time later. In
its requests, nothing that depends on which record is its own.

**What others can make it cost.** A step A may name any UA with a usable key, and a record left pending keeps that
UA in every wallet's followed set: 32 B of request a read, and an entry each time that UA rotates, which costs its
holder a key store. Each record costs its sender a proof and about 13.5 M gas
(`runs/2026-12-05-pqz-pool-l2-e2e-summary.txt`, `OFFCHAIN` step A, design set: 12,063,640 regular, 1,468,800 state).

**The feed set aside.** An append-only list in the registry for each key scope, to which the registry appends a UA
where its `current` strictly rises, read by its tail, costs one call and 32 B a read whatever N is. It needs a new
registry generation, list views on the walked interface (CTR-UA-0072), a slot for each rotation, cursors, and rules
for what a tail does not show. The batch equals it up to N = 1,021 and stays within 98 calls and 3.2 MB of request a
read up to N = 100,000, records that cost those who leave them 1.35 × 10^12 gas. The feed would pay where that many
payouts pend in ordinary use; PKR-0001 and PKR-0003 to PKR-0006 would stand unchanged.

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A key entry is kept by version and pointer and read once, by a scan.** An entry is
named by the token's registry, through which it is always read, the key class and scope, the UA, and the version and
pointer its word gives. It has two **parts**, read and kept apart: the key bytes with `pqzKeyHash` and, on an
opening scope, the opening KEM key with `openKemHash`. A stored version never changes (§1), so a part is read once
and kept, **with the evidence of the read that returned it: a later word never replaces it**; a word with another
pointer at a held version names another entry, which is read. Only a scan's own read makes a kept part, never a
payment request's bundle or another operation's read, and nothing is carried across registry lines.
*Test:* two reads with no rotation fetch no key bytes; a rotation fetches one entry; an entry of another registry
address, or of the other key class at scope 0, with the same UA and version is not reused; a payer holding a
recipient's bundle, and one that read the seller's key for its own step A, make the reads of a wallet that holds
none; bytes taken from node B, the same version confirmed later by node A's word, B removed: the entry fails
PKR-0003's comparison; node A's false pointer at version 3, then honest node B's word: one entry read, step B lands.
Mutants: the cache named without the registry; without the class; without the pointer; the bundle or another
operation's read counted as an entry; the bytes' evidence overwritten by the word's.

<a id="PKR-0002"></a>**PKR-0002 — The words of the followed set are asked at every scheduled read** (R-b, R-c). The
**followed set** of a pin is public state: the recipient of every step-A record pending at it, the active auditor,
and the auditor of every epoch that a pending step-A record or an unlanded link names. At each scheduled read, at
its pin, the reader asks the current word of **every** UA of that set, in the set's order by UA, in batches by §4's
call (the batch's hash, then the batch's words where the hash differs from that of the words it holds for that
batch's UAs). It then reads, at the pin, every part it does not hold of the entry each word names; a word that
states no key is kept as that, and is asked again like every other. A refused batch is halved by the node's answer
alone (§4). Every wallet over the same pages makes the same requests of the same node, whatever it owns.
*Test:* a recording node, a wallet that owns a pending record and one that does not: equal traces at a first scan,
at ten quiet reads (one call of 33 B each), after the owned record's recipient rotated, after an unrelated UA of the
set rotated or joined it; a batch whose hash begins `0xEF`, on a real EVM: answered; the auditor replaced twice
between two reads by UAs that never rotated, a step A under the middle epoch: both entries read, the link and step B
land; a public withdraw's link under epoch 0, its auditor replaced, then rotated, before the link lands: the entry
read, the link lands; a recipient named, consumed, rotated while unnamed and named again: its new entry read; an
own-key token's first auditor with no key at the first scan, its version 0 stored later: the next read brings the
entry; a UA whose key sits in a holder generation without a home; a node that refuses 1,024, then 512, and one that
refuses creation code: the same UAs in the same order, the two wallets' traces equal at each. Mutants: the word
asked only for the wallet's own record; only for UAs the previous set did not hold; an absence kept as final; the
batch halved by what the wallet holds; the zero byte dropped; the epochs taken from step-A records only; the
registry's generations read apart from the token's view.

<a id="PKR-0003"></a>**PKR-0003 — Evidence is kept for every answer a build uses, checked when a scan opens and,
locally, before every build** (R-a). A pin's read is made of **units**, each one complete answer under the
decryption-read policy in force ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the **scan unit** (the pages,
the token's registry, key class, scope and opening flag, its auditor assignment and epochs), which commits whole or
not at all; the **word unit** (the words of the followed set); and one unit for each **part** of an entry read, the
key and the opening KEM key apart. A unit is one node's whole answer or the agreeing group's equal whole answer
(CLI-RPC-0005), every unit of a pin from the same node or group, never filled from another endpoint's partial
answer; it is recorded with the chain, the pin's final block hash and that evidence
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form). An absence the source states is
an answer; a failed call, a timeout or a disagreement is none and leaves that part missing (PKR-0005). When a scan
opens, on its public schedule, **everything kept** is checked: the pin's checkpoint is canonical, the recorded
evidence satisfies the policy in force now (an answer of one node does not satisfy a policy that has since become
the majority option, though that node is still eligible), and the bytes hash to the recorded hashes. One failure
starts the scan's reread from position 0, the same in every wallet under that policy, never a read of one entry.
**Before it seals to a key, a build makes the same comparison, locally, for every answer it uses:** the token's
registry, class and scope, the record or assignment that names the UA, the word that names the version and pointer,
and each part it seals to. If one fails, nothing is sealed under it until a scheduled scan's opening check has
passed for it or the reread has replaced it. No request is made because of it.
*The limit, claimed as it is:* the evidence is the source's word. A lying node read alone, or a whole agreeing
group, can substitute an opening KEM key undetected (§1), substitute a PQZ key or an auditor assignment (refused on
chain, after the ciphertexts were handed over) or withhold, and what it substituted stands until it leaves the list,
the policy changes or the UA rotates. No more is claimed.
*Test:* the source of an entry leaves the eligible list, or the policy changes from one node to the majority option
at an unchanged block: everything it answered fails at the next scan's opening, with equal traces in a wallet that
owns a record and in one that does not; **in the interval before that scan** a withdraw with its step B and one with
the link seal nothing and send zero requests; the same when only the source of the assignment that named an auditor,
or of the token's registry, left, the auditor's entry being another node's; under failover a node added to the list
stops nothing, and a fourth node added to an agreement of two of three fails it; one node of three substituting the
opening KEM key is outvoted or the read ends `EndpointNoMajority`; three nodes whose entry answers share no complete
equal part between an agreeing pair commit none, and the part such a pair does share commits; the stated limit
pinned, a single eligible node substituting it is **not** refused. Mutants: eligibility of the source in place of
the policy's evidence; a read made at use; the entry alone compared; agreement taken per field of a unit.

<a id="PKR-0004"></a>**PKR-0004 — What step B is built from, and what this note adds to its rebuild** (R-b, R-d). A
step B is built from the first bundle until its step-A record is in a committed scan; every later build uses the
held entries the current words of its recipient and epoch auditor name. The rules on an attempt's expiry, its retry
and the next relayer stand (PQP-0091 to PQP-0093, PQP-0116, NODE-JOB-0031): a pending step B is proved again until
it lands. This note adds one cause: at each scheduled scan the wallet compares, for each step B or link it owes, the
keys it holds with those the pending attempt was built with, and rebuilds when the UA or pointer differs or its held
version is newer. That rebuild never starts from a relayer's answer, a job status, a verifier's refusal or a
refusal's block, and the wallet makes no call to learn a cause. **A link waits for the key part of its epoch
auditor's entry alone, never an opening KEM key**; a public payout to a native address needs no recipient entry.
*Test:* the recipient rotates after a grouped step A and step B were sent: the node ends the old step B as today
(`POOL_REPROVE`), the next scheduled read brings the word and the entry, the rebuilt step B lands and the recipient
spends it; the auditor's rotation alike, and the auditor replaced before step A landed (another UA at a lower
version); a relayer answering `KeyReused` or a far block for a good payout starts no key read; a step B past its
block bound with no key moved, and a restored wallet with no attempt at all, land by the existing rules; a bundle
newer than the held entry, before the record is in a committed scan, is not rebuilt downwards; on an opening scope
the auditor's opening KEM key unreadable at every read: a public withdraw's link lands. Mutants: a rebuild started
by the job's error; a read made after a refusal; the key comparison made the only cause of a new proof; "differs" in
place of "newer"; the UA left out of the comparison; a link held for the opening part.

<a id="PKR-0005"></a>**PKR-0005 — One part's failure holds only what uses it; waiting has a name and no deadline**
(R-d, R-c). A part that could not be read is recorded missing for its UA; the scan commits without it, and **the
next scheduled read starts at the next node or agreeing group of the list**. Operations that do not use the part go
on; those that do wait, and no superseded entry of that UA is used while its replacement is missing. A wait shows
its cause, the party named only where the answer establishes it: "waiting for a new key of the recipient or of the
auditor" (their held keys are equal); "waiting for a usable opening key of" the party whose opening KEM key the
sealer refuses; "waiting on the verifier" where its refusal stands
([PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)). A party that stores no new key leaves the payout pending,
not lost.
*Test:* an unrelated recipient's entry unavailable: a link and another payout of the same scan complete, and both
wallets of PKR-0002's test ask it again; a first node that serves the scan and never that entry, an honest second
node: the next read starts at the second and step B lands; under the majority option the pair that fails it is not
chosen twice running; a rotated recipient whose new entry is missing: no step B at the old version; `KeyReused`
shown by equal bytes, the auditor rotates, step B lands with no message between the parties; an opening KEM key the
sealer refuses: that party named, step B after its rotation; a verifier refusing the auditor's key: the recipient is
not named. Mutants: the scan's commit held for a missing part; the same node first each time; the old entry used
while the new one is missing; the recipient named for every wait.

<a id="PKR-0006"></a>**PKR-0006 — A first scan and a restore** (R-e, R-c). A scan from position 0 reads every page,
then the words and the entries of the followed set by PKR-0002. It need not end at one pin: it continues at later
pins in bounded batches by the long-read rule ([PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change,
[ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056), ARCH-POS-0031). An entry read at an earlier pin stands (its
version's bytes never change), and the scan commits at the pin at which the words of **that pin's whole followed
set** were asked and every part of every word's entry is held or recorded missing. **That word pass is not spread
over pins:** N / 1,024 calls at one pin, N where the node refuses the batch, and a source that cannot serve it in
one pin's life counts as failed by that rule, an honest one too. The parts not yet held count as its outstanding
work. The scan needs nothing the wallet kept: no bundle, and no waiting state that the entries do not give again.
*Test:* the store deleted and restored from the mnemonic before step A is final, after it, with a link pending,
after the recipient rotated, and with equal keys: step B lands or the same state is shown; a pass over five pins,
the source dropping each pin's state, nothing appended: it finishes, no source failed; in such a pass a recipient
rotates after its entry was read, a pending recipient becomes the auditor while its record is consumed, and a busy
payee's records are each consumed before the pass reaches them with a newer one pending: every UA of the last pin's
set has its current entry at the commit; the trace equals that of a restored wallet that owns nothing; a source
serving half a pin's word pass: failed, the next taken. Mutants: the words asked for the first pin's set only; the
pass restarted at each new pin; a commit with a followed UA neither held nor missing; two pins' words joined.

## 6. Open points

1. **The first bundle** (PKR-0004) carries no source evidence; it is PQP-0092's rule, not changed here.
2. **A step-A record has no deadline: an accepted cost.** The entries of all at a first scan (20.0 GB at a million
   pending records) are paid in every way that keeps R-b, and so is the commit pin's word pass (PKR-0006), which
   only the feed of §4 bounds: past the N a source serves in one pin's life no scan commits. A cap on a pool's
   unconsumed step-A records would bound both and turn the cost into a refusal others can cause; it is not proposed.

## 7. The taxed step B and the Zether pool

The taxed step B ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions at the same
scope, read by the same view; its step-A record names the seller alone, and which further UAs join the followed set
is that spec's to say. The Zether pool has no two-step withdraw and no pending payout whose key can change.

## 8. What taking this in would move (not edited by this note)

- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause and the active
  auditor's read, by PKR-0001 to PKR-0006; also row 47 of the [overview](2026-11-30-pqz-anonymity.md)'s list and the
  taxed spec's "PQP-0092's reads for a pending record … are unchanged".
- [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117): the open point of its long-read Change, narrowed to one
  pin's word pass, not closed; its failed source reads with PKR-0005's commit without a missing part, its
  outstanding work gains PKR-0006's count, "the registry records accepted from the last pin only" reads with
  PKR-0006's standing entries, its note states gain PKR-0005's waits, and its scan's time may not follow what the
  wallet owes.
- [PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)'s row for `STATEMENT_MISMATCH` and `STATEMENT_VIEW_REVERTED`:
  for a step B and a link the chain is read again by the next scheduled scan (PKR-0004).
- [CLI-RPC-0004](../../clients/scaas-rpc.md#CLI-RPC-0004): a call with no `to`, a halved batch asked again of the
  same node (§4), and the start at the next node after a read that left a part missing (PKR-0005);
  [CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005): an agreeing group named without the pair that failed.
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys", step B's continuation and the scan's schedule.
- Not moved: every contract, the registry and its walked interface among them; PQP-0028, CTR-PQZ-0031, PQP-0091 to
  PQP-0093 and PQP-0116; the node's rules ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031), NODE-JOB-0032).
