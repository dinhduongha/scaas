# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, nothing ruled and nothing built. It changes no other
text: the rules it would move are listed in §8 and stay as written until they are taken into those texts.
**UNAUDITED** design. Date 2026-12-23. PQZ only: the Zether pool has no two-step withdraw (PQZ ≠ Zether; §7).

**Goal.** A wallet that owes a step B or a link must hold the keys that operation encrypts to, without a read that
tells its RPC node which pending record is its own, and without a read that other people's pending records make
heavy.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A
step-A record has no deadline, so that read is not bounded by what the chain appended: the open point of
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change.

**The recommendation.** No contract changes. At each scheduled read the wallet asks the **current word** of every
UA that public state says a pending obligation may need, through the token's own registry view, about 1,024 UAs in
one stateless `eth_call` that answers 32 B; it reads key bytes only where a word changed. Nothing is asked of the
owner but the choice between this and the feed that was set aside (§4).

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
| R-b | What is asked, when and how often depends on public inputs alone, a failed attempt included |
| R-c | With an honest source in the list it always finishes: bounded steps, none that grows without a public count |
| R-d | Each operation waits only for the keys it uses |
| R-e | A wallet restored from its seed at any point between step A and step B still gets there |

## 3. The ways compared

`N` pending records, taken as `N` distinct recipients (the worst case); 3 auditors. Key bytes are kept by version
and read once in every row but the first (PKR-0001), so what repeats is the words. One **entry** is 3 calls and
20,033 B of key payload on an opening scope at `n2304-kmax4096` (key 18,432 B; its word and the ABI framing left
out). The figures are calls and answer bytes for one read with no change since the last one; RPC encoding, the
token's own state read and local hashing are left out, the same in every row. Arithmetic, nothing measured.

| Way | N = 100 | N = 10,000 | N = 1,000,000 | Verdict |
|---|---|---|---|---|
| Today's text as written (entries of all, every read) | 309 calls, 2.06 MB | 30,009 calls, 200 MB | 3,000,009 calls, 20.0 GB | grows with N, heavily |
| Today's text, words only, one call a UA | 103 calls, 13.2 KB | 10,003 calls, 1.28 MB | 1,000,003 calls, 128 MB | the fallback of PKR-0002 |
| A pass of 1,024 words a read over fixed ordinals | 103 calls, 13.2 KB | 1,027 calls, 131 KB | 1,027 calls, 131 KB | a rotation seen after up to 1 / 10 / 977 reads |
| **Words in batches of 1,024, one hash each (recommended)** | 1 call, 32 B | 10 calls, 320 B | 977 calls, 31.3 KB | meets R-a to R-e; no contract change; the request carries 32 B a UA (3.3 KB, 320 KB, 32 MB) |
| A rotation list in the registry, read by its tail | 1 call, 32 B | 1 call, 32 B | 1 call, 32 B | set aside (§4): a registry change |
| Version fixed in the step-A record | 0 | 0 | 0 | **refused**: can lose a payout |

In every row but the first: **plus 3 calls and 20,033 B for each UA whose word changed** (and, in the recommended
row, the 131 KB of words of its batch), and **once, at a first scan or a restore, the entries of all**: 309 calls
and 2.06 MB, 30,009 calls and 200 MB, 3,000,009 calls and 20.0 GB (§6).

**The rejected ways.** A fixed public set read at build time fails R-b whatever the set: the read itself and its
time say that a build is under way. Keys kept only in the wallet's data fail R-e. The version fixed in the step-A
record, with step B accepting it, can lose a payout: an `msig`'s key version is fresh output held by an operator,
not derived from a seed, so a credit under a superseded version can be lost for good; it also needs superseded
secrets kept for ever and an exception to an owner rule.

## 4. The batch, and the feed set aside

**The call.** A stateless `eth_call` at the pin's block hash with no `to`: creation code that holds the batch's UAs,
calls the token's registry view of §1 for each and returns the `keccak256` of the words in order; with a flag it
returns the words themselves. Nothing is deployed and nothing is signed. Where the chain's profile names a
multicall contract, that contract carries the same calls. The request holds the token's registry, its scope and
the UAs of the followed set (PKR-0002): public state only.

**Its gas, from the code** [computed at 2,100 gas a cold slot; to be measured in the plan]. On a registry with no
predecessor the view reads three slots (`current`, the key record, the proof hash): about 8,000 gas a UA, 8.2 M for
1,024. Each generation the walk crosses to find the holder adds one slot and one call, about 3,500 (`_holderOf`),
so about 70,000 a UA on a line of 16 where every UA is held at the bottom. A node's `eth_call` cap is commonly 50 M
or 100 M, or 2^24 where EIP-7825's bound is applied to calls: 1,024 UAs fit every one of them on a line of one or
two generations; on the deepest line the lowest cap carries 239, so the halving of the next paragraph ends at 128.
The creation code is 32 B a UA, 33 KB for 1,024, under EIP-3860's 49,152 B.

**A node that refuses.** The batch size is no constant of the wallet's: when a node answers that the call ran out
of gas, or that the code or the answer is too large, the reader halves the batch and asks again, by that answer
alone; when it refuses creation-code calls as such, the reader asks the view plainly, one `eth_call` a UA (the
second row of §3). The UAs asked and their order are the same in either form.

**What it reveals.** That the client scans this pool, as today. Step B, which is public; a rebuild after a
rotation is a second public attempt, as today, and a node that served the scan sees it one proof time later. In
its requests, nothing that depends on which record is its own.

**What others can make it cost.** A step A may name any UA with a usable key, and a record left pending keeps that
UA in every wallet's followed set: 32 B of request a read, and 3 calls and 20,033 B each time that UA rotates,
which costs its holder a key store. Each such record costs its sender a proof and about 13.5 M gas
(`runs/2026-12-05-pqz-pool-l2-e2e-summary.txt`, the `OFFCHAIN` step A at the design set: 12,063,640 regular and
1,468,800 state).

**The feed set aside.** An append-only list in the registry for each key scope, to which the registry appends a
UA where its `current` strictly rises, read by its tail, costs one call and 32 B a read whatever N is. It needs a
new registry generation, list views on the walked interface (CTR-UA-0072), a slot for each rotation, cursors, and
rules for what a tail does not show (a first key, a newly named UA, a pass over several pins). The batch equals it
up to N = 1,021 and stays within 98 calls and 3.2 MB of request a read up to N = 100,000, records that cost those
who leave them 1.35 × 10^12 gas. The feed would pay where that many payouts pend in ordinary use; it can be taken
up then, and PKR-0001 and PKR-0003 to PKR-0006 would stand unchanged.

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A key entry is kept by version and read once.** An entry is named by the
token's registry, through which it is always read, the scope, the UA and the version, and holds the key bytes with
`pqzKeyHash` and, on an opening scope, the opening KEM key with `openKemHash`. A stored version never changes
(§1), so its bytes are read once and kept, **with the evidence of the read that returned them: a later word never
replaces it.** Nothing is carried across registry lines, and a payment request's bundle is never a kept entry.
*Test:* two reads with no rotation fetch no key bytes; a rotation fetches one entry; an entry of another registry
address with the same UA and version is not reused; a payer holding a recipient's bundle makes the reads of a
wallet that holds none; bytes taken from node B, the same version confirmed later by node A's word, B removed:
the entry fails PKR-0003's comparison. Mutants: the cache named without the registry; the bundle counted as an
entry; the bytes' evidence overwritten by the word's.

<a id="PKR-0002"></a>**PKR-0002 — The words of the followed set are asked at every scheduled read** (R-b, R-c).
The **followed set** of a pin is public state: the recipient of every step-A record pending at it, the active
auditor, and the auditor of every epoch that a pending step-A record or an unlanded link names. At each scheduled
read, at its pin, the reader asks the current word of **every** UA of that set, in the set's order by UA, in
batches by §4's call (the batch's hash, then the batch's words where the hash differs from that of the words it
holds). It then reads the entry at the pin of each UA whose word names a version it holds no entry for; a word
that states no key is kept as that, and is asked again like every other. A refused batch is halved by the node's
answer alone. Every wallet over the same pages makes the same requests, whatever it owns. It replaces, in "Which
keys", both "the current key record … at every incremental read while the obligation pends" and the active
auditor's read at every incremental read.
*Test:* a recording node, a wallet that owns a pending record and one that does not: equal traces at a first
scan, at ten quiet reads (one call of 32 B each), after the owned record's recipient rotated, after an unrelated
UA of the set rotated; the auditor replaced twice between two reads by UAs that never rotated, a step A under
the middle epoch: both entries read, the link and step B land; a recipient named, consumed, rotated while unnamed
and named again: its new entry read; an own-key token's first auditor with no key at the first scan, its version
0 stored later: the next read brings the entry; a UA whose key sits in a holder generation without a home; a node
that refuses 1,024, then 512, and one that refuses creation code: the same UAs in the same order, equal traces.
Mutants: the word asked only for the wallet's own record; only for UAs the previous set did not hold; an absence
kept as final; the batch halved by what the wallet holds; the registry's generations read apart from the token's
view.

<a id="PKR-0003"></a>**PKR-0003 — Evidence is kept for every answer a build uses, checked when a scan opens and,
locally, before every build** (R-a). A pin's read is made of **units**, each one complete answer under the
decryption-read policy in force ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the **scan unit** (the pages
and the token's auditor assignment and epochs), which commits whole or not at all; the **word unit** (the words of
the followed set); and one **entry unit** for each entry read. A unit is one node's whole answer or the agreeing
group's equal whole answer ([CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005)), every unit of a pin from the
same node or group, never filled from another endpoint's partial answer; it is recorded with the chain, the pin's
final block hash and that evidence
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form). An absence the source states is
an answer; a failed call, a timeout or a disagreement is none and leaves that entry missing (PKR-0005). When a
scan opens, on its public schedule, **everything kept** is checked: the pin's checkpoint is canonical, the
recorded evidence satisfies the policy in force now (an answer of one node does not satisfy a policy that has
since become the majority option, though that node is still eligible), and the bytes hash to the recorded hashes.
One failure starts the scan's reread from position 0, the same in every wallet under that policy, never a read of
one entry. **Before it seals to a key, a build makes the same comparison, locally, for every answer it uses:** the
record or assignment that names the UA, the word that names the version, and the entry. If one fails, nothing is
sealed under it until a scheduled scan's opening check has passed for it or the reread has replaced it. No
request is made because of it.
*The limit, claimed as it is:* the evidence is the source's word. A lying node read alone, or a whole agreeing
group, can substitute an opening KEM key undetected (§1), substitute a PQZ key or an auditor assignment (refused
on chain, after the ciphertexts were handed over) or withhold. No more is claimed.
*Test:* the source of an entry leaves the eligible list, or the policy changes from one node to the majority
option at an unchanged block: everything it answered fails at the next scan's opening, with equal traces in a
wallet that owns a record and in one that does not; **in the interval before that scan** a withdraw with its step
B and one with the link seal nothing and send zero requests; the same when only the source of the assignment that
named an auditor left, the auditor's entry being another node's; a node added to the list stops nothing; one node
of three substituting the opening KEM key is outvoted or the read ends `EndpointNoMajority`; three nodes whose
entry answers share no complete equal entry between an agreeing pair commit none, and the entry such a pair does
share commits; the stated limit pinned, a single eligible node substituting it is **not** refused. Mutants:
eligibility of the source in place of the policy's evidence; a read made at use; the entry alone compared;
agreement taken per field of a unit.

<a id="PKR-0004"></a>**PKR-0004 — What step B is built from, and what this note adds to its rebuild** (R-b, R-d).
A step B is built from the first bundle until its step-A record is in a committed scan; every build after that
uses the held current entries of the record's recipient and epoch auditor. The existing rules on an attempt's
expiry, its retry and the next relayer stand unchanged
([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091) to PQP-0093,
[PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116), NODE-JOB-0031): a pending step B is proved again until it
lands. This note adds one cause: at each scheduled scan the wallet compares, for each step B or link it owes, the
keys it holds with those the pending attempt was built with, and rebuilds when the UA differs or its held version
is newer. That rebuild never starts from a relayer's answer, a job status, a verifier's refusal or a refusal's
block, and the wallet makes no call of its own to learn a cause. A link waits for its epoch auditor's entry alone;
a public payout to a native address for no recipient entry.
*Test:* the recipient rotates after a grouped step A and step B were sent: the node ends the old step B as today
(`POOL_REPROVE`), the next scheduled read brings the word and the entry, the rebuilt step B lands and the
recipient spends it; the auditor's rotation alike, and the auditor replaced before step A landed (another UA at a
lower version); a relayer answering `KeyReused` or a far block for a good payout starts no key read; a step B past
its block bound with no key moved, and a restored wallet with no attempt at all, land by the existing rules; a
bundle newer than the held entry, before the record is in a committed scan, is not rebuilt downwards. Mutants: a
rebuild started by the job's error; a read made after a refusal; the key comparison made the only cause of a new
proof; "differs" in place of "newer"; the UA left out of the comparison.

<a id="PKR-0005"></a>**PKR-0005 — One entry's failure holds only what uses it; waiting has a name and no
deadline** (R-d, R-c). An entry that could not be read is recorded as missing for its UA; the scan commits
without it, and **the next scheduled read starts at the next node or agreeing group of the list**, every unit of
it there. Operations that do not use the entry go on; those that do wait, and no superseded entry of that UA is
used while its replacement is missing. A wait is shown by its cause, the party named only where the answer
establishes it: "waiting for a new key of the recipient or of the auditor" (their held key bytes are equal);
"waiting for a usable opening key of" the party whose opening KEM key the sealer refuses; "waiting on the
verifier" where its refusal stands ([PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)). The next read brings a
new key like any other, and a party that never stores one leaves the payout pending, not lost. There is no bundle
and no second hand-off.
*Test:* an unrelated recipient's entry unavailable: a link and another payout of the same scan complete, and both
wallets of PKR-0002's test ask it again; a first node that serves the scan and never that entry, an honest second
node: the next read starts at the second and step B lands; under the majority option the pair that fails it is
not chosen twice running; a rotated recipient whose new entry is missing: no step B at the old version;
`KeyReused` shown by equal bytes, the auditor rotates, step B lands with no message between the parties; an
opening KEM key the sealer refuses: that party named, step B after its rotation; a verifier refusing the
auditor's key: the recipient is not named. Mutants: the scan's commit held for a missing entry; the same node
first each time; the old entry used while the new one is missing; the recipient named for every wait.

<a id="PKR-0006"></a>**PKR-0006 — A first scan and a restore** (R-e, R-c). A scan from position 0 reads every
page, then the words and the entries of the followed set by PKR-0002. It need not end at one pin: it continues at
later pins in bounded batches by the long-read rule ([PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s
Change, [ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056), ARCH-POS-0031). An entry read at an earlier pin
stands (its version's bytes never change), and the scan commits at the pin at which the words of **that pin's
whole followed set** were asked and every word's entry is held or recorded missing. The followed UAs whose entry
is not yet held count as that rule's outstanding work. It needs nothing the wallet kept: no bundle, and no
waiting state that the entries do not give again.
*Test:* the store deleted and restored from the mnemonic before step A is final, after it, with a link pending,
after the recipient rotated, and with equal keys: step B lands or the same state is shown; a pass over five pins,
the source dropping each pin's state, nothing appended: it finishes, no source failed; in such a pass a
recipient rotates after its entry was read, a pending recipient becomes the auditor while its record is consumed,
and a busy payee's records are each consumed before the pass reaches them with a newer one pending: every UA of
the last pin's set has its current entry at the commit; the trace equals that of a restored wallet that owns
nothing. Mutants: the words asked for the first pin's set only; the pass restarted at each new pin; a commit
with a followed UA neither held nor missing.

## 6. Open points

1. **The first bundle** (PKR-0004) is PQP-0092's rule and is not changed here; it carries no source evidence. It
   belongs to that rule.
2. **Figures**: the view's gas for each line depth and the batch that fits each node cap are to be measured in
   the plan; §4's are computed.
3. **A step-A record has no deadline: an accepted cost.** The entries of all at a first scan (20.0 GB at a million
   pending records) are paid in every way that keeps R-b; PKR-0006 lets such a scan finish and does not shorten
   it. The smallest rule that would bound it, a cap on a pool's unconsumed step-A records, turns the cost into a
   refusal others can cause; it is not proposed.

## 7. The taxed step B and the Zether pool

The taxed step B ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions at the
same scope, read by the same view. Its step-A record names the seller alone: which further UAs join the followed
set is that spec's to say. The Zether pool gains nothing from it: it has no two-step withdraw and no pending
payout whose key can change.

## 8. What taking this in would move (not edited by this note)

- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause and the active
  auditor's read, by PKR-0001 to PKR-0006; the texts that restate them: row 47 of the
  [overview](2026-11-30-pqz-anonymity.md)'s list and the taxed spec's "PQP-0092's reads for a pending record …
  are unchanged".
- [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117): the open point of its long-read Change, closed; its
  outstanding work gains PKR-0006's count, and "the registry records accepted from the last pin only" reads with
  PKR-0006's standing entries; its note states gain PKR-0005's three waits.
- [CLI-RPC-0004](../../clients/scaas-rpc.md#CLI-RPC-0004): a call with no `to`, and the start at the next node
  after a read that left an entry missing (PKR-0005).
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys" and step B's continuation.
- Not moved: every contract, the registry and its walked interface among them; PQP-0028, CTR-PQZ-0031, PQP-0091
  to PQP-0093 and PQP-0116; the node's rules ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031),
  NODE-JOB-0032).
