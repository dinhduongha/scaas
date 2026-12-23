# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, nothing built. It changes no other text: the rules it would
move are listed in §8 and stay as written until they are taken into those texts. The owner ruled 2026-12-23 that a
registry change is normal while nothing is deployed, so the registry's rotation feed is part of the recommendation.
**UNAUDITED** design. Date 2026-12-23. PQZ only: the Zether pool has no two-step withdraw (PQZ ≠ Zether; §7).

**Goal.** A wallet that owes a step B or a link must hold the keys it encrypts to, without a read that tells its RPC
node which pending record is its own, and without a read that other people's pending records make heavy.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A step-A
record has no deadline, so that read is not bounded by what the chain appended: the open point of
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change.

**The recommendation.** The registry keeps, for each key scope, an append-only **list** of the UAs whose current key
word it wrote (PKR-0007, §4). At a scheduled read the wallet takes each list's tail since its cursor, one call and 32 B
when nothing was appended, and asks again the **current word** of each UA a tail names among those that public state
says a pending obligation may need. It asks the words of all of them, about 1,024 UAs in one stateless `eth_call`, only
where no cursor serves: a first scan, a restore, a tail longer than that set, a length below its cursor. It reads key
bytes only where a word names an entry it does not hold. No token and no pool changes.

## 1. What the two operations read (BUILT in the contract; read 2026-12-23)

- **Step A** (`PqzPoolWithdrawLib.checkStepA`, `spendStepA`) fixes the recipient and the auditor epoch in its record. It
  checks that the recipient holds a usable key of the token's class; it records no key version.
- **Step B** (`checkStepB`, `spendStepB`) encrypts to the recipient's key and, with the auditor copy, to the key of the
  record's epoch auditor. `recipientKeyVersion` must be the recipient's **current** version at the token's scope, else
  `StaleKeyVersion` ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028); CTR-PQZ-0031: credits go to `current`).
  The auditor's key is the current one of the epoch's auditor.
- **The link** ([PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036)) encrypts to the epoch auditor's key alone. A
  linked public withdraw to a native address uses no recipient key at all.
- **On an opening scope** step B also seals to the recipient's opening KEM key and, with the auditor copy, to the
  auditor's. The contract checks an opening's length and hash only
  ([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)), so a substituted opening KEM key destroys the
  credit for its recipient and shows it to the substitute.
- **Refusals of step B that only a registry write clears:** `KeyReused` (the recipient's current key bytes equal the
  epoch auditor's; a new key of either clears it) and, on `OFFCHAIN`, a key the verifier refuses, the recipient's or the
  auditor's (PQP-0028; a new key of that party clears it, or, at version 0, its proof once stored). **A limit of the
  contract, older than this note:** at scope 0 a key of another set than the registry's build never moves `current`
  (`UARegistryAuxLib.sol:584`, `:597`), so there no new key clears either refusal.
- **One view answers what the token reads.** Every current key read of a token goes through `PqzCore._keyOf`: its
  registry's `pqzKeyOf(ua)` (`PRECOMPILE`) or `pqzScopedKeyOf(ua, scope)` (`OFFCHAIN`, scope 0 or the token). The answer
  is the **word**: version, pointer, proof hash, proven flag, 128 B. The registry forwards it itself to the generation
  that holds the UA's key, its home or its holder where it has none (`_pqzWhere`). A stored version's bytes are written
  once (`_scopedNext` and `_pqzNext` accept `latest + 1` only), the first auditor of an own-key token may have no key
  when the token is created (`PqzStateLib.sol:161-164`), and every PQZ key is 16,384 B or more (`_pqzKeyHash`).
- **A word's fields are written in two kinds of place.** The store of a version-0 key (`register`, `setPqzKey` and
  `setPqzScopedKey` at version 0) writes the pointer and proof hash that the word shows while `current` is 0. The
  writers of `current`, `UARegistryRegLib._pqzCurrent` and `UARegistryAuxLib._scopedCurrent`, run once for a version, at
  its proof, and return on `version < current`: `current` never goes down, and version 0's proof passes on equality and
  sets `proven` where a verifier is.

## 2. Requirements

| | Requirement |
|---|---|
| R-a | Every answer a build uses carries its own authenticated block and source evidence and is used only under the decryption-read policy in force |
| R-b | What is asked, when and how often depends on public inputs alone, a failed attempt included; the app calls the scan at times that do not follow what the wallet owes |
| R-c | With an honest source that serves more than the chain appends in one pin's life and what those appends bring (PQP-0117's bound) it always finishes, whatever N is: bounded steps, every pass with a fixed upper end |
| R-d | Each operation waits only for the keys it uses |
| R-e | A wallet restored from its seed at any point between step A and step B still gets there |

## 3. The ways compared

`N` pending records, taken as `N` distinct recipients; 3 auditors. Key bytes are kept by version and read once in every
row but the first (PKR-0001), so what repeats is the words. One **entry** is, beside its word, 2 calls and 20,033 B of
key payload on an opening scope at `n2304-kmax4096`: the key's 18,432 B at the word's pointer and `pqzOpenKemAt`'s 1,601
B, both hashes computed locally. The figures are calls and answer bytes for one quiet read on a line of one registry
generation (the feed's call is one a generation, at most 16); RPC encoding, the token's own state read and local hashing
are left out of every row. Arithmetic only.

| Way | N = 100 | N = 10,000 | N = 1,000,000 | Verdict |
|---|---|---|---|---|
| Today's text as written (the word and the entry of all, every read) | 309 calls, 2.08 MB | 30,009 calls, 202 MB | 3,000,009 calls, 20.2 GB | grows with N, heavily |
| Today's text, words only, one call a UA | 103 calls, 13.2 KB | 10,003 calls, 1.28 MB | 1,000,003 calls, 128 MB | what a node that refuses every batch is asked (§4) |
| Words of all in batches of 1,024, one hash each, at every read | 1 call, 33 B | 10 calls, 330 B | 977 calls, 32.2 KB | no contract change; the request carries 32 B a UA; the pass at the commit's pin grows with N, so R-c fails past what a source serves in one pin's life |
| **The registry's lists read by their tails; the row above where no cursor serves (recommended)** | 1 call, 32 B | 1 call, 32 B | 1 call, 32 B | meets R-a to R-e; a registry change (§4) |
| Version fixed in the step-A record | 0 | 0 | 0 | **refused**: can lose a payout |

In every row but the first: **plus 2 calls and 20,033 B for each entry not yet held**, a rotation's or that of a UA new
to the set. In the recommended row also 32 B for each word anyone appended at that scope, and one batch call for the
words of the followed UAs a tail names. **Once, at a first scan or a restore:** the entries of all (206 calls and 2.06
MB, 20,006 calls and 200 MB, 2,000,006 calls and 20.0 GB; §6) and the words of all, a hash call for each batch and its
words in calls of 128 where EIP-170 holds (2, 89 and 8,790 calls, the refused probes of §4 apart), spread over pins
(PKR-0006).

**The rejected ways.** A fixed public set read at build time fails R-b whatever the set: the read and its time say that
a build is under way. Keys kept only in the wallet's data fail R-e. The version fixed in the step-A record can lose a
payout: an `msig`'s key version is fresh output held by an operator, not derived from a seed, so a credit under a
superseded version can be lost for good; it also needs an exception to an owner rule. The lists read from the two
`current` events fail R-c where logs are not served, and a withheld log cannot be told from none.

## 4. The registry change, and the batch call

**The lists.** Each registry generation keeps an append-only list of UAs for its registry key and one for each scope
(scope 0 and each token), and appends a UA in the places of §1 that write a field its current word reads (PKR-0007). So
a UA whose word changed between two blocks is in a tail between them; a UA in a tail may have the word it had. A token
reads one key class at one scope, its recipients' and its auditors' alike, so its wallets read one list in each
generation, never another token's rotations.

**The change, exactly.**

- **Storage:** two entries after slot 30 of the registry's layout, arrays in the shape of `payKemList` (29): at slot 31
  a `bytes32[]` for the registry key, at slot 32 one for each scope. One word an append.
- **Views:** for each of the two, the length and a range from a start, at most 1,024 words whatever is asked, in the
  shape of `uaCount` and `uaPage`. They answer this generation's list alone. The SDK calls them on predecessors, so the
  four join the walked interface and a constructor's probe of a predecessor asks both lengths (CTR-UA-0072). **Ruled
  (owner 2026-12-23):** its pin moves, 55 entries to 59.
- **Events:** none. `UAPqzKeyCurrent`, `UAPqzScopedKeyCurrent` and the key stores' events already mark every append.
- **Generation:** the lists come with the registry's next build. Nothing is deployed and every chain is test-only and
  reset, so every line starts with them, and the probe refuses a predecessor without them.
- **Gas for each rotation** [computed, not measured; the plan measures]: one new word, 97,920 state gas, and about
  24,200 regular (two cold slots at 2,100, two first writes at 10,000 by EIP-8038): 0.37 % of the 32,748,646 that a
  scoped key store measures (`setPqzScopedKey`, class 2, version 0, `n2304-kmax4096`: 1,336,216 regular, 31,412,430
  state; `smartcontracts/evm/runs/2026-11-13-pqz-three-keys-step3/summary.txt`). A list's first append also creates its
  length word (195,840 state gas), and a first key appends twice, at its store and at its proof.
- **Size:** the appends add code to `UARegistryRegLib` (34,517 B) and `UARegistryAuxLib` (35,303 B), both under a line
  of 35,694 B, and the views to `UARegistry` (34,386 B, under its own line of 35,286 B). **Ruled (owner 2026-12-23):** a
  library that would pass its line gives functions to another linked external library, never a `fallback()` route
  ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)), with the sizes before and after in the commit and every contract
  under 131,072 B. **Controller call 2026-12-23, under that ruling (the owner may override):** the same holds for
  `UARegistry`'s own functions past its own line.

**Registry generations.** The word of a UA lives in the generation that holds its PQZ attachment, and the list beside
the word it follows. A token's registry is fixed in its code, so the generations that can answer for it are that
registry and its predecessors, a short public line (at most 16); the reader takes one length and one tail from **each**.
A list only says which UA to ask: the word and the entry are always read through the token's registry. A home that has
not copied version 0 answers it from the holder's record, and a holder without `0x0142` keeps raising its own word for a
UA that a later generation hosts: the holder's appends cover the first, and the second is a tail word that changes
nothing.

**The batch call.** A stateless `eth_call` at the pin's block hash with no `to`: creation code that holds the batch's
UAs, calls the token's registry view of §1 for each, requires each call to succeed with 128 B, and returns **one zero
byte**, then the `keccak256` of the words in order; with a flag, the zero byte, then the words themselves. A node takes
what such a call returns as a contract's code, and without the zero byte EIP-3541 refuses a hash that begins `0xEF`: one
batch state in 256, at every honest node. Nothing is deployed or signed. The request holds the token's registry, its key
class and scope and the UAs asked (PKR-0002): public state only.

**Its gas and sizes** [computed from the code at 2,100 gas a cold slot; no fit is claimed, and the plan measures them,
the call run on a real EVM]. On a registry with no predecessor the view reads three slots: about 8,000 gas a UA, 8.2 M
for 1,024, and about 0.6 M for the creation code (32 B a UA, 33 KB, under EIP-3860's 49,152 B). Each generation the walk
crosses adds calls and a slot, and a home may walk the line again (`_pqzWhere`, `_pqzAt`): some 60,000 to 110,000 a UA
on a line of 16, against an `eth_call` cap of 50 M or 100 M, or 2^24 where EIP-7825's bound is applied to calls. The
words form answers 128 B a UA as code: it pays the code deposit (200 gas a byte; 1,530 under EIP-8037) and meets the
code-size limit (24,576 B by EIP-170: 191 UAs), so it runs in smaller batches.

**A node that refuses.** When a node answers a batch with any error of the call (out of gas, the code or the answer too
large, invalid code, creation-code calls refused as such, any other) or with an answer of another length, the reader
halves the batch and asks that node again, by that answer alone, each form apart; a refused batch of one UA is asked of
the view plainly, and a refused plain call is a failed call (PKR-0003). The size and the form a node accepted hold for
it for the rest of the read.

**What it reveals.** That the client scans this pool, as today, and, by an entry it holds from another pool of the same
registry and does not ask, that pool too. Step B, which is public; a rebuild after a rotation is a second public
attempt, as today, and a node that served the scan sees it one proof time later. In its requests, nothing that depends
on which record is its own.

**What others can make it cost.** A word of a list (32 B for each reader of that scope) costs its writer a key store or
a proof: at most three words for one stored key of 16,384 B or more, the host's copy counted. A reader takes a tail up
to the length at its pin, so a flood lengthens one read by a known amount and never moves its end; a tail longer than
the followed set at a read's first pin is not read at all (PKR-0002). A step A may name any UA with a usable key, and a
record left pending keeps that UA in every wallet's followed set: an entry each time that UA rotates, which costs its
holder a key store. Each record costs its sender a proof and about 13.5 M gas
(`runs/2026-12-05-pqz-pool-l2-e2e-summary.txt`, `OFFCHAIN` step A, design set: 12,063,640 regular, 1,468,800 state).

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A key entry is kept by version and pointer and read once, by a scan.** An entry is
named by the token's registry, through which it is always read, the key class and scope, the UA, and the version and
pointer its word gives. It has two **parts**, read and kept apart: the key bytes with `pqzKeyHash` and, on an opening
scope, the opening KEM key with `openKemHash`. A stored version never changes (§1), so a part is read once and kept,
**with the evidence of the read that returned it: a later word never replaces it**; a word with another pointer at a
held version names another entry, which is read. Only a scan's own read makes a kept part, never a payment request's
bundle or another operation's read, and nothing is carried across registry lines.
*Test:* two reads with no rotation fetch no key bytes; a rotation fetches one entry; an entry of another registry
address, or of the other key class at scope 0, with the same UA and version is not reused; a payer holding a recipient's
bundle, and one that read the seller's key for its own step A, make the reads of a wallet that holds none; bytes taken
from node B, the same version confirmed later by node A's word, B removed: the entry fails PKR-0003's comparison; node
A's false pointer at version 3, the UA appended again, then honest node B's word: one entry read, step B lands. Mutants:
the cache named without the registry; without the class; without the pointer; the bundle or another operation's read
counted as an entry; the bytes' evidence overwritten by the word's.

<a id="PKR-0002"></a>**PKR-0002 — At every scheduled read: the tails, then the words they name; the words of all where
no cursor serves** (R-b, R-c). The **followed set** of a pin is public state: the recipient of every step-A record
pending at it, the active auditor, and the auditor of every epoch that a pending step-A record or an unlanded link
names. A followed UA's word is **confirmed** from the pin at which it was answered until a tail read after that answer
names the UA, a read of the words of all begins, or the UA leaves the set. At each scheduled read, at its pin, the
reader takes from every generation of the token's line its list's length and the words from the cursor to that length,
in pages of 1,024, the end fixed at that length; a cursor belongs to one pool's scan, never to a list for all pools. It
then asks, by §4's call, the word of every UA of the pin's followed set that is not confirmed: first those that a tail
read at this pin names or that joined the set at it, then those an earlier pin of the read left, each in the set's order
by UA. Where, at a read's first pin, the tails are longer than the followed set, or a length is below its cursor, it
reads none, takes the lengths as its cursors and asks the words of all (each batch's hash, which answers the words held
for that batch's UAs where it equals theirs, else its words); so does a scan from position 0. It then reads, at the pin,
every part it does not hold of the entry each word names; a word that states no key is kept as that, and its first key
appends (PKR-0007). The cursors move with the scan's commit; a read that one pin does not serve continues by PKR-0006.
Every wallet that scans the same pools, with the same committed pins, the same kept state of the scan (PKR-0005's round
and missing marks included), the same policy and the same answers and failures of its sources, makes the same requests
of the same node, whatever records it owns.
*Test:* a recording node, a wallet that owns a pending record and one that does not, called at the same times though one
owes a step B: equal traces at a first scan, at ten quiet reads (one length call of 32 B a generation), after the owned
record's recipient rotated (one tail word, one word asked, one entry), after a UA outside the set rotated (its tail
word, nothing asked), after 5,000 appends between two reads with a set of 10,000 (five pages, the end at the pin's
length) and with a set of 100 (no tail, the words of all); a set of 100 and 300 appends before a pass's third pin: that
tail read, only the UAs it names asked; 3,000 appends with a set of 2,000, the pin lost after the first batch, a UA of
the second batch having rotated in the tail not read: the commit holds its new word; two pools at scope 0, a UA followed
in the second alone rotates, the first pool's scan reads the tail: the second's still names it; a length committed at
1,000 where it is 10, then an honest node and a rotation: the words of all, the new entry; a batch whose hash begins
`0xEF`, on a real EVM: answered; the auditor replaced twice between two reads by UAs that never rotated, a step A under
the middle epoch, the tails empty: both entries read, the link and step B land; a public withdraw's link under epoch 0,
its auditor replaced, then rotated, before the link lands: the entry read, the link lands; a recipient named, consumed,
rotated while unnamed and named again: its new entry read; an own-key token's first auditor with no key at the first
scan, its version 0 stored later: the next read's tail names it and brings the entry; a UA whose key sits in a holder
generation without a home: the holder's tail names it; a node that refuses 1,024, then 512, and one that refuses
creation code: the same UAs in the same order, the two wallets' traces equal at each; two wallets at the same committed
pin, one whose last read timed out on a part: their next reads differ by PKR-0005's start and the part still missing
alone, each equal to that of a wallet with its history that owns nothing. Mutants: the word asked only for the wallet's
own record; only for UAs a tail names; a tail read in the token's own generation alone; the length read again after the
first page; a long tail read where the set is shorter; the words of all begun again at a later pin of a pass; the batch
halved by what the wallet holds; the zero byte dropped; the epochs taken from step-A records only; the generations'
words read apart from the token's view; a scan called because a step B is owed; a held word left confirmed when the
words of all are asked; a length below its cursor read as an empty tail; an absence kept as final; one cursor a list for
all pools.

<a id="PKR-0003"></a>**PKR-0003 — Evidence is kept for every answer a build uses, checked when a scan opens and,
locally, before every build** (R-a). A pin's read is made of **units**, each one complete answer under the
decryption-read policy in force ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the **scan unit** (the pages, the
token's registry and its line of generations, key class, scope and opening flag, its auditor assignment and epochs, each
list's length and tail), which commits whole or not at all; the **word unit** (the word of each UA asked at the pin,
whatever batches returned them; a batch hash that equals the held words stands for them); and one unit for each **part**
of an entry read, the key and the opening KEM key apart. A unit is one node's whole answer or the agreeing group's equal
whole answer (CLI-RPC-0005), every unit of a pin from the same node or group, never filled from another endpoint's
partial answer; it is recorded with the chain, the pin's final block hash and that evidence
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form). An absence the source states is an
answer, and a length view's revert is the contract's where it is the read's answer (CLI-RPC-0004: the first endpoint's
or the agreeing group's; a later endpoint's moves the read on): that pool is refused by a named error, zero sends.
A failed call, a timeout or a disagreement at a pin the source still serves is none: for a part it leaves that part
missing (PKR-0005), and for a word, a length or a tail it fails the pin's read at that source (PKR-0006). When a scan
opens, on its public schedule, **everything kept** is checked, the cursors included: the pin's checkpoint is canonical,
the recorded evidence satisfies the policy in force now (an answer of one node does not satisfy a policy that has since
become the majority option, though that node is still eligible), and the bytes hash to the recorded hashes. One failure
starts the scan's reread from position 0, the same in every wallet under that policy, never a read of one entry.
**Before it seals to a key, a build makes the same comparison, locally, for every answer it uses:** the token's
registry, class and scope, the record or assignment that names the UA, the word that names the version and pointer, the
scan unit of every pin since that word was answered (their tails keep it confirmed), and each part it seals to. If one
fails, nothing is sealed under it until a scheduled scan's opening check has passed for it or the reread has replaced
it. No request is made because of it.
*The limit, claimed as it is:* the evidence is the source's word. A lying node read alone, or a whole agreeing group,
can substitute an opening KEM key undetected (§1), substitute a PQZ key or an auditor assignment (refused on chain,
after the ciphertexts were handed over) or withhold, a tail's word included, and so learn which client owes that payout,
by a key it gave that client alone or a part it withheld from it; what it did stands until it leaves the list, the
policy changes or the UA's word names another version or pointer; an attempt already sent can still land. No more is
claimed.
*Test:* the source of an entry leaves the eligible list, or the policy changes from one node to the majority option at
an unchanged block: everything it answered fails at the next scan's opening, with equal traces in a wallet that owns a
record and in one that does not; **in the interval before that scan** a withdraw with its step B and one with the link
seal nothing and send zero requests; the same when only the source of the assignment that named an auditor, of the
token's registry, of its line, or of a tail read after the word left, every word and part being another node's; under
failover a node added to the list stops nothing, and a fourth node added to an agreement of two of three fails it; one
node of three substituting the opening KEM key is outvoted or the read ends `EndpointNoMajority`; three nodes whose
entry answers share no complete equal part between an agreeing pair commit none, and the part such a pair does share
commits; under the majority option one node of three refuses 1,024 and answers two batches of 512: the words agree, the
read stands; a token whose registry's length view reverts: the pool refused by name, nothing sent; the first node
timing out, the second's length view reverting, the third answering: the third's answer read; the stated limit
pinned, a single eligible node substituting it is **not** refused. Mutants: eligibility of the source in place of the
policy's evidence; a read made at use; the entry alone compared; the cursors and tails left unchecked; agreement taken
per field of a unit; batch answers compared as returned; a length view's revert that is the read's answer taken as a
failed call; a later endpoint's revert taken as final.

<a id="PKR-0004"></a>**PKR-0004 — What step B is built from, and what this note adds to its rebuild** (R-b, R-d). A step
B is built from the first bundle until its step-A record is in a committed scan; every later build uses the held entries
that the current words of its recipient and, with the auditor copy, of its epoch auditor name. The rules on an attempt's
expiry, its retry and the next relayer stand (PQP-0091 to PQP-0093, PQP-0116, NODE-JOB-0031): a pending step B is proved
again until it lands. This note adds one cause: at each scheduled scan the wallet compares, for each step B or link it
owes whose record is in a committed scan, the parts it holds with those the pending attempt sealed to, and rebuilds when
the UA, the version or a part's hash differs. That rebuild never starts from a relayer's answer, a job status, a
verifier's refusal or a refusal's block, and the wallet makes no call to learn a cause. **A link waits for the key part
of its epoch auditor's entry alone, never an opening KEM key**; a public payout to a native address needs no recipient
entry.
*Test:* the recipient rotates after a grouped step A and step B were sent: the node ends the old step B as today
(`POOL_REPROVE`), the next scheduled read brings the word and the entry, the rebuilt step B lands and the recipient
spends it; the auditor's rotation alike, and the auditor replaced before step A landed, by a UA at a lower version and
by one whose version and part hashes are equal: rebuilt, on an opening scope in the same process, no `SeedReused` (§8,
PQP-0064); an attempt built from the bundle, its record then in a committed scan with nothing rotated: no rebuild,
though the bundle has no pointer; an attempt sealed to a PQZ key or to an opening KEM key, the recipient's, then the
auditor's, and a link sealed to the auditor's PQZ key, that a reread replaced under the same UA, version and pointer:
rebuilt in the same process, no `SeedReused` (§8, PQP-0064); an attempt at a false version 4, the reread's word at 3:
rebuilt; a relayer answering `KeyReused` or a far block for a good payout starts no key read; a step B past its block
bound with no key moved, and a restored wallet with no attempt at all, land by the existing rules; a bundle newer than
the held entry, before the record is in a committed scan, is not rebuilt downwards; on an opening scope the auditor's
opening KEM key unreadable at every read: a public withdraw's link lands; with no auditor copy a step B waits for no
auditor part. Mutants: a rebuild started by the job's error; a read made after a refusal; the key comparison made the
only cause of a new proof; either part's hash left out of the comparison; "newer" in place of "differs" for the version;
the UA left out of the comparison; a link held for the opening part; a step B's `seed_out` without the auditor's UA, or
without its opening KEM keys' hashes.

<a id="PKR-0005"></a>**PKR-0005 — One part's failure holds only what uses it; waiting has a name and no deadline** (R-d,
R-c). A part that could not be read is recorded missing for its UA; the scan commits without it, and **the reads that
leave a part missing go round the eligible list: the next scheduled read starts at a node or agreeing group not yet
asked in this round, in cyclic order, one without the endpoint that did not answer before any with it**. A read goes on
from its start through the rest of the list in cyclic order, the nodes before its start included. An agreeing group is
any ⌊n/2⌋ + 1 nodes of the list (CLI-RPC-0005), and a round takes all of them, in one fixed order: 3 groups of three
nodes, 10 of five, 167,960 of twenty, so a round reaches every group and no time to its end is claimed. A round ends
when all were asked or no part is missing, and the groups it asked and the endpoint that did not answer are kept with
the scan; every source that a read reached (PKR-0006) counts as asked, and a new round starts at the list's first. Where
the list has no other, the same one is asked again. Operations that do not use the part go on; those that do wait, and
no superseded part of that UA is used while its replacement is missing. A wait shows its cause, the party named only
where the answer establishes it: "waiting for a key to be read" (a part is missing); "waiting for a new key of the
recipient or of the auditor" (their held keys are equal); "waiting for a usable opening key of" the party whose opening
KEM key the sealer refuses; "waiting on the verifier" where its refusal stands
([PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)). A party that stores no new key leaves the payout pending, not
lost.
*Test:* an unrelated recipient's entry unavailable: a link and another payout of the same scan complete, and both
wallets of PKR-0002's test ask it again; a first node that serves the scan and never that entry, an honest second node,
the wallet started anew between the reads: the next read starts at the second and step B lands; under the majority
option with three nodes A, B, C (the pairs in the order AB, BC, AC), the first never serving the part: the next read
names BC; the second never serving it: the next read names AC, the wallet started anew between the reads too; part X
equal at A and C alone, B answering it with other bytes, and part Y answered by B alone: the reads go AB, BC, AC, X's
step B lands and the next round starts at AB; under failover with three nodes, two never serving it: the third read asks
the third, and a discovered node is never asked; a read that moved from the first node to the second and left a part
missing: the next starts at the third; one that went from the first to the second to the third of three: the round is
over, the next starts at the first; under the majority option with five nodes A to E, C and E never serving a part: the
group A, B, D is asked within the round and step B lands; with two nodes, one timing out on a part and then serving it:
the same pair is asked at the next read and step B lands; under failover with two nodes, the first serving all but one
part, the second down: the next read starts at the second, goes on to the first and commits, never `EndpointAllFailed`;
a rotated recipient whose new entry is missing: no step B at the old version; the recipient's, then the auditor's,
opening part missing with its key part held: no step B, "waiting for a key to be read", the link lands; `KeyReused`
shown by equal bytes, the auditor rotates, step B lands with no message between the parties; an opening KEM key the
sealer refuses: that party named, step B after its rotation; a verifier refusing the auditor's key: the recipient is not
named. Mutants: the scan's commit held for a missing part; the same node first each time; the failed node or group left
out of the next round; plain cyclic order; the round's asked groups not remembered, or kept in memory alone; a source
reached inside a read not counted as asked; a read ended at the list's end, the nodes before its start not asked; the
endpoint that did not answer not kept; the groups taken as the list's rotations alone; a new round begun where the last
ended; the old entry used while the new one is missing; the superseded opening part used with the new key part; the
recipient named for every wait.

<a id="PKR-0006"></a>**PKR-0006 — A first scan, a restore, and any read that one pin does not serve** (R-e, R-c). A scan
from position 0 reads every page, then the words and the entries of the followed set by PKR-0002. It need not end at one
pin: it continues at later pins in bounded batches by the long-read rule
([PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change, [ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056),
ARCH-POS-0031). A scan from position 0 and a read of the words of all take each list's length as a cursor at their first
pin, not yet committed; any other read keeps its committed cursors. At each later pin it first reads each tail from that
cursor, as many pages as the pin serves, and moves the cursor by them, never the tail from the first pin's cursor again;
then it asks the words of that pin's followed set that are not confirmed, as many batches as the pin serves. A length
below its cursor at a later pin restarts the read from position 0, its pair begun anew (PQP-0117's prefix rule). A page
of a tail and a part of an entry, once read, stand (a list is append-only and a version's bytes never change). The scan
commits at the pin at which every cursor is at its list's length, every UA of **that pin's** followed set is confirmed,
and every part of every word's entry is held or was recorded missing **by this read, at the source it commits at**: a
part that an earlier commit left missing is asked again, and a move to another source or group drops the read's missing
marks. **So once the first pass is through, a pin's pass is the tails since the pin before, the words they name and
those of the UAs that joined since, and their parts: what the chain appended in one pin's life, whatever N is.** Its
outstanding work is two public numbers, **each taken when a pin's reads end** and compared in that order: the **entries
not yet read** (PQP-0117's public counts less the list cursors, and each list word from a cursor to its length, one
each), then **what they bring** (PQP-0117's reread ranges less their cursors, **counted in pages**, one for each page
still to read again; each followed UA not confirmed as its word and every part its scope gives an entry, three on an
opening scope, else two; each part of an answered word neither held nor recorded missing by this read at its source).
**A source fails at a pin whose pair is not below the pair of three pins before under it**: the first number lower, or
equal and the second lower; the pair with which the source began stands for the pin before its first: the last pair
taken under the source before it, with that source's missing marks dropped, or, for a read's first source, the pair its
first pin's counts and lengths give before an entry, a word or a part is read there. A pin lost before its counts are
answered keeps the pair before it. **What a reread range that no entry brings (the sweep, the pages after a moved
`assocEpoch`, the replay of a newly listed version) adds to the second number when it appears is added to the earlier
pairs too**: the source owes the range from that pin and is compared on what it served. The entries are read before the
words, and the words in PKR-0002's order, those this pin's tails name or that joined at it first. So a source that
serves at every pin the entries the chain appended, the reread ranges, words and parts they bring and one answer more
lowers the pair at every pin; one whose pair at a pin is not below that of three pins before fails at that pin (§6,
point 4). The scan needs nothing the wallet kept: no bundle, and no waiting state that the entries do not give again.
*Test:* the store deleted and restored from the mnemonic before step A is final, after it, with a link pending, after
the recipient rotated, and with equal keys: step B lands or the same state is shown; a pass over five pins, the source
dropping each pin's state, nothing appended: it finishes, no source failed, no word asked twice; 1,024 UAs not confirmed
on an opening scope, nothing appended, 128 words a pin: the second number, 3,072 when the source began, is at most
2,944, then 2,816, no source failed; 5,000 unread tail words naming distinct confirmed UAs of a set of 10,000, an
opening scope, one page a pin and no word, nothing appended: the first number 3,976, 2,952, 1,928 while the second rises
by 3,072 a pin, no source failed; the same with 300 words of UAs outside the set appended between pins: 3,976, 3,252,
2,528, no source failed; 10,000 UAs not confirmed on an opening scope, 100, 110, 120 and 130 words of UAs outside the
set appended before four pins, the source answering 2,400 a pin, the tails first: (0; 27,700), (0; 25,410), (0; 23,130),
(0; 20,860), no source failed; eight UAs that an earlier pin left not confirmed, on an opening scope, each pin's tail
naming one other confirmed UA that sorts above them, its entry unchanged, the source serving the tail and two words a
pin: the named UA's word is asked first, the second number 23, 22, 21 from 24, no source failed; 10,000 unread
completion entries, each naming a page of 100 deposits to read again, 1,000 answers a pin, nothing appended: the first
number falls at every pin while the second rises, no source failed; a first scan with leaves and deliveries still
unread, 100 step A appended a pin (300 entries naming 100 new recipients: 300 words and parts on an opening scope), the
source serving 500 entries a pin and, once none is unread, each pin's 300 and 400 words and parts: the first number
falls by 200 a pin to 0, then the second by 100 a pin, and the scan finishes; 40,000 UAs not confirmed on an opening
scope, nothing appended, 2,400 answers a pin, `assocEpoch` moved before the fifth pin in a pool of 10,000 deposit pages:
(0; 118,000) there against (0; 115,200) three pins before, raised to (0; 125,200), no source failed, the commit at pin
55; a sweep of 8,000 pages falling due at a later pin of a read, and a newly listed version's replay of 500 pages at the
third pin of a source that began at (0; 400) and serves 100 a pin: no source failed; the `assocEpoch` case with every
pin lost before an answer from the fifth on: failed at the third of them; a source that reads each pin's counts and
tails and never a page, a word or a part, `assocEpoch` moved at every pin: failed at its third pin; each taken after
another source, one serving 300 entries a pin where 400 are appended, one that reads each pin's appends and answers
fewer words than they name, and one whose every pin is lost before an answer: each failed at its third pin; the first of
the three as a read's first source: failed at its fourth; likewise after another source, one serving 10 entries a pin
where 150 are appended at every other pin, one that reads the appended entries at every third pin and never a word, and
one that reads every tail and no word while a recipient joins by a step A and leaves by its step B in turn (the second
number 33, 30, 33 from 30): each failed at its third pin, the next source taken; 1,024 parts that a committed scan left
missing, the next read's source serving 128 a pin, nothing appended: 896, 768, the commit at the eighth pin, no source
failed; 1,024 parts recorded missing at a first node, the read moved to a second that serves 128 a pin: it begins at (0;
1,024), then 896, 768, 640, no source failed; a first scan's first pin answered by a node that gives a list's length as
1,000 where it is 10, that node failed, an honest second: the read starts again from position 0 there and commits; under
failover a first node that times out on a part, then fails a word at a later pin, the second honest: the part is asked
of the second and read in the same scan; under the majority option the same of the group AB, then BC: BC is asked for
it; in such a pass a recipient rotates after its word was answered, a pending recipient becomes the auditor while its
record is consumed, and a busy payee's records are each consumed before the pass reaches them with a newer one pending:
every UA of the last pin's set has its current entry at the commit; a set no source serves in one pin, 100 appends
between pins: a pin after the set's last batch asks the tail, at most 100 words and their parts; rotations summed over
the pass above what one pin serves, each interval's within it: it finishes; the trace equals that of a restored wallet
that owns nothing; a source that still serves the pin and answers its tail in part, or a batch's words but one in every
smaller batch and in the plain view too (§4): that read failed, the next source taken; a batch one word short whose two
halves answer whole: no source failed; a pin lost among the entries: no part recorded missing, the rest read at the next
pin. Mutants: the words asked for the first pin's set only; the pages, tails or words read again at each new pin; the
tail read from the first pin's cursor at the last pin; a commit with a followed UA not confirmed; a word answered before
a tail that names its UA counted as confirmed; a commit with a cursor below its length; a UA not confirmed counted as
one; the two numbers added into one; an unread entry weighed by the UAs it may bring; a reread range counted with the
entries; the second number compared while the first fell; the first number compared alone; any answer taken as progress;
the numbers taken at a pin's opening; the pair compared with that of the pin before; a range that no entry brings left
out of the earlier pairs; the comparison begun anew when such a range appears; a reread range counted in deposits; a
read's first source begun at the counts kept before its first pin; a new source begun with the old one's missing marks
still counted out; a length below its cursor at a later pin waited for; a short batch answer taken as the source's
failure before §4's halves; the words asked in one order by UA; an earlier commit's missing mark counted at the commit,
or left out of the second number; a missing mark kept over a move to another source or group; a part recorded missing
when its pin was lost.

<a id="PKR-0007"></a>**PKR-0007 — The registry appends a UA wherever it writes a field that UA's current word reads**
(contract; §4). In each generation, for the registry key and for each scope, the UA is appended to that list once where
`register`, `setPqzKey` or `setPqzScopedKey` stores a key at version 0, never at the home's copy of one (`_pqzRecord`),
and once in `_pqzCurrent` and `_scopedCurrent` after the `version < current` return, on equality too and whatever
`listed` says. Nothing else appends, nothing is removed or reordered, and a list's views answer this generation's words
only, never a predecessor's before them. **The property:** on a line of generations, a UA whose word through the token's
registry differs between two blocks is in the tail of one of the line's lists between them.
*Test (forge; exact counts for the registry key, scope 0 and a token scope):* `register` without a PQZ key appends 0,
with one 1, with an eligible proof too 2 (the verifier present, or a key of this build's length); a key store at version
0 appends 1, at version 1 it appends 0; version 0's eligible proof 1, the same proof stored again 0; for the registry
key without the verifier, and at scope 0 with it or without, the proof of a key of another set's length 0, at a token
scope 1; for the registry key without the `0x0142` verifier, version 1's proof stored while version 0's never was, the
UA not `listed`: 1; version 2 proven before version 1: 1, then 0; for the registry key on a two-generation line the
home's copy of the holder's version 1 appends 1 at the home, that of version 0 appends 1 while `current` is 0 and 0 once
version 1 is current, a holder without `0x0142` appends at the holder, and the home's length is unchanged by it; a page
from a start at or past the length is empty, one that runs past the length holds the words up to it, one asked for 2,000
words holds 1,024, and one asked for 10 words of a longer list holds 10; a predecessor missing either length view, each
apart, is `UAConfig(0)` (thirteen probes, the control passing); the property, as an invariant over random registry
writes on three-generation lines, each generation with and without `0x0142`. Mutants: an append on a strict rise only;
no append at the version-0 store; the append above the return; an append at every key store; one writer without it; the
append only for a `listed` UA; the append only for a proven version; an append at the home's copy; a view that lists the
predecessor's words first; a page not cut at the length; a page that ignores the count asked; either length left out of
the probe.

## 6. Open points

1. **The first bundle** (PKR-0004) carries no source evidence; it is PQP-0092's rule, not changed here.
2. **A step-A record has no deadline: an accepted cost.** The entries and the words of all at a first scan (20.2 GB at a
   million pending records) are paid in every way that keeps R-b; PKR-0006 spreads them over pins and bounds the
   commit's pass, it does not shorten the scan. A cap on a pool's unconsumed step-A records would shorten it and turn
   the cost into a refusal others can cause; it is not proposed.
3. **For the owner.** §1's limit at scope 0: a `KeyReused` or a verifier's refusal of a key of another set than the
   registry's build is cleared by no new key.
4. **Limits of PKR-0006's comparison, stated.** With the first number at 0, one pin whose appends pass what the source
   serves in it fails the source at that pin: outside R-c, and the next source or the next scheduled scan goes on. A
   range that no entry brings never counts against the source it appears under, so a source whose service stays below
   such ranges (a day's sweep above a day's net service) neither finishes nor fails by them.

## 7. The taxed step B and the Zether pool

The taxed step B ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions at the same
scope, read by the same view and followed by the same list; its step-A record names the seller alone, and which further
UAs join the followed set is that spec's to say. The Zether pool has no two-step withdraw and no pending payout whose
key can change.

## 8. What taking this in would move (not edited by this note)

- **The registry, in code:** PKR-0007's lists, their four views (in `IUARegistry` too) and the probe of the two lengths,
  with the tests' predecessor fixtures, which gain the two length views (`MockPredecessor`, `FakeRegistry`,
  `ReadFailsLine`), and the probe test's selector list, eleven to thirteen; the two layout pins (slots 31 and 32;
  `UAStoreLayout`, `UARegistryRoomTest`) and the face's entry list (`UARegistryRoomTest`); the walked interface's pin,
  55 entries to 59 (`RegistryWalkInterfaceIsPinned`; owner 2026-12-23); the gas pins of `register`, `setPqzKey`,
  `setPqzScopedKey`, `storePqzPop` and `storePqzScopedPop` and the view pins of `UARegistryRoomTest`, old → new, with
  the SDK's reference table `clients/scaas-sdk/gas/reference/UARegistry.json` regenerated and checked;
  `PQZ_KEY_WRITE_GAS`, which **rises** (CTR-UA-0060's bound for `setPqzKey`: 2,591,640 measured and about 24,200 of the
  append pass 2,600,000), with its figure in `accounts.md` and CTR-UA-0060's status; `size-baseline/ua.json`, by §4's
  size ruling, and the `LinkClosure` pins where a function moves to a new library.
- **The contracts docs must gain**, in [accounts.md](../../contracts/accounts.md): a rule of its own for the lists
  (PKR-0007: the append places, the property, the views, the gas of an append); in
  [CTR-UA-0042](../../contracts/accounts.md#CTR-UA-0042) and CTR-UA-0043 the append beside each version-0 store and each
  write of `current`; in CTR-UA-0071 that a list lives in the generation that holds the word and is read in every
  generation of a line; in CTR-UA-0072 the four views, the two probed lengths and the pin's new count; the layout's new
  entries.
- **The registry specs must gain:** in the [three-keys spec](2026-11-13-pqz-three-keys.md#K3-0003)'s scoped record space
  the list of each scope and its append; in the [verify-only-kinds spec](2026-11-19-registry-verify-only-kinds.md)'s PQZ
  home (§11.2) the list beside `current`, at the home or at the holder where there is none, and the host's copy that
  appends at the home, and in §11.3 the four views in the frozen interface's list and the probe; in the
  [overview](2026-11-30-pqz-anonymity.md)'s registry release the rotation lists.
- **A decision entry** for the rulings of 2026-12-23: a registry change is normal while nothing is deployed, and the
  registry carries the rotation lists; §4's size ruling, and the controller call that it holds for `UARegistry` itself;
  the walked interface's pin at 59.
- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause and the active
  auditor's read, by PKR-0001 to PKR-0006 (the order of the words asked is PKR-0002's), the name of a cached key in "The
  cache" (PKR-0001: the key class and the pointer), and in **Checkpoints** a cursor for each list of each generation, of
  each pool's scan; the version lists its first clause reads for a UA a page names stand with that page; also rows 47
  and 50 (the cached key's name) of the [overview](2026-11-30-pqz-anonymity.md)'s list and the taxed spec's "PQP-0092's
  reads for a pending record … are unchanged".
- [PQP-0064](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064): a step B's `seed_out` also takes the epoch auditor's UA (zero
  without the auditor copy) and the `keccak256` of each opening KEM key it seals to, the recipient's then the auditor's
  (of the empty string without one), so PKR-0004's rebuild to another opening key, or to another auditor with equal
  keys, is not `SeedReused`; a merged withdraw's stays as it is, and PQP-0091's read of `w` from a payout's blob by that
  seed is the merged form's (a step B's `w` comes from `wMemo`). With it move PQP-0090's `seed_out` row, the
  [overview](2026-11-30-pqz-anonymity.md)'s call 40, PQP-0064's pins and the shared vector rows, CTR-PQZ-0040's
  seal-guard text, and Tasks 1 and 12 of the L3 plan.
- [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117): the open point of its long-read Change **closes**: the final
  pass gains each registry list's tail since the pin before, the words it names and their parts; its failed source reads
  with PKR-0005's commit without a missing part, its outstanding work becomes PKR-0006's two numbers, taken when a pin's
  reads end (its public counts less the list cursors with the lists' words, then its reread ranges with the words and
  parts) and "has not shrunk over three consecutive pins" PKR-0006's comparison with the pair of three pins before, a
  range that no entry brings added to the earlier pairs and every range counted in pages; its "cannot serve the final
  pass or one run at a pin" reads as PKR-0003's failed call at a pin the source still serves, a lost pin failing no
  source by itself; a move to another source or group drops the read's missing marks, "the registry records accepted
  from the last pin only" reads with PKR-0006's confirmed words and standing parts, its note states gain PKR-0005's
  waits, **Kept** gains the UA, version and part hashes each attempt sealed to and the nodes or groups PKR-0005's round
  asked with the endpoint that did not answer, and its scan's time may not follow what the wallet owes.
- [PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)'s row for `STATEMENT_MISMATCH` and `STATEMENT_VIEW_REVERTED`: for
  a step B and a link the chain is read again by the next scheduled scan (PKR-0004).
- [CLI-RPC-0004](../../clients/scaas-rpc.md#CLI-RPC-0004): a call with no `to`, a batch halved on an error or an answer
  of another length and asked again of the same node (§4), and the start at a node not yet asked in PKR-0005's round
  after a read that left a part missing, such a read going on in cyclic order to the nodes before its start;
  [CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005): the agreeing groups named from the eligible list, every set
  of the agreement's size in one fixed order, in cyclic order among those the round has not asked, one without the
  endpoint that did not answer first.
- [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s replay policy: PKR-0005's start at another
  node or group under an unchanged policy keeps the checkpoint (PKR-0003's opening check decides what stands) and is no
  failover of a read.
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys", the cache (L4 Task 8), step B's continuation and
  the scan's schedule; a registry task before them.
- Not moved: the token and pool contracts; PQP-0028, CTR-PQZ-0031, PQP-0091, PQP-0093, PQP-0116 and PQP-0092's other
  rules; the node's rules ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031), NODE-JOB-0032).
