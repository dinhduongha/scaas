# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, nothing ruled and nothing built. It changes no other
text: the rules it would move are listed in §8 and stay as written until the owner rules. **UNAUDITED** design.
Date 2026-12-23. PQZ only: the Zether pool has no two-step withdraw (PQZ ≠ Zether; §7).

**Goal.** A wallet that owes a step B or a link must hold the keys that operation encrypts to, without a read that
tells its RPC node which pending record is its own, and without a read whose size grows with the records other
people left pending.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A
step-A record has no deadline, so that read is not bounded by what the chain appended: the open point of
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change. This note recommends a **rotation feed**.

**The question for the owner.** Does the registry gain one public list per key scope, to which it appends a UA
whenever that UA's current PQZ key version rises (PKR-0007, §4)? It costs, for each rotation, one storage slot,
97,920 state gas [computed] beside the 31,412,430 a scoped key store measures (0.3 %); once, a new registry
generation, list views on the walked interface (CTR-UA-0072's pin moves, the owner's) and, with 391 B left in
`UARegistryAuxLib`, probably a move of code out of that library. No token, no pool and no owner rule changes: step
B stays at the current version and [CTR-PQZ-0031](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0031) keeps no
exception. Two further registry changes could ride the same generation and are separate decisions (§4).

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
- **Two refusals of step B are cleared only by a new key:** `KeyReused` (the recipient's current key bytes equal
  the epoch auditor's; a new key of either clears it) and, on `OFFCHAIN`, a key the verifier refuses, the
  recipient's or the auditor's (PQP-0028; a new key of the refused party clears it).
- **`current` has two writers in the registry**, and each already emits an event: `UARegistryRegLib._pqzCurrent`
  for the registry key (`UAPqzKeyCurrent`), `UARegistryAuxLib._scopedCurrent` for a scoped key, the shared scope 0
  and a token's scope alike (`UAPqzScopedKeyCurrent`). `current` never goes down; both guards
  return on `version < current`, so an equal store passes them (version 0 only). A stored version's bytes are
  written once (`_scopedNext` and `_pqzNext` accept `latest + 1` only; a host's copy of its holder's version keeps
  the pointer), and every PQZ key is 16,384 B or more (`_pqzKeyHash`).

## 2. Requirements

| | Requirement | From |
|---|---|---|
| R-a | A key entry carries its own authenticated block and source evidence and is used only under the decryption-read policy in force | W3-1 |
| R-b | What is asked, when and how often depends on public inputs alone, a failed attempt included | W3-2 |
| R-c | With an honest source it always finishes: bounded steps, a fixed upper cursor for each pass | W3-4 |
| R-d | Each operation waits only for the keys it uses | W3-5, W3-6 |
| R-e | A wallet restored from its seed at any point between step A and step B still gets there | PQP-0028 |

## 3. The ways compared

`N` pending records, taken as `N` distinct recipients (the worst case); 3 auditors (the active one and two epoch
auditors; every row needs their keys). Key bytes are kept by version and read once in every row but the first
(PKR-0001), so what repeats is **words**: one call that answers a UA's current version, pointer, proof hash and
flag, 128 B. One **entry** is 3 calls and 20,033 B of key payload on an opening scope at `n2304-kmax4096` (key
18,432 B; its word and the ABI framing left out). The figures are calls and answer bytes for one incremental read
with no rotation and no newly named UA since the last one, on a line of one registry generation (the feed rows are
per generation, at most 16); RPC encoding, the token's own state read and the local hashing of every kept entry
when a scan opens (PKR-0003) are left out, the same in every row. Arithmetic, nothing measured.

| Way | N = 100 | N = 10,000 | N = 1,000,000 | Verdict |
|---|---|---|---|---|
| Today's text as written (entries of all, every read) | 309 calls, 2.06 MB | 30,009 calls, 200 MB | 3,000,009 calls, 20.0 GB | grows with N; whoever leaves records pending makes all read more |
| Today's text, words only | 103 calls, 13.2 KB | 10,003 calls, 1.28 MB | 1,000,003 calls, 128 MB | same defect, 156 times lighter |
| Way B corrected: a pass of 1,024 words a read over fixed ordinals, plus the auditors | 103 calls, 13.2 KB | 1,027 calls, 131 KB | 1,027 calls, 131 KB | bounded; a rotation is seen after up to 1 / 10 / 977 reads (R-d weak) |
| Feed as a log (the two events of §1, by block range) | 1 call, 0 B | 1 call, 0 B | 1 call, 0 B | no contract change; R-c only where logs are served; a withheld log cannot be told from none |
| **Feed in state (recommended)** | 1 call, 32 B | 1 call, 32 B | 1 call, 32 B | meets R-a to R-e; a registry change |
| Version fixed in the step-A record | 0 | 0 | 0 | **refused**: can lose a payout |

In every row but the first: **plus 3 calls and 20,033 B for each rotation** of a UA that a pending record or an
auditor assignment names, and for each UA newly named (PKR-0002; in the feed rows, also 32 B for each rotation of
anyone at that scope), and **once, at a first scan or a restore, the entries of all**: 309 calls and 2.06 MB, 30,009
calls and 200 MB, 3,000,009 calls and 20.0 GB (§6, point 4).

**The rejected ways.** A fixed public set read at build time fails R-b whatever the set: the read itself and its
time say that a build is under way. Keys kept only in the wallet's data fail R-e. The version fixed in the step-A
record, with step B accepting it, can lose a payout: an `msig`'s key version is fresh output held by an operator,
not derived from a seed, so a credit under a superseded version can be lost for good (and locked under an auditor
in FULL mode); it also needs superseded secrets kept for ever and an exception to an owner rule.

## 4. The contract change, stated plainly (the owner decides)

**What.** The registry keeps, beside each `current` word, an append-only **rotation list**: one for the registry
key and one per scope (scope 0 and each token), the entry one word, the UA. A UA is appended where its `current`
strictly rises, in the two writers of §1 and nowhere else (PKR-0007); a first key at version 0 appends nothing (no
pending record can name a UA without a key). The list is read by its length and by ranges. No token and no pool
changes.

**Why one list per scope.** A token reads one key class at one scope, its recipients' and its auditors' alike, so
a wallet of that token reads exactly one list; one list for all scopes would make it read every other token's
rotations.

**What filling it costs.** `current` rises only to a version stored by `setPqzKey` or `setPqzScopedKey` under the UA's
signature, with key bytes of a set's length that the UA never used before (`pqzKeyUsed`) and its proof bytes stored.
So one word of the list (32 B for each reader) costs its writer at least 16,384 B of chain state, 512 to 1; 256 to 1
on a line with a host, where one stored key can rise once at its holder and once, by the copy, at its home. A reader
takes the tail up to the length at its pin, in pages of 1,024 words, so a flood lengthens one read by a known amount
and never moves its end (R-c). **What it does not price:** a step A may name any UA with a usable key, so one step A
left pending (a proof and its gas, no key stored) makes every wallet of that token read that UA's entry, 20,033 B, now
and once for each incremental read in which that UA rotated; the ceiling is the named holders' own key stores (§6,
point 4).

**Registry generations.** `current` lives in the generation that holds the UA's PQZ attachment: its home, or its
holder where it has none (`_pqzWhere`), and the list lives in the same storage as the word it follows. A token's
registry is fixed in its code, so the generations it can resolve a key in are that registry and its predecessors,
a short public line (at most 16); a reader takes one length and one tail from **each** of them, with or without a
`0x0142` verifier. A list only says which UA to read: the word and the entry are always read through the token's
registry and named by it (CTR-UA-0071). A holder without `0x0142` keeps raising its own word for a UA that a later
generation hosts; for the reader that is a word that changes nothing, never a rotation missed. The list views are
called on predecessors by the SDK, so they join the walked interface: CTR-UA-0072's pin moves, which needs the
owner, and is part of this change.

**A chain whose registry is already deployed.** Nothing deployed is upgraded: the list comes with a new registry
generation, and every chain is test-only today and is reset. Should a generation without the list ever stay as a
predecessor, the UAs whose home it is, or whose holder where they have none, are read by corrected way B alone.

**Three registry changes, three decisions.** A move of the registry's bytecode is one new generation and one
round of pins whatever it holds. Both (1) and (2) add code to `UARegistryAuxLib`, 35,303 B against its 35,694 B
line: 391 B left, so a move of code out of it is likely and needs the owner's word.

| Change | Cost | Buys |
|---|---|---|
| (1) the rotation lists | 97,920 state gas a rotation [computed], 0.3 % of a scoped key store (31,412,430 measured at `n2304-kmax4096`); bytecode and gas pins to be measured | this note: R-a to R-e with step B at `current` |
| (2) the signature and `validUntilBlock` of a scoped record in state, as `setPqzKey` keeps `pqzKeySig` | 1,530 state gas a byte [computed]: a scoped record goes from 31.4 M to 39.0 M for one `mldsa87` holder, 61.6 M for an `msig` of four, 76.6 M of six (over a 60 M block, where it fits today) | a reader checks from the UA alone that a single-key holder signed that version; not that it is current, and nothing for an `msig` after `updateMsig` (PKR-0003) |
| (3) `msig` on the shared scope, the refusal `UAPqzHolder` lifted (MOK-0015 of the `msig` opening-key spec, on its own branch) | a custody and eligibility decision, not a size one | holders for whom (2) proves nothing |

**Recommended:** (1) now; (2) for single-key holders only, where it proves something; (3) as a separate decision,
riding only if it is ready.

**What it still reveals.** That the client scans this pool, as today. Step B, which is public; a rebuild after a
rotation is a second public attempt, as today, and a node that served the scan sees it one proof time later. In
its requests, nothing that depends on which record is its own.

**If the owner declines.** Corrected way B: 1,024 words a read over fixed ordinals, the auditors' words at each
read, entries kept by version, the rules of §5 unchanged but PKR-0002's source. A stale payout waits up to
`⌈N / 1,024⌉` reads. The log feed may be read beside it where logs are served; nothing may depend on it.

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A key entry is kept by version and read once.** An entry is named by the
token's registry, through which it is always read, the scope, the UA and the version, and holds the key bytes with
`pqzKeyHash` and, on an opening scope, the opening KEM key with `openKemHash`. A stored version never changes at
that registry (§1), so its bytes are read once and kept; a reorg below the pin is caught by PKR-0003. Nothing is
carried across registry lines, and a payment request's bundle is never a kept entry.
*Test:* two incremental reads with no rotation fetch no key bytes; a rotation fetches one entry; an entry of
another registry address with the same UA and version is not reused; a payer holding the bundle of a recipient
makes the reads of a wallet that holds none. Mutants: the cache named without the registry; the bundle counted as
an entry.

<a id="PKR-0002"></a>**PKR-0002 — The rotation feed is read with every incremental read** (R-b, R-c). The
**followed set** of a pin is public state: the recipient of every step-A record pending at it, the active auditor,
and the auditor of every epoch that a pending step-A record or an unlanded link names (the token's epoch history,
so an epoch assigned and replaced between two pins is among them). At its pin, for each list of §4 on the token's
line, the reader takes the length and the words from its cursor to that length, a fixed upper cursor, in pages of
1,024. It then reads the current entry at the pin, once, of each distinct UA of the followed set that is in a
tail, or that the previous pin's followed set did not hold. The cursor moves with the scan's commit. Every wallet
over the same pages makes the same requests, whatever it owns. It replaces, in "Which keys", both "the current key
record … at every incremental read while the obligation pends" and the active auditor's read at every
incremental read.
*Test:* a recording node, a wallet that owns a pending record and one that does not: equal traces at a first scan, at
ten reads with nothing appended (one length call a generation), after the owned record's recipient rotated, after an
unrelated UA rotated (its word, no entry), after 5,000 appends between two reads (five pages, the end fixed at the
pin's length); the auditor replaced twice between two reads by UAs that never rotated, a step A under the middle
epoch, the tails empty: both entries read, the link and step B land; a recipient named, consumed, rotated while
unnamed and named again: its new entry read, step B lands. Mutants: the entry read only for the wallet's own record;
the length reread after the first page; an entry read only for a recipient never named before; the active auditor
alone followed.

<a id="PKR-0003"></a>**PKR-0003 — Evidence is kept for each committable answer, checked when a scan opens and,
locally, before every build** (R-a). A pin's read is made of **units**, each one complete answer under the
decryption-read policy in force ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the **scan unit** (the pages,
the token's auditor assignment and epochs, the lists' lengths and tails), which commits whole or not at all, and
one **entry unit** for each UA read (its current word and the bytes it points to). A unit is one node's whole
answer or the agreeing group's equal whole answer ([CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005)), every
unit of a pin from the same node or group, never filled from another endpoint's partial answer; it is recorded
with the chain, the pin's final block hash and that evidence
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form). An absence
the source states is an answer; a failed call, a timeout or a disagreement is none and leaves that entry missing
(PKR-0005). When a scan opens, on its public schedule, **every** kept entry, cursor and assignment is checked: the
pin's checkpoint is canonical, the recorded evidence satisfies the policy in force now (an answer of one node does
not satisfy a policy that has since become the majority option, though that node is still eligible), and the bytes
hash to the recorded hashes. One failure starts the scan's reread from position 0, the same in every wallet under
that policy, never a read of one entry. **Before it seals to an entry, a build makes the same comparison of that
entry's recorded evidence with the policy in force, locally:** a change of policy or of the node list, or evidence
no longer acceptable, stops builds at once, and nothing is sealed to that entry until the scheduled reread has
confirmed it. No request is made because of it.
*The limit, claimed as it is:* the evidence is the source's word. A lying node read alone, or a whole agreeing group,
can substitute an opening KEM key undetected (§1), substitute a PQZ key (refused on chain, after the ciphertexts were
handed over) or withhold. The scoped record's signature in state (§4, change 2) would show, from the UA alone, that a
single-key holder signed that version, not that the version is current; it shows nothing for an `msig` after
`updateMsig`, and no signature authenticates the auditor assignment. No more is claimed.
*Test:* the source that returned an entry leaves the eligible list, or the policy changes from one node to the
majority option at an unchanged block: every entry and cursor fails at the next scan's opening, with equal traces in a
wallet that owns a record and in one that does not; **in the interval before that scan** a withdraw with its step B
and one with the link seal nothing and send zero requests; one node of three substituting the opening KEM key is
outvoted or the read ends `EndpointNoMajority`; three nodes answering different incomplete sets of entries commit no
entry; the stated limit pinned, a single eligible node substituting it is **not** refused. Mutants: eligibility of the
source in place of the policy's evidence; a read made at use; the local comparison left out; agreement taken per field
of a unit; the cursor left unchecked.

<a id="PKR-0004"></a>**PKR-0004 — What step B is built from, and what this note adds to its rebuild** (R-b, R-d).
A step B sent together with its step A is built from the first bundle, as "Which keys" has it today; no record
exists yet. Every later build uses the held current entries of the record's recipient and epoch auditor. The
existing rules on an attempt's expiry, its retry and the next relayer stand unchanged
([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091) to PQP-0093,
[PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116), NODE-JOB-0031): a pending step B is proved again until it
lands. This note adds one cause: at each scheduled scan the wallet compares, for each obligation it owes, the
versions it holds with those the pending step B was built with, and rebuilds at the current version when a held
one is newer. That rebuild never starts from a relayer's answer, a job status, a verifier's refusal or a
refusal's block, and the wallet makes no call of its own to learn a cause. A link waits for its epoch auditor's
entry alone; a public payout to a native address for no recipient entry.
*Test:* the recipient rotates after a grouped step A and step B were sent: the node ends the old step B as today
(`POOL_REPROVE`), the next scheduled read brings the word and the entry, the rebuilt step B lands at the new
version and the recipient spends it; the auditor's rotation alike; a relayer answering `KeyReused` or a far block
for a good payout starts no key read; a step B past its block bound with no key moved, and a restored wallet with
no attempt at all, land by the existing rules; a bundle newer than the held entry is not rebuilt downwards.
Mutants: a rebuild started by the job's error; a read made after a refusal; the key comparison made the only
cause of a new proof; "differs" in place of "newer".

<a id="PKR-0005"></a>**PKR-0005 — One entry's failure holds only what uses it; waiting has a name and no
deadline** (R-d). An entry that could not be read is recorded as missing for its UA and asked again with each
scheduled read, for every wallet alike; the scan commits and the cursor moves without it. Operations that do not
use it go on; those that do wait, and no superseded entry of that UA is used while its replacement is missing.
When the held entries show that a step B cannot be built (the recipient's key bytes equal the auditor's), the
wallet shows "waiting for a new key of the recipient or of the auditor"; when a verifier's refusal stands
([PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)), "waiting on the verifier", with the party named only
where the answer establishes it. The feed brings a new key like any other, and a party that never rotates leaves
the payout pending, not lost. There is no bundle and no second hand-off.
*Test:* a page with an unrelated recipient whose entry is unavailable: a link and another payout of the same scan
complete; the missing entry is asked again at the next read by both wallets of PKR-0002's test; a rotated
recipient whose new entry is missing: no step B at the old version; `KeyReused` shown by equal bytes, the auditor
rotates, the next read brings the entry and step B lands, with no message between the parties; a verifier that
refuses the auditor's key: the recipient is not named. Mutants: the scan's commit held for a missing entry; the
old entry used while the new one is missing; the recipient named for every wait.

<a id="PKR-0006"></a>**PKR-0006 — A first scan and a restore** (R-e, R-c). A scan from position 0 reads every
page, then the current entry of each UA of the followed set, in a pass over the spend log's ordinals from 0 to
the upper ordinal fixed at its first pin (ordinals never move when a record is consumed). Each list's cursor is
its length **at the pass's first pin**. The pass need not end at that pin: it continues at later pins in bounded
batches by the long-read rule ([PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change,
[ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056), ARCH-POS-0031), each later pin an incremental read from
the one before (PKR-0002), and it reads the tails from that cursor at its last pin before it commits. It needs
nothing the wallet kept: no bundle, and no waiting state that the entries do not give again.
*Test:* the store deleted and restored from the mnemonic before step A is final, after it, with a link pending,
after the recipient rotated, and with equal keys: step B lands or the same state is shown; records consumed during
the pass skip none; a pass over three pins, the source dropping each pin's state, a recipient rotating after its
entry was read: the last pin's tail brings the new entry; the trace equals that of a restored wallet that owns
nothing. Mutants: the cursor taken at the pass's last pin; the pass restarted at each new pin.

<a id="PKR-0007"></a>**PKR-0007 — The registry appends a UA exactly where its `current` strictly rises**
(contract; §4). In `_pqzCurrent` and `_scopedCurrent`, after the `version < current` return and only when
`version > current`, whatever `listed` says, the UA is appended to the list of that key and scope in the storage
that holds the word. Nothing else appends, nothing is removed or reordered, and a list's views answer this
generation's words only, never a predecessor's before them.
*Test (forge, for the registry key, scope 0 and a token scope):* `register` appends 0; version 0's proof 0;
`setPqzKey` and `setPqzScopedKey` alone 0; a proof stored twice 0; version 2 proven before version 1 appends 1,
then 0; on a two-generation line the home's copy of the holder's version 1 appends 1 at the home and a holder
without `0x0142` appends at the holder; a reader of one tail per generation misses no change of a usable entry.
Mutants: an append on equality; the append above the return; the append in the key store; one writer without it; a
view that lists the predecessor's words first.

## 6. Open points

1. **The registry changes** (§4): the owner's, three decisions.
2. **The first bundle** (PKR-0004) is PQP-0092's rule and is not changed here; it carries no source evidence. It
   belongs to that rule.
3. **Figures**: gas and size of §4's change 1 are to be measured in the plan.
4. **A step-A record has no deadline: an accepted cost.** The entries of all at a first scan (20.0 GB at a million
   pending records) are paid in every way that keeps R-b, and one step A left pending that names an existing key
   holder (a proof and its gas, the amount back at step B) adds 3 calls and 20,033 B to every later first scan.
   PKR-0006 lets such a scan finish and does not shorten it. The smallest rule that would bound it, a cap on a
   pool's unconsumed step-A records, turns the cost into a refusal others can cause; it is not proposed.

## 7. The taxed step B and the Zether pool

The taxed step B ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions at the
same scope, so the same list serves each leg. Its step-A record names the seller alone: which further UAs join the
followed set is that spec's to say. The Zether pool gains nothing from it: it has no two-step withdraw and no
pending payout whose key can change.

## 8. What a ruling would move (not edited by this note)

- The registry: the lists, their views and events' docs ([CTR-UA-0042](../../contracts/accounts.md#CTR-UA-0042),
  CTR-UA-0071), the walked interface's pin (CTR-UA-0072), its layout (slots 31 on), gas and size pins; a new
  generation.
- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause and the active
  auditor's read, by PKR-0001 to PKR-0006; the open point of
  [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change, closed; PQP-0117's note states, which
  gain PKR-0005's two waits.
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys" and step B's continuation.
- Not moved: PQP-0028, CTR-PQZ-0031, PQP-0091 to PQP-0093 and PQP-0116, the pool's contracts and pins, the node's
  rules ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031), NODE-JOB-0032).
