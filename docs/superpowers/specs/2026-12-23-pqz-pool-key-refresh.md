# PQZ anonymity pool: the keys of a pending payout (design note)

**Status:** PROPOSED; a design note with a recommendation, second version after a first review (Fable, Codex,
Opus, 2026-12-23), nothing ruled and nothing built. It changes no other text: the rules it would move are listed
in §8 and stay as written until the owner rules. **UNAUDITED** design. Date 2026-12-23. PQZ only: the Zether pool
has no two-step withdraw (PQZ ≠ Zether; §7).

**Goal.** A wallet that owes a step B or a link must hold the keys that operation encrypts to, without a read that
tells its RPC node which pending record is its own, and without a read whose size grows with the records other
people left pending.

**Where it comes from.** [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)'s "Which keys" reads the current key
record of the recipient and the epoch auditor of **every** pending obligation at **every** incremental read. A
step-A record has no deadline, so that read is not bounded by what the chain appended (Codex W2-2). A refresh of
all records apart from the scan was written and withdrawn (W3: a P0, a P1, two P2). This note's first version
recommended fixing the recipient's key version in the step-A record; three reviews refused it (§3). This version
recommends a **rotation feed**.

**The question for the owner.** Does the registry gain one public list per key scope, to which it appends a UA
whenever that UA's current PQZ key version rises (§4)? It costs one storage slot per rotation and a new registry
generation; no token, no pool and no owner rule changes: step B stays at the current version and
[CTR-PQZ-0031](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0031) keeps no exception.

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
- **Two refusals of step B are cleared only by the recipient's new key:** `KeyReused` (its key bytes equal the
  auditor's) and, on `OFFCHAIN`, a key the verifier refuses (PQP-0028).
- **`current` has two writers in the registry**, and each already emits an event: `UARegistryRegLib._pqzCurrent`
  for the registry key (`UAPqzKeyCurrent`), `UARegistryAuxLib._scopedCurrent` for a scoped key, the shared scope 0
  and a token's scope alike (`UAPqzScopedKeyCurrent`). `current` never goes down. A stored version's bytes are
  written once (`_scopedNext` accepts `latest + 1` only; `UARegistryAuxLib.sol` lines 510 and 512 are the only
  writers of the key and of the opening KEM key), and every PQZ key is 16,384 B or more (`_pqzKeyHash`).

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
flag, 128 B. One **entry** is 3 calls and 20,033 B on an opening scope at `n2304-kmax4096` (key 18,432 B). The
figures are calls and answer bytes for one incremental read with no rotation since the last one; RPC encoding and
the token's own state read are left out, the same in every row. Arithmetic, nothing measured.

| Way | N = 100 | N = 10,000 | N = 1,000,000 | Verdict |
|---|---|---|---|---|
| Today's text as written (entries of all, every read) | 309 calls, 2.06 MB | 30,009 calls, 200 MB | 3,000,009 calls, 20.0 GB | grows with N; whoever leaves records pending makes all read more |
| Today's text, words only | 103 calls, 13.2 KB | 10,003 calls, 1.28 MB | 1,000,003 calls, 128 MB | same defect, 156 times lighter |
| Way B corrected: a pass of 1,024 words a read over fixed ordinals, plus the auditors | 103 calls, 13.2 KB | 1,027 calls, 131 KB | 1,027 calls, 131 KB | bounded; a rotation is seen after up to 1 / 10 / 977 reads (R-d weak) |
| Feed as a log (the two events of §1, by block range) | 1 call, 0 B | 1 call, 0 B | 1 call, 0 B | no contract change; R-c only where logs are served; a withheld log cannot be told from none |
| **Feed in state (recommended)** | 1 call, 32 B | 1 call, 32 B | 1 call, 32 B | meets R-a to R-e; a registry change |
| Version fixed in the step-A record (first version of this note) | 0 | 0 | 0 | **refused**: can lose a payout |

In every row but the first: **plus 3 calls and 20,033 B for each rotation** of a UA that a pending record or an
auditor assignment names (in the feed rows, also 32 B for each rotation of anyone at that scope), and **once, at a
first scan or a restore, the entries of all**: 309 calls and 2.06 MB, 30,009 calls and 200 MB, 3,000,009 calls
and 20.0 GB (§6, point 4).

**The rejected ways, in one paragraph.** A fixed public set read at build time fails R-b whatever the set: the
read itself and its time say that a build is under way. Keys kept only in the wallet's data fail R-e. The version
fixed in the step-A record, with step B accepting it, was refused by all three reviews: an `msig`'s key version
is fresh output held by an operator, not derived from a seed, so a credit under a superseded version can be lost
for good (and locked under an auditor in FULL mode); it also asked superseded secrets to be kept for ever and an
exception to an owner rule. The remedy bundle of that version goes with it (it carried no evidence the spender
could accept). Step B stays at the current version.

## 4. The contract change, stated plainly (the owner decides)

**What.** The registry keeps, beside each `current` word, an append-only **rotation list**: one for the registry
key and one per scope (scope 0 and each token), the entry one word, the UA. A UA is appended where its `current`
strictly rises, in the two writers of §1 and nowhere else; the first key of a UA appends nothing (no pending
record can name a UA without a key, and the holder list has it). The list is read by its length and by ranges.
No token and no pool changes.

**Why one list per scope.** A token reads one key class at one scope, its recipients' and its auditors' alike, so
a wallet of that token reads exactly one list; one list for all scopes would make it read every other token's
rotations.

**Cost per rotation.** One new storage slot and the update of the length word, beside a rotation that already
stores a key of 16,384 B or more, its proof bytes and, on an opening scope, the opening KEM key. The registry's
bytecode grows (size gate) and the gas pins of the entries that can move `current` move; figures to be
measured in the plan, none is claimed here.

**Nobody fills it cheaply.** There is no append without a stored key: `current` rises only to a version stored by
`setPqzKey` or `setPqzScopedKey` under the UA's signature, with key bytes of a set's length that the UA never used
before (`pqzKeyUsed`), and made eligible by its stored proof. One word of the list (32 B for each reader) costs
its writer at least 16,384 B of chain state, 512 to 1, and the chain's block limit bounds the words a block can
add. A reader takes the tail up to the length at its pin, in pages of 1,024 words, so a flood lengthens one read
by a known amount and never moves its end (R-c). What a flood cannot be denied: a UA that a pending record names
and that rotates makes every wallet of that token read its new entry, 20,033 B, once for each incremental read in
which it rotated (several rotations between two reads count once). Its price is the same key store for each.

**Registry generations.** `current` lives in the generation that holds the UA's PQZ attachment (its home,
`_pqzWhere`), and the list lives in the same storage as the word it follows. A token's registry is fixed in its
code, so the generations it can resolve a key in are that registry and its predecessors, a short public line; a
reader takes one length and one tail from each. An entry is kept under the address of the registry that answered
it and is not carried to another generation (CTR-UA-0071). To confirm in the review: that no path moves
`current` in one generation for a key a reader resolves in another.

**A chain whose registry is already deployed.** Nothing deployed is upgraded: the list comes with a new registry
generation. Every chain is test-only today and is reset. Should a generation without the list ever stay as a
predecessor, the UAs whose home it is are read by corrected way B, a pass over fixed ordinals, and by nothing
else.

**One registry change for three things.** The registry's bytecode may move anyway, and a move is one new
generation, one size gate and one round of pins whatever it holds. It could hold: (1) the rotation lists; (2) the
signature and `validUntilBlock` of each scoped record in state, as `setPqzKey` already keeps `pqzKeySig`, so that
a reader can check the signed record of a single-key holder (PKR-0003 says what that does not give); (3) if the
owner wants it, `msig` on the shared scope, the refusal `UAPqzHolder` lifted (MOK-0015 of the `msig` opening-key
spec, on its own branch). The owner decides once which of the three ride.

**What it still reveals.** That the client scans this pool, as today. Step B, which is public; a rebuild after a
rotation is a second public attempt, as today. To its node, nothing that depends on which record is its own.

**If the owner declines.** Corrected way B: 1,024 words a read over fixed ordinals, the auditors' words at each
read, entries kept by version, the rules of §5 unchanged but PKR-0002's source. A stale payout waits up to
`⌈N / 1,024⌉` reads. The log feed may be read beside it where logs are served; nothing may depend on it.

## 5. The rules (PROPOSED), each with its test

<a id="PKR-0001"></a>**PKR-0001 — A key entry is kept by version and read once.** An entry is named by the
registry that answered, the scope, the UA and the version, and holds the key bytes with `pqzKeyHash` and, on an
opening scope, the opening KEM key with `openKemHash`. A stored version never changes at that registry (§1), so
its bytes are read once and kept; a reorg below the pin is caught by PKR-0003. Nothing is carried across registry
generations.
*Test:* two incremental reads with no rotation fetch no key bytes; a rotation fetches one entry; an entry of
another registry address with the same UA and version is not reused. Mutant: the cache named without the registry.

<a id="PKR-0002"></a>**PKR-0002 — The rotation feed is read with every incremental read** (R-b, R-c). At its pin,
for each list of §4 the token resolves keys in, the reader takes the length and the words from its cursor to that
length, a fixed upper cursor, in pages of 1,024. For each distinct UA of that tail that a pending record of the
pin names as recipient, or that is the active or an epoch auditor, it reads the current entry at the pin, once.
For a recipient first named by a record of the new pages it reads the current entry too. The cursor moves with
the scan's commit. Every wallet over the same pages makes the same requests, whatever it owns. It replaces "the
current key record … at every incremental read while the obligation pends" of "Which keys".
*Test:* a recording node, a wallet that owns a pending record and one that does not: equal traces at a first
scan, at ten reads with nothing appended (one length call each), after the owned record's recipient rotated,
after an unrelated UA rotated (its word, no entry) and after 5,000 appends between two reads (five pages, the
end fixed at the pin's length). Mutants: the entry read only for the wallet's own record; the length reread
after the first page.

<a id="PKR-0003"></a>**PKR-0003 — Evidence covers the whole read, and is checked when a scan opens** (R-a). All
that a pin's read returns is one read under the decryption-read policy in force
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the pages, the token's auditor assignment and epochs, the
lists' lengths and tails, each UA's current word and the bytes it points to. It is recorded with the chain, the
pin's final block hash and the evidence that policy asks for the whole of it
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s form): the one named or default node,
or the same agreeing group for every part. When a scan opens, on its public schedule, **every** kept entry and
assignment is checked: the pin's checkpoint is canonical, the recorded evidence satisfies the policy in force
now (an answer of one node does not satisfy a policy that has since become the majority option, though that node
is still eligible), and the bytes hash to the recorded hashes. One failure starts the scan's reread from position
0, the same in every wallet under that policy, never a read of one entry and never a check at use.
*The limit, claimed as it is:* the evidence is the source's word. A lying node read alone, or a whole agreeing
group, can substitute an opening KEM key undetected (§1), substitute a PQZ key (refused on chain, after the
ciphertexts were handed over) or withhold. Keeping the scoped record's signature in state (§4, item 2) would let
a reader check a single-key holder's record from the UA alone; for an `msig` after `updateMsig` the structure
that signs is itself the source's word, so the signature proves nothing more there, and no signature
authenticates the auditor assignment. No more is claimed.
*Test:* the W3-1 case (the source that returned an entry leaves the eligible list: nothing sealed, reread from
0); the policy changed from one node to the majority option at an unchanged block: every entry fails at the next
scan's opening, in a wallet that owns a record and in one that does not, with equal traces; one node of three
substituting the opening KEM key is outvoted or the read ends `EndpointNoMajority`; the stated limit pinned, a
single eligible node substituting it is **not** refused. Mutants: eligibility of the source in place of the
policy's evidence; the check moved to use; agreement taken per part.

<a id="PKR-0004"></a>**PKR-0004 — What step B is built from, and what makes a wallet rebuild** (R-b, R-d). A step
B sent together with its step A is built from the first bundle, as "Which keys" has it today; no record exists
yet. Every later build uses the held current entries of the record's recipient and epoch auditor. At each
scheduled scan the wallet compares, for each obligation it owes, the entries it holds with those the pending step
B was built with: when one differs it rebuilds at the current version; when none does it leaves the job to the
node. Nothing starts from a relayer's answer, a job status, a verifier's refusal or a refusal's block, and the
wallet makes no call of its own to learn a cause. A link waits for its epoch auditor's entry alone; a public
payout to a native address for no recipient entry.
*Test:* the recipient rotates after a grouped step A and step B were sent: the node ends the old step B as today
(`POOL_REPROVE`), the next scheduled read brings the word and the entry, the rebuilt step B lands at the new
version and the recipient spends it; a relayer answering `KeyReused` or a far block for a good payout changes
nothing in the wallet; the auditor's rotation alike. Mutants: a rebuild started by the job's error; a read made
after a refusal.

<a id="PKR-0005"></a>**PKR-0005 — One entry's failure holds only what uses it; waiting has a name and no
deadline** (R-d). An entry that could not be read is recorded as missing for its UA and asked again with each
scheduled read, for every wallet alike; the scan commits and the cursor moves without it. Operations that do not
use it go on. When the held entries show that a step B cannot be built (the recipient's key bytes equal the
auditor's), or the SDK's existing rule gave up on a key the verifier refuses
([PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)), the wallet shows "waiting for the recipient's new key";
the feed brings that key like any other, and a recipient that never rotates leaves the payout pending, not lost.
There is no bundle and no second hand-off.
*Test:* a page with an unrelated recipient whose entry is unavailable: a link and another payout of the same scan
complete; the missing entry is asked again at the next read by both wallets of PKR-0002's test; `KeyReused` shown
by equal bytes, the recipient rotates, the next read brings the entry and step B lands, with no message between
the two parties. Mutant: the scan's commit held for a missing entry.

<a id="PKR-0006"></a>**PKR-0006 — A first scan and a restore** (R-e, R-c). A scan from position 0 reads every
page, then the current entry of each distinct UA that a record pending at its pin names and of the auditors, in a
pass over the spend log's ordinals from 0 to the upper ordinal fixed at that pin (ordinals never move when a
record is consumed), and sets each list's cursor to its length at the pin. It needs nothing the wallet kept: no
bundle, no waiting state, which the entries give again.
*Test:* the store deleted and restored from the mnemonic before step A is final, after it, with a link pending,
after the recipient rotated, and in the waiting state: step B lands or the same state is shown; records consumed
during the pass skip none; the trace equals that of a restored wallet that owns nothing.

## 6. Open points for the review

1. **The registry change** (§4): the owner's, with items 2 and 3 of "one registry change".
2. **Generations** (§4): the path check named there; the reader's line of registries from the token's.
3. **The first bundle** (PKR-0004) is PQP-0092's rule and is not changed here; the first review notes that it
   carries no source evidence (K1-1). It belongs to that rule.
4. **The entries of all at a first scan** (20.0 GB at a million pending records) are paid in every way that
   keeps R-b. Cutting them needs a deadline on step-A records or a bound on pending records, a different change.
5. **Figures**: gas and size of §4 are to be measured in the plan.

## 7. The taxed step B and the Zether pool

The taxed step B ([its spec](2026-12-22-pqz-pool-taxed-payment.md)) names three recipients' key versions at the
same scope, so the same list serves each leg with no further word. The Zether pool gains nothing from it: it has
no two-step withdraw and no pending payout whose key can change.

## 8. What a ruling would move (not edited by this note)

- The registry: the lists, their views and events' docs ([CTR-UA-0042](../../contracts/accounts.md#CTR-UA-0042),
  CTR-UA-0071), its layout, gas and size pins; a new generation.
- [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092) "Which keys": the pending-obligation clause, by PKR-0001
  to PKR-0006; and the open point that [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s long-read Change
  names for the final pass, closed.
- The PQZ pool's L3 and L4 plans: the tasks that build "Which keys" and step B's continuation.
- Not moved: PQP-0028, CTR-PQZ-0031, the pool's contracts and pins, the node's rules
  ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031), NODE-JOB-0032).
