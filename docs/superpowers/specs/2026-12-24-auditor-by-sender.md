# The auditor of a payment, named by the sender from the token's auditor list

**Status:** SPECIFIED; nothing is built and nothing is measured. **UNAUDITED** design. Date 2026-12-24. The rules
ABS-0001 to ABS-0015 are defined here. Ruling: [CTR-GOV-0037](../../decisions/CTR-GOV-0037.md) (owner 2026-12-24).
What the owner ruled and what is a controller call the owner may override is listed in §9.

**Goal.** A token's auditor is no longer only one shared auditor. A token keeps a list of approved auditors. Every
payment names its auditor explicitly, signed by the sender, and the token checks that this auditor is on the list
at the landing, with its current key. The token also stores assignments: the auditor set for a UA, else for the
UA's group, else the token's shared auditor. A flag of the token says whether they are only the wallet's default
or the contract's rule, by the sender's assignment or by the recipient's. One auditor per payment and one auditor copy, as today. No relation, statement, transcript or
`proofSystemId` changes, and `pqz-core` and `zether-prover` are untouched: a statement already takes the
auditor's key from the token at execution
([CTR-PQZ-0043](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0043),
[CTR-ZTH-0095](../../contracts/zether.md#CTR-ZTH-0095)).

**What stays.** `auditorMode` and its three values ([CTR-PQZ-0024](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0024),
[CTR-ZTH-0049](../../contracts/zether.md#CTR-ZTH-0049), [CTR-ZTH-0042](../../contracts/zether.md#CTR-ZTH-0042)); the
shared auditor, its replacement and its epochs (CTR-PQZ-0043, CTR-ZTH-0095), which this spec calls **the shared
line**; bit 32 `AUDITOR` ([CTR-GOV-0031](../../decisions/CTR-GOV-0031.md)); every blob and stored form. The rule is
one on every chain; a family that carries these kinds takes it in its own round with the same checks, refusals
and records. The names below are the EVM ones.

**Rejected by the owner:** a copy for the auditor of each side. It adds a ciphertext and changes the statement.

## 1. The rule (both kinds) — SPECIFIED

<a id="ABS-0001"></a>**ABS-0001 — Every payment names its auditor; the token checks the list, the key and, when
the token's flag asks it, the assignment.** On a transfer to one recipient, a multi-recipient transfer and a taxed confidential payment, with the
auditor copy present, the sender passes and signs two named fields:

- `bytes32 auditorUA`: the auditor, a UA (never an EVM address); on Zether the UA of the auditor's key,
  `toUA(key)`;
- the key version the statement binds: on PQZ `uint64 auditorKeyVersion`; on Zether none, because there the UA is
  the key.

They are parameters of their own on every direct entry of these operations and words of the typed EIP-712 struct
the sender signs on every relayed one (the transfer structs; `PqzTaxAuth` and its Zether equal on a taxed
payment). A relayer cannot change them. Their typehashes change and their pins move.

**At the landing**, before any state change and before the proof is checked, in this order:

1. `auditorUA` is on the token's auditor list now (ABS-0003): the current shared auditor, or an entry enrolled
   and not removed. Else `AuditorNotListed(auditorUA)`.
2. On PQZ, `auditorKeyVersion` is the current version of that auditor's key of the token's class and scope. Else
   `AuditorKeyMoved(auditorUA, signedVersion, currentVersion)`.
3. The token's check flag (ABS-0015): with 1 or 2, `auditorUA` is the auditor the assignments resolve now. Else
   `AuditorNotAssigned(auditorUA, resolvedAuditor)`.
4. The checks the token makes on its auditor today, on this one: its key checks, and the party checks over
   **every** party of the payment (sender, each recipient, the tax account, the fee payee: `AuditorAsParty` and
   `KeyReused` on PQZ, `AuditorKeyAsParty` on Zether).

A refusal moves nothing, stores nothing, holds nothing for later and decrypts nothing; it depends on public state
only. The statement is then checked against that auditor's key, as today. With `FULL` the copy is present on
every such operation and `auditorUA` is not 0; with `OPTIONAL` the sender decides, and without the copy both
fields are 0; a `NONE` token has no list. There is no payment with two auditors and no second copy.

<a id="ABS-0002"></a>**ABS-0002 — The assignments and their order.** The token stores, per UA and per group,
which auditor is meant for them (ABS-0004), and the view `auditorOf(ua)` resolves them in this order:

1. the auditor set for the UA itself, if it is set and on the list;
2. else the auditor of the group the UA belongs to, if that is set and on the list (a **group** is a set of UAs
   that share one auditor; a UA is in at most one group of a token);
3. else the token's shared auditor: today's behaviour, and the answer for every UA of a token without a list.

<a id="ABS-0015"></a>**ABS-0015 — The check flag: 0 no check, 1 the sender's auditor, 2 the recipient's** (owner
2026-12-24). `uint8 auditorCheck`, a setting of the token:

| Value | At the landing, beside the list and the key | What the sender may name |
|---|---|---|
| 0 (the default) | nothing more; no assignment is read | any one listed auditor. The assignments are the wallet's defaults, not enforced: the sender's resolution by default, the recipient's or any listed auditor as options |
| 1 | `auditorUA` must equal `auditorOf(fromUA)` (on a taxed payment the buyer) | only that one |
| 2 | `auditorUA` must equal `auditorOf(recipient)`: `toUA`; on a taxed payment the **main payee** (the tax account and the fee payee never count); on a multi-recipient transfer every leg's recipient, so legs of several auditors are refused and the wallet splits the transfer | only that one |

- The resolution is made at the landing from current state, by the order of ABS-0002; a mismatch is
  `AuditorNotAssigned(auditorUA, resolvedAuditor)` before any state change (ABS-0001). The signed `auditorUA`
  stays under every value: the sender always signs the auditor it built for, and the flag never picks one for it.
- **Who sets it.** A holder of bit 32, by `setAuditorCheck(uint8 check, bytes32 chainUid_)` (router
  `mtxSetAuditorCheck`, ABS-0005), at any time, in force at once; a value above 2 is refused; `AuditorCheckSet(check)`.
  A token created without bit 32 stays at 0 and behaves as today.
- The flag is never the relayer's, a fee payer's or a fee recipient's concern, and it does not apply to pools
  (ABS-0009).
- The contract has no field for how the sender chose; under 0 the SDK may keep that off chain.

**Consequences, stated and not hidden.** (1) Under 0 a sender can keep any payment from its own assigned auditor,
and from the recipient's, by naming another listed auditor; it cannot leave the list, and the record shows the
auditor of every entry to everyone. Values 1 and 2 close this. (2) Under 1 and 2 a holder of bit 32 moves who
reads a UA's later payments by an assignment, at once, to an auditor that consented to the list. (3) With several
auditors on the list no single one reads every transfer of the token, so none rebuilds a whole balance; a list of
one auditor is read whole by that one (accepted by the owner 2026-12-24).

## 2. The list and the assignments (both kinds) — SPECIFIED

<a id="ABS-0003"></a>**ABS-0003 — The token's auditor list.** The list is the shared auditor of the current epoch
and the **enrolled** auditors. An enrolled auditor has a number, `1` to `listCount()` (`uint32`), a record written
once and never rewritten or deleted (`listedAuditor(n)`: the auditor and its removal time), and the reverse word
`auditorNumberOf(auditorUA)`. Every auditor an assignment names is an enrolled one.

- **Adding** asks the auditor's consent and the key checks (ABS-0006). An auditor on the list, the current shared
  one included, is not enrolled twice (`AuditorAlreadyListed`).
- **Removing** sets the entry's removal time after the delay `D = max(noticePeriod(), grantDelay)` of
  CTR-ZTH-0095 (never `PqzStorage.noticePeriod`; 0 means at once). From that time the auditor is not on the list:
  a payment that names it is refused, it cannot be newly assigned, and an assignment that still names it resolves
  as if unset. A removed auditor returns only by a new enrolment, at a new number, with a new consent.
- **The shared line.** A replaced shared auditor leaves the list at the apply unless it is also enrolled. The
  shared auditor is never removed by the list's setter; it changes by `setAuditorUA` / `setAuditorKey` only.

<a id="ABS-0004"></a>**ABS-0004 — Three assignments, plain words.**

| Assignment | Key | Value |
|---|---|---|
| a UA's own auditor | `bytes32 ua` | an enrolled number, 0 = none |
| a UA's group | `bytes32 ua` | a group id `uint32`, 0 = none |
| a group's auditor | `uint32 group`, 1 or more | an enrolled number, 0 = none |

The two words of a UA share one storage slot. A set takes effect at once. A group has no member list in state: membership is the UA's word, and
the events with the node's index (ABS-0012) list the members.

## 3. Who sets, and how — SPECIFIED

<a id="ABS-0005"></a>**ABS-0005 — A holder of bit 32 sets the list, the assignments and the check flag; every
entry is relayable** (bit 32 for all three: owner 2026-12-24). On the kinds of §5 and §6 created with bit 32, each entry checks the holder first (`MissingRole(32,
caller)`), then its chain word ([CTR-GOV-0028](../../decisions/CTR-GOV-0028.md)), then `use(32)`, one use per
call. Named, typed parameters, one entry point per operation, one subject per call:

| Token entry | Parameters | Router entry and typed struct |
|---|---|---|
| enrol an auditor | per kind (ABS-0006) | per kind |
| `removeListedAuditor` | `bytes32 auditorUA, bytes32 chainUid_` | `mtxRemoveListedAuditor`, `UARemoveListedAuditor` |
| `setUaAuditor` | `bytes32 ua, bytes32 auditorUA, bytes32 chainUid_` | `mtxSetUaAuditor`, `UASetUaAuditor` |
| `setUaAuditorGroup` | `bytes32 ua, uint32 group, bytes32 chainUid_` | `mtxSetUaAuditorGroup`, `UASetUaAuditorGroup` |
| `setGroupAuditor` | `uint32 group, bytes32 auditorUA, bytes32 chainUid_` | `mtxSetGroupAuditor`, `UASetGroupAuditor` |
| `setAuditorCheck` | `uint8 check, bytes32 chainUid_` | `mtxSetAuditorCheck`, `UASetAuditorCheck` |

Each router entry is a typed EIP-712 struct of the holder (`from`, `target`, the parameters above by name,
`chainUid`, the router's common words), fee mode `NONE`, relayable at fee 0, as `mtxSetAuditorUA` is. The
typehashes are pinned. `auditorUA = 0` clears an assignment.

Refusals, each by name with nothing written: an auditor that is not enrolled or is removed
(`AuditorNotListed(auditorUA)`; the shared auditor is not assignable, it is the fall-through); a UA assigned to
itself (`AuditorAsParty(ua)`, PQZ; `AuditorKeyAsParty`, Zether); `group = 0` in `setGroupAuditor`; bit 32 not set
or disabled (`FeatureNotSet(32)`: the list, the assignments and the flag stay as they are and can no longer be changed, as
bit 34's entries do, and payments keep landing against the list). A token created without bit 32 has no list
beyond its shared auditor and behaves as today. The assigned UA is not asked.

<a id="ABS-0006"></a>**ABS-0006 — An auditor joins the list only with its consent; adding and removing follow
the shared line's rules.** The same authority as `setAuditorUA` and `setAuditorKey`, the same consent and key
checks to add, the same delay to remove. Adding has no delay, because a new entry changes nobody's reader.

- The consent is over the token-domain digest of
  `AuditorListConsent(address token,bytes32 auditor,uint32 number,bytes32 chainUid)`, a struct of its own, so a
  consent to the shared line (`AuditorConsent`) is never a consent to the list or the reverse.
- `number` must be `listCount() + 1` (`AuditorNumberMismatch`), so a consent fits one position and is spent when
  that position is written. Before that any holder of the bit may use it: the residual the owner accepted for the
  shared line (CTR-GOV-0031's Change on the consent's reuse).
- The key checks are those of CTR-PQZ-0043 and CTR-ZTH-0095 at a proposal.

By enrolling, an auditor accepts to be named by any sender of the token; an assignment and a payment need no
further consent.

## 4. Changes, the record and the readers — SPECIFIED

<a id="ABS-0007"></a>**ABS-0007 — The list, an assignment, the check flag and an auditor's key may change at any time, also
between the signing and the landing.** The sender signed the auditor and the key version it built for, and the
token checks them against current state (ABS-0001), so:

| Change after the signing | At the landing |
|---|---|
| the named auditor's removal took effect | `AuditorNotListed(auditorUA)` |
| the named auditor was the shared one and was replaced | `AuditorNotListed(auditorUA)`, unless it is also enrolled |
| the named auditor rotated its key (PQZ) | `AuditorKeyMoved(…)` |
| a UA's own auditor, a group's auditor or a UA's group changed | flag 0: the payment lands, its auditor is still listed and is the one the sender signed. Flag 1 or 2: `AuditorNotAssigned(…)` when the checked side now resolves to another auditor, else it lands |
| the check flag changed | the flag in force at the landing decides: `AuditorNotAssigned(…)` when the signed auditor is not the one the new value asks, else it lands |

After a refusal the sender reads again and builds the payment again; the same signed bytes never land later. A
payment is never landed under an auditor or a key the sender did not sign.

<a id="ABS-0008"></a>**ABS-0008 — A landing records its auditor and key version; readers use the record, never
the current state.**

- **Record.** An entry whose auditor is an enrolled one writes one word `entryAuditorRef[entryRef] = number` and
  does not write `entryAuditorEpoch`; an entry of the shared auditor writes what it writes today (nothing at epoch
  0). So an entry pays at most the one slot it pays today after a first replacement. On PQZ the key version is in
  the blob's `kv` tail, as today; on Zether the key is the record of the number or of the epoch.
  `auditorUAOf(entryRef)` (PQZ) and `auditorKeyOf(entryRef)` (Zether) answer the enrolled auditor when the word
  is set, else the shared line's auditor of the recorded epoch.
- **Readers**, as [PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034) does for `taxedBlob.auditorUA`: an
  `AUDITOR` disclosure checks against the entry's auditor; the sender's recovery rebuilds the copy with the
  entry's auditor key; an auditor's reader resolves each entry's auditor and key version from state and refuses an
  entry that is not its own **before** it applies its secret ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).
- **Ciphertexts and what each auditor sees.** Nothing moves and nothing is re-encrypted: the auditor copy and, on
  an opening token, the auditor's opening stay in the entry's blob in contract state, under the key they were
  built for. A removed or replaced auditor keeps what it was given: it still reads every landing recorded to it,
  and none after. A newly enrolled or newly assigned auditor reads only the landings that name it, from its first
  one on: nothing from before, no earlier balance and no entry of another auditor; what it needs of the past is
  handed over off chain, as for a replaced shared auditor today.

<a id="ABS-0009"></a>**ABS-0009 — Pools use the shared auditor only.** Every operation of the PQZ anonymity pool
and of the Zether anonymity pool, their taxed routes included, keeps the token's shared auditor of the recorded
epoch, as specified today; it carries no `auditorUA`, reads neither the list nor an assignment, and the check
flag does not apply to it. Reason: in a
pool the sender and the recipient are hidden on chain. A named auditor would be a public mark on a hidden
payment that splits the anonymity set by auditor, and an auditor taken from a UA's or a group's assignment would
point at that UA or group. Hiding the auditor would put the list inside the proof, which is a new statement; none
is designed here. **The pool limit:** a party with an own or a group auditor that pays or is paid through a pool is
read by the shared auditor there, under every value of the flag.

## 5. PQZ — SPECIFIED

<a id="ABS-0010"></a>**ABS-0010 — PQZ kinds 4, 5, 12, 13.**

- **Enrolment:** `enrolAuditorUA(bytes32 auditor, uint32 number, IUARegistry.UASig consent, bytes32 chainUid_)`,
  router `mtxEnrolAuditorUA` over `UAEnrolAuditorUA`, `consent` forwarded beside it. The consent is checked by
  `requireAuthorized(auditor, PURPOSE_AUDITOR_CONSENT, d, consent)`; the key checks are CTR-PQZ-0043's (a key of
  the token's class and scope, the opening KEM key on an opening token, `proven` where the registry has the
  `0x0142` verifier).
- **Operations:** op 1, op 7 and the taxed payment `R_TX_TAX`, with `auditorOn = 1`. Op 7's group rule and hint
  counts do not change: there is still one `pk_a` per operation.
- **Taxed record:** `taxedBlob` gains the field `auditorNo` (`uint32`, 0 = the shared line) in the free bits of
  its word, on both blobs; its `auditorUA` answers the enrolled auditor when `auditorNo` is not 0, else the
  epoch's auditor as specified. The fee blob's auditor copy is to the same auditor.
- **Kind 4's entries** sit where its `setAuditorUA` sits (`NormalPqzTokenQ`).

## 6. Zether — SPECIFIED

<a id="ABS-0011"></a>**ABS-0011 — Zether kinds 2, 3, 10, 11.**

- **Enrolment:** `enrolAuditorKey(bytes key, uint32 number, bytes pop, bytes32 chainUid_)`, router
  `mtxEnrolAuditorKey` over `UAEnrolAuditorKey`, `pop` forwarded beside it. `pop` is CTR-ZTH-0095's Schnorr proof
  of possession, same tag and equation, over the digest of `AuditorListConsent` with `auditor = toUA(key)`; `key`
  is a valid point of the token's curve, not `O`, of the encoded length. No new transcript; new vector rows for
  the digest.
- **Operations:** a transfer with the auditor on (`Y_a ≠ O`), single or multi-recipient, and the taxed payment
  `Z_TX_TAX` ([zether-taxed-payment](2026-12-22-zether-taxed-payment.md)); its record and views take the entry's
  key from `auditorKeyOf(entryRef)` as they do today.
- An enrolled key is never rotated in place: a new key is a new UA, so a new enrolment, the old entry removed and
  the assignments changed. That is why a Zether payment signs no key version.

## 7. Views, events, node and SDK — SPECIFIED

<a id="ABS-0012"></a>**ABS-0012 — Readers.**

- **Views** (state only, named fields): `auditorListed(bytes32 auditorUA)` (on the list now; its number, 0 for
  the shared auditor); `listedAuditor(n)`, `listCount()`, `auditorNumberOf(auditorUA)`; `auditorOf(bytes32 ua)`
  (the level: shared, group or own; the auditor; on PQZ its current key version); `uaAuditorState(ua)`,
  `groupAuditor(group)`; `auditorCheck()`; `entryAuditorRef(entryRef)`. `auditorState()` and the shared line's views are unchanged.
- **Events** (an index aid; every value is also in state): `AuditorEnrolled(number, auditor)`,
  `ListedAuditorRemoved(number, auditor, eta)`, `UaAuditorSet(ua, number)`, `UaAuditorGroupSet(ua, group)`,
  `GroupAuditorSet(group, number)`, `AuditorCheckSet(check)`.
- **Node.** One `typed.rs` row per router entry and per kind, and the changed transfer and taxed rows with the
  auditor fields, with the same rows in `guard.rs`, `mtxSelectors` and `selector_audit/`, both directions; job
  JSON in named fields, `auditorUA` and the key version among them (a job on the old shape is refused by name,
  with a note for operators); the refusals above in the refusal table, none of them `dead` while a transaction
  may land; `AuditorNotListed`, `AuditorKeyMoved` and `AuditorNotAssigned` are final for that signed payment and reported by
  name. The
  indexer keeps the list, the assignments and each entry's auditor, and answers "members of a group" and "entries
  of an auditor". The node never chooses an auditor.
- **SDK.** It reads `auditorCheck()` in the build read. Under 1 or 2 it names the auditor the flag asks and
  offers no other. Under 0 the payment call takes the auditor as a named option: the sender's resolution (the
  default), the recipient's resolution, or one listed auditor by its UA. The build read takes the auditor, its listing and its
  key in the same read as the other keys it encrypts to, under the node-list rule
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); the wallet shows the auditor and how it was chosen before
  it proves; after `AuditorNotListed`, `AuditorKeyMoved` or `AuditorNotAssigned` it reads and builds again, zero sends in between, and
  shows a changed auditor before it signs again. With the recipient's resolution (its option under 0, the rule under 2) on a multi-recipient transfer it
  makes one transfer per resolved auditor. The auditor's reader (`ua-rs` `auditRead`, `proveDisclose AUDITOR`)
  follows ABS-0008. The holder's calls are built and signed by `ua-rs` like `mtxSetAuditorUA`. Byte formats and
  vectors change in every client at once.

## 8. Gas, size and tests — SPECIFIED

<a id="ABS-0013"></a>**ABS-0013 — Cost (estimates, nothing measured).** An audited operation with the shared
auditor reads what it reads today; with an enrolled auditor it reads two more slots (the reverse word and the
entry) and writes one slot per entry (about 97,920 state gas under EIP-8037), the slot an entry already pays after
a first replacement. Under flag 0 no assignment is read at a payment; under 1 or 2 one slot for the checked UA,
one more when it is in a group (per leg under 2 on a multi-recipient transfer), and the flag's own word. Each setter writes one slot, enrolment two and the key
on Zether. New storage is appended after the last slot of each layout and the layout pins move with it; every gas
pin that moves is recorded old → new in its commit. A contract that would pass its size line gives these
functions to a linked external library, never a `fallback()` route
([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)).

<a id="ABS-0014"></a>**ABS-0014 — Tests a plan must name** (each negative with its positive control and one
change at a time; PQZ and Zether each have their own):

1. Flag 0, any listed auditor lands: the shared one, an enrolled one that is nobody's assignment, the sender's assigned
   one and the recipient's, each on a transfer, a multi-recipient transfer and a taxed payment. An auditor never
   enrolled, and a UA that is no auditor, are refused `AuditorNotListed`.
2. Between signing and landing, each refused by name with zero state written (a storage diff) and accepted when
   rebuilt, the control being the same payment without the change: a removal taking effect; the shared auditor
   replaced; the auditor's key rotated (PQZ). A mutant that drops the list check, and one that drops the version
   comparison, lands one of them.
3. Flag 0, between signing and landing, each landing under the signed auditor: the UA's assignment, the group's
   auditor and the UA's group changed; no assignment word is read by a payment (a storage-access check).
3a. Flag 1: the sender's resolved auditor lands at each level (own, group, shared); every other listed auditor,
   the recipient's included, is refused `AuditorNotAssigned`. Flag 2: the same for the recipient; on a taxed
   payment the main payee's auditor lands and the tax account's and the fee payee's are refused; legs of two
   auditors refused, legs of one accepted. Under 1 and 2, the checked side's own assignment, its group's auditor
   and its group changed between signing and landing: each refused with zero state written, then accepted when
   rebuilt. A mutant that checks the other side, and one that skips a level, turns a case red.
3b. The flag changed between signing and landing, each ordered pair of its values: refused when the signed
   auditor is not the one the new value asks, landed when it is; a value of 3 refused; set only under bit 32.
4. The fields: signed by the sender; a relayer that changes `auditorUA` or the key version refused; non-zero
   fields with the copy off, and a zero `auditorUA` on a `FULL` token, refused; with a non-zero unbound `relayer`
   and `feeRecipient` the digest is reproduced by every client.
5. Order of checks: for each refusal of ABS-0001 nothing is stored and the proof is not reached.
6. Parties: the named auditor as sender, recipient, tax account and fee payee, one case each, refused.
7. A token without a list: state written equal to today's for every audited operation.
8. The list: enrolment with the consent of another UA or key, another token, another chain word, another number,
   and a shared-line consent, each refused; an auditor enrolled twice; the key checks of each class; a consent
   reused after its number is written; a removal before and at its `eta`; a removed auditor enrolled again at a
   new number; a replaced shared auditor off the list, and on it when also enrolled.
9. Authority: no bit 32, a wrong chain word, an exhausted `use`, a disabled feature (list and assignments stay,
   setters refused, payments land); relayed with fee 0 and with a fee; a relayer that changes any named field.
10. `auditorOf`: own over group over shared, a removed entry resolving as unset, one case per level; a UA
    assigned to itself refused.
11. The record: `entryAuditorRef` written only for an enrolled auditor and never with `entryAuditorEpoch`; after
    a removal, a key rotation, a reassignment and a shared replacement each old entry still answers its own
    auditor and key version; the taxed record's `auditorNo`.
12. Readers: each auditor decrypts the entries recorded to it, a removed and a replaced one included; a newly
    enrolled auditor decrypts no entry from before its first landing; a reader refuses another auditor's entry
    before its secret is applied (the control: without the check that entry would be decrypted to noise); a
    reader that takes the current auditor or key in place of the recorded one turns a case red.
13. Pools: every pool operation on a token with a list and assignments, under each value of the flag, uses the
    shared auditor and reads no list, assignment or flag word.
14. SDK: under 1 and 2 it names the auditor the flag asks; under 0 the default is the sender's resolution; the recipient's resolution on a taxed payment is the main
    payee's; a refusal leads to a new read and a new proof with zero sends in between.
15. Pins: typehashes, storage layout, selectors and allow-lists (node and contract, both directions), size gate,
    vectors read by every client.

## 9. What is ruled and what is a controller call — SPECIFIED

**Owner 2026-12-24:** an auditor per UA, then per group, then the shared one; a group is a set of UAs that share
one auditor; the auditor is passed explicitly and signed, and the token checks that it is on the list with its
current key; the list is the shared auditor with the auditors enrolled on the token with their consent; the
check flag with its three values (ABS-0015); bit 32 for the list, the assignments and the flag; one auditor, one
copy, statement and proof unchanged; the list, the assignments and the flag may change at any time and a landing
is refused by name, never held; readers use the recorded auditor; pools use the shared auditor only, which is
the pool limit; with several listed auditors none rebuilds a whole balance, accepted.

**Controller calls, the owner may override:** the names and widths of the fields, entries and errors; no key
version field on Zether; the numbered list with its reverse word and the per-entry record; the consent at
enrolment only; the delay on a removal and none on an assignment or on the flag; a replaced shared auditor
leaving the list unless enrolled; at most one group per UA; a removed entry read as unset.

No open point.
