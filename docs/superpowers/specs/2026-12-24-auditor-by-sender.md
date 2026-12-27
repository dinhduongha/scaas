# The auditor of a payment, named by the sender from the token's auditor list

**Status:** the contract parts are built, PQZ (plan Task 1, branch `pqz-tax-contract`) and Zether (Task 2, branch
`zether-tax-pool`); the node's, the readers' and the SDK's parts (Tasks 3 to 7) are SPECIFIED. The key version
in the list consent (ABS-0006) is built on both, branch `pqz-auditor-consent-version`. **UNAUDITED**. Date 2026-12-24. The rules
ABS-0001 to ABS-0016 are defined here (ABS-0016, the SDK's auditor read of a Zether balance entry, on 2026-12-26).
Ruling: [CTR-GOV-0037](../../decisions/CTR-GOV-0037.md) (owner 2026-12-24).
What the owner ruled and what is a controller call the owner may override is listed in §9.

**Goal.** A token's auditor is no longer only one shared auditor. A token keeps a list of approved auditors,
keyed by the auditor's UA. Every payment names its auditor explicitly, signed by the sender, and the token checks
that this auditor is on the list at the landing, with its current key. The token also stores assignments: the
auditor set for a UA, else for the UA's group, else the token's shared auditor. A check flag the sender signs on
each payment says whether the contract also holds the named auditor against the sender's assignment or the
recipient's. One auditor per payment and one auditor copy, as today. No relation, statement format, transcript
or `proofSystemId` changes: a statement already takes the auditor's key from the token at execution
([CTR-PQZ-0043](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0043),
[CTR-ZTH-0095](../../contracts/zether.md#CTR-ZTH-0095)). **What does change below the contracts:** in
`pqz-core` no relation, prover or verifier, only `PqzAuth`'s type string in the `pqz-vectors` generator (its
`auth_digest` rows), so the CI `pqz` gate runs with that change; in `zether-prover` the proof relation and the
statement stay as built, and its request and reading layers change (ABS-0011).

**What stays.** `auditorMode` and its three values ([CTR-PQZ-0024](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0024),
[CTR-ZTH-0049](../../contracts/zether.md#CTR-ZTH-0049), [CTR-ZTH-0042](../../contracts/zether.md#CTR-ZTH-0042)); the
shared auditor, its replacement and its epochs (CTR-PQZ-0043, CTR-ZTH-0095), which this spec calls **the shared
line**; bit 32 `AUDITOR` ([CTR-GOV-0031](../../decisions/CTR-GOV-0031.md)); every blob and stored form. The rule is
one on every chain; a family that carries these kinds takes it in its own round with the same checks, refusals
and records. The names below are the EVM ones.

**Rejected by the owner:** a copy for the auditor of each side. It adds a ciphertext and changes the statement.

**Change (owner 2026-12-27; SPECIFIED).** The rejection, and ABS-0001's "no payment with two auditors and no second
copy", hold for the entries of this spec. A second auditor is a payment kind of its own with its own entries, forms
and ids: [the second-auditor spec](2026-12-27-second-auditor.md), [CTR-GOV-0039](../../decisions/CTR-GOV-0039.md).
Nothing of this spec changes.

## 1. The rule (both kinds) — SPECIFIED

<a id="ABS-0001"></a>**ABS-0001 — Every payment names its auditor; the token checks the list, the key and, when
the payment's flag asks it, the assignment.** On a transfer to one recipient, a multi-recipient transfer and a
taxed confidential payment, with the auditor copy present, the sender passes and signs these named fields:

- `bytes32 auditorUA`: the auditor, a UA (never an EVM address); on Zether the UA of the auditor's key,
  `toUA(key)`;
- the key version the statement binds: on PQZ `uint64 auditorKeyVersion`; on Zether none, because there the UA is
  the key;
- `uint8 auditorCheck`, the check flag (ABS-0015).

**They are under the sender's signature on a direct call as on a relayed one** (§5, §6), so nobody who copies a
pending call, a relayer or another submitter, can change one of them (on a relayed Zether payment the signature is
the envelope signer's, ABS-0011).

**At the landing**, before the proof is checked and before any state change, in this order (one step comes earlier on
PQZ, the pull of the payment's `shieldIn` into the pool, C2-5 of [CTR-PQZ-0014](../../decisions/CTR-PQZ-0014.md): a
payer without the balance is refused for that first, and a refusal below undoes the pull with the rest of the call):

1. `auditorUA` is on the token's auditor list now (ABS-0003): the current shared auditor, or an entry that is
   enabled. Else `AuditorNotListed(auditorUA)`.
2. On PQZ, `auditorKeyVersion` is the current version of that auditor's key of the token's class and scope. Else
   `AuditorKeyMoved(auditorUA, signedVersion, currentVersion)`.
3. The payment's check flag (ABS-0015): with 1 or 2, `auditorUA` is the auditor the assignments resolve now. Else
   `AuditorNotAssigned(auditorUA, resolvedAuditor)`.
4. The checks the token makes on its auditor today, on this one: its key checks, and the party checks over
   **every** party of the payment (sender, each recipient, the tax account, the fee payee: `AuditorAsParty` and
   `KeyReused` on PQZ, `AuditorKeyAsParty` on Zether).

A refusal moves nothing, stores nothing, holds nothing for later and decrypts nothing; it depends on public state
only. The statement is then checked against that auditor's key, as today. With `FULL` the copy is present on
every such operation and `auditorUA` is not 0; with `OPTIONAL` the sender decides, and without the copy every
auditor field is 0; a `NONE` token has no list. There is no payment with two auditors and no second copy.

<a id="ABS-0002"></a>**ABS-0002 — The assignments and their order.** The token stores, per UA and per group,
which auditor is meant for them (ABS-0004), and the view `auditorOf(ua)` resolves them in this order:

1. the auditor set for the UA itself, if it is set and enabled;
2. else the auditor of the group the UA belongs to, if that is set and enabled (a **group** is a set of UAs that
   share one auditor; a UA is in at most one group of a token);
3. else the token's shared auditor: today's behaviour, and the answer for every UA of a token without a list.

An assignment to a disabled auditor stays stored and is skipped, so the resolution never ends at a disabled
auditor.

<a id="ABS-0015"></a>**ABS-0015 — The check flag, set by the sender on each payment: 0 no check, 1 the sender's
auditor, 2 the recipient's** (owner 2026-12-24). `uint8 auditorCheck` is a named typed field of the payment,
signed by the sender next to `auditorUA`; a value above 2 is refused. It is not a setting of the token.

| Value | At the landing, beside the list and the key |
|---|---|
| 0 | nothing more; no assignment is read. Any one listed auditor lands |
| 1 | `auditorUA` must equal `auditorOf(fromUA)` (on a taxed payment the buyer) |
| 2 | `auditorUA` must equal `auditorOf(recipient)`: `toUA`; on a taxed payment the **main payee** (the tax account and the fee payee never count); on a multi-recipient transfer every leg's recipient, so legs of several auditors are refused and the wallet splits the transfer |

- The resolution is made at the landing from current state, by the order of ABS-0002; a mismatch is
  `AuditorNotAssigned(auditorUA, resolvedAuditor)` before any state change (ABS-0001). The flag never picks an
  auditor: the sender always signs the auditor it built for.
- **A disabled auditor under 1 or 2.** A payment that names the assigned auditor after it was disabled is refused
  (`AuditorNotListed`); it lands only when rebuilt for the auditor the resolution now falls to (the group's, then
  the shared one).
- The landing records the flag with the auditor (ABS-0008).
- **SDK default:** flag 0, and the auditor named is the sender's resolution (ABS-0012).
- Pools carry no flag (ABS-0009).

**Consequences, stated and not hidden.** (1) **The flag does not stop a sender from avoiding its own assigned
auditor.** The sender picks the flag, so it can send 0 and name any listed auditor; the assignments are defaults,
not enforced on a sender that does not ask for the check. It cannot leave the list. What the flag gives is a
public, checked statement: an entry recorded with 1 or 2 was held by the contract against that side's assignment
at its landing. (2) With several auditors on the list no single one reads every transfer of the token, so none
rebuilds a whole balance; a list of one auditor is read whole by that one (accepted by the owner 2026-12-24).
(3) The assignments, the groups and each entry's auditor and flag are public state: anyone can list the UAs
assigned to an auditor and see which of a holder's payments named another one.

## 2. The list and the assignments (both kinds) — SPECIFIED

<a id="ABS-0003"></a>**ABS-0003 — The token's auditor list, keyed by the auditor's UA.** The list is the shared
auditor of the current epoch and every **enabled** entry of the mapping `listedAuditor(bytes32 auditorUA)`. An
entry holds: whether it is enabled, the time from which it is (`eta`), and the key data of its last consent (on
PQZ the auditor's key version at that consent; on Zether the key). There is no position, number or reverse word:
the UA is the key everywhere, in the list, in an assignment and in a landing's record.

- **An entry is never removed.** After it is added it is enabled or disabled, so an old landing always finds its
  auditor's entry.
- **Adding** (enrolment) asks the auditor's consent and the key checks (ABS-0006) and takes effect after the
  delay `D = max(noticePeriod(), grantDelay)` of CTR-ZTH-0095 (never `PqzStorage.noticePeriod`; 0 means at
  once): until `eta` the auditor is not on the list, cannot be named and cannot be assigned.
- **Disabling** takes effect at once: from that block a payment that names the auditor is refused
  `AuditorNotListed(auditorUA)` and the sender signs again for another one; an assignment to it stays and is
  skipped (ABS-0002). Disabling a waiting entry cancels its `eta`.
- **Enabling again** takes the delay `D` again. It needs no new consent when the auditor's key is the one of its
  last consent, and a new consent when the key changed (`AuditorConsentRequired(auditorUA)`).
- **The shared line.** The shared auditor is on the list without an entry and is never disabled by the list's
  setters; it changes by `setAuditorUA` / `setAuditorKey` only. A replaced shared auditor leaves the list at the
  apply unless it also has an enabled entry. An auditor may be both; disabling acts on its entry only.
- **No two auditors with one key (PQZ).** The list is keyed by UA and has no enumeration, so the check is a
  mapping of its own, appended to the layout: one word per key, `auditorKeyOwner[keccak256(key bytes)] = auditor
  UA`. Enrolment, enabling again with a new consent and `setAuditorUA` read the word of the auditor's current key
  and refuse when it names another UA (`KeyReused(auditor)`); otherwise they write it. For `setAuditorUA`, whose
  change is two calls, the proposal reads the word and refuses a key bound to another UA, the confirmation (the
  apply) reads it again and is the only call that writes it: a cancelled or expired proposal binds no key. So it is written at
  enrolment and on a key change the token is told of, never by a payment. **A disabled entry keeps its words**:
  a key stays bound to the first auditor that brought it, also after that auditor is disabled or rotates, and no
  word is ever cleared. A key an auditor rotated to while enabled is bound at its next consent; until then the
  payment-time `KeyReused` party check (ABS-0001) is the guard. On Zether no such word is needed: there the UA is
  `toUA(key)`, so two auditors with one key are one UA, and one UA has one entry (`AuditorAlreadyListed`).
  **Not bound at creation (PQZ):** the shared auditor named at the token's creation has no word until its own next
  consent. Where the registry has the `0x0142` verifier it keeps one owner per proven key, so no copy of that key
  passes the key checks. On an `OFFCHAIN` token elsewhere another UA with a copy of its public key can be enrolled
  first and hold the word; that is the key-copy risk accepted there (CTR-PQZ-0037), and the old auditor needs a new
  key to be set again.

<a id="ABS-0004"></a>**ABS-0004 — Three assignments, plain words.**

| Assignment | Key | Value |
|---|---|---|
| a UA's own auditor | `bytes32 ua` | an auditor UA, 0 = none |
| a UA's group | `bytes32 ua` | a group id `uint32`, 0 = none |
| a group's auditor | `uint32 group`, 1 or more | an auditor UA, 0 = none |

A set takes effect at once. It names only an auditor that is enabled now (the delay of ABS-0003 has passed), so
an assignment never moves a reader to an auditor the token did not announce `D` earlier. A group has no member
list in state: membership is the UA's word, and the events with the node's index (ABS-0012) list the members.

## 3. Who sets, and how — SPECIFIED

<a id="ABS-0005"></a>**ABS-0005 — A holder of bit 32 sets the list and the assignments; every entry is
relayable** (bit 32: owner 2026-12-24). On the kinds of §5 and §6 created with bit 32, each entry checks the
holder first (`MissingRole(32, caller)`), then its chain word
([CTR-GOV-0028](../../decisions/CTR-GOV-0028.md)), then `use(32)`, one use per call. Named, typed parameters, one
entry point per operation, one subject per call:

| Token entry | Parameters | Router entry and typed struct |
|---|---|---|
| enrol an auditor (also: enable again with a new consent) | per kind (ABS-0006) | per kind |
| `enableAuditor` (key unchanged) | `bytes32 auditorUA, bytes32 chainUid_` | `mtxEnableAuditor`, `UAEnableAuditor` |
| `disableAuditor` | `bytes32 auditorUA, bytes32 chainUid_` | `mtxDisableAuditor`, `UADisableAuditor` |
| `setUaAuditor` | `bytes32 ua, bytes32 auditorUA, bytes32 chainUid_` | `mtxSetUaAuditor`, `UASetUaAuditor` |
| `setUaAuditorGroup` | `bytes32 ua, uint32 group, bytes32 chainUid_` | `mtxSetUaAuditorGroup`, `UASetUaAuditorGroup` |
| `setGroupAuditor` | `uint32 group, bytes32 auditorUA, bytes32 chainUid_` | `mtxSetGroupAuditor`, `UASetGroupAuditor` |

Each router entry is a typed EIP-712 struct of the holder (`from`, `target`, the parameters above by name,
`chainUid`, the router's common words), fee mode `NONE`, relayable at fee 0, as `mtxSetAuditorUA` is. The
typehashes are pinned. `auditorUA = 0` clears an assignment.

Refusals, each by name with nothing written: an assignment to an auditor without an enabled entry
(`AuditorNotListed(auditorUA)`; the shared auditor is not assignable, it is the fall-through); a UA assigned to
itself (`AuditorAsParty(ua)`, PQZ; `AuditorKeyAsParty`, Zether); `group = 0` in `setGroupAuditor`; an entry
already enabled or waiting (`AuditorAlreadyListed`); bit 32 not set or disabled (`FeatureNotSet(32)`: the list
and the assignments stay as they are and can no longer be changed, as bit 34's entries do, and payments keep
landing against the list). A token created without bit 32 has no list beyond its shared auditor and behaves as
today. The assigned UA is not asked.

<a id="ABS-0006"></a>**ABS-0006 — An auditor joins the list only with its consent.** The same authority as
`setAuditorUA` and `setAuditorKey`, the same consent and key checks, the same delay (ABS-0003).

- The consent is over the token-domain digest of
  `AuditorListConsent(address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid)`, a struct of its own, so
  a consent to the shared line (`AuditorConsent`) is never a consent to the list or the reverse. One struct and
  one typehash for both kinds.
- **The consent binds the auditor's key.** On PQZ `keyVersion` is the version the token's key check returns for
  the auditor at the call (CTR-PQZ-0043: its current key of the token's class and scope); the token builds the
  digest with that version, never with a version the caller passes, and stores it in the entry. So a consent
  signed for an earlier version has another digest and is refused by the registry's signature check, and
  enrolment after a key rotation needs a consent signed for the new version. On Zether `keyVersion` is 0 and
  the key is bound twice already: `auditor = toUA(key)`, so another key is another struct, and the proof of
  possession's challenge holds the key itself, `c = hashToScalar(keccak256("SCAAS-ZETHER-AUDITOR-POP-V1" ‖ d ‖ G
  ‖ Y_a ‖ R))` (CTR-ZTH-0095; `ZetherAuditorLib.popHolds`), so a proof made with one key verifies under no
  other.
- A consent is not withdrawn on chain and carries no single-use mark: while the auditor's key is the one it
  signed for, any holder of the bit may enable the entry again after a disable, and may enrol again with the same
  bytes. This is the residual the owner accepted for the shared line (CTR-GOV-0031's Change on the consent's
  reuse) and the owner's rule for enabling again; a changed key ends it, by the bullet above.

**Change (2026-12-25, review row A-1/C-3/S-1).** `AuditorListConsent` gains `uint64 keyVersion`. Before, the
struct held no key data, so on PQZ a consent signed before a key rotation enrolled the auditor again after it and
the rule "a new consent when the key changed" (ABS-0003, CTR-GOV-0037) was not enforced. The typehash moves, with
its pin, its vector rows and every copy of the struct (contracts, node, `ua-rs`, `clientkeys`, `zether-prover`)
in one change.
- The key checks are those of CTR-PQZ-0043 and CTR-ZTH-0095 at a proposal, with ABS-0003's `KeyReused`, made at
  the call and, since the entry acts only from `eta`, again by every payment that names the auditor (ABS-0001).

By enrolling, an auditor accepts to be named by any sender of the token; an assignment and a payment need no
further consent.

## 4. Changes, the record and the readers — SPECIFIED

<a id="ABS-0007"></a>**ABS-0007 — The list, an assignment and an auditor's key may change at any time, also
between the signing and the landing.** The sender signed the auditor, the key version and the flag it built for,
and the token checks them against current state (ABS-0001), so:

| Change after the signing | At the landing |
|---|---|
| the named auditor was disabled | `AuditorNotListed(auditorUA)` |
| the named auditor was the shared one and was replaced | `AuditorNotListed(auditorUA)`, unless it also has an enabled entry |
| the named auditor rotated its key (PQZ) | `AuditorKeyMoved(…)` |
| a UA's own auditor, a group's auditor or a UA's group changed, or an assigned auditor was disabled or enabled | flag 0: the payment lands, its auditor is still listed and is the one the sender signed. Flag 1 or 2: `AuditorNotAssigned(…)` when the checked side now resolves to another auditor, else it lands |

A payment is never landed under an auditor, a key or a flag the sender did not sign (relayed on Zether, the flag is
the envelope signer's, ABS-0011). **Which refusal is final:**
only `AuditorKeyMoved` with the signed version below the current one, because a key version only grows (a signed
version above it, as after a reorganisation took the rotation back, can still become current). `AuditorNotListed` and `AuditorNotAssigned` are
reverts that spend neither the nonce nor `sendCounter`, so the same signed bytes may land later if state flips
back (the auditor enabled again, the assignment set back) while they are still valid: until their `validUntil`,
or until the payment the sender rebuilt spends the nonce. The sender who must not have both land rebuilds on the
same nonce.

<a id="ABS-0008"></a>**ABS-0008 — A landing records its auditor, key version and flag; readers use the record,
never the current state.**

- **Record.** It depends on whether the token was created with bit 32, which is immutable and is the only way to
  a list:
  - **A token without bit 32** (its list is the shared auditor alone) keeps today's one word, here
    `entryAuditorMeta[entryRef] = (check, epoch)`, written only when one of the two is not 0. No UA word.
  - **A token with bit 32:** the meta word has one more bit, `shared`. An entry of the shared auditor writes
    `entryAuditorMeta = (shared = 1, check, epoch)` always, and no UA word: one slot. An entry of an enabled list
    entry writes `entryAuditorUA[entryRef] = auditorUA` always, and `entryAuditorMeta = (shared = 0, check)` only
    when `check` is not 0 (the shared line's epoch means nothing for it and is not written): one or two slots. An
    auditor that is both the shared one and an enabled entry is recorded as shared.

  `entryAuditorMeta` takes the place of `entryAuditorEpoch`. On PQZ the key version is in the blob's `kv` tail,
  as today; on Zether the key is the list entry's of that UA, or the shared line's of the recorded epoch.
  `auditorUAOf(entryRef)` and `auditorKeyOf(entryRef)` answer from these words.
- **Readers**, as [PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034) does for `taxedBlob.auditorUA`: an
  `AUDITOR` disclosure checks against the entry's auditor; the sender's recovery rebuilds the copy with the
  entry's auditor key; an auditor's reader refuses an entry that is not its own **before** it applies its secret
  ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).
- **The record is a required input of every reader.** A reader (the `ua-rs` PQZ and Zether readers and their
  equals) takes three named, required inputs: whether the token was created with bit 32, and the values of the
  entry's two words. It refuses, before any secret is used, when one was not supplied. On a token with bit 32 it
  also refuses when both words are absent, when the UA word is absent with `shared = 0`, when the UA word is
  present with `shared = 1`, and when the UA, or the shared auditor of the recorded epoch, is not the reader's
  own; the Zether reader also when `toUA` of the key it would use is not that auditor. So on such a token an
  absent word is never read as "the shared auditor": only the written bit `shared = 1` says so, and a node that
  answers zero cannot forge it. On a token without bit 32 an absent word means the shared auditor of epoch 0, as
  today, which is safe there because no other auditor can be named.
- **Ciphertexts and what each auditor sees.** Nothing moves and nothing is re-encrypted: the auditor copy and, on
  an opening token, the auditor's opening stay in the entry's blob in contract state, under the key they were
  built for. A disabled or replaced auditor keeps what it was given: it still reads every landing recorded to it,
  and none after. A newly enrolled or newly assigned auditor reads only the landings that name it, from its first
  one on: nothing from before, no earlier balance and no entry of another auditor; what it needs of the past is
  handed over off chain, as for a replaced shared auditor today.

<a id="ABS-0009"></a>**ABS-0009 — Pools use the shared auditor only.** Every operation of the PQZ anonymity pool
and of the Zether anonymity pool, their taxed routes included, keeps the token's shared auditor of the recorded
epoch, as specified today; it carries no `auditorUA` and no check flag and reads neither the list nor an
assignment. Reason: in a pool the sender and the recipient are hidden on chain. A named auditor would be a public
mark on a hidden payment that splits the anonymity set by auditor, and an auditor taken from a UA's or a group's
assignment would point at that UA or group. Hiding the auditor would put the list inside the proof, which is a
new statement; none is designed here. **The pool limit:** a party with an own or a group auditor that pays or is
paid through a pool is read by the shared auditor there.

## 5. PQZ — SPECIFIED

<a id="ABS-0010"></a>**ABS-0010 — PQZ kinds 4, 5, 12, 13.**

- **The signature.** `PqzAuth`, the typed struct the subject signs for every debit, direct and relayed
  ([CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012)), gains the words `bytes32 auditorUA`,
  `uint64 auditorKeyVersion` and `uint8 auditorCheck`; `PqzTaxAuth` gains the same three. Their typehashes change
  and their pins move. The statement's format does not change: the auditor's key stays bound through `bodyHash`.
- **Enrolment:** `enrolAuditorUA(bytes32 auditor, IUARegistry.UASig consent, bytes32 chainUid_)`, router
  `mtxEnrolAuditorUA` over `UAEnrolAuditorUA`, `consent` forwarded beside it. The consent is checked by
  `requireAuthorized(auditor, PURPOSE_AUDITOR_CONSENT, d, consent)`; the key checks are CTR-PQZ-0043's (a key of
  the token's class and scope, the opening KEM key on an opening token, `proven` where the registry has the
  `0x0142` verifier). The entry keeps the key version of the consent, which the consent's digest holds (ABS-0006);
  `enableAuditor` asks a new consent when the current version is another, and `enrolAuditorUA` then takes only a
  consent signed for the current version.
- **Operations:** op 1, op 7 and the taxed payment `R_TX_TAX`, with `auditorOn = 1`. Op 7's group rule and hint
  counts do not change: there is still one `pk_a` per operation.
- **Taxed record:** `taxedBlob`'s first word, which holds `auditorEpoch`, gains `shared` and `auditorCheck` in
  its free bits. A second word, the auditor's UA, is written only for a list entry's auditor, on both blobs; a
  record of the shared auditor stays one word. The view's `auditorUA` answers the stored UA, else the epoch's
  auditor as specified, and a reader applies the rule of ABS-0008 to these words. The fee blob's auditor copy is
  to the same auditor.
- **Kind 4's entries** are declared on its face as on the other kinds and forward to the linked `PqzAuditorLib`, which
  holds `setAuditorUA` too; `NormalPqzTokenQ` keeps none of them (ARCH-POS-0029, the plan's Size section; CTR-PQZ-0043's
  Change of 2026-12-25).

<a id="ABS-0017"></a>**ABS-0017 — An auditor reads a PQZ balance entry through one SDK call, which opens the
auditor copies of the entry it was named, under the auditor and the key version that entry recorded, and nothing
else** (controller call 2026-12-26; owner: no, the owner may override; SPECIFIED: the SDK has no such call). It is
the PQZ rule; the Zether route has its own, written with the Zether L6 plan, and the two share no code path. One
call serves every balance entry an auditor is named for (ABS-0010): op 1, op 7 and the taxed payment with its
fee blob. The PQZ pool's auditor keeps its own reads (ABS-0009).
**What `ua-rs` holds** (read at `ec1990f64`, UNAUDITED): `auditRead`, one leg of an op 1 or op 7 entry on the
auditor's key, for an entry of the shared line (an entry of a list auditor is refused there before any key use:
that reader is the [plan](../plans/2026-12-24-auditor-by-sender.md)'s Task 4); and the scoped handle's read of a
taxed payment's group on an opening token. Each refuses an entry that is not its handle's before the key is used.
No reader of a taxed payment's auditor copies on a token without the opening was found there. What is missing is
built in `ua-rs` first ([PQZ L6 plan](../plans/2026-12-09-pqz-anonymity-l6.md), Task 23).

- **What the caller names.** Its own auditor key, by a seed's name and an account, never by key bytes, and one
  entry by its location: the chain, the token, the entry's `fromUA` and `sendCounter`. It names no kind and no
  leg: the call reads what the entry is and reads every audited leg of it. The call takes no blob, ciphertext,
  word or key data from its caller. How an auditor learns which entries to read (the events, the node's index of
  an auditor's entries, ABS-0012) is an index aid the call does not trust.
- **The read** meets each requirement of [CLI-UAL-0030](../../clients/ua-libraries.md#CLI-UAL-0030): the
  configured chain; one block final by the chain profile's rule, named by number and hash in the answer; storage
  words, and code held to its hash, never views; a token the chain's factory catalogues with a PQZ kind; the
  list of nodes, a discovered node only under the majority option with at least three
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). The nodes of the list learn which entry was read. Every
  word is marked as feeding a decryption
  ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): `entryPtr` and the entry's blob, for a taxed payment
  the main blob with its record and the fee blob where the record names one; the entry's auditor words
  (ABS-0008); the token's modes, its creation with bit 32 and its key class among them; the registered key record
  of the recorded auditor at the version the blob's tail names. On PQZ this is the guard itself: a key decrypts
  any consistent words it is handed, and crafted ones recover it
  ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). A read that is not served, or an entry that is not final
  at the block, is a refusal with nothing decrypted.
- **The key and its version.** The entry's own record decides, never the token's present auditor (ABS-0008): the
  auditor from the entry's words, the key version from the blob's tail. The call uses the caller's key of that
  version and of the token's class, from the token's creation words read at the block and never from a blob: the
  registry key on a registry-key token, the token's own key on an own-key token without the opening, the scoped
  handle on an opening token ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)). The registry key
  is handed no word of an own-key token (ARCH-POS-0013; review row PP-1). **The token's own key is taken on the
  caller's word alone** (controller call 2026-12-26). That key exists only once its holder accepts that the
  token's verifier can recover it, and that whoever holds it reads every amount it reads in that token; nothing
  else is exposed (CTR-PQZ-0037). The SDK never makes that acceptance itself: the caller passes it as a named
  parameter of this read, for the one token it names, and the answer says the exposure in words. Without it the
  call refuses by
  name with the key not derived, and no default, setting or earlier call stands in for it. On a token of another
  class the parameter accepts nothing. The payer's list of its own taxed payments has no such parameter now and
  refuses such a token. The call holds the registered record of
  that version equal to the key before the key is used. Refused before the secret is used: an entry without auditor
  copies
  (a token of mode NONE, a payment with the auditor off), one recorded to another auditor, a version the named
  key is not of, and an entry whose record words the read did not supply. The answer names the recorded auditor
  and the version. The call tries no second key and no other version.
- **What it returns.** The entry's public record as read: what the entry is, its `fromUA`, each leg's recipient,
  and for a taxed payment the class, the parties and `payId`. For each audited leg its amount, or that its copy
  is **unreadable**: op 1's one leg, every leg of an op 7 entry (a decoy's leg reads as the 0 it holds), a taxed
  payment's `N`, `T` and hidden `F`, and on an opening token the reference where the payment gave one on chain
  ([PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016)); on a token without the opening no `payNo` is read. An
  opening token's group whose check does not pass is unreadable as a whole, alike for every reason. An unreadable
  copy is reported at its place with the others still returned: never as zero, never filled from another leg or
  from a public word. No other copy of the entry is opened, and the sender's memo is not read.
- **No oracle.** The requests of the call are decided by the location and by public words read at the block, and
  are all made before any secret is used. After a reader has run the call makes no request, and nothing that
  depends on a decryption goes to a node, a log or an event. The result goes to the caller alone, and the SDK
  keeps nothing of it: no cursor, no record. A disclosure proof for a third party is another duty (op 5) and is
  not returned.

*Tests and mutants:* the [PQZ L6 plan](../plans/2026-12-09-pqz-anonymity-l6.md)'s Task 23.

## 6. Zether — SPECIFIED

<a id="ABS-0011"></a>**ABS-0011 — Zether kinds 2, 3, 10, 11.**

- **The signature.** Relayed: `auditorUA` and `auditorCheck` are words of the typed envelope, bound by its
  signature. The statement binds the auditor through its key `Y_a`; the flag is not in the statement, and
  `envelopeBinding` holds the envelope's own fields, never the call's. So no relayer can change either word, but when
  the holder proves for the envelope of another account, that account can sign the same proof with another flag. It
  is the holder's own choice, the limit
  [CTR-ZTH-0034](../../contracts/zether.md#CTR-ZTH-0034) states for `u` and `minOut`. Direct (`ZTX_V1_DIRECT`, where the binding word is 0 today):
  on these operations `envelopeBinding = keccak256(abi.encode(keccak256("SCAAS-ZETHER-AUDITOR-V1"), auditorUA,
  auditorCheck))`, so the proof itself binds the fields and a copied direct call with another flag or auditor
  has no valid proof. There is no key version on Zether, so the digest holds the two fields. With the auditor
  copy off both fields are 0 and the binding word stays 0, as today. The statement's format does not change:
  header word 6 exists and takes this value. The prover picks its gas column by whether the request carries an
  `envelopeBinding`, so a direct call with this binding takes the relayed column, the safe side.
- **`zether-prover`: which layers change.** The proof relation, the statement's format and the transcript do
  not. The request and reading layers do: `api.rs` makes every `envelopeBinding` a `ZTX_V1_RELAYED` one today,
  so a direct call with a binding cannot be requested and gains its own named request form; `typed.rs` and
  `envelope.rs` take the auditor fields of the typed envelope and build the tagged direct digest; `state.rs`
  reads the listed auditor's key and the record words of ABS-0008.
- **Enrolment:** `enrolAuditorKey(bytes key, bytes pop, bytes32 chainUid_)`, router `mtxEnrolAuditorKey` over
  `UAEnrolAuditorKey`, `pop` forwarded beside it. `pop` is CTR-ZTH-0095's Schnorr proof of possession, same tag
  and equation, over the digest of `AuditorListConsent` with `auditor = toUA(key)` and `keyVersion = 0` (ABS-0006);
  `key` is a valid point of the
  token's curve, not `O`, of the encoded length. No new transcript; new vector rows for the two digests.
- **Operations:** a transfer with the auditor on (`Y_a ≠ O`), single or multi-recipient, and the taxed payment
  `Z_TX_TAX` ([zether-taxed-payment](2026-12-22-zether-taxed-payment.md)); its record and views take the entry's
  key from `auditorKeyOf(entryRef)` as they do today.
- A key is never rotated in place: a new key is a new UA, so a new enrolment, and the old entry is disabled. So an
  entry enabled again always has the key of its consent, and a Zether payment signs no key version.

## 7. Views, events, node and SDK — SPECIFIED

<a id="ABS-0012"></a>**ABS-0012 — Readers.**

- **Views** (state only, named fields): `auditorListed(bytes32 auditorUA)` (on the list now, and whether as the
  shared auditor); `listedAuditor(auditorUA)` (enabled, `eta`, the consent's key data); `auditorOf(bytes32 ua)`
  (the level: shared, group or own; the auditor; on PQZ its current key version); `uaAuditorState(ua)`,
  `groupAuditor(group)`; `entryAuditorUA(entryRef)`, `entryAuditorMeta(entryRef)`. `auditorState()` and the
  shared line's views are unchanged. The list has no enumeration in state; the events list it.
- **Events** (an index aid; every value is also in state): `AuditorEnrolled(auditor, eta)`,
  `AuditorEnabled(auditor, eta)`, `AuditorDisabled(auditor)`, `UaAuditorSet(ua, auditor)`,
  `UaAuditorGroupSet(ua, group)`, `GroupAuditorSet(group, auditor)`.
- **Node.** One `typed.rs` row per router entry and per kind, and the changed transfer and taxed rows with the
  auditor fields, with the same rows in `guard.rs`, `mtxSelectors` and `selector_audit/`, both directions; job
  JSON in named fields, `auditorUA`, the key version and `auditorCheck` among them (a job on the old shape is
  refused by name, with a note for operators). The refusals are reported by name. Only `AuditorKeyMoved`, as
  ABS-0007 states it, is final for a signed payment; after `AuditorNotListed` and `AuditorNotAssigned` the same bytes may still land
  (ABS-0007), so the node never reports such a job `dead` while it is valid. The indexer keeps the list, the
  assignments and each entry's auditor and flag, and answers "the listed auditors", "members of a group" and
  "entries of an auditor". The node never chooses an auditor.
- **The verifier service** (`OFFCHAIN` tokens) takes `auditorUA`, the key version and `auditorCheck` as named
  inputs, rebuilds the statement with the key of the **named** auditor, read with its listing, and no longer with
  the token's one auditor of the current epoch; it refuses what the contract refuses, by the same names.
- **SDK.** The payment call takes two named options. The auditor: the sender's resolution (the default), the
  recipient's resolution, or one listed auditor by its UA. The check flag: 0 (the default), 1 or 2; it refuses,
  before proving, a flag the named auditor would not pass. The build read takes the auditor, its listing and its
  key in the same read as the other keys it encrypts to, under the node-list rule
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); the wallet shows the auditor and how it was chosen before
  it proves; after a refusal it reads and builds again on the same nonce, zero sends in between, and shows a
  changed auditor before it signs again. **The plain PQZ payment, as built** (2026-12-26; controller call; owner:
  no, the owner may override; UNAUDITED): its rebuild opens on the one list of refusals by name that every family's
  payment shares (`clients/scaas-sdk/src/op/rebuild.rs`), which is wider than ABS-0007's three and holds only
  refusals that spend no nonce: a tax account, terms, a fee floor or a class that changed, a party's account or
  envelope key, the sender's own counters and bound, the node's `TX_EXCEEDS_CHAIN_LIMIT`. `AuditorKeyMoved` is
  on that list for PQZ rows only ([OPL-0005](2026-12-08-confidential-op-lifecycle.md#OPL-0005)'s Change of
  2026-12-25, condition (2), and [ABS-0007](#ABS-0007)'s table: a Zether auditor's key is never rotated in
  place, so on a Zether row the name opens no rebuild; `clients/scaas-sdk/src/op/row.rs`, tests
  `pqz_rebuild_is_the_refused_payment_only` and `zether_rebuild_after_a_named_refusal_only`).
  `StaleKeyVersion`, PQZ's `Expired(uint256)` and a refused proof open none for it: that attempt stays an
  operation of its own until its `validUntil` or its nonce ends it. If the rebuilt payment then meets "nonce
  spent", that alone does not say the earlier signed bytes landed: each attempt of the payment is read from the
  chain ([OPL-0005](2026-12-08-confidential-op-lifecycle.md#OPL-0005)'s Change of 2026-12-25, condition (3)). One of
  them landed: the payment is reported as landed, with the attempt that did. None landed and the nonce is spent
  (`PaymentNonceSpent`: the nonce was cancelled, or another call took it): the SDK says so by that name. A read
  that is not final yet decides nothing. In no case does the SDK build the payment on a fresh nonce, which could
  land it twice: a payment on another nonce is the person's own new payment (controller call 2026-12-26; it
  replaces "nonce spent: the earlier bytes landed"). With the recipient's resolution on a multi-recipient transfer
  it makes one transfer per resolved auditor. The auditor's reader (`ua-rs` `auditRead`, `proveDisclose AUDITOR`) follows
  ABS-0008, its record word read under the node-list rule for a read that feeds a decryption; the SDK's call over
  the Zether reader is [ABS-0016](#ABS-0016). The holder's calls
  are built and signed by `ua-rs` like `mtxSetAuditorUA`. Byte formats and vectors change in every client at
  once.
- **PLANNED, not specified here:** the app cores' and the app's screens for the choice, the CLI and the binding
  rows, and the catalogue release that carries the changed kinds. Each follows its own spec once this one is
  reviewed; nothing here depends on them.

<a id="ABS-0016"></a>**ABS-0016 — An auditor reads a Zether balance entry through one SDK call, which opens the
auditor copies of the entry it was named, under the auditor that entry recorded, and nothing else** (controller
call 2026-12-26; owner: no, the owner may override; SPECIFIED: the SDK has no such call; `ua-rs` has the reader of
one leg's auditor copy, which refuses another auditor's entry before the key is used, serves an ordinary entry's leg
alone and also makes a third-party opening: the call needs the read-only reader of the Zether L6 plan's Task 25a).
One call serves every
balance entry an auditor is named for: an ordinary transfer, single or multi-recipient, and a taxed payment
(kinds 2, 3, 10 and 11 of ABS-0011), with the tax parts where the entry has them
([ZTX-0032](2026-12-22-zether-taxed-payment.md#ZTX-0032)). The Zether pool's auditor keeps its own scan
(ZAP-0074). The rule is Zether's: a call over the PQZ reader is not this rule's.

- **What the caller names.** Its own auditor key, by a seed's name and an account, never by key bytes, and one
  entry by its location: the chain, the token, the entry's `fromUA` and `sendCounter`. It does not name what the
  entry is: the call reads that. The call takes no ciphertext, entry, word or key data from its caller: it
  decrypts only what it read itself at that location, for the one duty its caller named
  ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). How an auditor learns which entries to read (the token's
  events, the node's index of an auditor's entries, ABS-0012) is an index aid the call does not trust.
- **The block.** One block that is final by the chain profile's rule, named by number and hash. Every word of the
  call is read at it, as storage words and code hashes, never views, and marked as feeding a decryption
  ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): the entry's stored record, the words of a tax record
  at the same `entryRef` (empty for an ordinary transfer), the entry's two auditor words (ABS-0008), the key
  those words name, the token's modes, its creation with bit 32 among them, and the token's entry in the factory's
  catalogue. An uncatalogued token is `TokenUncatalogued` with nothing decrypted (review row ZL-3): any contract can
  store an entry that names a real auditor's key beside a ciphertext nobody proved, and the token's address reaches
  the call from an index it does not trust. The read goes through the list of nodes, a discovered node only under
  the majority option with at least three ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). The nodes that serve
  the read learn which entry was read; an auditor that must not show whom it examines reads through nodes of its
  own. The answer names the block. A read that is not served, or an entry that is not final at it, is a refusal of
  the read with nothing decrypted.
- **The key and its version.** The entry's own record decides, never the token's present auditor (ABS-0008): on a
  token with a list the entry of `entryAuditorUA`, else the shared line at the epoch of `entryAuditorMeta`.
  Refused before the secret is used: an entry that carries no auditor copies (a token of mode NONE, or a sender
  who left the auditor out, [CTR-ZTH-0042](../../contracts/zether.md#CTR-ZTH-0042)), one recorded to another
  auditor or to another epoch of the shared line than this key's, and one whose record words the read did not
  supply. The answer names the recorded auditor and the epoch or list entry it was read under. The call tries no
  second key and no other epoch.
- **What it returns.** The entry's public record as read: what the entry is, its `fromUA` (the one the caller
  named: the record stands at the reference that `fromUA` and `sendCounter` give) and each leg's recipient. No
  stored word holds a recipient's UA: every format, the single one, the multi-recipient one and a taxed payment's
  legs, stores the leg's key point, and the recipient returned is the UA of that key by the contract's own rule,
  `keccak256(TAG_ZETHER_BLS12381 ‖ Y_t)` (`ZetherLib.uaOf`,
  [CTR-UA-0022](../../contracts/accounts.md#CTR-UA-0022)). One leg has none: a hidden deposit into the token's
  pool is an entry whose one leg is keyed by the pool's sink `H_pool`
  ([ZAP-0005](2026-11-30-zether-anonymity-contract.md#ZAP-0005)), which is no account (the contract's recipient
  word for it is 0); the call returns no recipient for that leg, names it as paid to the token's pool, and returns
  its amount as any leg's. **The public fee is not returned** (Change, controller call 2026-12-27, the owner may
  override; this clause promised it before): no stored word of an entry holds it, nor its beneficiary. It stands in
  the entry's event alone, and the call reads no event. A taxed payment's hidden fee leg is a leg and is returned
  as one. For each leg of the entry its amount, or that its copy did not open: the one leg of the
  single format, every leg of the multi-recipient format (a decoy's leg opens to the 0 it holds), and a taxed
  payment's legs with the tax parts ZTX-0032 names. A copy does not open when it does not decrypt within the
  bound the caller gave. It is reported so at its leg, with the other legs still returned: never as zero, never
  filled from another leg or from a public word, and never tried again with a wider bound by the call itself. No
  other copy of the entry is opened. **The sender's memo is never opened** (Change, controller call 2026-12-27, the
  owner may override; this clause said "not read" before, which the call as built does not hold): the memo's stored
  words are fetched with the entry's other words, the same request whatever the entry is. For an entry that stands
  behind a pointer, the check that the words are one entry's needs the memo's length and its salt against the
  record's. The words are used for that check alone, and nothing of the memo is in the answer.
- **No oracle.** The requests of the call are decided by the location and by public words read at the block, are
  all made before any secret is used, and are the same whatever opens: a tax record's words are asked for every
  entry. After the reader has run the call makes no request. The result goes to the caller alone, and the SDK
  keeps nothing of it: no cursor, no record. An opening for a third party is another duty
  ([CTR-ZTH-0043](../../contracts/zether.md#CTR-ZTH-0043)): the reader the call uses returns amounts only, and no
  opening is computed, returned or logged (review row ZL-1).

*Tests and mutants:* the [Zether L6 plan](../plans/2026-12-09-zether-anonymity-l6.md)'s Task 25 (the call) and
Task 22 (its command).

## 8. Gas, size and tests — SPECIFIED

<a id="ABS-0013"></a>**ABS-0013 — Cost (estimates, nothing measured).** A slot written is about 97,920 state
gas under EIP-8037. A token without bit 32 writes what it writes today: nothing at epoch 0 and flag 0. On a token
with bit 32 an entry of the shared auditor writes one slot, an entry of a list auditor one, or two with a flag
other than 0. Against writing the UA word on every audited entry, this saves one slot, 97,920 state gas, on every
audited entry of a token that uses no list and on every shared entry with an epoch or a flag; its price is one
more reader input and one bit. A payment naming an
enrolled auditor reads its entry; on Zether the check of `auditorUA` against the shared key is one hash of the
key or one stored word. Under flag 0 no assignment is read; under 1 or 2 two slots for the checked UA (its
auditor and its group) and one more when it is in a group, so up to 3·M on a multi-recipient transfer under 2.
An enrolment writes the entry; an assignment one slot. New storage is appended after the last slot of each
layout and the layout pins move with it; every gas pin that moves is recorded old → new in its commit. A contract
that would pass its size line gives these functions to a linked external library, never a `fallback()` route
([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)).

<a id="ABS-0014"></a>**ABS-0014 — Tests a plan must name** (each negative with its positive control and one
change at a time; PQZ and Zether each have their own):

1. Flag 0, any listed auditor lands: the shared one, an enabled one that is nobody's assignment, the sender's
   assigned one and the recipient's, each on a transfer, a multi-recipient transfer and a taxed payment. An
   auditor never enrolled, a disabled one, one before its `eta` and a UA that is no auditor are refused
   `AuditorNotListed`.
2. Between signing and landing, each refused by name with zero state written (a storage diff) and accepted when
   rebuilt, the control being the same payment without the change: the auditor disabled; the shared auditor
   replaced; the auditor's key rotated (PQZ). A mutant that drops the list check, and one that drops the version
   comparison, lands one of them.
3. Flag 0, between signing and landing, each landing under the signed auditor: the UA's assignment, the group's
   auditor and the UA's group changed; no assignment word is read by a payment (a storage-access check).
4. Flag 1: the sender's resolved auditor lands at each level (own, group, shared); every other listed auditor,
   the recipient's included, is refused `AuditorNotAssigned`. Flag 2: the same for the recipient; on a taxed
   payment the main payee's auditor lands and the tax account's and the fee payee's are refused; legs of two
   auditors refused, legs of one accepted. Under 1 and 2, the checked side's own assignment, its group's auditor
   and its group changed between signing and landing, and its assigned auditor disabled: each refused with zero
   state written, then accepted when rebuilt for the auditor the resolution falls to. A mutant that checks the
   other side, one that skips a level, one that does not skip a disabled auditor and one that reads the flag as
   0, each turns a case red.
5. The signed fields, relayed and **direct**: a relayer, and a third party that copies a pending direct call,
   changing `auditorUA`, the key version or the flag, each refused (PQZ by the `PqzAuth` signature, Zether by the
   proof under the tagged binding); a flag of 3 refused; non-zero fields with the copy off and a zero
   `auditorUA` on a `FULL` token refused; a Zether direct call with the copy off keeps the binding word 0; flag 0 naming an auditor that is not
   the sender's assigned one lands
   (the stated effect of ABS-0015); with a non-zero unbound `relayer` and `feeRecipient` the digest is reproduced
   by every client.
6. Finality: after `AuditorNotListed` and after `AuditorNotAssigned`, state flipped back, the old signed bytes
   land; after the rebuilt payment landed on the same nonce they do not; after `AuditorKeyMoved` they never do.
   The node reports none of the first two `dead` while valid.
7. Order of checks: for each refusal of ABS-0001 nothing is stored and the proof is not reached.
8. Parties: the named auditor as sender, recipient, tax account and fee payee, one case each, refused.
9. The list: enrolment with the consent of another UA or key, another token, another chain word and a
   shared-line consent, each refused; naming and assigning the auditor before `eta` refused, at `eta` accepted;
   `D = 0` at once; disable at once, also of a waiting entry; enable again with the key unchanged (no consent,
   the delay again) and with the key changed (refused without a new consent); after a key rotation (PQZ) the
   consent of the earlier version refused at `enrolAuditorUA`, by a disabled entry and by a UA never enrolled,
   and a consent for the current version accepted, the control being the same bytes before the rotation; a
   mutant that builds the digest with a fixed version lands the old consent; a Zether proof of possession made
   with another key refused; an entry enrolled twice; a key
   already bound to another auditor refused `KeyReused` (PQZ), at enrolment, at enabling again with a new consent
   and at `setAuditorUA`, also when that other auditor is disabled or has rotated since; the same auditor with
   its own key accepted; no payment writes the word; a replaced shared auditor off the list, and on it when it has an enabled entry; disabling an
   auditor that is also the shared one leaves it listed.
10. Authority: no bit 32, a wrong chain word, an exhausted `use`, a disabled feature (list and assignments stay,
    setters refused, payments land); relayed with fee 0 and with a fee; a relayer that changes any named field.
11. `auditorOf`: own over group over shared, a disabled entry skipped at each level and found again when
    enabled, one case per level; a UA assigned to itself refused.
12. The record: a token without bit 32 writes the meta word only with a flag or an epoch other than 0 and never a
    UA word (state equal to today's at epoch 0, flag 0); with bit 32 a shared entry writes the meta word with
    `shared = 1` and no UA word, a list entry the UA word and the meta word only with a flag other than 0, also
    after a shared replacement; after a disable, a key rotation, a reassignment and a shared replacement each old entry still
    answers its own auditor, key version and flag; the taxed record: one word for the shared auditor, two for a list auditor, with `shared` and `auditorCheck`.
13. Readers: each auditor decrypts the entries recorded to it, a disabled and a replaced one included; a newly
    enrolled auditor decrypts no entry from before its first landing; a reader refuses, before its secret is
    applied: another auditor's entry; an input not supplied; on a token with bit 32 both words absent, the UA
    word absent with `shared = 0`, and the UA word present with `shared = 1` (the control: without the check
    that entry would be decrypted to noise); on a token without bit 32 the absent word read as the shared
    auditor of epoch 0; a reader that takes the current auditor or key, or epoch 0,
    in place of the recorded word turns a case red.
14. Pools: every pool operation on a token with a list and assignments uses the shared auditor, carries no flag
    and reads no list or assignment word.
15. The verifier service: a payment naming an enrolled auditor passes with that auditor's key and is refused
    when the service takes the shared auditor's.
16. SDK: the defaults are flag 0 and the sender's resolution; a flag the named auditor would not pass is refused
    before proving; the recipient's resolution on a taxed payment is the main payee's; a refusal leads to a new
    read and a new proof on the same nonce with zero sends in between; at "nonce spent" on the rebuild each attempt
    is read from the chain: one landed (reported as landed, with the attempt), none landed and the nonce spent by a
    cancel or another call (`PaymentNonceSpent`), or not final yet (nothing decided); in each case no build on a
    fresh nonce.
17. Pins: typehashes, storage layout, selectors and allow-lists (node and contract, both directions), size gate,
    vectors read by every client.

## 9. What is ruled and what is a controller call — SPECIFIED

**Owner 2026-12-24:** an auditor per UA, then per group, then the shared one; a group is a set of UAs that share
one auditor; the auditor is passed explicitly and signed, and the token checks that it is on the list with its
current key; the list is the shared auditor with the auditors enrolled on the token with their consent, keyed by
the auditor's UA, with no numbering; an entry is enabled or disabled, never removed; disabling acts at once;
enabling again needs a new consent only when the key changed; an assignment to a disabled auditor is skipped;
the check flag with its three values, set and signed by the sender on each payment and recorded, 0 by default in
the SDK (ABS-0015); bit 32 for the list and the assignments; one auditor, one copy, statement and proof
unchanged; the list and the assignments may change at any time and a landing is refused by name, never held;
readers use the recorded auditor; pools use the shared auditor only, which is the pool limit; with several
listed auditors none rebuilds a whole balance, accepted.

**Controller calls, the owner may override:** the names and widths of the fields, entries and errors; the fields
in `PqzAuth` and, on a Zether direct call, in a tagged `envelopeBinding`; on a relayed Zether payment the flag
bound by the envelope's signature alone, with no change of the binding's format (ABS-0011, 2026-12-25); no key
version field on Zether payments; the
delay `D` on enrolment and on enabling again, none on an assignment; the consent at enrolment only, bound to
the key by `keyVersion` in `AuditorListConsent` (PQZ; 0 on Zether, where the UA and the proof of possession hold
the key; ABS-0006, 2026-12-25); `KeyReused`
by a word per auditor key that is never cleared (PQZ); the record of ABS-0008 (today's word on a token without bit 32; with it a `shared` bit
for the shared auditor and the UA word for a list auditor) and its three required reader inputs; a replaced
shared auditor leaving the list unless it has an enabled entry; at most one group per UA; what a spent nonce means
at a rebuild (§7 "SDK": each attempt read from the chain, `PaymentNonceSpent`; 2026-12-26); the SDK's auditor
read of a Zether balance entry (ABS-0016, 2026-12-26).

**Controller call 2026-12-26, beside those:** the SDK's auditor read of a PQZ balance entry (ABS-0017, §5).

No open point.
