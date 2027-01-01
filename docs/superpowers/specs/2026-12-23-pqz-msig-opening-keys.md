# `msig` holders of PQZ tokens with sealed openings: the group's keys, checks, marks and debits

Status: **SPECIFIED**; built in `ua-rs`: MOK-0001 to MOK-0003 and MOK-0014 (the held key and its record), MOK-0005 (the backup),
MOK-0006 and MOK-0007 (credits, the rollover's proposal), MOK-0009 to MOK-0011 (a debit's proposal, the cosigner's checks, the ends of the
two refusals; a group's debit to the PQZ pool's sink is refused, MOK-0010 step 4's leg without a record is not built), MOK-0012 (the warnings), MOK-0013 (the record's proposal, step 1's test, the kept proof), MOK-0017 (an own part taken by its
debit's proof), MOK-0004 in part (the held handle gives no secret but as shares, a member's wallet keeps no key of the group, the
rebuilt key's notice; its on-chain and SDK rows are not built), MOK-0015's refusal (a group's record of the shared scope is neither
proposed nor signed). Beside `ua-rs`: MOK-0002's derivation in `clientkeys`, MOK-0016's rows in forge, and `ua-c` refuses an `msig`'s
kind (MOK-0014) and the two backup calls that take no read (MOK-0005). The SDK's part and the other bindings are not built. UNAUDITED. Thirteenth revision: the twelfth (the owner's rulings R3 to R8 of
[§2](#2-rulings-and-choices)) with the fixes of its review; the fixes are not yet reviewed.

**Source.** Owner 2026-12-23, R1 to R8 of [§2](#2-rulings-and-choices)
([CTR-PQZ-0037](../../decisions/CTR-PQZ-0037.md), Change of that day); it answers the open question XPQZ2-5 of
[CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037). Everything else is this spec's choice.

**Rules this spec builds on and does not reopen:** [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012) (an
`msig` may hold a PQZ key; one member, the operator, holds it), CTR-PQZ-0031 (key versions), CTR-PQZ-0037 to
CTR-PQZ-0041 (the three key classes, the sealed opening, the signed rollover and its marks),
[CTR-UA-0043](../../contracts/accounts.md#CTR-UA-0043) (scoped key records),
[CTR-UA-0044](../../contracts/accounts.md#CTR-UA-0044) (a change of the group),
[CLI-SGN-0047](../../clients/signers-clientkeys.md#CLI-SGN-0047) (the k-of-n backup of the operator's seed),
[CLI-SGN-0050](../../clients/signers-clientkeys.md#CLI-SGN-0050), CLI-SGN-0051 (the holder check and the key handle),
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) (the checked member call), CLI-SGN-0089 (what a cosigner is shown;
[MOK-0010](#MOK-0010) replaces its points 1 and 2 on opening tokens, R8),
[CLI-UAL-0009](../../clients/ua-libraries.md#CLI-UAL-0009) (the store, the lease),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md),
[PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) (who is sealed to is read and authenticated first),
[CTR-PQZ-0043](../../decisions/CTR-PQZ-0043.md) (an entry keeps the auditor of its epoch).

**Rounds it needs first:** the single-key debits and rollover on these tokens in `ua-rs` (branch `pqz-opening-debits`,
the SDK's P-T16-7 gap), and the checked member call of CLI-SGN-0088. Neither is in `dev`. It also needs the keyless
verification of that token's proof system, and of `R_REG` under `PQZL_ID` ([MOK-0013](#MOK-0013)), reachable from
`ua-rs` ([MOK-0010](#MOK-0010)).

**Words.** *Opening token*: a token with `pqzOpening = true`. *Operator*: the member whose wallet holds the group's PQZ
seed. *Opening secret*: the 96-byte seed of a record's opening KEM key. *Cosigner*: a member asked to sign what another
built. *Listed member*: an enabled, accepted direct member of the structure in force. *Agreed read*: one answer for all
asked, at one block, by a strict majority of at least three nodes: the majority option of ARCH-POS-0015 and PTX-0043,
required by this spec, so a named or default node alone does not serve; at a final block
([CLI-UAL-0033](../../clients/ua-libraries.md#CLI-UAL-0033)) for a mark and for the auditor's keys of an audited
credit (CLI-SGN-0051), elsewhere at the head. Without it: a named refusal, nothing sealed or signed; at unlock, no
warning, and nothing is stopped.

## 1. What exists, and what is missing

| Piece | Today |
|---|---|
| An `msig`'s record on an opening `offchain-token` | accepted by the registry, with its opening KEM key (CTR-UA-0043) |
| The group's PQZ seed in a wallet | a held key: `install` and `held` (`facade/pqz.rs`), `KeyId::PqzHeld`, the manifest's `pqzHeld`, a vault of label `pqz-held:…`, the wallet's backup and link payloads |
| What a held key can do | the registry-class facade only (`PqzKey`): it decrypts credits with the secret, has no holder check, and refuses the split proof system (`PqzSetMismatch`) |
| The k-of-n backup (`facade/pqz_backup.rs`, CLI-SGN-0047) | Shamir shares of `seed32`, one container per direct member, at most 16, rebuilt by `Wallet::reconstruct_pqz_seed`; an entry of the facade's `PqzKey` that takes the group's first structure and refuses a recipient outside it |

So an `msig` on an opening token can be credited and cannot check, mark, roll or spend by any path the rules allow
(read on `dev` at `5df850cd5`; paths under `clients/ua-rs/src/`).

## 2. Rulings and choices

Owner 2026-12-23:
- **R1.** `msig` holders of opening tokens are supported before the freeze.
- **R2.** Until that is built a wallet refuses a send to one.
- **R3. Signing and the opening secret are separate.** A group signs when its `msig` threshold is reached, and nothing
  more is asked of a signature. The custody of the secret does not follow the signing structure (members, weights,
  threshold). That every quorum that may sign can also rebuild the key is not a goal.
- **R4.** No member ever confirms a share on chain.
- **R5. The operator's wallet holds the whole `seed32` and does everything that needs it:** reading the balance, the
  check of a credit, marks, the rollover, proofs, and the checks a cosigner cannot make. The backup is CLI-SGN-0047's
  k-of-n backup to direct members, unchanged. A change of members or threshold requires no new backup: the operator
  makes one when it chooses, and its wallet warns, never refuses, when a direct member holds no share of the current
  backup or a former member still holds one.
- **R6.** A member that does not hold the secret cosigns a mark, a rollover or a debit on the operator's word, given
  off chain. No rule asks a cosigner for a check of its own that needs the secret.
- **R7. Limits, stated and accepted:** the operator's wallet sees every amount; a former member keeps its share
  (the remedy is a rotation to a new key version); a new member has no share until the operator makes a new backup; if
  the operator's wallet is lost and fewer than `k` shares remain, the balance cannot move although the group can sign;
  everything that needs the secret waits for the operator.
- **R8. A cosigner checks itself what needs no secret, and refuses when it cannot:** the statement, the proof, the
  hidden amount and the openings ([MOK-0010](#MOK-0010)). Only what needs the secret is on the operator's word (R6):
  a credit's outcome, a mark, the credits a debit folds in, `openKemHash`, `ownTag`, a HASH entry's `sealedMemo`.
  These are checks of a wallet before it signs; on chain the threshold stays all a signature needs (R3). On opening
  tokens this replaces points 1 and 2 of CLI-SGN-0089. Its cost is accepted with it ([§12](#12-for-the-owner)).

**C1, C6, C9** are this spec's choices, the owner's to override: [§12](#12-for-the-owner).

## 3. Keys

<a id="MOK-0001"></a>**MOK-0001 — One drawn seed per record and version; the operator holds it.** The PQZ key of a
group's opening record (class, chain, token, key version) is `KeyGen(seed32)`, `seed32` 32 bytes from the OS generator,
fresh for each class and version (CLI-SGN-0050's rule, built for the first time). One entry of the operator's wallet
draws it inside the wallet's store, installs it as a held key and lists it in the manifest with the record it is for,
before it returns the public keys; no entry returns the seed. The seed is stored and wiped as a held key is today: the
store's arena, `lock()` revokes every handle and waits for a lease in flight, the `pqz-held:` vault, the wallet's backup
and link payloads, each carrying the record the seed is for and MOK-0005's backup records, so a reopened, restored or
linked wallet lists it for that record again. One operator at a time, by the group's own agreement
([MOK-0004](#MOK-0004)). A drawn key starts in a **registration state**: its handle gives the two public keys, the
`R_REG` proof of its own record and the backup of [MOK-0005](#MOK-0005), and nothing else. It checks no credit and
proves no debit until the record verifies ([MOK-0003](#MOK-0003)).
*Tests:* `ua-rs` `draw_installs_before_return` (a failure after the draw leaves no key that is not in the manifest);
`draw_returns_no_secret` (compile-fail rows, as the handle's); `drawn_seed_survives_lock_unlock`;
`drawn_seed_survives_restore_and_link` (the held handle builds, the facade refuses the seed, [MOK-0012](#MOK-0012)'s
third warning shows and the others are those of the copy); a generator that fails or leaves zeros: an error, nothing
installed; `registration_state_only_registers` (every other entry refused, the key counters at 0; the control
registers); mutants: the state's gate dropped from the check entry, the record left out of the backup payload.

<a id="MOK-0002"></a>**MOK-0002 — The opening secret is derived from that seed.**

```text
openKemSeed = HKDF-SHA256(ikm = seed32, salt = "scaas.ua.kem.v1", info = label ‖ ua ‖ chainUid(32) ‖ [token(20)] ‖
be64(v), L = 96)
label       = "scaas.kem.pqz-opening-held.1"        offchain-shared (no token)
              "scaas.kem.pqz-opening-held-token.1"  offchain-token with the opening
```

`ua` is the group's UA, `v` the record's version; the key pair and `kemPk` follow K3-0006b unchanged. The two labels are
used nowhere else. A single-key holder's derivation (from the BIP-39 seed) does not change. Derived, the secret cannot
be lost apart from the seed, which opens every credit by itself; a rebuild restores both keys (C1).
*Tests:* known answers beside the single-key opening KEM rows, reproduced by `clientkeys` and `ua-rs` (both labels, two
chains, two tokens, versions 0 and 1, pairwise distinct, and distinct from the single-key rows of the same inputs);
`held_labels_used_once` (a source test: one derivation each); mutant: the token dropped from the `info`.

<a id="MOK-0003"></a>**MOK-0003 — The held handle is the built handle with another origin, and a held seed has one
use.** The operator's handle of an opening record is `PqzKeyHandle` with every gate it has (the check, the debit's gate,
the own part's tag, the proving and signing calls of the debits round); only the origin of its two secrets differs: the
held `seed32` and MOK-0002's secret. It leaves the registration state when an agreed read shows the group's scoped
record of that version: the holder's kind is `msig`, its `pqzKeyHash` is the held key's, its `openKemHash` is the
derived key's, its scope has the opening. Any difference is refused before a secret is used. The class comes from that
record, never from the caller. **No value goes under a version without such a handle:** no wallet proposes for the group
a write that puts its own value under a version (the migration of [MOK-0013](#MOK-0013)'s step 5, a shield to the
group's own record, a pool exit credited to it, which the pool's round tests) unless it holds a handle of that version
that this rule admits and that version's proof is stored, on the agreed read of that proposal. A shield's signed words
name no version and it lands under the version current when it lands, so for a shield, and not for a migration, that
version must also be `latest` (`pqzScopedKeyLatest`): no record already registered then becomes current before it lands.
A cosigner of such a shield tests what needs no secret (R8): by its own agreed read the group's current version, under
which the shield lands, has its proof stored and is `latest`, or it does not sign. The handle it cannot test: that is
the word of whoever asks (R6), which no signature names since a shield has no signed container, and its wallet says so
before it signs, as [MOK-0010](#MOK-0010)'s step 5 does for a migration. The record's signature is not asked for: the
registry checked it. A held seed listed for an opening record is refused by the registry-class facade
(`Wallet::pqz_held_key`, the proof path's lookup), and a held seed not so listed makes no such handle: the same seed
never reaches both the code that decrypts credits and the code that must not.
*Tests:* `held_handle_needs_its_record` (one changed field of the record, or a read not agreed: refused, key counters at
0; the control builds); `held_opening_seed_refused_by_facade` (every command, counters at 0);
`held_registry_seed_makes_no_opening_handle`; `no_value_under_unadmitted_version` (a shield and a migration to a version
whose seed the wallet lacks, a member's wallet with no seed of the group among them, or whose record names another
`openKemHash`, a shield under version 0 before its proof is stored: nothing proposed, key counters at 0; the control
proposes; a cosigner of a shield to the group's own record is shown the word, and refuses one under a current version
whose proof its own read does not show stored; `latest` above `current`, the later record landed and its proof not
stored, the wallet holding the current version's handle: no shield proposed and the cosigner refuses one, and a
migration to the current version is proposed); mutants: that test dropped at the shield, the stored proof not required
of the proposer or not read by the cosigner, `latest` not required at a shield of the proposer or of the cosigner, the
word not shown at a shield, the `openKemHash` comparison dropped, the manifest's mark ignored by the facade, a read of
one node taken.

<a id="MOK-0004"></a>**MOK-0004 — Only the operator's wallet holds the group's secrets, and the operator is the holder
of the key, not an admin of the group (R3, R5).** Neither `seed32` nor the opening secret is sealed, shown or handed to
a member, but as the shares of [MOK-0005](#MOK-0005). Whatever needs a secret is an entry of the held handle in the
operator's wallet: the balance, the check of a credit ([MOK-0006](#MOK-0006)), the proposal of a rollover and its marks
([MOK-0007](#MOK-0007)), every proof ([MOK-0009](#MOK-0009)), the next version ([MOK-0013](#MOK-0013)). A member's
wallet needs no secret of the group to cosign, and no rule refuses a record, a signature or a change of the group for
want of shares or their holders.
**The key gives no power over the group.** `updateMsig` needs a threshold of the stored structure (CTR-UA-0044), where
the operator's signature counts as any member's, by its weight; every record, mark, rollover or debit it proposes lands
only with the `msig` threshold's signatures. No contract knows who the operator is, and no wallet rule gives it a
signature or a role beyond its proposals; what it can do alone is read, disclose what it reads or the key, make or
withhold the backup and choose its `k`, and refuse to act: without `k` reachable shares its refusal stops the balance
(R7). Whoever
rebuilds the seed from `k` shares of one backup is the next operator (CLI-SGN-0047) and should rotate soon
([MOK-0013](#MOK-0013)): the former operator and those `k` holders still read and can prove under the rebuilt version.
R7's limits are not defects; the wallet's texts name them where a person decides (the first record, a rotation, a
warning of [MOK-0012](#MOK-0012)).
*Tests:* `group_secret_leaves_only_as_shares` (a source test over the held handle's entries: no output holds bytes of
`seed32` or of the opening secret but a share container; compile-fail rows as the handle's);
`cosigner_wallet_holds_no_group_secret` (a member's wallet after it cosigned a record, a rollover and a debit: no key of
the group in its store, manifest or backup); `operator_alone_lands_nothing` (2-of-3, the operator of weight 1: its
record and `updateMsig` signed by itself alone are refused on chain `UAUnauthorized`, its rollover and debit
`AuthRejected`; with one more member each lands; a change signed by the two others, without the operator, lands; the
SDK's assembly of each with the operator's signature alone sends nothing); `rebuilder_is_warned_to_rotate`; mutants: an
entry that seals the opening secret to a member, the operator's signature counted above its weight in the SDK's
assembly.

<a id="MOK-0005"></a>**MOK-0005 — The backup is CLI-SGN-0047's, made from the held handle for the members in force.**
The share format, the purpose `scaas/pqz-share/v1`, one share per direct single-key member, at most 16 (a group has no
more, CTR-UA-0009), `k` and the rebuild are the built ones (R5); a member that holds no KEM key (an `msig`, a kind
without one) receives none. Four things are added around the format:
1. **The entry.** The facade's `PqzKey` is refused for an opening seed (MOK-0003), so the held handle has the same
   entry, inside its lease. It takes the group's UA and the recipients from an agreed read of the structure in force
   (the built entry takes the first structure's bytes and refuses a member appended later), each recipient a listed
   member whose current KEM record the wallet checked against its UA (PTX-0043). `k` is the person's choice; its default
   is the threshold in force (a sum of weights, taken as a count of shares) where that is at most the number of
   recipients, else none: the person chooses; at `k` = 1 each share is the seed, and the wallet says so. Each container
   is handed on with the chain and registry it was made for, beside the unchanged format.
2. **The record.** The operator's wallet keeps the record of every backup it made of each held key (the header, public
   data, and no container) with the UA of each recipient, for [MOK-0012](#MOK-0012)'s warnings. The latest is the
   current one; it is a new polynomial. A backup is named by its key's `pqzKeyHash`, its signer and the `created` time
   of its containers (one value per backup, as built), so the entry refuses one whose time an earlier backup of that key
   has. The record says to whom a share was sealed, not that it is kept: no receipt is asked (R4), and a recipient that
   answered with item 3's refusal is recorded as holding none. A rebuilder's wallet has no record of the backups made
   before it. The records are bounded: the entry makes a backup only if the wallet's backup payload with the new record
   still fits the half of `MAX_PT` that item 3 leaves to the wallet's own entries; else a named refusal
   (`PQZ_BACKUP_RECORDS_FULL`), nothing sealed, and the person may drop, by name, the records of a version that is
   emptied.
3. **A share received, and handed on.** A member's wallet opens a share when it is received and keeps it only if, by its
   own agreed read on the registry the share came with (the header names neither chain nor scope, and a group's members
   differ by registry, CTR-UA-0044), the group its header names lists both the signer and the wallet's own UA; else
   nothing is kept and nothing answered. It keeps that registry with the share: its reseal and the rebuild read the same
   one, never one a later caller names. In its wallet's backup payload, where shares are kept, it keeps shares of at
   most half of `MAX_PT` (1 MiB) in all, so the wallet's own entries still seal, and past 8 of one signer and group
   (about 100 KB at the largest container) a share only on its person's confirmation: a share not kept for either reason
   is refused by name (`PQZ_SHARES_FULL`), and the sender is told, off chain. It drops none it accepted, but by its
   person's choice, named by backup. It reseals a share only to a rebuilder that is a listed member under item 1's
   agreed read and KEM record check, and only if an agreed read on the kept registry shows the header's `pqzKeyHash`
   used by that group (`pqzKeyUsed`), on a person's confirmation that names the rebuilder; otherwise nothing is sealed.
   A resealed container is signed by its reseller, with a new `created`: the receipt test applies to it, and the
   backup's name (item 2) is handed on beside it with the chain and registry. A kept share is opened, for a reseal and
   at a rebuild, under the signer it was accepted from, still listed or not.
4. **The rebuild.** Shares of two backups of one key combine to no registered key, so nothing is installed (the built
   hash check); the SDK asks the members for the shares of one backup, by its name. The rebuild takes the record
   (class, scope, version) from an agreed read, never the class from its caller. The seed is installed only if its
   key hashes to the registered `pqzKeyHash`, as today, and, for an opening record, only if the derived opening key
   hashes to the record's `openKemHash`; it is listed for that record (MOK-0003). The built entry that returns the
   facade's key installs only when an agreed read shows a registry-class record of that version with that
   `pqzKeyHash`, and refuses a seed listed for an opening record.

A missing backup is a warning, never a refusal (CLI-SGN-0047), told from item 2's record.
*Tests:* the `v: 1` known answers unchanged, byte for byte, from the held handle's entry; `backup_for_members_in_force`
(a member appended after the first structure receives a share; a member disabled or not accepted, a UA with another
holder's KEM key, a read of one node: refused, nothing sealed; a second backup of one key in the same second: refused; a
second backup in the same second as a backup of another key: made, and each rebuilds by its name; `k` = 1: the notice;
the last record that fits the wallet's half of `MAX_PT`: made; the next: `PQZ_BACKUP_RECORDS_FULL`, nothing sealed, the
wallet's backup and link still seal, and MOK-0013's record is still proposed under the missing backup's warning);
`facade_backup_refused_for_opening_seed`; `share_accepted_from_listed_signer` (a signer that is not listed, a group that
does not list the wallet: nothing kept; a second backup received: both kept; signer A's ninth: kept on the person's
confirmation, else `PQZ_SHARES_FULL`, A told and the recipient recorded by A as holding none; signer B's share kept
unasked; shares past half of `MAX_PT`: refused, the earlier kept, and a wallet's own entries that fill the other half
still seal); `share_read_on_its_registry` (a group of A, B and C on one registry and of A and B on another: C keeps the
share that came with the first and nothing of one that came with the second; a reseal and a rebuild asked under the
second read the first, kept with the share; a true container delivered again with a registry that lists its signer and C
and holds no record of its `pqzKeyHash`: no reseal to a member listed there); `reseal_refuses_unauthenticated_rebuilder`
(a former member, a UA with another holder's KEM key, an ephemeral key, a read of one node, no confirmation: nothing
sealed; the control seals; a share resealed by a disabled holder: not kept by the rebuilder; that holder enabled again:
kept); `rebuild_restores_checks_and_debits` (the operator disabled after its backup: the shares it signed still open,
and the new operator checks a pending credit and proves a debit; two holders reseal, each under its own signature and
time: the rebuilder groups the shares by the backup's name handed on, and rebuilds);
`rebuild_refuses_foreign_opening_key`; `built_rebuild_refuses_opening_record` (an opening record's hash in a wallet with
no mark of it, a seed listed for one: refused, nothing installed); `rebuild_mixed_backups_installs_nothing` (`k` ≥ 2 and
`k` shares taken from two backups of the same key: nothing installed, the named error; `k` of either backup: installed);
mutants: the recipients taken from the first structure, the KEM record's check dropped at the backup or at the reseal, a
read of one node taken, the signer's test dropped at receipt or made again at the rebuild, the wallet's own membership
not tested, the registry taken from the reseal's caller, the `pqzKeyUsed` read dropped at the reseal, the receipt test
skipped for a resealed container, the records' bound dropped, the 8 counted over all signers or kept past without the
confirmation, the total's bound dropped, the `openKemHash` comparison dropped at the rebuild, the class taken from the
caller, a share dropped on receipt of another.

## 4. Credits

<a id="MOK-0006"></a>**MOK-0006 — The operator's wallet checks a credit on its own reads, with the auditor of that
entry.** The held handle runs CLI-SGN-0051's check as built, on the slot and blob its own wallet read. For an audited
credit the keys are those in force for that entry (CTR-PQZ-0043), read at a final block (CLI-SGN-0051): the slot's entry
reference from its `Credited` event, used only when `pqzEntryBlob(ref)` holds the slot's bytes; the auditor
`auditorUAOf(ref)`; that UA's scoped record at the version the blob's tail names. On a token whose auditor epoch is 0
the current auditor is every entry's. If any of this cannot be established the outcome is `NOT_CHECKED`: an error, never
a skip and never an accept. No wallet checks, opens or decrypts a credit's bytes another member hands it, and no entry
takes a credit and an outcome together.
*Tests:* `held_check_equals_single_key_check` over the rows of `opening.json` (each row's own outcome: accept with the
same amount, skip, or the handle's `Input`); `check_fault_is_not_skip`; `auditor_of_the_entry` (auditor A replaced by B,
both at version 0: a credit sealed to A is accepted; A rotated to version 1 after the credit: accepted with A's
version-0 key; the event withheld, or naming another entry's reference, or the auditor's record agreed at the head and
not final: `NOT_CHECKED`, and MOK-0007 proposes no mark); mutants: the auditor's keys read at the head, the current
auditor used for every entry, the auditor's current version in place of the blob's, the blob's comparison dropped.

<a id="MOK-0007"></a>**MOK-0007 — The operator's wallet proposes a rollover and its marks from its own outcomes; a
cosigner signs on that word (R6).** The held handle builds the fields of `PqzRollOver` only when its own outcome for
every index of `[rolled, rolled + n)` is accepted, TRIVIAL, marked already or a proposed mark, and its outcome for every
proposed mark is a skip on an agreed read at a final block; `NOT_CHECKED` proposes nothing. The proposal is one
container signed by the proposer's UA key, of a purpose of its own, naming the group's UA, the chain, the token, the key
version and the typed fields. A cosigner signs through the checked member call, which uses no secret and, before any key
use: requires the container's signer to be a listed member by its own agreed read; recomputes `entriesHash` from the
bytes of its own read and requires the proposal's fields to equal the typed data's; shows `n`, the marks and their
number, that a mark is permanent, who proposes (the container's signer), and that the outcomes are that member's and
were not checked by this wallet. So a mark rests on one member's word and the threshold's signatures: a member that
proposes a false mark, signed by a quorum that trusts it, voids a good credit for good, and no cosigner can tell; a roll
over a bad credit without its mark freezes that version's balance once the index is more than 16 entries behind
`rolled`, out of a later debit's reach (`floor`).
*Tests:* `roll_proposed_from_own_outcomes` (one unchecked index, a mark of a credit the handle accepts, a mark on a read
that is not agreed or not final: no proposal; the control proposes); `cosigner_signs_on_word_flagged` (a wallet with no
secret of the group signs; the proposer, the flag, the marks and that a mark is permanent are in what is shown; key
counters at 0);
`cosigner_recomputes_entries_hash` (the container's `n`, marks, group, chain, token or version other than the typed
data's, a range past the slots its
read shows, an `entriesHash` other than its read's bytes give, a signer that is not a listed member or is one by a
single node's read: refused); a 2-of-3 group marks a planted bad credit and rolls, on chain, in the on-chain run
(matrix.sh); mutants: the handle's own check skipped, a fault counted as a skip, a mark's read taken at the head, the
flag or the proposer not shown, the signer's test dropped or made on one node's read, `entriesHash` taken from the
proposal.

## 5. Debits

<a id="MOK-0009"></a>**MOK-0009 — The operator proves; nothing changes in the proof, and every proposal is a signed
container.** Op 1, burn, refresh and the migration are the debits round's calls on the held handle. The proposal of
each, a refresh included, is one container signed by its proposer's UA key, of a purpose of its own: what goes on chain
(the statement, the proof, the arguments) and, sealed in it to the KEM key of each cosigner asked to sign, the **leg
seed** of each hidden leg (`seed_leg`, CTR-PQZ-0019's Change). Before a leg seed is sealed the operator's wallet takes,
from agreed reads, the group's structure, enabled word and accepted bits and that member's current KEM record, and
checks the record against the member's UA with the built check of a stored KEM record; a member that fails gets nothing,
and a read that is not agreed seals nothing at all. For a listed member that is itself an `msig` the cosigners are its
accepted leaves (CLI-SGN-0045, CLI-SGN-0088), each checked the same way under the inner structure in force; the backup
stays with direct members (MOK-0005). The container also names: the group's UA, the chain, the token, the key version,
`sendCounter`, the salt, the recipient, the entry and, relayed, its envelope. The leg seed reveals that leg's amount and
randomness, which its recipient holds, and nothing of `seed_enc`, of another transfer or of the balance, but at a
migration, whose leg with the public fees is v's whole balance; whoever keeps it can later prove that leg's amount to
anyone (`SENDER_S`).
*Tests:* `operator_debit_equals_single_key_debit` (the same inputs: the same statement bytes as a single key's but for
the keys); `leg_seed_sealed_per_cosigner` (no leg seed in any output but the containers);
`leg_seed_refuses_unauthenticated_member` (a member's UA with a valid KEM key of another holder, a member disabled or
not accepted, a read of one node: nothing sealed; the control seals); `leg_seed_sealed_to_inner_leaves` (the operator of
weight 1 and a 2-of-2 `msig` of weight 1 at threshold 2: both leaves get the seed, check and sign, and the debit lands;
a leaf not accepted gets none); mutants: the KEM record's check dropped, a read of one node taken, an inner member
skipped.

<a id="MOK-0010"></a>**MOK-0010 — A cosigner checks what needs no secret (the statement, the proof, the amount, the
openings) or does not sign; the window's outcomes are the operator's word.** On an opening token the contract verifies
no proof: it takes the token's verifier's verdict. So the group's signatures must not rest on that verdict (R8). The
checked member call for a `PqzAuth` (op 1, burn, refresh, migration; an unwrap is a burn) takes the proposal's
container and, before any use of a signing key (its own KEM key opens the leg seeds):
1. requires the container's signer to be a listed member by its own agreed read, and its fields to equal the typed
   data's and, for the key version, the arguments';
2. rebuilds the statement as the token will, from the arguments, the entry and envelope the container names and its own
   agreed read of the group's account and window, and requires the proposed statement, and every word of the typed data,
   to equal its own; that the unmarked credits the debit folds in, those rolled since the account's last debit and those
   of `[rolled, p)`, passed the check is the operator's word (R6);
3. **verifies the proof over that statement**, keyless (`pqz-ffi`), with the group's registered key as `pk_f`;
4. for each hidden leg, reads the recipient's and the auditor's records by its own agreed read (the pool's sink has
   none: `OPEN` zero bytes, `memoHash` folded as PQP-0020; whose note a deposit pays no cosigner can open, so PQP-0112's
   custody check stands), expands the leg seed and compares byte for byte: `u`; `v_t` and `v_a` re-encrypted to those
   keys with the digits it recovered; `O_t` and `O_a` recomputed to those records' opening KEM keys (`memoHash` over the
   memo, `ownTag` and these openings is a word of step 2's statement, CTR-PQZ-0040);
5. shows who proposes (the container's signer), the recipient, the checked amount, each fee with its payee (the
   beneficiary, the verifier, a relayer), an unwrap's `underlying` and `minOut`, `shieldIn`, whether the auditor reads
   the leg, the validity, on every debit that the credits it folds in were checked by the proposer alone (the rolled
   ones are folded too), and for a migration that the leg goes under the new version and, on the proposer's word, that
   the debit empties v (the checked amount and the fees stay apart) and that the proposer holds the new key (MOK-0003);
   then signs, and keeps the container ([MOK-0017](#MOK-0017)).

A proof that does not verify, a missing leg seed or any difference: one named refusal, nothing signed. A verification
that could not run is `NOT_CHECKED`, nothing signed. So no member below the threshold, with or without the token's
verifier, gets an own part or a leg signed that a holder of `seed32` did not prove; the operator cannot state one amount
and encrypt another, nor have one opening checked and another signed. A burn's amount is a signed word; a refresh has
none; a migration is an op 1 to the group's own new version. The call uses no secret of the group. It cannot check
`ownTag`, a HASH entry's `sealedMemo` or that the leg seed is `seed_enc`'s, all keyed from `seed32`: a wrong tag is
repaired while a proof of that debit is found (MOK-0017, C9), and a wrong memo or leg seed costs a rebuilt operator that
debit's line in its history, no value.
*Tests:* `cosigner_refuses_unverified_proof` (a container well signed by a listed member, every leg check passing, with
a proof that does not verify, for op 1, burn and refresh: refused; the verifier made to fail: `NOT_CHECKED`; the control
signs); `cosigner_rebuilds_statement` (an own part or a window other than its read's, a burn whose typed amount, fee or
beneficiary differs from the statement's, a typed `validUntilBlock` or a direct unwrap's typed `binding` (`underlying`,
`minOut`) other than the arguments', a typed `bodyHash` or `proofHash` other than the rebuilt one, the arguments with an
entry or a relay envelope other than the one the container names: refused); `cosigner_window_flagged` (`p > rolled`, and
`p = rolled` with ten credits rolled since the last debit: the flag and the proposer are in what is shown; a migration:
step 5's two words, and on a balance of 100 with a verifier's fee of 2 the checked amount 98 and the fee apart);
`cosigner_shows_every_term` (a table: the recipient, an unwrap's `underlying` and `minOut`, a refresh's `shieldIn`, the
auditor's reading, the validity, each in what is shown); `cosigner_shows_every_fee` (a verifier's fee with no
beneficiary, both fees, a relayed unwrap, a refresh: each fee with its payee); `cosigner_amount_is_checked` (a
proposal's stated amount differs from the leg's: the wallet shows the leg's, and a typed term naming the other is
refused); `cosigner_refuses_wrong_opening` (one byte of `O_t`, of `O_a`, an opening to another KEM key, a record served
by one node; the control and a leg to the pool's sink sign); `cosigner_refuses_shifted_noise` (a valid proof whose `e1`,
`e2_t` or `e2_a` is the leg seed's plus one unit: each refused, by `u`, `v_t`, `v_a` alone);
`cosigner_refuses_memo_hash_of_other_openings` (the arguments for review correct and unchanged, word 19 over other
openings: refused by step 2); `cosigner_refuses_other_leg_seed` (the proof and ciphertexts of one seed; the leg seed,
openings and `memoHash` of another); `cosigner_refuses_foreign_container` (another counter, chain, version or signer, a
signer listed by a single node's read; a refresh with no container); `cosigner_refuses_without_leg_seed`;
`cosigner_uses_no_group_secret` (counters at 0); mutants: dropped, one at a time: the proof's verification, the `u`, the
`v_t`, the `v_a` comparison, the opening comparison, a typed word's comparison, `bodyHash`'s, `proofHash`'s, the
signer's test; the signer's test made on one node's read, a record of one node taken, the statement taken from the
proposal, a verifier fault taken as true, the flag shown only for `p > rolled`, and not shown, one at a time: the
proposer, the verifier's fee, the flag, a migration's words, each term of `cosigner_shows_every_term`.

<a id="MOK-0017"></a>**MOK-0017 — An own part whose tag fails is opened only with the proof of the debit that wrote
it.** The tag stays the built one (CTR-PQZ-0034, keyed from `seed32`), and the held handle checks it as a single key's
does. On an opening token state alone does not show that an own part is well formed (the contract checked a verdict),
and a tag can be wrong by the operator's fault. So when the tag fails, the handle accepts that own part only after it
verified, keyless, the proof of the debit that wrote it: a statement whose `fromUA`, chain, token, proof system and
`sendCounter` are those of the last debit of that account (token and key version) and whose `pk_f` is its own key, and
in which the own part `P(u_f) ‖ P(v_f)` (`u'` for a burn or refresh) is, byte for byte, the one its read shows. Only a
holder of `seed32` can make such a proof, so nobody who lacks the key gets bytes of its choice opened. The handle's next
debit writes a right tag.
**Where the proof comes from.** First, any cosigner: each keeps the container of every counter it verified until a later
debit of that account lands, never in the wallet's backup, which a few would fill, and hands it to the operator or a
rebuilder. Second, the chain: the token's `PqzDebitProof` log where the token keeps one, or the transaction's calldata,
the body rebuilt from state. If neither verifies, the account is in the named state `PQZ_OWN_PART_UNPROVEN`: nothing is
decrypted and no debit built until one is found; credits still arrive and are checked. With no proof (a quorum signed
through the opaque call) that is final: the way out is MOK-0013's step 1.
**Change (2026-12-30, controller call; SPECIFIED, nothing built).** For a debit that landed with the proof's hash alone, on a
token that admits it ([CTR-PQZ-0082](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0082)), the second source does not exist; the
verifier's kept item by the hash in the debit's record stands in its place, and no archive node is a last resort. Two
rules, for such a token. (1) The operator's client reads the own part back after its debit lands, at a final block
under the agreed read, and checks the tag; a wrong one is repaired by a refresh from the proof it still holds, which
is proposed with its reason and cost and reviewed and signed as any debit, once; the account is in the named state
`PQZ_OWN_TAG_REPAIR_DUE` until it lands, and a second wrong tag stops with `PQZ_OWN_TAG_REPAIR_FAILED`, no loop
(PQP-0171 point 8). (2) A cosigner drops a container only when a later debit of that account stands at a final block
under its own agreed read, which only a holder that opened that own part can build; never by age, count or room, and
never on a later debit that a reorganisation may still remove. A cosigner
cannot check the tag itself ([MOK-0010](#MOK-0010)).
*Tests:* `own_part_by_proof` (a planted wrong tag: refused by the tag; with the cosigner's kept container: the debit
builds and the next own part's tag verifies; with the log and state, no container: the same);
`own_part_proof_must_match` (a proof that does not verify, one proved again with the counter alone changed, one of
another token or chain, with another `pk_f`, or whose own part differs from state in one byte: `PQZ_OWN_PART_UNPROVEN`,
the key counters at 0); `cosigner_keeps_last_debit` (kept after signing and after its own debit lands, two proposals of
one counter both, and when a debit of another token or version lands; dropped at a later debit of that account; a backup
with five kept still seals and holds none); mutants: the proof not verified, the own part's bytes not compared with
state, the counter not compared, the container dropped at signing or at another account's debit.

<a id="MOK-0011"></a>**MOK-0011 — The two refusals of the debits round end here.** This round's release no longer
refuses an `msig` recipient on an opening token, and signs an `msig`'s `PqzAuth` and rollover. Its debit under any other
struct (the taxed payment's `PqzTaxAuth`) stays refused on an opening token, at the checked member call and in the SDK's
assembly, until that call does MOK-0010's steps 1 to 5 ([PTX-0042](2026-12-22-pqz-taxed-payment.md#PTX-0042) says so
too). A record made by this round's rule is all a sender verifies, as for any recipient.
*Tests:* the debits round's refusal tests turn into this round's controls; `msig_taxed_payment_refused` at both seats
beside the `PqzAuth` control (mutant: the refusal dropped at either); an `msig` receives, checks, marks, rolls, sends,
migrates and burns on chain in the on-chain run (matrix.sh).

## 6. Changes of the group

<a id="MOK-0012"></a>**MOK-0012 — A change of members or threshold moves no key and asks nothing of the secret; the
operator's wallet warns about the backup (R3, R5).** The record stays. The checked member call for a change of the group
(members, weights, threshold, enabling) makes no test about opening tokens, shares or the operator: a wallet signs it as
for any group. Whenever the operator's wallet takes an agreed read of the structure in force (at unlock, and before each
proposal) it compares the listed members with the recipients of the backups (MOK-0005) of each held key that is current,
drawn and not yet current, or still holds a balance or credits, and warns, by name, never refusing:
- a listed member was sealed no share of the current backup, or refused it (appended since; a kind with no KEM key,
  an `msig` among them; `PQZ_SHARES_FULL`);
- a recipient of any backup this wallet made of that key is no longer a listed member (disabled): it may keep its share,
  one that refused it too, since its answer is a word nobody checks (R4), and the remedy is a rotation to a new key
  version ([MOK-0013](#MOK-0013)), as CTR-UA-0044 rules for a disabled member;
- the key was installed by a rebuild, a restore or a link: the backups made before a rebuild, or after the copy
  restored, are unknown to this wallet and their recipients are not named, until that version is emptied (MOK-0004);
- fewer than `k` recipients of the current backup that did not refuse it, the operator not counted, are still listed
  members: without the operator's wallet the other listed recipients alone could not rebuild from that backup (a former
  holder's share serves again once the group enables it, MOK-0005); whether a share sealed is still held the operator
  does not learn (R4);
- the operator itself is no longer a listed member: it still holds the seed and its proposals are refused
  (MOK-0007, MOK-0010, MOK-0013), so the group lists it again or rebuilds from shares, then rotates.

A new backup, made when the operator chooses, clears the first (but for a kind without a KEM key and a refusal) and,
with a `k` the others reach, the fourth. A rotation protects what comes after it: v's past and the amount migrated
stay readable to `k` holders of one backup, former members among them, and to a former operator (R7).
*Tests:* `group_change_asks_nothing_of_keys` (a wallet that cosigned opening records signs a member disabled and another
appended, a threshold raised and lowered, with no read of a backup or a key; after each lands the operator still checks
a credit and a 2-of-3 of the new members cosigns its debit); `backup_warnings` (one row for each warning above; a
recipient that refused: the first, not counted in the fourth, named in the second once it left; a listed `msig` member:
the first; an n-of-n group with the default `k`: the fourth; a drawn version not yet registered whose recipient left:
the second; none for a group whose recipients are its listed members and whose `k` the others reach);
`warning_never_refuses` (under each of the first four the next record, rollover and debit are still proposed and signed;
under the fifth the operator's are refused and a listed rebuilder's are signed; an unlock with no agreed read: no
warning, unlocked); `new_backup_clears_warning` (a share to the appended member, `k` of the new backup rebuild; a
recipient of the earlier backup that left is still named, and no longer once the old version is emptied); mutants: a
warning turned into a refusal, the recipients compared with the first structure, a former member compared with the
current backup only, the operator or a refusing recipient counted in the fourth, a refusing recipient left out of the
second, the group change's call made to read the backup.

<a id="MOK-0013"></a>**MOK-0013 — A record is registered by the operator's draw and the group's signatures; a rotation
then empties the old account by its keys.** The next version is `latest + 1`, or 0 while none of version 0 is stored
(`latest` reads 0 for both); the first record takes step 1's warning, then steps 2 to 4. A wallet resumes from state
(`latest`, `current`, whether version 0's record and the proof are stored) and what it holds, and draws no seed for a
version it holds one of.
1. **Before.** While the group cannot move what version v holds or may still receive (its op 1 does not fit a
   transaction, [MOK-0016](#MOK-0016); or the operator and the listed members that can do MOK-0010 (a KEM record; for a
   member `msig`, accepted leaves with one that reach its threshold) do not reach the threshold, so no quorum cosigns
   it; or v has credits or a balance and nobody can prove for v: the seed gone, MOK-0017's state final, v's registration
   proof not stored and its bytes lost (`POP_NOT_STORED` for the sender), or a rolled index the handle never accepted,
   more than 16 behind `rolled`) the operator's wallet proposes no new record, and warns of the same before a first
   record; a cosigner's wallet tests the first two and does not sign. The person of each wallet may confirm it all the
   same, for its own proposal or signature, shown what may stay out of reach, and why: v's balance and credits, and
   whatever lands under v before the new version is current.
2. **Draw.** The operator draws the new version (MOK-0001), makes its `R_REG` proof and the backup (MOK-0005); a
   missing backup warns and stops nothing.
3. **Propose.** The proposal is one container signed by its proposer's UA key, of a purpose of its own, naming the
   record's fields and carrying the proof's bytes; the proposer's wallet takes `pqzKeyHash` and `openKemHash` from its
   own held key of that version, never from its caller. A member signs through the checked call, which before any key
   use requires the container's signer to be a listed member by its own agreed read and its fields to equal the typed
   data's, requires that the proof verifies, keyless, as `R_REG` for that record's key and hashes to the record's
   `pqzPopHash`, shows who proposes and that the key and `openKemHash` are that member's word, and keeps the proof until
   state stores it, outside the wallet's backup. It asks for no share and no secret: that `openKemHash` is the key
   derived from the seed is the proposer's word (R6), and a wrong one leaves that version without a handle (MOK-0003):
   its credits cannot be moved, and whoever holds the named key reads their amounts.
4. **Register.** The record is sent, then its proof, by any member: only bytes of the signed hash are accepted.
   A first record is credited from the moment it lands; a later version only once its proof is stored and state
   names it current, so until then credits still arrive under v. A `latest` whose proof is lost can never become
   current: the group leaves it by the next version.
5. **Empty v.** When an agreed read names the new version current and the operator's wallet holds a handle of it
   that MOK-0003 admits, the operator checks what is pending under v, the group marks and rolls (the signed rollover
   names the version and has no test of `current`), and migrates by op 1 to itself (CTR-PQZ-0031): the old handle
   proves, the cosigners check the leg to the group's own new keys. Without such a handle nothing moves out of v:
   the group registers the next version (step 1 is then about the version it cannot use) and v migrates to that.

*Tests:* `record_signed_on_verified_proof` (a proof of another hash, or of the right hash that does not verify, a signer
that is not a listed member or is one by a single node's read, a field other than the typed data's: refused; a proposal
entry given a key hash or an `openKemHash` by its caller: none built; a cosigner with no share and no secret: signs, the
proposer and the flag in what it is shown); `rotation_resumes` (stopped after each step, also between the record and its
proof: a member other than the operator stores the proof, from the copy it kept, which no wallet backup holds and which
it drops only once its read shows the proof stored; the proof's bytes lost everywhere: the group registers the next
version and credits follow it; an empty scope resumes at version 0; the new version current and its seed not in the
wallet, restored from an earlier backup or rebuilt from v's shares: no migration, v's balance intact, the next version
registered and v migrated to it; the new record's `openKemHash` not the held key's: the same; version 0 credited before
its proof is stored and the proof's bytes lost: step 1 refuses the next record, and proceeds on the confirmation);
`rotation_refused_when_value_cannot_move` (an op 1 that does not fit, with and without a balance: refused; v with a
balance and no prover: refused; `{mldsa65 w1, p256 w1}` at threshold 2 with the `mldsa65` member as operator: refused,
and warned at its first record; these two, the fit and the quorum, also at a cosigner, which does not sign, and signs on
its person's confirmation; the operator of weight 1 and a 2-of-2 `msig` of KEM holders of weight 1 at threshold 2: not
refused; each with the person's confirmation: proceeds, the shown credits exact and the balance exact with a prover,
named unknown without); `rotation_with_pending_credits` (two good and one bad credit under v, one of them landing
between the record and its proof: marked, rolled, migrated on a token with a verifier's fee; the balance under the new
version is the two less the migration's fees); `rotation_without_backup_warns` (no backup made: the warning, the record
still proposed); a forge row that a signed rollover with marks on stale version 1, current 2, is accepted; mutants: the
proof's hash not compared, the proof not verified, the signer's test dropped, the proposer not shown, the KEM records
not counted in step 1, an inner member never counted, the stored proof not counted, a share required of a cosigner, step
1's test dropped at the cosigner, the kept proof put in the wallet's backup or dropped before state stores it, `latest +
1` sent to an empty scope, the migration started on `latest` in place of `current` or without an admitted handle of the
new version, the fit test made only when v holds value, the signer's test made on one node's read.

## 7. Records from before this round

<a id="MOK-0014"></a>**MOK-0014 — An `msig`'s opening record is built, and its credits are checked, from a held handle
only.** The derived handle refuses a UA of kind `msig`: its check would skip every good credit. No wallet of this
repository sends to an `msig` on an opening token before this round (R2). A record made earlier by other means, whose
keys no held handle has, is left by MOK-0013 with step 1's confirmation; its credits stay in state.
*Tests:* `msig_record_from_derived_handle_refused` (also a credit's check) beside its control; mutant: the kind's test.

## 8. `offchain-shared`, and the contract

<a id="MOK-0015"></a>**MOK-0015 — `offchain-shared` stays refused in this round; lifting it is the owner's (C6).** The
registry refuses the record today (`UAPqzHolder`, owner 2026-11-13: "at first"): one condition in `setPqzScopedKey`'s
holder rule and its mirrors (`ua-rs` `check_pqz_scoped_key_record_current`, `clientkeys` `verifyPqzScopedKeyRecord`).
Every rule above would hold with no token in the scope and MOK-0002's first label, tested here by known answers only.

<a id="MOK-0016"></a>**MOK-0016 — `offchain-token` needs no contract change.** The record, an `msig`'s signature on
`PqzAuth` and on `PqzRollOver`, and the marks are built (CTR-UA-0043, CTR-PQZ-0041). Rows are added to forge, as
measurements and not as changes: the stale-version rollover of MOK-0013; and, signed by the largest `msig` the
registry's authorization bound admits, at each set, an op 1 with the auditor on an opening token and a signed
rollover of `ROLL_MAX` entries with marks (`ROLL_MAX` was sized on a 2-of-2 `mldsa65` `msig`, CTR-PQZ-0041). That
bound counts the cheapest debit (CTR-PQZ-0012), so a group may be registered that can burn and cannot fit an op 1
in 2^24 gas. If a row does not fit, its figure goes to the owner; the wallet then refuses that op by the node's
name for it and MOK-0013's step 1 applies; nothing is disabled without the owner's word.
As built (`PqzThreeKeys.t.sol`, `PqzRollSignedGas.t.sol`): measured on the largest flat `n`-of-`n` `mldsa65` `msig` a
registration takes, 16 of 16 (a list with nested `msig` slots, or of a dearer kind, is not measured), with real-priced
signature and proof bytes. At `n2304-kmax4096` its op 1 with the auditor (proof 61,321 B) costs 10,302,360 regular gas for a
native and 10,519,448 for a registered envelope signer, its rollover of 64 entries with 64 marks 15,450,953 and 15,646,938:
each under 2^24; the other sets' rows are logged by the full CI run.
*Mutant:* a `rollOverSigned` that requires the current version, or writes 0 for it in its digest: that row turns red.

## 9. No decryption oracle, step by step

| Step | What is applied to what | Who learns the outcome |
|---|---|---|
| A share sent to a member | the member's own KEM secret opens the container sealed to it; kept or not by its header and signer (MOK-0005) | the member; the sender only by `PQZ_SHARES_FULL` |
| The operator's check of a credit | the opening KEM secret, then re-encryption with public keys; the PQZ secret never (CLI-SGN-0051). The KEM is outside ARCH-POS-0013 by the owner's ruling of 2026-11-13 | the operator; the other members through its proposal; the chain only through a mark, as for a single key |
| A proposal of marks | no secret; it carries the proposer's outcomes | members, and the channel that carries it |
| A cosigner's check of a rollover or a debit, and its refusal | no secret of the group: a hash, a keyless verification and public re-encryption | members only; nothing goes to a node or to the credit's sender |
| The operator's debit | the PQZ secret, on a `T` made only of credits its own handle accepted and of its own last ciphertext, whose tag verified or whose proof it verified itself (MOK-0017) | the operator; members it tells. A cosigner supplies no ciphertext |
| A rebuild from shares | the shares are opened and combined; the key is installed only if it is the registered one | the rebuilder |

One rule covers what a table cannot: **no member asks another to open, check or decrypt a credit's bytes it supplies**
(MOK-0006).
*Test:* `no_entry_takes_foreign_credit_bytes` (a source test over the held handle's entries: a credit's bytes arrive
only in the read structure; no entry returns an outcome for a second party's bytes).
**Change (controller call 2027-01-01; owner: no, the owner may override; BUILT in `ua-rs`, UNAUDITED): the entries
that give a credit's outcome are four.** The three of a payment without a second auditor (the check of a credit, of
an entry and of a taxed credit) and the check of a credit of a payment with a second auditor
([SAU-0038](2026-12-27-second-auditor.md#SAU-0038)), which takes the slot, the entry's words and blobs and the
reads' marks in one structure of the wallet's own read and, for a group's audited credit, answers `NOT_CHECKED`
without finalized reads of a strict majority (MOK-0006). The source test lists the four and holds the new read
structure to the same rule.

## 10. What others learn

On chain a group's transactions differ from a single key's by the signature form, whose slot indices show which members
signed, as today. The nodes of an agreed read see the wallets of one group read its slots and records: the members'
addresses, when each acts (the operator's wallet at every unlock, and for which groups), and the recipient of a proposal
that was refused. The channel that carries containers sees their purpose, sender, recipient and time, and for a share
its chain, registry and, resealed, its backup's name (so who the operator is, and that a rotation, a backup or a debit
is prepared), a debit container's unsealed part (the statement: recipient, fees, a burn's amount) and a rollover
container's `n` and marks, which are the operator's outcomes, landed or not. Inside the group the operator's wallet
reads every amount, in and out, and the balance; a cosigner reads the amount of each leg it is asked to sign, signed or
not (at a migration, with the fees, v's whole balance); holders of fewer than `k` shares read nothing, but the holder of
a key that a wrongly signed record names (MOK-0013); and `k` of one backup, a former operator, or whoever holds the
operator's wallet backup, read all of that version and can prove under it, before a rotation and after, the amount
migrated included (R7).

## 11. Layers

L3 `ua-rs` holds nearly all of it; it needs the split proof system's keyless verification from `pqz-ffi`, and that of
`R_REG` under `PQZL_ID`. `clientkeys`: MOK-0002's derivation and the containers' digests; it verifies no proof, so a
member on it cannot cosign a debit or a record. Vectors: known-answer rows for the derivation and the three proposal
containers (record, rollover, debit), read by every signer's reader, and the backup and link payloads' rows of a held
opening seed (its record, the backup records); the share's rows are CLI-SGN-0047's, unchanged. L4 SDK: the agreed reads;
the transport of proposals, shares and kept debits between members; the assembly of a quorum's `PqzAuth` and of the
relay envelope through the checked call; the resume of MOK-0013; an operator's restore from the wallet's backup; the
warnings; one named error for each refusal above. L2: forge rows only. L0, L1, the node: none. The bindings follow
`ua-rs` in their own round and return no secret; the C ABI's backup calls gain the held handle's entry.

## 12. For the owner

Custody, the backup, the cosigner's checks and word and their limits are ruled (R3 to R8). Limits that lose value follow
from R6 and are not in R7's list: a false mark signed by a quorum voids a good credit for good, and a bad credit rolled
without its mark, once more than 16 entries behind `rolled`, freezes that version's balance ([MOK-0007](#MOK-0007)); a
record signed with a wrong `openKemHash` leaves every credit to its version unusable and readable to the holder of the
named key ([MOK-0013](#MOK-0013)); a migration or a shield signed on a false word that the proposer holds that version's
key cannot move again ([MOK-0003](#MOK-0003)); a wrong `ownTag` whose proof is never found (C9). Beside R8's list a
cosigner also takes on the proposer's word that a leg seed is `seed_enc`'s, that a migration empties v and that the
proposer holds the new version's handle ([MOK-0010](#MOK-0010)).

**R8's cost, accepted with it.** One proof verification per cosigner and debit (not measured). A cosigner needs a
`ua-rs` wallet: a member on `clientkeys`, or on a port without `pqz-ffi`'s keyless verification, cosigns no debit, burn,
refresh or record (§11). For a hidden leg it also needs a KEM record, so a group that reaches its threshold only with
other members cannot send or migrate through the checked call: `{mldsa65 w1, p256 w1}` at threshold 2 (CTR-PQZ-0012)
with the `mldsa65` member as operator. Its rotation would leave the old version's balance where it is, since a burn of a
stale version reverts (`StaleKeyVersion`); MOK-0013's step 1 stops it. The taxed payment stays refused for a group until
its call does the same (MOK-0011).

Still this spec's choices:

| # | The choice, and its rules | Cost of the text as written | The other way |
|---|---|---|---|
| C1 | The opening secret is derived from the group's drawn `seed32` under a label of its own, not drawn and kept apart ([MOK-0002](#MOK-0002)); it replaces K3-0006b's "an `msig` operator draws it fresh with the PQZ key" | one sentence of K3-0006b replaced | a second payload in the backup's format, which R5 keeps unchanged, and a secret that can be lost apart |
| C6 | No contract change for `offchain-token`; an `msig` on `offchain-shared` stays refused in this round ([MOK-0015](#MOK-0015), [MOK-0016](#MOK-0016)) | groups hold no shared-key token | lift it: a new registry generation and a reset; one seed per chain in the operator's wallet reads the group's amounts on every shared-key token |
| C9 | An own part whose tag fails is decrypted once the proof of the debit that wrote it verifies, keyless; a path beside CLI-SGN-0051's tag ([MOK-0017](#MOK-0017)) | the PQZ secret is applied to bytes that a proof authenticates, not the tag; only a holder of `seed32` makes that proof; the proof must be found, in a cosigner's kept container (outside every backup) or in a log or calldata a node may no longer serve, else `PQZ_OWN_PART_UNPROVEN` stands | a wrong tag, one operator fault, leaves the balance unread for good |
