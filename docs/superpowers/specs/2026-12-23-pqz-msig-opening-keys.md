# `msig` holders of PQZ tokens with sealed openings: the group's keys, checks, marks and debits

Status: **SPECIFIED**; nothing built. UNAUDITED. Second revision; not yet read again (Codex, Fable and Opus read it next).

**Source.** Owner 2026-12-23: an `msig` holder of a PQZ token with sealed openings is supported before the freeze;
until that is built a wallet refuses a send to an `msig` on such a token
([CTR-PQZ-0037](../../decisions/CTR-PQZ-0037.md), Change of that day). It answers the open question XPQZ2-5 of
[CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037). Everything else here is this spec's choice, listed
in [§2](#2-rulings-and-choices): the owner may override each.

**Rules this spec builds on and does not reopen:** [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012)
(an `msig` may hold a PQZ key; one member, the operator, holds it), CTR-PQZ-0031 (key versions), CTR-PQZ-0037 to
CTR-PQZ-0041 (the three key classes, the sealed opening, the signed rollover and its marks),
[CTR-UA-0043](../../contracts/accounts.md#CTR-UA-0043) (scoped key records),
[CLI-SGN-0050](../../clients/signers-clientkeys.md#CLI-SGN-0050), CLI-SGN-0051 (the holder check and the key handle),
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) (the checked member call), CLI-SGN-0089 (what a cosigner is shown),
[CLI-UAL-0009](../../clients/ua-libraries.md#CLI-UAL-0009) (the store, the lease),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md),
[PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) (who is sealed to is read and authenticated first),
[CTR-PQZ-0043](../../decisions/CTR-PQZ-0043.md) (an entry keeps the auditor of its epoch). The k-of-n
backup is the built one (`clients/ua-rs/src/facade/pqz_backup.rs`, owner 2026-11-06).

**Rounds it needs first:** the single-key debits and rollover on these tokens in `ua-rs` (branch
`pqz-opening-debits`, the SDK's P-T16-7 gap), and the checked member call of CLI-SGN-0088. Neither is in `dev`.

**Words.** *Opening token*: a token with `pqzOpening = true`. *Operator*: the member whose wallet holds the group's
PQZ seed. *Opening secret*: the 96-byte seed of a record's opening KEM key. *Checker*: a member whose wallet holds
the opening secret and not the PQZ seed. *Cosigner*: a member asked to sign what another member built.
*Eligible member*: a direct member that is enabled, accepted, of a kind that holds a KEM key, with a current KEM
record; *eligible weight*: the sum of their signing weights. *Agreed read*: one answer for all that is asked, at
one finalized block, agreed by a strict majority of at least three nodes (ARCH-POS-0015; PTX-0043's rule for an
`msig`, whose id commits to none of its later structure). Without it: a named refusal, nothing sealed or signed.

## 1. What exists, and what is missing

Read on `dev` at `5df850cd5`; paths under `clients/ua-rs/src/`.

| Piece | Today |
|---|---|
| An `msig`'s record on an opening `offchain-token` | accepted by the registry, with its opening KEM key (CTR-UA-0043) |
| An `msig`'s record on `offchain-shared` | refused by the registry, `UAPqzHolder` (owner 2026-11-13, "at first") |
| The group's PQZ seed in a wallet | a held key: `install` and `held` (`facade/pqz.rs`), `KeyId::PqzHeld`, the manifest's `pqzHeld`, a vault of label `pqz-held:…`, the wallet's backup and link payloads |
| What a held key can do | the registry-class facade only (`PqzKey`): it decrypts credits with the secret, has no holder check, and refuses the split proof system (`PqzSetMismatch`) |
| The k-of-n backup | Shamir shares of `seed32` only, one container per direct member, rebuilt by `Wallet::reconstruct_pqz_seed`; the dealer takes the group's first structure, and `k` defaults to the threshold weight |
| A drawn seed | no entry draws one: an operator's key is its wallet's derived key, or a rebuilt one |
| The handle with the holder check (`pqz3k::PqzKeyHandle`) | derives both secrets from the wallet's own seed, for whatever UA its scope names; no backup entry |
| A member checking a credit | not possible: only the operator's wallet could hold an opening secret |
| A cosigner's view of a hidden amount | CLI-SGN-0089, SPECIFIED, nothing built |
| A scoped record's signature | in the event `UAPqzScopedKeyAdded` only; no view returns it |
| The `ownTag` of a debit | keyed from `seed32` alone (CTR-PQZ-0034); the handle refuses an own part whose tag differs |

So an `msig` on an opening token can be credited and cannot check, mark, roll or spend by any path the rules allow.

## 2. Rulings and choices

| # | Statement | Whose |
|---|---|---|
| R1 | `msig` holders of opening tokens are supported before the freeze | owner 2026-12-23 |
| R2 | Until then a wallet refuses a send to an `msig` on an opening token | owner 2026-12-23 |
| C1 | The opening secret is derived from the group's drawn `seed32` under a label of its own; it is not drawn and dealt apart. It replaces one sentence of K3-0006b ("an `msig` operator draws it fresh with the PQZ key") | this spec, [MOK-0002](#MOK-0002) |
| C2 | Every eligible member holds the opening secret and checks credits itself; only the operator holds `seed32` | this spec, [MOK-0004](#MOK-0004) |
| C3 | A cosigner signs a rollover or a mark only after its own wallet's check of every index | this spec, [MOK-0007](#MOK-0007) |
| C4 | On an opening token a cosigner checks the hidden amount, the openings and the own tag itself, and refuses when it cannot. CLI-SGN-0089 allows a flag in place of a check for a cosigner without the group's key | this spec, [MOK-0010](#MOK-0010) |
| C5 | No opening record, and no change of the group, that leaves the eligible weight below the threshold | this spec, [MOK-0004](#MOK-0004), [MOK-0012](#MOK-0012) |
| C6 | No contract change for `offchain-token`. `offchain-shared` stays refused in this round | this spec, [MOK-0015](#MOK-0015); the owner decides |
| C7 | The own tag of a held opening record is keyed from the opening secret, so that cosigners check it | this spec, [MOK-0017](#MOK-0017) |
| C8 | An own part whose tag is wrong is accepted once on the group's signed word, for one refresh | this spec, [MOK-0017](#MOK-0017) |

## 3. Keys

<a id="MOK-0001"></a>**MOK-0001 — One drawn seed per record and version; the operator holds it.** The PQZ key of a
group's opening record (class, chain, token, key version) is `KeyGen(seed32)`, `seed32` 32 bytes from the OS
generator. One entry of the operator's wallet draws it inside the wallet's store, installs it as a held key and
lists it in the manifest with the record it is for, before it returns the public keys; no entry returns the seed.
This is CLI-SGN-0050's rule ("an `msig` operator draws each class and version fresh"), built for the first time. The
seed is stored and wiped as a held key is today: the store's arena, `lock()` revokes every handle and waits for a
lease in flight, the `pqz-held:` vault, the wallet's backup and link payloads. One operator at a time, by the
group's own agreement; a member that rebuilds the seed from shares is the next one, as today.
A drawn key starts in a **registration state**: its handle gives the two public keys, the `R_REG` proof of its own
record and the deal of [MOK-0004](#MOK-0004) and [MOK-0005](#MOK-0005), and nothing else. It checks no credit and
proves no debit until the record verifies ([MOK-0003](#MOK-0003)).
*Tests:* `ua-rs` `draw_installs_before_return` (a failure after the draw leaves no key that is not in the manifest);
`draw_returns_no_secret` (compile-fail rows, as the handle's); `drawn_seed_survives_lock_unlock`; a generator that
fails or leaves zeros: an error, nothing installed; `registration_state_only_registers` (every other entry refused,
the key counters at 0; the control registers); mutant: the state's gate dropped from the check entry.

<a id="MOK-0002"></a>**MOK-0002 — The opening secret is derived from that seed.**

```text
openKemSeed = HKDF-SHA256(ikm = seed32, salt = "scaas.ua.kem.v1", info = label ‖ ua ‖ chainUid(32) ‖ [token(20)] ‖ be64(v), L = 96)
label       = "scaas.kem.pqz-opening-held.1"        offchain-shared (no token)
              "scaas.kem.pqz-opening-held-token.1"  offchain-token with the opening
```

`ua` is the group's UA, `v` the record's version; the key pair and `kemPk` follow K3-0006b unchanged. The two labels
are used nowhere else. A single-key holder's derivation (from the BIP-39 seed) does not change.

| | Derived from `seed32` (chosen) | Drawn apart and dealt as well |
|---|---|---|
| Who can read incoming amounts | whoever holds `seed32` or the opening secret | the same: `seed32` decrypts every credit by itself |
| What the opening secret reveals of `seed32` | nothing (HKDF is one way) | nothing |
| A rebuild from k shares | restores the PQZ key and the opening secret, and can prove it: both public keys must hash to the record's two hashes | restores only what was dealt; a group that dealt `seed32` alone can prove and cannot check one credit, so every credit is lost to an honest wallet |
| The backup's format | unchanged: 32-byte shares, the same header | a new share payload or a second container per member, in every reader of the format |
| What an existing backup still restores | all it restored before | all it restored before; nothing of an opening record |
| One more secret to lose | no | yes |

Neither choice lets a party read or spend more. The derived one cannot lose the opening secret apart from the seed.
*Tests:* known answers beside the single-key opening KEM rows, reproduced by `clientkeys` and `ua-rs` (both labels, two chains, two
tokens, versions 0 and 1, pairwise distinct, and distinct from the single-key rows of the same inputs);
`held_labels_used_once` (a source test: each label occurs in one derivation); a mutant that drops the token from the
`info` turns the distinctness row red.

<a id="MOK-0003"></a>**MOK-0003 — The held handle is the built handle with another origin, and a held seed has one
use.** The operator's handle of an opening record is `PqzKeyHandle` with every gate it has (the check, the debit's
gate, the proving and signing calls of the debits round); only the origin of its secrets differs: the held
`seed32`, MOK-0002's secret and [MOK-0017](#MOK-0017)'s tag key. It leaves the registration state when the group's
scoped key record verifies in the wallet (`check_pqz_scoped_key_record_current`): the record's kind is `msig`, its
`pqzKeyHash` is the held key's, its `openKemHash` is the derived key's, its scope has the opening. Any difference is
refused before a secret is used. The class comes from that record, never from the caller.
**Where the record comes from.** Its fields, the structure its signature names, the enabled word and the accepted
bits come from state in one agreed read. Its signature, which state does not keep, comes from that record's
`UAPqzScopedKeyAdded` event and is used only when every field the event carries equals state. No such event
served: a named refusal, no handle, nothing lost. This ends when the registry keeps each scoped record's signature
and `validUntilBlock` in state behind a view, one item of the registry change designed on the branch
`spec-pqz-key-refresh`; this spec needs that item and nothing of that change's rotation feed.
A held seed listed for an opening record is refused by the registry-class facade (`Wallet::pqz_held_key`, the proof
path's lookup), and a held seed not so listed makes no such handle: the same seed never reaches both the code that
decrypts credits and the code that must not.
*Tests:* `held_handle_needs_its_record` (one changed field of the record at a time: refused, the key counters at
0; the control builds); `record_signature_from_event_reconciled` (an event with one field other than state's, a
structure from a read that is not agreed, no event: refused by name; the control builds);
`held_opening_seed_refused_by_facade` (every command of the facade, counters at 0);
`held_registry_seed_makes_no_opening_handle`; mutants: the `openKemHash` comparison dropped, the event's fields not
compared with state, the manifest's mark ignored by the facade.

<a id="MOK-0004"></a>**MOK-0004 — Every eligible member holds the opening secret, sealed only to a member the
sender authenticated; a checker's handle only checks.** Before anything is sealed to a member (the opening secret,
a share, a share resealed to a rebuilder, a leg seed) the sender's wallet takes, from one agreed read, the group's
structure, enabled word and accepted bits and each eligible member's current KEM record, and checks each record
against its member's UA with the built check of a stored KEM record. A member that fails gets nothing; a read that
is not agreed seals nothing at all. The operator's handle then seals the opening secret to each eligible member's
KEM key, inside its lease, in one container per member of a purpose of its own, signed by the operator's UA key, as
a share container is. Its named fields: the group's UA, the class, the chain, the token, the version, both key
hashes, the secret.
A member's wallet accepts a container only when its signer is an eligible member by the member's own agreed read,
the record names both hashes (the record in state, or the one it is asked to sign, [MOK-0013](#MOK-0013)), and the
secret's public key hashes to `openKemHash`; else nothing is kept. It keeps the secret as a held key is kept (a key
id of its own, the manifest, a vault, the backup and link payloads) and gives a **checker's handle**: the holder
check ([MOK-0006](#MOK-0006)), the auditor's read ([MOK-0008](#MOK-0008)) and the tag of
[MOK-0017](#MOK-0017); no debit, no proof, no `seed32`. `lock()` revokes it; the library deletes a stored secret
only when its own wallet asks. A member that is itself an `msig`, or of a kind that holds no KEM key, receives
none, as it receives no share (owner 2026-11-06).
**The eligible weight decides, not the number of members or of shares** (C5): this wallet builds and signs no
opening record for a group whose eligible weight is below its threshold. Such a group could never mark a bad
credit, and anyone can send one.
*Tests:* `seal_refuses_unauthenticated_member` (a member's UA with a valid KEM key of another holder, a disabled
member, one not accepted, a read answered by one node: nothing sealed to it, the control seals);
`checker_container_rejects` (a non-member signer, another group, another version, a secret of another key, a
truncated payload: nothing kept); `checker_handle_has_no_debit` (compile-fail rows); `lock_waits_for_checker_check`
(events, no clock); `eligible_weight_not_count` (threshold 2 with an `mldsa65` member and a P-256 member of weight 1
each: refused; one eligible member of weight 2: built); `no_oracle` rows for the handle; mutants: the KEM record's
check dropped, members counted in place of their weight.

<a id="MOK-0005"></a>**MOK-0005 — The k-of-n backup keeps its format; its dealer takes the group as it is now.**
Shares are of `seed32`, in the built format, dealt by an entry of the held handle (the facade's handle is refused
for such a seed, MOK-0003). That entry takes the group's UA and the eligible members of MOK-0004's read, not the
bytes of the first structure, and `k` as a number of members: by default the smallest number of eligible members
whose weights reach the threshold, so that every quorum of eligible members holds k shares. A new deal replaces
the old one in each member's wallet; the header has no deal id, so a rebuild that the hash check refuses says that
shares of two deals may be mixed. A rebuild installs the seed only if its key hashes to the registered
`pqzKeyHash`, as today, and, for an opening record, only if the derived opening key hashes to the record's
`openKemHash`; the record is the one verified for that key hash, which also gives the class. The built warning for
a key with no backup stays a warning.
*Tests:* `rebuild_restores_checks_and_debits` (k members rebuild; the new operator checks a pending credit and
proves a debit; fewer than k: nothing); `rebuild_refuses_foreign_opening_key`; `deal_after_member_change` (an
appended member receives a share of the same UA's record); `default_k_counts_members` (threshold weight 3, two
members of weight 2: k = 2); the backup's known answers unchanged; mutants: `k` taken from the threshold weight,
the members taken from the first structure.

## 4. Credits

<a id="MOK-0006"></a>**MOK-0006 — Each wallet checks a credit on its own reads, with the auditor of that entry.**
The operator and every checker run CLI-SGN-0051's check as built, on the slot and blob their own wallet read. For
an audited credit the keys are those in force for that entry (CTR-PQZ-0043): the slot's entry reference from its
`Credited` event, used only when `pqzEntryBlob(ref)` holds the slot's bytes; the auditor `auditorUAOf(ref)`; that
UA's scoped record at the version the blob's tail names. On a token whose auditor epoch is 0 the current auditor is
every entry's. If any of this cannot be established the outcome is `NOT_CHECKED`: an error, never a skip and never
an accept. No wallet checks, opens or decrypts bytes another member hands it, and no entry takes a credit and an
outcome together. The check is deterministic: honest wallets with the same bytes agree.
*Tests:* `operator_and_checker_agree` over the rows of `opening.json` (each row's own outcome: accept with the same
amount, skip, or the handle's `Input`); `checker_fault_is_not_skip`; `auditor_replaced_before_check` (auditor A
replaced by B, both at version 0: a credit sealed to A is accepted; with its event withheld: `NOT_CHECKED`, and
MOK-0007 signs no mark); mutant: the current auditor used for every entry.

<a id="MOK-0007"></a>**MOK-0007 — A rollover or a mark is signed by members whose own wallets checked.** A member,
the operator or a checker, proposes the fields of `PqzRollOver`. A cosigner signs through the checked member call,
which here also takes the cosigner's own reads and, before any key use: recomputes `entriesHash` from its own
bytes; requires its own outcome for every index of `[rolled, rolled + n)` to be accepted, TRIVIAL, marked already,
or in the proposal's marks; requires its own outcome for every proposed mark to be a skip, on an agreed read;
shows `n`, the marks and their number. Anything else, `NOT_CHECKED` included, signs nothing. A member without the
opening secret cannot sign one through this call. So a mark, which is permanent, needs the threshold's weight of
members whose wallets each skipped the credit.
Said plainly: a member whose own weight reaches the threshold marks alone, as it spends alone; a member whose
weight the others cannot replace blocks a mark, and so a rollover past a bad credit, for as long as it refuses;
and a quorum that signs through the opaque member call marks whatever it likes (CLI-SGN-0088's accepted risk).
*Tests:* `mark_needs_own_skip` (a proposal marking a good credit: every honest cosigner refuses, nothing signed);
`roll_needs_every_index_accounted` (one unchecked index: refused); `mark_refused_without_agreed_read`;
`cosigner_without_secret_refused`; `checker_proposes_rollover` (no `seed32` in the proposing wallet); a 2-of-3
group marks a planted bad credit and rolls, on chain, in the on-chain run (matrix.sh); mutants: the cosigner's own
check skipped, a fault counted as a skip, the agreed read not required.

<a id="MOK-0008"></a>**MOK-0008 — An `msig` auditor reads through a checker's handle.** When the group is a token's
auditor, the operator's and each checker's handle run pqz-ffi's `check_auditor` on their own reads; the outcome
goes to that member alone. The same entry serves a single key's handle, which has none today: whichever round
lands first builds it. The debits round does not refuse a send whose auditor is an `msig`: no value waits on it.
*Tests:* `auditor_read_by_checker` (the three outcomes of `opening.json`'s auditor rows).

## 5. Debits

<a id="MOK-0009"></a>**MOK-0009 — The operator proves; nothing changes in the proof.** Op 1, burn, refresh and the
migration are the debits round's calls on the held handle. The proposal to the cosigners is what goes on chain (the
statement, the proof, the arguments) and, for each hidden leg, its **leg seed** (`seed_leg`, CTR-PQZ-0019's
Change), sealed to the KEM key of each eligible member asked to sign (authenticated as in MOK-0004) in a container
of a purpose of its own, signed by the operator's UA key: named fields the group's UA, the chain, the token, the
version, `sendCounter`, the salt, the recipient, the seed. The leg seed reveals that leg's amount and randomness,
which its recipient holds anyway, and nothing of `seed_enc`, the balance or another transfer; whoever keeps it can
later prove that leg's amount to anyone (`SENDER_S`).
*Tests:* `operator_debit_equals_single_key_debit` (the same inputs: the same statement bytes as a single key's but
for the keys and the tag); `leg_seed_sealed_per_cosigner` (no leg seed in any output but the containers).

<a id="MOK-0010"></a>**MOK-0010 — A cosigner checks the amount, the openings and the own tag itself, or does not
sign.** The checked member call for a debit's `PqzAuth` on an opening token takes the typed data, the statement,
the proof, the arguments and the leg seed's container, and needs the member's checker handle. It requires the
container's signer to be an eligible member and its fields to equal the typed data's; hashes the body and the proof
itself; reads the recipient's and the auditor's records itself and verifies them; expands the leg seed; and
compares, byte for byte, with what it is asked to sign: `u`; `v_t` and `v_a` re-encrypted to the verified keys with
the digits it recovered; `O_t` and `O_a` recomputed to the verified opening KEM keys; `ownTag` recomputed
([MOK-0017](#MOK-0017)); and the statement's and the typed data's `memoHash` recomputed from the memo, that tag
and those openings (CTR-PQZ-0040). It shows the recipient, the checked amount, the fee and its beneficiary,
`shieldIn`, whether the auditor reads the leg, and the validity, then signs. A missing leg seed or any difference:
one named refusal, nothing signed (C4). So the operator cannot state one amount and encrypt another, cannot have
one opening checked and another signed, and cannot freeze the balance with a tag no handle accepts. A burn and a
refresh have no leg: their amount is a signed word or absent, and the tag and `memoHash` are checked the same way;
a migration is an op 1 to the group's own new version. The call uses no PQZ secret. It does not check the new
balance (the proof's relation fixes it) and does not verify the proof. A member without the opening secret, the
members of a member `msig` and a wallet on `clientkeys` (which has the derivation only) cannot sign a debit through
it.
*Tests:* `cosigner_amount_is_checked` (a proposal's stated amount differs from the leg's: the wallet shows the
leg's, and a typed term naming the other is refused); `cosigner_refuses_wrong_opening` (one byte of `O_t`, of
`O_a`, an opening to another KEM key: refused); `cosigner_refuses_memo_hash_of_other_openings` (the arguments for
review correct and unchanged, word 19 over other openings: refused); `cosigner_refuses_wrong_own_tag` (op 1, burn,
refresh); `cosigner_refuses_foreign_leg_container` (another counter, chain or signer); `cosigner_refuses_without_leg_seed`;
`cosigner_uses_no_pqz_secret` (counters at 0); mutants: the opening comparison dropped, the `memoHash` comparison
dropped, the tag comparison dropped, the reader's record not verified, the body hash taken from the caller.

<a id="MOK-0017"></a>**MOK-0017 — The own tag of a held opening record is keyed from the opening secret; a wrong
one is repaired on the group's signed word.**

```text
K_tag  = HKDF-SHA256(ikm = openKemSeed, salt = ∅, info = "PQZ/owntag-held/v1")
ownTag = HMAC-SHA256(K_tag, m)          m: CTR-PQZ-0034's message, unchanged
```

The contract checks no tag value, so nothing on chain changes; a single key's tag does not change. The held handle
makes and verifies its own part's tag with `K_tag`, the checker's handle recomputes it for MOK-0010, and a rebuild
restores it with the opening secret. The label is used nowhere else.
**Why not the built key (C7).** A tag keyed from `seed32` can be checked by the operator alone: one operator's
wrong tag, by fault or intent, is signed by honest cosigners and then every honest handle refuses the group's own
balance for good, also after a rebuild. A check that gives no power to make a tag needs a signature under a key
the record authenticates, and the record authenticates the PQZ key only: one more proof in every debit. With
`K_tag` every holder of the opening secret, a member that left included, can make a valid tag for bytes it chose.
Such bytes reach the operator's handle only through its read, so **a held handle takes its own part from an
agreed read only**. What is given up: a holder of the opening secret that also decides the operator's agreed read
gets the operator to decrypt bytes it chose; against everyone else ARCH-POS-0013 holds as for a single key.
**Recovery (C8).** An own part in state whose tag the handle refuses is accepted once, on the word `PqzOwnPart`
(the group's UA, chain, token, version, `sendCounter`, `keccak256(P(u) ‖ P(v_f))`) signed through the checked call
by the threshold's weight of eligible members, each after its own agreed read showed those bytes as the account's
own part, under a purpose that no contract accepts. The handle verifies the signatures against the structure of
its own agreed read, requires that read to show the same bytes, and then proves one refresh and nothing else; the
refresh's tag is checked by MOK-0010. Bytes in state were written under a verified proof by a holder of `seed32`,
so the word lets nobody open what a seed holder did not write unless the quorum and the operator's read both lie.
After C7 a wrong tag lands only through the opaque member call or from [MOK-0014](#MOK-0014)'s derived wallet.
*Tests:* known answers for `K_tag` and the tag beside CTR-PQZ-0034's rows (distinct from the single-key tag of the
same inputs); `held_tag_label_used_once`; `own_part_needs_agreed_read` (a valid tag on bytes from one node:
refused, the key counters at 0); `own_part_recovery` (a planted wrong tag: refused; with the signed word: one
refresh, after which a debit builds; a word below the threshold, for other bytes, for another counter, or a second
use: refused; anything but a refresh after it: refused); mutants: the held handle keyed with the single-key label,
the agreed read not required for the own part, the word's weight not checked, the refresh-only gate dropped.

<a id="MOK-0011"></a>**MOK-0011 — The two refusals of the debits round end here.** The release that holds this round
no longer refuses an `msig` recipient on an opening token, and signs an `msig`'s debit and rollover by the rules
above. A wallet cannot tell whether another group's wallets are of that release: a record made by this
round's rule is all the sender verifies, as for any recipient.
*Tests:* the debits round's refusal tests turn into this round's controls; an `msig` receives, checks, marks,
rolls, sends, migrates and burns on chain in the on-chain run (matrix.sh).

## 6. Changes of the group

<a id="MOK-0012"></a>**MOK-0012 — A change of members or threshold moves no key, and is not signed when it would
leave the group unable to check.** The record stays; its stored signature is judged by the structure version it
names, as today. The checked member call for a change of the group (members, weights, threshold, enabling)
refuses a structure whose eligible weight is below its threshold while an opening record of the group is current
or still holds credits or a balance (C5). A new eligible member is sent the opening secret of the current version
and of every older version that still has credits, and the operator deals anew (MOK-0005). A changed threshold
changes who can mark from the next signature on. After a member leaves, the wallet warns that the keys should be
rotated; a warning, never a refusal, as for a missing backup.

**What a member that left can still read, plainly.** It keeps what it held; nothing can take it back.

| It held | It still reads | It still can |
|---|---|---|
| the opening secret of version v | every amount credited to version v, also credits that arrive after it left, until the group's current version moves | make a tag (MOK-0017); no spend, no mark, no proof |
| k shares of version v together with others that left, or the seed as a former operator | all of the above, the balance and every outgoing amount of version v | prove; never spend, mark or roll, which need the group's signatures |

*Tests:* `new_member_checks_old_versions`; `left_member_warning`; `group_change_refused_below_eligible_weight` (a
single-key member replaced by an `msig`, a raised threshold: refused; the same change with no opening record:
signed); the table's first row as a test (a removed checker's handle still accepts a credit to version v, and
accepts none to v + 1); mutants: the eligible weight tested at the record's build only, an older version with
credits left out of what a new member is sent.

<a id="MOK-0013"></a>**MOK-0013 — A record is registered after its secrets are dealt and held; a rotation then
empties the old account by the old keys.** The first record of a group follows steps 2 to 4. The operator's wallet
stores each step, so an interrupted rotation resumes and never draws a second seed for the same version.
1. **Before.** The wallet proposes and signs no record v + 1 while version v holds a balance or credits and an op 1
   by this group does not fit a transaction ([MOK-0016](#MOK-0016)), or while the operator's wallet cannot prove
   for v: a stale version leaves only by op 1 to itself, so the refusal says to burn or to rebuild first.
2. **Deal.** The operator draws v + 1 (MOK-0001's registration state) and deals the opening secret and the shares
   to every eligible member.
3. **Sign.** A member signs the record only through the checked call, which requires that its own wallet holds the
   checker's secret whose key hashes to the `openKemHash` it signs and a share for that `pqzKeyHash`. Every quorum
   of eligible members holds k shares (MOK-0005), so the signers alone can rebuild what they register.
4. **Register.** The record is sent, then its proof. Credits go to the version state names current, which moves
   with the proof and not with the record: until then they still arrive under v.
5. **Empty v.** When an agreed read names v + 1 current, the group checks what is pending under v, marks and rolls
   (the signed rollover names the version and has no test of `current`), and migrates by op 1 to itself
   (CTR-PQZ-0031): the old handle proves, the cosigners check the leg to the group's own new keys, the new
   version's wallets accept the credit. A credit that landed under v after the migration was proved is emptied by
   the same steps again.

The secrets of an old version are kept until its account is empty and are never deleted by the library.
*Tests:* `record_not_signed_before_deal` (a member without its secret, or without its share: refuses; the control
signs); `rotation_resumes` (stopped after each step: the resumed rotation ends with one seed; the operator's wallet
lost after step 4: the signers rebuild and accept a credit to v + 1); `rotation_refused_when_op1_does_not_fit`
(with a balance: refused; with none: proceeds); `rotation_with_pending_credits` (two good and one bad credit under
v, one of them landing between the record and its proof: marked, rolled, migrated; the balance under v + 1 is the
two); a forge row that a signed rollover with marks on a stale version is accepted; mutants: the held-secret
requirement dropped from the record's signature, the migration started on `latest` in place of `current`, the fit
test dropped.

## 7. Records and credits from before this round

<a id="MOK-0014"></a>**MOK-0014 — What was sent before becomes spendable where a member still holds the keys.**
No wallet of this repository sends to an `msig` on an opening token before this round (R2); other software may
have. Such a credit is sealed to the opening key of the group's record of that time.
- **A record a member's wallet derived from its own seed** (`Wallet::pqz_scoped_key` with the group's UA, the only
  entry that could make one): that wallet still derives the handle. It checks the credits, seals its opening
  secret to the members (MOK-0004's entry serves it), and the group marks, rolls and migrates to a version of this
  round's rule. Its seed cannot be dealt; if that member is gone, so are the credits. Its debits carry the
  single-key tag, which no cosigner can check: the checked call says so and signs on that member's word for the
  tag alone.
- **A record whose keys nobody of the group holds:** nothing opens it. The credits stay in state.
- After this round a wallet builds an `msig`'s opening record from a held handle only.

*Tests:* `derived_record_migrates_out`; `msig_record_from_derived_handle_refused` beside its control.

## 8. `offchain-shared`, and the contract

<a id="MOK-0015"></a>**MOK-0015 — `offchain-shared` stays refused in this round; lifting it is the owner's.**
Every rule above would hold with no token in the scope and MOK-0002's first label. The registry refuses the
record today (`UAPqzHolder`, owner 2026-11-13: "at first"; the format has nothing against it). Lifting it is one
condition in `setPqzScopedKey`'s holder rule and its mirrors (`ua-rs` `check_pqz_scoped_key_record_current`,
`clientkeys` `verifyPqzScopedKeyRecord`). **Cost:** the registry's bytecode moves, so a new registry generation
and, on today's test chains, a reset (it can ride the change named in MOK-0003); the forge and `portable.json`
rows that pin the refusal flip to accepted, with a shared record that carries its opening KEM key; the size gate
and the registry's gas pins rerun. **What it adds to the risk:** one opening secret per chain, in every member's
wallet, reads the group's incoming amounts on every shared-key token of that chain, and makes its tags; one
operator's fault exposes the group's key on all of them. This round builds the wallet side for `offchain-token`
and tests the shared label by known answers only.

<a id="MOK-0016"></a>**MOK-0016 — `offchain-token` needs no contract change.** The record, an `msig`'s signature on
`PqzAuth` and on `PqzRollOver`, and the marks are built (CTR-UA-0043, CTR-PQZ-0041). Rows are added to forge, as
measurements and not as changes: the stale-version rollover of MOK-0013; and, signed by the largest `msig` the
registry's authorization bound admits, at each set, an op 1 with the auditor on an opening token and a signed
rollover of `ROLL_MAX` entries with marks (`ROLL_MAX` was sized on a 2-of-2 `mldsa65` `msig`, CTR-PQZ-0041). That
bound counts the cheapest debit (CTR-PQZ-0012), so a group may be registered that can burn and cannot fit an op 1
in 2^24 gas. If a row does not fit, its figure goes to the owner; the wallet then refuses that op by the node's
name for it and MOK-0013's step 1 refuses the rotation; nothing is disabled without the owner's word.
*Mutant:* a `rollOverSigned` that requires the current version turns the stale-version row red.

## 9. No decryption oracle, step by step

| Step | What is applied to what | Who learns the outcome |
|---|---|---|
| The opening secret sent to a member | nothing is decrypted | — |
| A member's check of a credit | the opening KEM secret, then re-encryption with public keys; the PQZ secret never (CLI-SGN-0051). The KEM is outside ARCH-POS-0013 by the owner's ruling of 2026-11-13 | that member; the other members through the proposal; the chain only through a mark, as for a single key |
| A proposal of marks | no secret; it carries the proposer's outcomes | members only |
| A cosigner's refusal | its own check disagreed; no secret of the group's PQZ key was used | members only; nothing goes to a node or to the credit's sender |
| The leg seed sent to cosigners | encryption randomness of the group's own leg; nothing is decrypted | members |
| The operator's debit | the PQZ secret, on a `T` made only of its own last ciphertext (from an agreed read, its tag verified with `K_tag`) and of credits its own handle accepted | the operator; members it tells. A cosigner supplies no ciphertext. The limit of the tag: MOK-0017 |
| The refresh after `PqzOwnPart` | the PQZ secret, on the own part that the quorum's reads and the operator's agreed read both show in state | the operator; the members through the refresh |
| A rebuild from shares | the shares are opened and combined; the key is installed only if it is the registered one | the rebuilder |
| The auditor's read | as the member's check | that member |

One rule covers what a table cannot: **no member asks another to open, check or decrypt bytes it supplies** (MOK-0006).
*Test:* `no_entry_takes_foreign_credit_bytes` (a source test over the handle's and the checker's entries: a credit's
bytes arrive only in the read structure; no entry returns an outcome for a second party's bytes).

## 10. What each review area should press on

- **Cryptography.** `seed32` now feeds one more HKDF; its other uses are `KeyGen`, `seed_enc` (salt
  `SCAAS-PQZ-ENC-V2`), the single-key `ownTag` and memo keys, the balance cache: are all domains apart? The opening
  KEM secret in n wallets now has two uses, CCA decapsulation and the ikm of `K_tag`: are they apart, and is
  MOK-0017's limit stated in full? The leg seed in cosigners' hands: it gives the leg's `r`, the KEM coins and so
  that opening's `kek`, all single-use, and the `SENDER_S` disclosure; does anything else follow from it? The
  cosigner's check rests on the opening being deterministic from the leg seed (K3-0006).
- **Contract.** None changes for `offchain-token`; the forge rows of MOK-0016; the registry items of MOK-0003 and
  MOK-0015 if the owner wants them. `pqzKeyUsed` keeps one key in one record space, which MOK-0003 relies on.
- **Security.** A lying operator (a wrong amount, a wrong opening, a wrong tag, a mark on a good credit, a
  container with another secret, a seal to a substituted key) and a lying member (a false skip) are each stopped
  by a check a wallet runs itself. A member that refuses delays, and blocks for as long as the others' weight
  cannot replace it. The opaque member call bypasses every check here, by CLI-SGN-0088.
- **Wallet.** A second kind of held secret, three containers and one signed word; the manifest's mark for a held
  seed's use; the lease around every use; the stored steps of a rotation; what the user of a checker is shown when
  its wallet disagrees with the proposer.
- **Anonymity.** On chain a group's transactions differ from a single key's by the signature form, whose slot
  indices show which members signed, as today. New towards nodes: n wallets read one group's slots and records, so
  the nodes of an agreed read learn the members' addresses, their number and when each acts, refused proposals
  included. New inside the group: every checker reads incoming amounts; every cosigner reads the amount it signs;
  a member that left keeps reading until a rotation (MOK-0012).

## 11. Layers

L3 `ua-rs` holds nearly all of it (MOK-0001 to MOK-0014, MOK-0017). `clientkeys`: the derivations of MOK-0002 and
MOK-0017 and the containers' digests; it checks nothing, so a member on it cannot cosign (MOK-0010). Vectors:
known-answer rows for both derivations, the tag, the three containers and `PqzOwnPart`, read by every signer
wrapper that reads those files today. L4 SDK: the agreed reads; the transport of proposals between members; the
assembly of a quorum's `PqzAuth` and of the relay envelope through the checked call (today `op/submit.rs` refuses
an `msig` operation that carries an owner statement); the stored steps of MOK-0013; the restore of a checker and of
an operator from the wallet's backup; the warnings; one named error for each refusal above. L2: forge rows only.
L0, L1, the node: none. The bindings follow `ua-rs` in their own round and export no entry that returns a secret.

## 12. For the owner, and still open

| # | To decide | Cost of the text as written | The other way |
|---|---|---|---|
| C1 | The opening secret is derived from the drawn seed, in place of K3-0006b's "draws it fresh" | one sentence of K3-0006b replaced; a record made by a drawn opening secret is not restored by shares | a second share payload in every reader of the backup, and a secret that can be lost apart |
| C4 | A cosigner refuses a debit it cannot check, where CLI-SGN-0089 allows a flag | only eligible members on a `ua-rs` wallet cosign; a member `msig`'s members and `clientkeys` wallets do not | amounts, openings and tags signed on the operator's word |
| C5 | No opening record, and no change of the group, with an eligible weight below the threshold | such groups hold no opening token; a member `msig`'s weight does not count | the opening secret also sent to a member `msig`'s members (the shares' rule of 2026-11-06 says direct members only) |
| C7 | The own tag keyed from the opening secret | a holder of the opening secret that also decides the operator's agreed read gets the operator to decrypt bytes it chose; a second tag derivation and its vectors | the built key: one operator's wrong tag freezes the group's balance, repaired only by C8 |
| C8 | A wrong tag repaired on the group's signed word | one signed word and one handle entry more; the handle opens an own part whose tag failed when the quorum and its own agreed read agree | no repair: a balance behind a wrong tag is lost |
| MOK-0015 | `msig` on `offchain-shared` stays refused in this round | groups hold no shared-key token | lift it: a registry generation, a reset, one opening secret per chain in every member's wallet |

Open, not blocking: the figures of MOK-0016's `msig` rows; which channel carries proposals between members (the
SDK's round); the bindings.
