# `msig` holders of PQZ tokens with sealed openings: the group's keys, checks, marks and debits

Status: **SPECIFIED**; nothing built. UNAUDITED. Fourth revision; its diff is read next.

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
It also needs the keyless verification of that token's proof system reachable from `ua-rs` ([MOK-0010](#MOK-0010)).

**Words.** *Opening token*: a token with `pqzOpening = true`. *Operator*: the member whose wallet holds the group's PQZ
seed. *Opening secret*: the 96-byte seed of a record's opening KEM key. *Checker*: a member whose wallet holds the
opening secret and not the PQZ seed. *Cosigner*: a member asked to sign what another member built. *Eligible member*: a
direct member that is enabled, accepted, of a kind that holds a KEM key, with a current KEM record; *eligible weight*:
the sum of their signing weights. *Agreed read*: one answer for all that is asked, at one block, agreed by a strict
majority of at least three nodes (ARCH-POS-0015; PTX-0043's rule for an `msig`, whose id commits to none of its later
structure). Without it: a named refusal, nothing sealed or signed.

## 1. What exists, and what is missing

Read on `dev` at `5df850cd5`; paths under `clients/ua-rs/src/`.

| Piece | Today |
|---|---|
| An `msig`'s record on an opening `offchain-token` | accepted by the registry, with its opening KEM key (CTR-UA-0043) |
| An `msig`'s record on `offchain-shared` | refused by the registry, `UAPqzHolder` (owner 2026-11-13, "at first") |
| The group's PQZ seed in a wallet | a held key: `install` and `held` (`facade/pqz.rs`), `KeyId::PqzHeld`, the manifest's `pqzHeld`, a vault of label `pqz-held:…`, the wallet's backup and link payloads |
| What a held key can do | the registry-class facade only (`PqzKey`): it decrypts credits with the secret, has no holder check, and refuses the split proof system (`PqzSetMismatch`) |
| The k-of-n backup | Shamir shares of `seed32` only, one container per direct member, rebuilt by `Wallet::reconstruct_pqz_seed`; the dealer takes the group's first structure, and `k` defaults to the threshold weight, one share per member |
| A drawn seed | no entry draws one: an operator's key is its wallet's derived key, or a rebuilt one |
| The handle with the holder check (`pqz3k::PqzKeyHandle`) | derives both secrets from the wallet's own seed, for whatever UA its scope names; no backup entry |
| A member checking a credit | not possible: only the operator's wallet could hold an opening secret |
| A cosigner's view of a hidden amount | CLI-SGN-0089, SPECIFIED, nothing built |
| The `ownTag` of a debit | keyed from `seed32` alone (CTR-PQZ-0034); the handle refuses an own part whose tag differs |
| A debit's proof on an opening token | never verified by the contract: the token's verifier signs a verdict (CTR-PQZ-0037) |

So an `msig` on an opening token can be credited and cannot check, mark, roll or spend by any path the rules allow.

## 2. Rulings and choices

| # | Statement | Whose |
|---|---|---|
| R1 | `msig` holders of opening tokens are supported before the freeze | owner 2026-12-23 |
| R2 | Until then a wallet refuses a send to an `msig` on an opening token | owner 2026-12-23 |
| C1 | The opening secret is derived from the group's drawn `seed32` under a label of its own; it is not drawn and dealt apart. It replaces one sentence of K3-0006b ("an `msig` operator draws it fresh with the PQZ key") | this spec, [MOK-0002](#MOK-0002) |
| C2 | Every eligible member holds the opening secret and checks credits itself; only the operator holds `seed32`, and no set of members below the threshold can rebuild it, but by a person's choice above 16 shares | this spec, [MOK-0004](#MOK-0004), [MOK-0005](#MOK-0005) |
| C3 | A cosigner signs a rollover or a mark only after its own wallet's check of every index | this spec, [MOK-0007](#MOK-0007) |
| C4 | On an opening token a cosigner checks the hidden amount and the openings and verifies the proof itself, and refuses when it cannot. CLI-SGN-0089 allows a flag in place of a check for a cosigner without the group's key | this spec, [MOK-0010](#MOK-0010) |
| C5 | No opening record, and no change of the group, that leaves the eligible weight below the threshold | this spec, [MOK-0004](#MOK-0004), [MOK-0012](#MOK-0012) |
| C6 | No contract change for `offchain-token`. `offchain-shared` stays refused in this round | this spec, [MOK-0015](#MOK-0015); the owner decides |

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
are used nowhere else. A single-key holder's derivation (from the BIP-39 seed) does not change. `seed32` opens every
credit by itself, so a secret drawn apart would protect nothing more; derived, it cannot be lost apart from the
seed, and a rebuild from shares restores both keys and proves it by the record's two hashes.
*Tests:* known answers beside the single-key opening KEM rows, reproduced by `clientkeys` and `ua-rs` (both labels,
two chains, two tokens, versions 0 and 1, pairwise distinct, and distinct from the single-key rows of the same
inputs); `held_labels_used_once` (a source test: each label occurs in one derivation); a mutant that drops the token
from the `info` turns the distinctness row red.

<a id="MOK-0003"></a>**MOK-0003 — The held handle is the built handle with another origin, and a held seed has one
use.** The operator's handle of an opening record is `PqzKeyHandle` with every gate it has (the check, the debit's gate,
the own part's tag, the proving and signing calls of the debits round); only the origin of its two secrets differs: the
held `seed32` and MOK-0002's secret. It leaves the registration state when an agreed read shows the group's scoped
record of that version: the holder's kind is `msig`, its `pqzKeyHash` is the held key's, its `openKemHash` is the
derived key's, its scope has the opening. Any difference is refused before a secret is used. The class comes from that
record, never from the caller. The record's signature is not asked for: the registry checked it, and above a group's
first structure it would be judged by a structure the same read supplies. A held seed listed for an opening record is
refused by the registry-class facade (`Wallet::pqz_held_key`, the proof path's lookup), and a held seed not so listed
makes no such handle: the same seed never reaches both the code that decrypts credits and the code that must not.
*Tests:* `held_handle_needs_its_record` (one changed field of the record at a time, a read that is not agreed: refused,
the key counters at 0; the control builds); `held_opening_seed_refused_by_facade` (every command of the facade, counters
at 0); `held_registry_seed_makes_no_opening_handle`; mutants: the `openKemHash` comparison dropped, the manifest's mark
ignored by the facade, a read of one node taken.

<a id="MOK-0004"></a>**MOK-0004 — Every eligible member holds the opening secret, sealed only to a member the sender
authenticated; a checker's handle only checks.** Before anything is sealed to a member (the opening secret, a share, a
share resealed to a rebuilder, a leg seed) the sender's wallet takes, from one agreed read, the group's structure,
enabled word and accepted bits and each eligible member's current KEM record, and checks each record against its
member's UA with the built check of a stored KEM record. A member that fails gets nothing; a read that is not agreed
seals nothing at all. The operator's handle then seals the opening secret to each eligible member's KEM key, inside its
lease, in one container per member of a purpose of its own, signed by the operator's UA key, as a share container is.
Its named fields: the group's UA, the class, the chain, the token, the version, both key hashes, the secret. It is dealt
with the shares ([MOK-0013](#MOK-0013), step 2). A member's wallet accepts a container only when its signer is an
eligible member by the member's own agreed read and the secret's public key hashes to the `openKemHash` the container
names; else nothing is kept. It keeps the secret as a held key is kept (a key id of its own that names both hashes, the
manifest, a vault, the backup and link payloads) and gives a **checker's handle**: the holder check, only for the record
that names both hashes ([MOK-0006](#MOK-0006)), and nothing else; no debit, no proof, no `seed32`. `lock()` revokes it;
the library deletes a stored secret only when its own wallet asks. A member that is itself an `msig`, or of a kind that
holds no KEM key, receives none, as it receives no share (owner 2026-11-06).
**The eligible weight decides, not the number of members** (C5): this wallet builds and signs no opening record
for a group whose eligible weight is below its threshold. Such a group could never mark a bad credit, and anyone
can send one.
*Tests:* `seal_refuses_unauthenticated_member` (for the secret, a share and a leg seed: a member's UA with a valid KEM
key of another holder, a disabled member, one not accepted, a read of one node: nothing sealed, the control seals);
`checker_container_rejects` (a non-member signer, another group, another version, a secret of another key, a truncated
payload: nothing kept); `checker_handle_has_no_debit` (compile-fail rows); `lock_waits_for_checker_check` (events, no
clock); `eligible_weight_not_count` (threshold 2 with an `mldsa65` member and a P-256 member of weight 1 each: refused;
one eligible member of weight 2: built); `no_oracle` rows for the handle; mutants: the KEM record's check dropped,
members counted in place of their weight, a read of one node taken.

<a id="MOK-0005"></a>**MOK-0005 — Shares follow the signing weights: every quorum of eligible members rebuilds the seed,
and no set below the threshold does.** Shares are of `seed32`, dealt by an entry of the held handle (the facade's handle
is refused for such a seed, MOK-0003). That entry takes the group's UA and the eligible members of MOK-0004's read, not
the bytes of the first structure. The share threshold `k` is the group's threshold weight, and each eligible member
receives as many shares as its weight, one container each; weights and threshold may first be divided by the weights'
common divisor, the threshold rounded up. Above the dealer's limit of 16 shares there is no default: a person picks `k`
and the counts, the wallet tries every set of members, and a deal that is not exact (a set below the threshold rebuilds,
or a quorum of eligible members cannot) is made only after that person was shown each such set and confirmed. Where the
operator's loss would leave a quorum that needs a member that is not eligible, and so cannot rebuild, the wallet says so
before the record is proposed.
**The built format changes** (CLI-SGN-0047's one share per member; versioned readers): a `v: 2` share container names
its **deal** (16 random bytes) and the structure version it was made for, and a member may hold several; a `v: 1`
container reads as before. A member's wallet keeps a share as it keeps the opening secret (the backup and link payloads
included) and confirms a deal to its dealer by a signed receipt naming the record's two hashes, the deal and its share
indexes. It drops the shares of an older deal of the same record and version only when an agreed read shows the newer
deal's structure in force and the older deal's dealer signed a notice, naming both deals, that every eligible member of
that structure confirmed the newer one; else it keeps them as long as that version's secrets. A rebuild takes the shares
of one deal, several of one member included, and installs the seed only if its key hashes to the registered
`pqzKeyHash`, as today, and, for an opening record, only if the derived opening key hashes to the record's
`openKemHash`. The built warning for a key with no backup stays a warning.
*Tests:* `shares_follow_weights`: weights (2, 1, 1) at threshold 2 and (2, 1, 1, 1) at threshold 3: every set below the
threshold fails to rebuild and every quorum rebuilds, over all subsets; (2, 2) at threshold 3 rebuilds only together;
(4, 2, 2) at 4 deals as (2, 1, 1) at 2; a total above 16: no default, exact counts deal at once, and for (1, 2, 3, 3, 4,
4) at 6 every pick shows its exact sets and waits for the confirmation. `rebuild_restores_checks_and_debits` (the new
operator checks a pending credit and proves a debit); `rebuild_refuses_foreign_opening_key`; `rebuild_uses_one_deal`
(shares of two deals: refused by name before any interpolation); `old_deal_kept_until_in_force` (the operator's wallet
lost in the middle of a new deal, or after all confirmed a deal for 3-of-3 and the change expired: the old deal still
rebuilds; a notice by another eligible member, or before the read shows the structure: nothing dropped; a receipt of
another signer or deal: not counted); `deal_after_member_change` (an appended member receives shares of the same UA's
record); the `v: 1` known answers unchanged; mutants: `k` a number of members, one share per member whatever its weight,
the old deal dropped on receipt of the new, on any member's notice, or before the structure is in force, the deal not
compared in a receipt, an inexact deal made unconfirmed, the members taken from the first structure.

## 4. Credits

<a id="MOK-0006"></a>**MOK-0006 — Each wallet checks a credit on its own reads, with the auditor of that entry.** The
operator and every checker run CLI-SGN-0051's check as built, on the slot and blob their own wallet read. For an audited
credit the keys are those in force for that entry (CTR-PQZ-0043): the slot's entry reference from its `Credited` event,
used only when `pqzEntryBlob(ref)` holds the slot's bytes; the auditor `auditorUAOf(ref)`; that UA's scoped record at
the version the blob's tail names. On a token whose auditor epoch is 0 the current auditor is every entry's. A checker
checks version v only while an agreed read shows v's record naming both hashes of its container. If any of this cannot
be established the outcome is `NOT_CHECKED`: an error, never a skip and never an accept. No wallet checks, opens or
decrypts bytes another member hands it, and no entry takes a credit and an outcome together. The check is deterministic:
honest wallets with the same bytes agree.
*Tests:* `operator_and_checker_agree` over the rows of `opening.json` (each row's own outcome: accept with the same
amount, skip, or the handle's `Input`); `checker_fault_is_not_skip`; `auditor_of_the_entry` (auditor A replaced by B,
both at version 0: a credit sealed to A is accepted; A rotated to version 1 after the credit: accepted with A's
version-0 key; the event withheld, or naming another entry's reference: `NOT_CHECKED`, and MOK-0007 signs no mark);
`checker_bound_to_record` (two containers for v, the record lands with one: the other's secret gives `NOT_CHECKED`,
never a skip); mutants: the current auditor used for every entry, the auditor's current version in place of the blob's,
the blob's comparison dropped, a checker's hashes not compared with the record.

<a id="MOK-0007"></a>**MOK-0007 — A rollover or a mark is signed by members whose own wallets checked.** A member,
the operator or a checker, proposes the fields of `PqzRollOver`. A cosigner signs through the checked member call,
which here also takes the cosigner's own reads and, before any key use: recomputes `entriesHash` from its own
bytes; requires its own outcome for every index of `[rolled, rolled + n)` to be accepted, TRIVIAL, marked already,
or in the proposal's marks; requires its own outcome for every proposed mark to be a skip, on an agreed read;
shows `n`, the marks and their number. Anything else, `NOT_CHECKED` included, signs nothing. A member without the
opening secret of that version cannot sign one through this call. So a mark, which is permanent, needs the
threshold's weight of members whose wallets each skipped the credit.
Said plainly: a member whose own weight reaches the threshold marks alone, as it spends alone; a member whose
weight the others cannot replace blocks a mark, and so a rollover past a bad credit, for as long as it refuses;
and a quorum that signs through the opaque member call marks whatever it likes (CLI-SGN-0088's accepted risk).
*Tests:* `mark_needs_own_skip` (a proposal marking a good credit: every honest cosigner refuses, nothing signed);
`roll_needs_every_index_accounted` (one unchecked index: refused); `mark_refused_without_agreed_read`;
`cosigner_without_secret_refused`; `checker_proposes_rollover` (no `seed32` in the proposing wallet); a 2-of-3
group marks a planted bad credit and rolls, on chain, in the on-chain run (matrix.sh); mutants: the cosigner's own
check skipped, a fault counted as a skip, the agreed read not required.

## 5. Debits

<a id="MOK-0009"></a>**MOK-0009 — The operator proves; nothing changes in the proof, and every proposal is a signed
container.** Op 1, burn, refresh and the migration are the debits round's calls on the held handle. The proposal of
each, a refresh included, is one container signed by its proposer's UA key, of a purpose of its own: what goes on chain
(the statement, the proof, the arguments) and, sealed in it to the KEM key of each eligible member asked to sign
(authenticated as in MOK-0004), the **leg seed** of each hidden leg (`seed_leg`, CTR-PQZ-0019's Change). Its named
fields beside them: the group's UA, the chain, the token, the key version, `sendCounter`, the salt, the recipient, the
entry and, relayed, its envelope. The leg seed reveals that leg's amount and randomness, which its recipient holds
anyway, and nothing of `seed_enc`, the balance or another transfer; whoever keeps it can later prove that leg's amount
to anyone (`SENDER_S`).
*Tests:* `operator_debit_equals_single_key_debit` (the same inputs: the same statement bytes as a single key's but
for the keys); `leg_seed_sealed_per_cosigner` (no leg seed in any output but the containers).

<a id="MOK-0010"></a>**MOK-0010 — A cosigner checks the amount and the openings and verifies the proof itself, or does
not sign.** On an opening token the contract verifies no proof: it takes the token's verifier's verdict. So the group's
signatures must not rest on that verdict. The checked member call for a `PqzAuth` (op 1, burn, refresh, migration; an
unwrap is a burn) takes the proposal's container and, before any key use:
1. requires the container's signer to be an eligible member by its own agreed read, and its fields to equal the
   typed data's and, for the key version, the arguments';
2. rebuilds the statement as the token will, from the arguments, the entry and envelope the container names and its own
   agreed read of the group's account and window, and requires the proposed statement, and the typed data's body and
   proof hashes, to equal its own; for `p > rolled`, requires its own outcome (its handle's, beforehand) for every index
   of `[rolled, p)` to be accepted, TRIVIAL or marked already;
3. **verifies the proof over that statement**, keyless (`pqz-ffi`), with the group's registered key as `pk_f`;
4. for each hidden leg, reads the recipient's and the auditor's records itself and verifies them (the pool's sink has
   none: its opening is `OPEN` zero bytes), expands the leg seed and compares byte for byte: `u`; `v_t` and `v_a`
   re-encrypted to the verified keys with the digits it recovered; `O_t` and `O_a` recomputed to the verified opening
   KEM keys; and `memoHash` recomputed from the memo, the proposal's `ownTag` and those openings (CTR-PQZ-0040);
5. shows the recipient, the checked amount, each fee with its payee (the beneficiary, the verifier, a relayer), an
   unwrap's `underlying` and `minOut`, `shieldIn`, whether the auditor reads the leg, and the validity, then signs, and
   keeps the container ([MOK-0017](#MOK-0017)).

A proof that does not verify, a missing leg seed or any difference: one named refusal, nothing signed. A verification
that could not run is `NOT_CHECKED`, nothing signed (C4). So no member below the threshold, with or without the token's
verifier, gets an own part or a leg signed that a holder of `seed32` did not prove; the operator cannot state one amount
and encrypt another, nor have one opening checked and another signed. A burn's amount is a signed word; a refresh has
none; a migration is an op 1 to the group's own new version. The call uses no secret of the group. It cannot check
`ownTag` or a HASH entry's `sealedMemo`, keyed from `seed32`: MOK-0017 makes a wrong tag harmless, and a wrong memo
costs a rebuilt operator that debit's line in its history, no value. A member `msig`'s own members and a wallet on
`clientkeys` cannot sign a debit through it.
*Tests:* `cosigner_refuses_unverified_proof` (a container well signed by an eligible member, every leg check passing,
with a proof that does not verify, for op 1, burn and refresh: refused; the verifier made to fail: `NOT_CHECKED`; the
control signs); `cosigner_rebuilds_statement` (an own part or a window other than its read's, a burn whose typed amount,
fee or beneficiary differs from the statement's: refused); `cosigner_checks_window` (an unmarked credit of `[rolled, p)`
that its own check skips: refused); `cosigner_shows_every_fee` (a verifier's fee with no beneficiary, both fees, a
relayed unwrap, a refresh: each fee with its payee); `cosigner_amount_is_checked` (a proposal's stated amount differs
from the leg's: the wallet shows the leg's, and a typed term naming the other is refused);
`cosigner_refuses_wrong_opening` (one byte of `O_t`, of `O_a`, an opening to another KEM key);
`cosigner_refuses_memo_hash_of_other_openings` (the arguments for review correct and unchanged, word 19 over other
openings); `cosigner_refuses_foreign_container` (another counter, chain, version or signer; a refresh with no
container); `cosigner_refuses_without_leg_seed`; `cosigner_uses_no_group_secret` (counters at 0); mutants: the proof's
verification dropped, the statement taken from the proposal, the opening comparison dropped, the `memoHash` comparison
dropped, the reader's record not verified, a verifier fault taken as true, the window's outcomes not required, the
verifier's fee left out of what is shown.

<a id="MOK-0017"></a>**MOK-0017 — An own part whose tag fails is opened only with the proof of the debit that wrote
it.** The tag stays the built one (CTR-PQZ-0034, keyed from `seed32`), and the held handle checks it as a single key's
does. On an opening token state alone does not show that an own part is well formed (the contract checked a verdict),
and a tag can be wrong by the operator's fault. So when the tag fails, the handle accepts that own part only after it
verified, keyless, the proof of the debit that wrote it: a statement whose `fromUA`, chain, token, proof system and
`sendCounter` are the account's last debit's and whose `pk_f` is its own key, and in which the own part `P(u_f) ‖
P(v_f)` (`u'` for a burn or refresh) is, byte for byte, the one its read shows. Only a holder of `seed32` can make such
a proof, so nobody who lacks the key gets bytes of its choice opened: not a node, not a member, not the token's
verifier. The handle's next debit writes a right tag.
**Where the statement and the proof come from.** First, any cosigner: each keeps the container of every counter it
verified until a later debit of that account (token and key version) lands, never in the wallet's backup (one payload,
which a few would fill), and hands it to the operator or a rebuilder. Second, the chain: the token's `PqzDebitProof` log
where the token keeps one, or the transaction's calldata, the body rebuilt from state. If neither gives a proof that
verifies, the account is in the named state `PQZ_OWN_PART_UNPROVEN`: nothing is decrypted and no debit is built until a
proof is found; credits still arrive and are checked. Where no proof exists (a quorum signed through the opaque call)
that is final: the way out is MOK-0013's step 1.
*Tests:* `own_part_by_proof` (a planted wrong tag: refused by the tag; with the cosigner's kept container: the debit
builds and the next own part's tag verifies; with the log and state, no container: the same);
`own_part_proof_must_match` (a proof that does not verify, one of an older counter, of another token or chain, with
another `pk_f`, or whose own part differs from state in one byte: `PQZ_OWN_PART_UNPROVEN`, the key counters at 0);
`cosigner_keeps_last_debit` (kept after signing and after its own debit lands, two proposals of one counter both, and
when a debit of another token or version lands; dropped at a later debit of that account; a backup with five kept still
seals and holds none); mutants: the proof not verified, the own part's bytes not compared with state, the counter not
compared, the container dropped at signing or at another account's debit.

<a id="MOK-0011"></a>**MOK-0011 — The two refusals of the debits round end here.** The release that holds this round no
longer refuses an `msig` recipient on an opening token, and signs an `msig`'s `PqzAuth` and rollover by the rules above.
Its debit under any other struct (the taxed payment's `PqzTaxAuth`,
[PTX-0042](2026-12-22-pqz-taxed-payment.md#PTX-0042)) stays refused on an opening token until that member call does
MOK-0010's steps 1 to 4. A record made by this round's rule is all a sender verifies, as for any recipient.
*Tests:* the debits round's refusal tests turn into this round's controls; `msig_taxed_payment_refused` beside the
`PqzAuth` control (mutant: the refusal dropped); an `msig` receives, checks, marks, rolls, sends, migrates and burns on
chain in the on-chain run (matrix.sh).

## 6. Changes of the group

<a id="MOK-0012"></a>**MOK-0012 — A change of members or threshold moves no key, and is signed only when the new group
can still check and rebuild.** The record stays. The checked member call for a change of the group (members, weights,
threshold, enabling) signs only when, for every chain and token its wallet holds an opening secret of:
- the new structure's eligible weight reaches its threshold (C5; a record stays current for good, so this holds
  for every later change); and
- for every version that is current, can still become current (registered or only dealt) or still has credits or a
  balance, the members eligible in the new structure, an appended one counted before it can accept, have confirmed that
  version's opening secret and the shares of one deal made for that structure (MOK-0005). For a version nobody can prove
  for, a person may confirm the change without them, shown what is given up (MOK-0013, step 1).

Nothing is sealed for a new structure before members reaching the current threshold signed, under a purpose of its own,
their agreement to exactly that structure; a member that joins is authenticated by its own UA and KEM record, as in
MOK-0004. A changed threshold changes who can mark from the next signature on. After a member leaves, the wallet warns
that the keys should be rotated; a warning, never a refusal, as for a missing backup.

**What a member that left can still read, plainly.** It keeps what it held; nothing can take it back.

| It held | It still reads | It still can |
|---|---|---|
| the opening secret of version v | every amount credited to version v, also credits that arrive after it left, until the group's current version moves | nothing: no spend, no mark, no proof |
| shares of version v that reach the threshold together with others that left, or the seed as a former operator | all of the above, the balance and every outgoing amount of version v | prove; never spend, mark or roll, which need the group's signatures |

*Tests:* `group_change_refused_below_eligible_weight` (a single-key member replaced by an `msig`, a raised threshold:
refused; the same change by a wallet with no opening record: signed); `group_change_waits_for_new_deal` (a member
replaced, and (1, 1, 1) lowered from 3 to 2: not signed until the new structure's members confirmed secret and shares,
for a current version, a registered `latest` above it and an older one with a balance and no credits; then the
operator's wallet lost: the new group rebuilds each); `group_change_seals_after_agreement` (an agreement below the
current threshold, or to another structure: nothing sealed; the control seals); `group_change_without_prover` (the
operator lost with fewer than `k` shares left: refused; with the person's confirmation: replaced, then rotated; not
offered while a prover exists); `left_member_warning`; the table's first row as a test (a removed checker's handle still
accepts a credit to version v, and accepts none to v + 1); mutants: the eligible weight tested at the record's build
only, the confirmations not required, an older version with a balance and no credits or a pending `latest` left out, a
seal before the agreement.

<a id="MOK-0013"></a>**MOK-0013 — A record is proposed after its secrets are dealt and confirmed; a rotation then
empties the old account by the old keys.** The next version is `latest + 1`, or 0 while no record of version 0 is stored
(`latest` reads 0 for both); the first record follows steps 2 to 4. A wallet that resumes takes the step from state
(`latest`, `current`, whether version 0's record and the proof are stored) and from what it holds, and never draws a
second seed for a version it still holds one of.
1. **Before.** While the group cannot move what version v holds or may still receive (its op 1 does not fit a
   transaction, [MOK-0016](#MOK-0016); or v has credits or a balance and nobody can prove for v, the seed gone or
   MOK-0017's state final) the wallet proposes and signs no new record. A person may confirm it all the same, after
   being shown what is given up for good: v's balance and credits, and whatever lands under v before the new version is
   current.
2. **Deal.** The operator draws the new version (MOK-0001's registration state), makes its `R_REG` proof, and deals the
   opening secret and the shares, for the structure in force.
3. **Propose.** The record is proposed only after members other than the operator confirmed shares that reach the deal's
   `k`, or, where the others' eligible weight is below the threshold, after all of them confirmed. The proposal carries
   the proof's bytes. A member signs through the checked call, which requires that its own wallet holds the opening
   secret whose key hashes to the `openKemHash` it signs, no container of that version naming another (it then names
   both signers), and its shares for that `pqzKeyHash` in a deal of the structure in force by its agreed read; and that
   the proof verifies, keyless, as `R_REG` for that record's key and hashes to the record's `pqzPopHash`; it keeps the
   proof.
4. **Register.** The record is sent, then its proof, by any member: only bytes of the signed hash are accepted.
   A first record is credited from the moment it lands; a later version only once its proof is stored and state
   names it current, so until then credits still arrive under v. A `latest` whose proof is lost can never become
   current: the group leaves it by the next version.
5. **Empty v.** When an agreed read names the new version current, the group checks what is pending under v,
   marks and rolls (the signed rollover names the version and has no test of `current`), and migrates by op 1 to
   itself (CTR-PQZ-0031): the old handle proves, the cosigners check the leg to the group's own new keys, the new
   version's wallets accept the credit.

The secrets of an old version are kept until its account is empty and are never deleted by the library.
*Tests:* `record_proposed_after_confirmations` (2-of-3, 3-of-5, 4-of-7: no proposal until the members other than the
operator hold the threshold's shares; then the operator's wallet lost at any later step: the others rebuild and accept a
credit to the new version); `record_not_signed_without_own_secrets` (a member without its secret, without its shares,
with a deal of an older structure, with two containers of different `openKemHash`, or with a proof of another hash or of
the right hash that does not verify: refuses); `rotation_resumes` (stopped after each step, also between the record and
its proof: a member other than the operator stores the proof; the proof's bytes lost everywhere: the group registers the
next version and credits follow it; an empty scope resumes at version 0); `rotation_refused_when_value_cannot_move` (an
op 1 that does not fit, with and without a balance: refused; v with a balance and no prover: refused; each with the
person's confirmation: proceeds, and the shown amounts are exact); `rotation_with_pending_credits` (two good and one bad
credit under v, one of them landing between the record and its proof: marked, rolled, migrated; the balance under the
new version is the two); a forge row that a signed rollover with marks on stale version 1, current 2, is accepted;
mutants: the confirmations not required before the proposal, the operator's own shares counted among them, the proof's
hash not compared, the proof not verified, the deal's structure not compared, `latest + 1` sent to an empty scope, the
migration started on `latest` in place of `current`, the fit test made only when v holds value.

## 7. Records from before this round

<a id="MOK-0014"></a>**MOK-0014 — An `msig`'s opening record is built from a held handle only.** No wallet of this
repository sends to an `msig` on an opening token before this round (R2). A record made earlier by other means,
whose keys no held handle has, is left by MOK-0013 with step 1's confirmation; its credits stay in state.
*Tests:* `msig_record_from_derived_handle_refused` beside its control.

## 8. `offchain-shared`, and the contract

<a id="MOK-0015"></a>**MOK-0015 — `offchain-shared` stays refused in this round; lifting it is the owner's.**
Every rule above would hold with no token in the scope and MOK-0002's first label. The registry refuses the
record today (`UAPqzHolder`, owner 2026-11-13: "at first"): one condition in `setPqzScopedKey`'s holder rule and
its mirrors (`ua-rs` `check_pqz_scoped_key_record_current`, `clientkeys` `verifyPqzScopedKeyRecord`). This round
builds the wallet side for `offchain-token` and tests the shared label by known answers only.

<a id="MOK-0016"></a>**MOK-0016 — `offchain-token` needs no contract change.** The record, an `msig`'s signature on
`PqzAuth` and on `PqzRollOver`, and the marks are built (CTR-UA-0043, CTR-PQZ-0041). Rows are added to forge, as
measurements and not as changes: the stale-version rollover of MOK-0013; and, signed by the largest `msig` the
registry's authorization bound admits, at each set, an op 1 with the auditor on an opening token and a signed
rollover of `ROLL_MAX` entries with marks (`ROLL_MAX` was sized on a 2-of-2 `mldsa65` `msig`, CTR-PQZ-0041). That
bound counts the cheapest debit (CTR-PQZ-0012), so a group may be registered that can burn and cannot fit an op 1
in 2^24 gas. If a row does not fit, its figure goes to the owner; the wallet then refuses that op by the node's
name for it and MOK-0013's step 1 applies; nothing is disabled without the owner's word.
*Mutant:* a `rollOverSigned` that requires the current version, or that writes 0 for the version in its digest,
turns the stale-version row red.

## 9. No decryption oracle, step by step

| Step | What is applied to what | Who learns the outcome |
|---|---|---|
| The opening secret or a share sent to a member | nothing is decrypted | — |
| A member's check of a credit | the opening KEM secret, then re-encryption with public keys; the PQZ secret never (CLI-SGN-0051). The KEM is outside ARCH-POS-0013 by the owner's ruling of 2026-11-13 | that member; the other members through the proposal; the chain only through a mark, as for a single key |
| A proposal of marks | no secret; it carries the proposer's outcomes | members only |
| A cosigner's check of a debit, and its refusal | no secret of the group: a keyless verification and public re-encryption | members only; nothing goes to a node or to the credit's sender |
| The operator's debit | the PQZ secret, on a `T` made only of credits its own handle accepted and of its own last ciphertext, whose tag verified or whose proof it verified itself (MOK-0017) | the operator; members it tells. A cosigner supplies no ciphertext |
| A rebuild from shares | the shares are opened and combined; the key is installed only if it is the registered one | the rebuilder |

One rule covers what a table cannot: **no member asks another to open, check or decrypt bytes it supplies** (MOK-0006).
*Test:* `no_entry_takes_foreign_credit_bytes` (a source test over the handle's and the checker's entries: a credit's
bytes arrive only in the read structure; no entry returns an outcome for a second party's bytes).

## 10. What others learn

On chain a group's transactions differ from a single key's by the signature form, whose slot indices show which members
signed, as today. The nodes of an agreed read see n wallets read one group's slots and records: the members' addresses,
their number, when each acts, and the recipient of a proposal that was refused. The channel that carries containers sees
their purpose, sender, recipient and time (so who the operator is, and that a rotation or a debit is prepared) and a
debit container's unsealed part (the statement: recipient, fees, a burn's amount), also when it never lands. Inside the
group every checker reads incoming amounts, a new member every amount ever credited to a version it is given, every
cosigner the amount it signs, and a member that left keeps reading until a rotation (MOK-0012).

## 11. Layers

L3 `ua-rs` holds nearly all of it; it needs the split proof system's keyless verification from `pqz-ffi`. `clientkeys`:
MOK-0002's derivation and the containers' digests; it checks nothing, so a member on it cannot cosign. Vectors:
known-answer rows for the derivation, the three containers, the receipt, the agreement, the notice and the `v: 2` share,
read by every signer wrapper that reads those files today. L4 SDK: the agreed reads; the transport of proposals,
receipts and kept debits between members; the assembly of a quorum's `PqzAuth` and of the relay envelope through the
checked call (today `op/submit.rs` refuses an `msig` operation that carries an owner statement); the resume of MOK-0013;
the restore of a checker and of an operator from the wallet's backup; the warnings; one named error for each refusal
above. L2: forge rows only. L0, L1, the node: none. The bindings follow `ua-rs` in their own round and export no entry
that returns a secret.

## 12. For the owner

| # | To decide | Cost of the text as written | The other way |
|---|---|---|---|
| C1 | The opening secret is derived from the drawn seed, in place of K3-0006b's "draws it fresh" | one sentence of K3-0006b replaced | a second share payload in every reader of the backup, and a secret that can be lost apart |
| C2 | Every eligible member holds the opening secret and checks credits itself | every eligible member reads every amount credited to a version it was given, and keeps reading after it leaves, until a rotation | the operator alone checks: a mark and a rollover rest on its word, and one device holds all that reads the group |
| C4 | A cosigner refuses a debit it cannot check and verify, where CLI-SGN-0089 allows a flag | one proof verification per cosigner and debit (not measured); only eligible members on a `ua-rs` wallet cosign; the taxed payment stays refused for a group until its call does the same | the group's signatures rest on the operator's word and on the token's verifier: one member with that verifier destroys the balance |
| C5 | No opening record, and no change of the group, with an eligible weight below the threshold | such groups hold no opening token, `mldsa65` with P-256 at threshold 2 among them; a member `msig`'s weight does not count; the rule binds every later change; a quorum that needs a member that is not eligible cannot rebuild once the operator is lost | the opening secret and shares also sent to a member `msig`'s members (the shares' rule of 2026-11-06 says direct members only) |
| MOK-0005 | Above 16 shares a person may confirm a deal that is not exact, shown every set it fails for | on that person's word a set below the threshold can rebuild the seed, or a quorum cannot; of the 560 such groups among those of up to 6 members with weights up to 4, 18 have no exact deal in 16 shares | refuse the record for those; or raise the built limit (`N_MAX`) to the field's 255 shares in the `v: 2` container, which leaves the choice to totals above 255 |
| MOK-0015 | `msig` on `offchain-shared` stays refused in this round | groups hold no shared-key token | lift it: a new registry generation and a reset; one opening secret per chain in every member's wallet reads the group's incoming amounts on every shared-key token |
