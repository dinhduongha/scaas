# `msig` holders of PQZ tokens with sealed openings: the group's keys, checks, marks and debits

Status: **SPECIFIED**; nothing built. UNAUDITED. Seventh revision; its diff is read next.

**Source.** Owner 2026-12-23, R1 and R2 of [§2](#2-rulings-and-choices)
([CTR-PQZ-0037](../../decisions/CTR-PQZ-0037.md), Change of that day); it answers the open question XPQZ2-5 of
[CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037). Everything else is this spec's choice.

**Rules this spec builds on and does not reopen:** [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012)
(an `msig` may hold a PQZ key; one member, the operator, holds it), CTR-PQZ-0031 (key versions), CTR-PQZ-0037 to
CTR-PQZ-0041 (the three key classes, the sealed opening, the signed rollover and its marks),
[CTR-UA-0043](../../contracts/accounts.md#CTR-UA-0043) (scoped key records),
[CLI-SGN-0050](../../clients/signers-clientkeys.md#CLI-SGN-0050), CLI-SGN-0051 (the holder check and the key handle),
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) (the checked member call), CLI-SGN-0089 (what a cosigner is shown),
[CLI-UAL-0009](../../clients/ua-libraries.md#CLI-UAL-0009) (the store, the lease),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md),
[PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) (who is sealed to is read and authenticated first),
[CTR-PQZ-0043](../../decisions/CTR-PQZ-0043.md) (an entry keeps the auditor of its epoch).

**Rounds it needs first:** the single-key debits and rollover on these tokens in `ua-rs` (branch
`pqz-opening-debits`, the SDK's P-T16-7 gap), and the checked member call of CLI-SGN-0088. Neither is in `dev`.
It also needs the keyless verification of that token's proof system reachable from `ua-rs` ([MOK-0010](#MOK-0010)).

**Words.** *Opening token*: a token with `pqzOpening = true`. *Operator*: the member whose wallet holds the group's PQZ
seed. *Opening secret*: the 96-byte seed of a record's opening KEM key. *Checker*: a member whose wallet holds the
opening secret, not the PQZ seed. *Cosigner*: a member asked to sign what another built. *Eligible member*: an enabled,
accepted direct member of a kind that holds a KEM key, with a current KEM record; *eligible weight*: their summed
signing weights. *Structure hash*: the hash of a structure's `UAMsigUpdate` fields but the end block
([CTR-UA-0044](../../contracts/accounts.md#CTR-UA-0044)). *Agreed read*: one answer for all asked, at one block, by a
strict majority of at least three nodes (ARCH-POS-0015, PTX-0043); at a final block
([CLI-UAL-0033](../../clients/ua-libraries.md#CLI-UAL-0033)) for a mark and the structure in force
([MOK-0018](#MOK-0018)), elsewhere at the head. Without it: a named refusal, nothing sealed or signed.

## 1. What exists, and what is missing

| Piece | Today |
|---|---|
| An `msig`'s record on an opening `offchain-token` | accepted by the registry, with its opening KEM key (CTR-UA-0043) |
| The group's PQZ seed in a wallet | a held key: `install` and `held` (`facade/pqz.rs`), `KeyId::PqzHeld`, the manifest's `pqzHeld`, a vault of label `pqz-held:…`, the wallet's backup and link payloads |
| What a held key can do | the registry-class facade only (`PqzKey`): it decrypts credits with the secret, has no holder check, and refuses the split proof system (`PqzSetMismatch`) |
| The k-of-n backup (`facade/pqz_backup.rs`, owner 2026-11-06) | Shamir shares of `seed32` only, one container per direct member, rebuilt by `Wallet::reconstruct_pqz_seed`; the dealer takes the group's first structure, and `k` defaults to the threshold weight, one share per member |

So an `msig` on an opening token can be credited and cannot check, mark, roll or spend by any path the rules allow
(read on `dev` at `5df850cd5`; paths under `clients/ua-rs/src/`).

## 2. Rulings and choices

Owner 2026-12-23: **R1**, `msig` holders of opening tokens are supported before the freeze; **R2**, until then a wallet
refuses a send to one. **C1 to C9**, this spec's choices, the owner's to override: [§12](#12-for-the-owner).

## 3. Keys

<a id="MOK-0001"></a>**MOK-0001 — One drawn seed per record and version; the operator holds it.** The PQZ key of a
group's opening record (class, chain, token, key version) is `KeyGen(seed32)`, `seed32` 32 bytes from the OS generator,
fresh for each class and version (CLI-SGN-0050's rule, built for the first time). One entry of the operator's wallet
draws it inside the wallet's store, installs it as a held key and lists it in the manifest with the record it is for,
before it returns the public keys; no entry returns the seed. The seed is stored and wiped as a held key is today: the
store's arena, `lock()` revokes every handle and waits for a lease in flight, the `pqz-held:` vault, the wallet's backup
and link payloads. One operator at a time, by the group's own agreement; a member that rebuilds the seed from shares is
the next one, as today. A drawn key starts in a **registration state**: its handle gives the two public keys, the
`R_REG` proof of its own record and the deal of [MOK-0004](#MOK-0004) and [MOK-0005](#MOK-0005), and nothing else. It
checks no credit and proves no debit until the record verifies ([MOK-0003](#MOK-0003)).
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
record, never from the caller. The record's signature is not asked for: the registry checked it, and above a group's
first structure it would be judged by a structure the same read supplies. A held seed listed for an opening record is
refused by the registry-class facade (`Wallet::pqz_held_key`, the proof path's lookup), and a held seed not so listed
makes no such handle: the same seed never reaches both the code that decrypts credits and the code that must not.
*Tests:* `held_handle_needs_its_record` (one changed field of the record, or a read not agreed: refused, key counters at
0; the control builds); `held_opening_seed_refused_by_facade` (every command, counters at 0);
`held_registry_seed_makes_no_opening_handle`; mutants: the `openKemHash` comparison dropped, the manifest's mark ignored
by the facade, a read of one node taken.

<a id="MOK-0004"></a>**MOK-0004 — Every eligible member holds the opening secret, sealed only to a member the sender
authenticated; a checker's handle only checks.** Before anything is sealed to a member (the opening secret, a share, a
share resealed to a rebuilder, a leg seed) the sender's wallet takes, from agreed reads, the group's structure, enabled
word and accepted bits and each eligible member's current KEM record, and checks each record against its member's UA
with the built check of a stored KEM record; a member that an agreement appends ([MOK-0012](#MOK-0012)) is authenticated
the same way before it can accept. A member that fails gets nothing; a read that is not agreed seals nothing at all. The
operator's handle then seals the opening secret to each eligible member's KEM key, inside its lease, in one container
per member of a purpose of its own, signed by the operator's UA key, as a share container is. Its named fields: the
group's UA, the class, the chain, the token, the version, both key hashes, the secret. It is dealt with the shares
([MOK-0013](#MOK-0013), step 2; again by [MOK-0018](#MOK-0018)). A member's wallet accepts a container only when its
signer is an eligible member by the member's own agreed read and the secret's public key hashes to the `openKemHash` the
container names; else nothing is kept. It keeps the secret as a held key is kept (a key id of its own that names both
hashes, the manifest, a vault, the backup and link payloads) and gives a **checker's handle**: the holder check, only
for the record that names both hashes ([MOK-0006](#MOK-0006)), and nothing else; no debit, no proof, no `seed32`.
`lock()` revokes it; the library deletes a stored secret only when its own wallet asks. A member that is itself an
`msig`, or of a kind that holds no KEM key, receives none, as it receives no share (owner 2026-11-06).
**The eligible weight decides, not the number of members** (C5): this wallet builds and signs no opening record for a
group whose eligible weight is below its threshold. Such a group could never mark a bad credit, and anyone can send one.
*Tests:* `seal_refuses_unauthenticated_member` (for the secret, a share and a leg seed: a member's UA with a valid KEM
key of another holder, a member of the structure in force that is disabled or not accepted, a read of one node: nothing
sealed; the control seals, to a member an agreement appends too); `checker_container_rejects` (a non-member signer,
another group, a secret of another key, a truncated payload: nothing kept; a version not yet registered: kept, for
MOK-0006 to judge); `checker_handle_has_no_debit` (compile-fail rows); `lock_waits_for_checker_check` (events, no
clock); `eligible_weight_not_count` (threshold 2 with an `mldsa65` member and a P-256 member of weight 1 each: refused;
one eligible member of weight 2: built); `no_oracle` rows for the handle; mutants: the KEM record's check dropped,
members counted in place of their weight, a read of one node taken.

<a id="MOK-0005"></a>**MOK-0005 — Shares follow the signing weights: every quorum of eligible members rebuilds the seed,
and no set below the threshold of the deal's structure does.** Shares are of `seed32`, dealt by an entry of the held
handle (the facade's handle is refused for such a seed, MOK-0003). That entry takes the group's UA and the eligible
members of MOK-0004's read, not the bytes of the first structure. The share threshold `k` is the group's threshold
weight, and each eligible member receives as many shares as its weight, one container each; weights and threshold may
first be divided by the weights' common divisor, the threshold rounded up. A `v: 2` deal holds up to the field's 255
shares (the built `N_MAX` is 16), so every deal is exact; for a structure whose divided weights total above 255 none is
made, a named refusal, so it gets no record and no change towards it is signed (C7). Where the operator's loss would
leave a quorum that needs a member that is not eligible, the wallet says so before the proposal.
**The built format changes** (CLI-SGN-0047's one share per member; versioned readers): a `v: 2` share container names
its **deal** (16 random bytes) and the hash and version of the structure it was made for ("made for" and "in force"
compare the hash: an expired change and the next one share a version); a `v: 1` container reads as before. A member's
wallet accepts a deal only from an eligible signer and made for the structure in force or an agreement it holds; one
that would take the backup payload past its bound (`MAX_PT`, 1 MiB) is refused by name (`PQZ_SHARES_FULL`). A refused
deal leaves nothing kept and no receipt. The wallet keeps a share as it keeps the opening secret (the backup and link
payloads included) and, once it holds that deal's opening secret and its shares, confirms the deal to its dealer by a
signed receipt naming the record's two hashes, the deal and its share indexes. It keeps the shares of every accepted
deal as long as that version's secrets: no rule drops one, since a drop is the one local act nothing undoes. A rebuild
takes the shares of one deal, several of one member included, and installs the seed only if its key hashes to the
registered `pqzKeyHash`, as today, and, for an opening record, only if the derived opening key hashes to the record's
`openKemHash`.
*Tests:* `shares_follow_weights`: weights (2, 1, 1) at threshold 2 and (2, 1, 1, 1) at threshold 3: every set below the
threshold fails to rebuild and every quorum rebuilds, over all subsets; (2, 2) at threshold 3 rebuilds only together;
(4, 2, 2) at 4 deals as (2, 1, 1) at 2; (1, 2, 3, 3, 4, 4) at 6 and fifteen of weight 1 with one of 2 at 9 (17 shares)
the same; a total of 255 deals, 256 is refused by name, its record and a change towards it too;
`ineligible_quorum_named`. `deal_refused` (a signer that is not eligible, a structure neither in force nor agreed, a
deal past the bound: nothing kept, no receipt, the backup still seals; the control keeps 40 deals and seals);
`receipt_after_both` (shares held, the secret not: no receipt). `rebuild_restores_checks_and_debits` (the new operator
checks a pending credit and proves a debit); `rebuild_refuses_foreign_opening_key`; `rebuild_uses_one_deal` (shares of
two deals: refused by name before any interpolation); `every_deal_kept` (the operator's wallet lost in the middle of a
new deal, or after all confirmed a deal for 3-of-3 and the change expired: the old deal still rebuilds; a deal for a
pending change, then one for the structure in force, the change lands: the new group rebuilds; a receipt of another
signer or deal: not counted; a deal for an expired change to threshold 4 and a later change to 3 of the same version:
not "made for" it); `deal_after_member_change` (an appended member receives shares of the same UA's record); the `v: 1`
known answers unchanged; mutants: `k` a number of members, one share per member, a deal dropped on receipt of another,
the structure compared by version alone, the deal not compared in a receipt, the limit 16 or none, the members taken
from the first structure, the bound not tested, a deal for an unknown structure kept, a receipt for shares alone.

## 4. Credits

<a id="MOK-0006"></a>**MOK-0006 — Each wallet checks a credit on its own reads, with the auditor of that entry.** The
operator and every checker run CLI-SGN-0051's check as built, on the slot and blob their own wallet read. For an audited
credit the keys are those in force for that entry (CTR-PQZ-0043): the slot's entry reference from its `Credited` event,
used only when `pqzEntryBlob(ref)` holds the slot's bytes; the auditor `auditorUAOf(ref)`; that UA's scoped record at
the version the blob's tail names. On a token whose auditor epoch is 0 the current auditor is every entry's. A checker
checks version v only while an agreed read shows v's record naming both hashes of its container. If any of this cannot
be established the outcome is `NOT_CHECKED`: an error, never a skip and never an accept. No wallet checks, opens or
decrypts bytes another member hands it, and no entry takes a credit and an outcome together. 
*Tests:* `operator_and_checker_agree` over the rows of `opening.json` (each row's own outcome: accept with the same
amount, skip, or the handle's `Input`); `checker_fault_is_not_skip`; `auditor_of_the_entry` (auditor A replaced by B,
both at version 0: a credit sealed to A is accepted; A rotated to version 1 after the credit: accepted with A's
version-0 key; the event withheld, or naming another entry's reference: `NOT_CHECKED`, and MOK-0007 signs no mark);
`checker_bound_to_record` (two containers for v, the record lands with one: the other's secret gives `NOT_CHECKED`,
never a skip); mutants: the current auditor used for every entry, the auditor's current version in place of the blob's,
the blob's comparison dropped, a checker's hashes not compared with the record.

<a id="MOK-0007"></a>**MOK-0007 — A rollover or a mark is signed by members whose own wallets checked.** A member, the
operator or a checker, proposes the fields of `PqzRollOver`. A cosigner signs through the checked member call, which
here also takes the cosigner's own reads and, before any key use: recomputes `entriesHash` from its own bytes; requires
its own outcome for every index of `[rolled, rolled + n)` to be accepted, TRIVIAL, marked already, or in the proposal's
marks; requires its own outcome for every proposed mark to be a skip, on an agreed read; shows `n`, the marks and their
number. Anything else, `NOT_CHECKED` included, signs nothing. A member without the opening secret of that version cannot
sign one through this call. So a mark, which is permanent, needs the threshold's weight of members whose wallets each
skipped the credit. A member whose own weight reaches it marks alone, as it spends alone; C3 has the cost; a quorum that
signs through the opaque member call marks whatever it likes (CLI-SGN-0088's accepted risk).
*Tests:* `mark_needs_own_skip` (a proposal marking a good credit: every honest cosigner refuses, nothing signed);
`roll_needs_every_index_accounted` (one unchecked index: refused); `mark_refused_without_agreed_read` (also at a block
that is not final); `cosigner_without_secret_refused`; `checker_proposes_rollover` (no `seed32` in the proposing
wallet); a 2-of-3 group marks a planted bad credit and rolls, on chain, in the on-chain run (matrix.sh); mutants: the
cosigner's own check skipped, a fault counted as a skip, the agreed read not required or taken at the head.

## 5. Debits

<a id="MOK-0009"></a>**MOK-0009 — The operator proves; nothing changes in the proof, and every proposal is a signed
container.** Op 1, burn, refresh and the migration are the debits round's calls on the held handle. The proposal of
each, a refresh included, is one container signed by its proposer's UA key, of a purpose of its own: what goes on chain
(the statement, the proof, the arguments) and, sealed in it to the KEM key of each eligible member asked to sign
(authenticated as in MOK-0004), the **leg seed** of each hidden leg (`seed_leg`, CTR-PQZ-0019's Change). It also names:
the group's UA, the chain, the token, the key version, `sendCounter`, the salt, the recipient, the entry and, relayed,
its envelope. The leg seed reveals that leg's amount and randomness, which its recipient holds, and nothing of
`seed_enc`, the balance or another transfer; whoever keeps it can later prove that leg's amount to anyone (`SENDER_S`).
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
4. for each hidden leg, reads and verifies the recipient's and the auditor's records itself (the pool's sink has none:
   `OPEN` zero bytes, `memoHash` folded as PQP-0020), expands the leg seed and compares byte for byte: `u`; `v_t` and
   `v_a` re-encrypted to the verified keys with the digits it recovered; `O_t` and `O_a` recomputed to the verified
   opening KEM keys; and `memoHash` recomputed from the memo, the proposal's `ownTag` and those openings (CTR-PQZ-0040);
5. shows the recipient, the checked amount, each fee with its payee (the beneficiary, the verifier, a relayer), an
   unwrap's `underlying` and `minOut`, `shieldIn`, whether the auditor reads the leg, and the validity, then signs, and
   keeps the container ([MOK-0017](#MOK-0017)).

A proof that does not verify, a missing leg seed or any difference: one named refusal, nothing signed. A verification
that could not run is `NOT_CHECKED`, nothing signed (C4). So no member below the threshold, with or without the token's
verifier, gets an own part or a leg signed that a holder of `seed32` did not prove; the operator cannot state one amount
and encrypt another, nor have one opening checked and another signed. A burn's amount is a signed word; a refresh has
none; a migration is an op 1 to the group's own new version. The call uses no secret of the group. It cannot check
`ownTag` or a HASH entry's `sealedMemo`, keyed from `seed32`: MOK-0017 makes a wrong tag harmless, and a wrong memo
costs a rebuilt operator that debit's line in its history, no value. 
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
container); `cosigner_refuses_without_leg_seed`; `cosigner_uses_no_group_secret` (counters at 0); mutants: dropped, one
at a time: the proof's verification, the opening comparison, the `memoHash` comparison, the reader's record check, the
window's outcomes; the statement taken from the proposal, a verifier fault taken as true, the verifier's fee not shown.

<a id="MOK-0017"></a>**MOK-0017 — An own part whose tag fails is opened only with the proof of the debit that wrote
it.** The tag stays the built one (CTR-PQZ-0034, keyed from `seed32`), and the held handle checks it as a single key's
does. On an opening token state alone does not show that an own part is well formed (the contract checked a verdict),
and a tag can be wrong by the operator's fault. So when the tag fails, the handle accepts that own part only after it
verified, keyless, the proof of the debit that wrote it: a statement whose `fromUA`, chain, token, proof system and
`sendCounter` are the account's last debit's and whose `pk_f` is its own key, and in which the own part `P(u_f) ‖
P(v_f)` (`u'` for a burn or refresh) is, byte for byte, the one its read shows. Only a holder of `seed32` can make such
a proof, so nobody who lacks the key gets bytes of its choice opened. The handle's next debit writes a right tag.
**Where the proof comes from.** First, any cosigner: each keeps the container of every counter it verified until a later
debit of that account (token and key version) lands, never in the wallet's backup, which a few would fill, and hands it
to the operator or a rebuilder. Second, the chain: the token's `PqzDebitProof` log where the token keeps one, or the
transaction's calldata, the body rebuilt from state. If neither verifies, the account is in the named state
`PQZ_OWN_PART_UNPROVEN`: nothing is decrypted and no debit built until one is found; credits still arrive and are
checked. With no proof (a quorum signed through the opaque call) that is final: the way out is MOK-0013's step 1.
*Tests:* `own_part_by_proof` (a planted wrong tag: refused by the tag; with the cosigner's kept container: the debit
builds and the next own part's tag verifies; with the log and state, no container: the same);
`own_part_proof_must_match` (a proof that does not verify, one of an older counter, of another token or chain, with
another `pk_f`, or whose own part differs from state in one byte: `PQZ_OWN_PART_UNPROVEN`, the key counters at 0);
`cosigner_keeps_last_debit` (kept after signing and after its own debit lands, two proposals of one counter both, and
when a debit of another token or version lands; dropped at a later debit of that account; a backup with five kept still
seals and holds none); mutants: the proof not verified, the own part's bytes not compared with state, the counter not
compared, the container dropped at signing or at another account's debit.

<a id="MOK-0011"></a>**MOK-0011 — The two refusals of the debits round end here.** This round's release no longer
refuses an `msig` recipient on an opening token, and signs an `msig`'s `PqzAuth` and rollover. Its debit under any other
struct (the taxed payment's `PqzTaxAuth`) stays refused on an opening token, at the checked member call and in the SDK's
assembly, until that call does MOK-0010's steps 1 to 5 ([PTX-0042](2026-12-22-pqz-taxed-payment.md#PTX-0042) says so
too). A record made by this round's rule is all a sender verifies, as for any recipient.
*Tests:* the debits round's refusal tests turn into this round's controls; `msig_taxed_payment_refused` at both seats
beside the `PqzAuth` control (mutant: the refusal dropped at either); an `msig` receives, checks, marks, rolls, sends,
migrates and burns on chain in the on-chain run (matrix.sh).

## 6. Changes of the group

<a id="MOK-0012"></a>**MOK-0012 — A change of members or threshold moves no key, and is signed only when the new group
can still check and rebuild.** The record stays. The checked member call for a change of the group (members, weights,
threshold, enabling) signs only when, for each token on the change's chain that its wallet holds an opening secret of:
- the new structure's eligible weight reaches its threshold, no appended member counted (C5, at every later change); and
- for every version that is current, can still become current (registered or only dealt) or has an account, the new
  structure is covered ([MOK-0018](#MOK-0018)), an appended member counted before it can accept. For a version nobody
  can prove for, a person may confirm the change without that cover, shown what is given up (MOK-0013, step 1).

Nothing is sealed for a new structure before members reaching the current threshold signed their **agreement**: under a
purpose of its own, exactly the fields of that change's `UAMsigUpdate` (CTR-UA-0044), `validUntilBlock` included.
Nothing is sealed after that block, or for a version other than the stored one + 1, and a wallet that holds an opening
secret signs an update only with the fields of an agreement it holds. A change is **pending** to a wallet that holds its
agreement or signed its update (before it held a secret, too) while it can still land: its block not passed, its version
the stored one + 1. After a member leaves, a threshold rises or a change that was dealt for expires, the wallet warns,
never refuses, that the keys should be rotated: whoever left or was dealt for keeps and reads what it held (C2).
*Tests:* `group_change_refused_below_eligible_weight` (a single-key member replaced by an `msig`, a raised threshold, a
threshold reached only with an appended member: refused; the same change by a wallet with no opening record: signed);
`group_change_waits_for_new_deal` (a member replaced, and (1, 1, 1) lowered from 3 to 2: not signed until the new
structure's members confirmed secret and shares, for a current version, a registered `latest` above it and an older one
with a balance and no credits, and one emptied by a full rotation; then the operator's wallet lost: the new group
rebuilds each; opening tokens on two chains and a change on one: only that chain's are asked for);
`group_change_seals_after_agreement` (an update with another block than its agreement's: not signed; an agreement below
the current threshold, past its end block, or differing in one field, the UA of a group with the same slots, the chain,
the registry, a version that is not the stored one + 1, the structure: nothing sealed; the control seals; the
agreement's signatures sent to `updateMsig`: `UAUnauthorized`); `group_change_without_prover` (the operator lost with
fewer than `k` shares left: refused; with the person's confirmation: replaced, then rotated; not offered while a prover
exists); `left_member_warning` (also a raised threshold, an expired change); `left_checker_still_reads` (a removed
checker's handle still accepts a credit to version v, and accepts none to v + 1); mutants: the eligible weight tested at
the record's build only or with an appended member, the confirmations not required, an older version with a balance and
no credits, an emptied one or a pending `latest` left out, an update's block unchecked, a seal before the agreement, one
field or the end block left out of the agreement, the agreement signed as the update, another chain's tokens asked for.

<a id="MOK-0013"></a>**MOK-0013 — A record is proposed after its secrets are dealt and confirmed; a rotation then
empties the old account by its keys.** The next version is `latest + 1`, or 0 while none of version 0 is stored
(`latest` reads 0 for both); the first record follows steps 2 to 4. A wallet resumes from state (`latest`, `current`,
whether version 0's record and the proof are stored) and what it holds, and draws no seed for a version it holds one of.
1. **Before.** While the group cannot move what version v holds or may still receive (its op 1 does not fit a
   transaction, [MOK-0016](#MOK-0016); or v has credits or a balance and nobody can prove for v, the seed gone or
   MOK-0017's state final) the wallet proposes and signs no new record. A person may confirm it all the same, shown what
   is given up for good: v's balance and credits, and whatever lands under v before the new version is current.
2. **Deal.** The operator draws the new version (MOK-0001), makes its `R_REG` proof and deals the opening secret and
   shares, for the structure in force and each pending change (MOK-0012) whose agreement it holds.
3. **Propose.** The record is proposed only after members other than the operator confirmed shares that reach the deal's
   `k`, or, where the others' eligible weight is below the threshold, after all of them confirmed. The proposal carries
   the proof's bytes. A member signs through the checked call, which requires that its own wallet holds the opening
   secret whose key hashes to the `openKemHash` it signs, no container of that version naming another (it then names
   both signers and signs once its person set it aside), and its shares for that `pqzKeyHash` in a deal of the structure
   in force; that each change pending to it is covered (MOK-0018); and that the proof verifies, keyless, as `R_REG` for
   that record's key and hashes to the record's `pqzPopHash`; it keeps the proof.
4. **Register.** The record is sent, then its proof, by any member: only bytes of the signed hash are accepted.
   A first record is credited from the moment it lands; a later version only once its proof is stored and state
   names it current, so until then credits still arrive under v. A `latest` whose proof is lost can never become
   current: the group leaves it by the next version.
5. **Empty v.** When an agreed read names the new version current, the group checks what is pending under v,
   marks and rolls (the signed rollover names the version and has no test of `current`), and migrates by op 1 to
   itself (CTR-PQZ-0031): the old handle proves, the cosigners check the leg to the group's own new keys.

*Tests:* `record_proposed_after_confirmations` (2-of-3, 3-of-5, 4-of-7: no proposal until the members other than the
operator hold the threshold's shares; then the operator's wallet lost at any later step: the others rebuild and accept a
credit to the new version); `record_not_signed_without_own_secrets` (a member without its secret, without its shares,
with a deal of an older structure, with two containers of different `openKemHash`, or with a proof of another hash or of
the right hash that does not verify: refuses; one container set aside by its person: signs);
`record_waits_for_pending_change` (2-of-3, "C out, E in" agreed, not landed, a deal for A, B, C alone: not signed; with
E's confirmation: signed, and after both land and A's wallet is lost, B and E rebuild; the update signed by B before the
first record, unagreed: B signs no record until E confirmed under one or its block passed; only shown to B: signed
without E); `rotation_resumes` (stopped after each step, also between the record and its proof: a member other than the
operator stores the proof; the proof's bytes lost everywhere: the group registers the next version and credits follow
it; an empty scope resumes at version 0); `rotation_refused_when_value_cannot_move` (an op 1 that does not fit, with and
without a balance: refused; v with a balance and no prover: refused; each with the person's confirmation: proceeds, the
shown credits exact and the balance exact with a prover, named unknown without); `rotation_with_pending_credits` (two
good and one bad credit under v, one of them landing between the record and its proof: marked, rolled, migrated; the
balance under the new version is the two); a forge row that a signed rollover with marks on stale version 1, current 2,
is accepted; mutants: the confirmations not required before the proposal, the operator's own shares counted among them,
the proof's hash not compared, the proof not verified, the deal's structure not compared, a pending change, agreed or
signed, ignored, a container set aside without the person, `latest + 1` sent to an empty scope, the migration started on
`latest` in place of `current`, the fit test made only when v holds value.

<a id="MOK-0018"></a>**MOK-0018 — A deal, a record and a change are decided against the structure in force at a final
block, and a structure that lands without its shares is dealt again.** This is the guarantee: MOK-0012 and MOK-0013's
step 3 only shorten the time without cover, and C8 has what stays open. **The read:** wherever a rule says *in force* or
*eligible* (a deal's structure, an agreement's stored version, a container's signer), the structure is the structure
hash of one agreed read at a final block; without it nothing is dealt and no record, agreement or change is signed.
**Cover:** a structure is *covered* for a version when one deal made for it has the receipt of each of its eligible
members. Each wallet keeps the group's agreements, updates, records and deals in the ordered log of CTR-UA-0044. A
member whose wallet lacks a version's secret or shares says so by a signed notice, which withdraws its receipt. When a
final read shows the structure in force not covered for a version of MOK-0012's list, by whatever path (C8), the
operator's wallet sends the open deal's containers again or, where none was made for that version, structure and
eligible members, makes that one deal; where the operator is no longer eligible, the wallets ask for a rebuild and the
rebuilder deals. Until it is covered each wallet holding that version's secret names the members without cover.
*Tests:* `structure_read_final` (two updates of one version, one landed at a block not final: nothing dealt or signed on
it; reorganised to the other and final: the record signed, the operator's wallet lost, every quorum rebuilds);
`uncovered_structure_dealt_again` (2-of-4: A and B sign a first record, C and D a change the others never saw; the
record lands, then the change: the members named, dealt again, A's wallet lost: every quorum rebuilds; a listed member
accepts, or stores its first KEM record, after the record: the same; 3-of-5, E away for two final reads: one deal, sent
twice; E restored from a backup older than the deal gives its notice: named, sent again, covered; the change disables
operator A: its containers refused, B rebuilds and deals); mutants: the structure read at the head for the deal, the
record, the agreement or the change; cover tested only at a change; a member eligible without an update not counted; a
new deal at each read; receipts of two deals taken as cover; a notice ignored; a disabled operator's deal taken.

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
*Mutant:* a `rollOverSigned` that requires the current version, or writes 0 for it in its digest: that row turns red.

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
their number, when each acts, the recipient of a proposal that was refused, and the KEM record of a member not yet
listed. The channel that carries containers sees their purpose, sender, recipient and time (so who the operator is, and
that a rotation or a debit is prepared), a debit container's unsealed part (the statement: recipient, fees, a burn's
amount) and an agreement's planned members, weights and threshold, also when it never lands. Inside the group every
checker reads incoming amounts, a new member every amount ever credited to a version it is given, every cosigner the
amount it signs, and a member that left keeps reading until a rotation (MOK-0012).

## 11. Layers

L3 `ua-rs` holds nearly all of it; it needs the split proof system's keyless verification from `pqz-ffi`. `clientkeys`:
MOK-0002's derivation and the containers' digests; it checks nothing, so a member on it cannot cosign. Vectors:
known-answer rows for the derivation, the three containers, the receipt, the notice, the agreement and the `v: 2` share,
read by every signer's reader. L4 SDK: the agreed reads; the transport of proposals, receipts and kept debits between
members; the assembly of a quorum's `PqzAuth` and of the relay envelope through the checked call; the resume of
MOK-0013; a checker's and an operator's restore from the wallet's backup; the warnings; one named error for each refusal
above. L2: forge rows only. L0, L1, the node: none. The bindings follow `ua-rs` in their own round and return no secret.

## 12. For the owner

| # | The choice, and its rules | Cost of the text as written | The other way |
|---|---|---|---|
| C1 | The opening secret is derived from the group's drawn `seed32` under a label of its own, not drawn and dealt apart ([MOK-0002](#MOK-0002)); it replaces K3-0006b's "an `msig` operator draws it fresh with the PQZ key" | one sentence of K3-0006b replaced | a second share payload in every reader of the backup, and a secret that can be lost apart |
| C2 | Every eligible member holds the opening secret and checks credits itself; only the operator holds `seed32`, and shares follow the weights: no set below the threshold of a deal's structure rebuilds it ([MOK-0004](#MOK-0004), [MOK-0005](#MOK-0005)) | every eligible member reads every amount credited to a version it was given, later credits too, and keeps reading after it leaves, until the current version moves; so does whoever was dealt for in a change that expired; shares of every deal are kept, so those that reach their `k` (with others that left, or under an agreed lower threshold that expired), or the seed of a former operator, also read that version's balance and outgoing amounts and can prove, until a rotation, and so do members left below a raised threshold with the deal from before it; every change deals again for each version with an account, emptied ones included (a wallet without `seed32` cannot tell), and the backup grows by each deal: past its 1 MiB payload (some 2,800 shares at an estimated 373 B each, not measured) a deal is refused (`PQZ_SHARES_FULL`) and the change waits until that wallet's person deletes old ones; the built share format gains `v: 2` (CLI-SGN-0047); a receipt shows that a share arrived, not that it is right | the operator alone checks: a mark and a rollover rest on its word, and one device holds all that reads the group |
| C3 | A cosigner signs a rollover or a mark only after its own wallet's check of every index ([MOK-0007](#MOK-0007)) | a member whose weight the others cannot replace blocks a mark, and every rollover past a bad credit, while it refuses; a member without the opening secret signs none | cosigners sign on the proposer's outcomes: a mark, which is permanent, rests on one member's word |
| C4 | On an opening token a cosigner checks the hidden amount and the openings and verifies the proof itself, and refuses when it cannot, where CLI-SGN-0089 allows a flag for a cosigner without the group's key ([MOK-0010](#MOK-0010)) | one proof verification per cosigner and debit (not measured); only eligible members on a `ua-rs` wallet cosign; the taxed payment stays refused for a group until its call does the same | the group's signatures rest on the operator's word and on the token's verifier: one member with that verifier destroys the balance |
| C5 | No opening record, and no change of the group, that leaves the eligible weight below the threshold ([MOK-0004](#MOK-0004), [MOK-0012](#MOK-0012)) | such groups hold no opening token, `mldsa65` with P-256 at threshold 2 among them; a member `msig`'s weight does not count; the rule binds every later change a wallet with an opening secret signs, and members that are not eligible and reach the threshold change the group unchecked; a quorum that needs a member that is not eligible cannot rebuild once the operator is lost; an eligible member that stays away holds every change that keeps it, since the change waits for its confirmation, and an appended member of an agreed change holds every record until that change ends | the opening secret and shares also sent to a member `msig`'s members (the shares' rule of 2026-11-06 says direct members only) |
| C6 | No contract change for `offchain-token`; an `msig` on `offchain-shared` stays refused in this round ([MOK-0015](#MOK-0015), [MOK-0016](#MOK-0016)) | groups hold no shared-key token | lift it: a new registry generation and a reset; one opening secret per chain in every member's wallet reads the group's incoming amounts on every shared-key token |
| C7 | A `v: 2` deal holds up to the field's 255 shares, so the shares are the divided weights and every deal is exact; a structure whose divided weights total above 255 gets no deal, so no opening record ([MOK-0005](#MOK-0005)) | the built limit of 16 shares (`N_MAX`) is raised for `v: 2`; a member holds as many share containers as its divided weight, so heavy weights reach the backup's bound sooner (C2) and a rebuild combines up to 255 shares (not measured); a group above 255 holds no opening token until it lowers its weights | keep 16: of the 560 groups of up to 6 members with weights up to 4 whose divided weights total above 16, 24 have no exact deal in 16 shares (18 if a member could hold none), and a person would confirm a deal under which a set below the threshold rebuilds or a quorum cannot (revisions 3 to 6 specified that, and each round found a defect in it); or refuse the record for those |
| C8 | A structure is read at a final block, and one in force without cover is dealt again; the wallets promise no more ([MOK-0018](#MOK-0018)) | nothing on chain ties a structure in force to shares: a record's signature names no structure (the registry takes the current version's tag, unsigned, CTR-UA-0074), and a record, a change and an acceptance are ordered only by the chain. So every deal, record and change waits for a final block, and a structure comes into force uncovered whenever a signer's wallet did not know what else would land or who holds what: two quorums that can be disjoint, a signature through the opaque call, a listed member that accepts or stores its KEM record late, a member that never confirmed (step 3 asks for the deal's `k`, not for everyone) or whose wallet lost its shares, a change that removes the operator. If the operator's wallet is lost before the new deal, a quorum with an uncovered member rebuilds only with holders of an earlier deal, who may have left; else that version's balance is lost. Seven revisions each closed one such path and found a rarer one: wallet rules shorten this window and cannot close it | a registry change, not sized: a member's confirmation of a deal becomes a stored word (the group, the scope, the key version, the structure hash; signed, relayable), and the registry refuses an `msig`'s opening record, its `updateMsig` and a member's `acceptMembership` while an eligible member of the resulting structure lacks one (a KEM record stored late stays the wallets' case). A new registry generation and reset, typehashes and vectors, a list of each `msig`'s opening records, one transaction per member, record and structure; it replaces the agreement's cover, the pending changes and the new deal (MOK-0012, MOK-0013 step 3, [MOK-0018](#MOK-0018)) by one read of state, and shows that a member said it holds shares, not that they are right. Less: `UAPqzScopedKeyRecord` names the structure hash it was signed under (it closes only a record that lands under a structure its signers never read). Or no opening record for a group in which two quorums can be disjoint |
| C9 | An own part whose tag fails is decrypted once the proof of the debit that wrote it verifies, keyless; a path beside CLI-SGN-0051's tag ([MOK-0017](#MOK-0017)) | the PQZ secret is applied to bytes that a proof authenticates, not the tag; only a holder of `seed32` makes that proof; the proof must be found, in a cosigner's kept container (outside every backup) or in a log or calldata a node may no longer serve, else `PQZ_OWN_PART_UNPROVEN` stands | a wrong tag, one operator fault, leaves the balance unread for good |
