# `msig` holders of PQZ tokens with sealed openings: the group's keys, checks, marks and debits

Status: **SPECIFIED**; nothing built. UNAUDITED. Not yet reviewed (Fable, Codex and Opus read it next).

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
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md). The k-of-n
backup is the built one (`clients/ua-rs/src/facade/pqz_backup.rs`, owner 2026-11-06).

**Rounds it needs first:** the single-key debits and rollover on these tokens in `ua-rs` (branch
`pqz-opening-debits`, the SDK's P-T16-7 gap), and the checked member call of CLI-SGN-0088. Neither is in `dev`.

**Words.** *Opening token*: a token with `pqzOpening = true`. *Operator*: the member whose wallet holds the group's
PQZ seed. *Opening secret*: the 96-byte seed of a record's opening KEM key. *Checker*: a member whose wallet holds
the opening secret and not the PQZ seed. *Cosigner*: a member asked to sign what the operator built.

## 1. What exists, and what is missing

Read on `dev` at `5df850cd5`; paths under `clients/ua-rs/src/`.

| Piece | Today |
|---|---|
| An `msig`'s record on an opening `offchain-token` | accepted by the registry, with its opening KEM key (CTR-UA-0043) |
| An `msig`'s record on `offchain-shared` | refused by the registry, `UAPqzHolder` (owner 2026-11-13, "at first") |
| The group's PQZ seed in a wallet | a held key: `install` and `held` (`facade/pqz.rs`), `KeyId::PqzHeld`, the manifest's `pqzHeld`, a vault of label `pqz-held:…`, the wallet's backup and link payloads |
| What a held key can do | the registry-class facade only (`PqzKey`): it decrypts credits with the secret, has no holder check, and refuses the split proof system (`PqzSetMismatch`) |
| The k-of-n backup | Shamir shares of `seed32` only, one container per direct member, rebuilt by `Wallet::reconstruct_pqz_seed` |
| A drawn seed | no entry draws one: an operator's key is its wallet's derived key, or a rebuilt one |
| The handle with the holder check (`pqz3k::PqzKeyHandle`) | derives both secrets from the wallet's own seed, for whatever UA its scope names; no backup entry |
| A member checking a credit | not possible: only the operator's wallet could hold an opening secret |
| A cosigner's view of a hidden amount | CLI-SGN-0089, SPECIFIED, nothing built |

So an `msig` on an opening token can be credited and cannot check, mark, roll or spend by any path the rules allow.

## 2. Rulings and choices

| # | Statement | Whose |
|---|---|---|
| R1 | `msig` holders of opening tokens are supported before the freeze | owner 2026-12-23 |
| R2 | Until then a wallet refuses a send to an `msig` on an opening token | owner 2026-12-23 |
| C1 | The opening secret is derived from the group's drawn `seed32` under a label of its own; it is not drawn and dealt apart. It replaces one sentence of K3-0006b ("an `msig` operator draws it fresh with the PQZ key") | this spec, [MOK-0002](#MOK-0002) |
| C2 | Every direct single-key member holds the opening secret and checks credits itself; only the operator holds `seed32` | this spec, [MOK-0004](#MOK-0004) |
| C3 | A cosigner signs a rollover or a mark only after its own wallet's check of every index | this spec, [MOK-0007](#MOK-0007) |
| C4 | On an opening token a cosigner checks the hidden amount and the openings from the leg seed, and refuses without it. CLI-SGN-0089 allows a flag in place of a check for a cosigner without the group's key; here every cosigner can check | this spec, [MOK-0010](#MOK-0010) |
| C5 | No opening record is built for a group whose direct single-key members cannot reach its threshold | this spec, [MOK-0004](#MOK-0004) |
| C6 | No contract change for `offchain-token`. `offchain-shared` needs the registry's refusal lifted | this spec, [MOK-0015](#MOK-0015); the owner decides |

## 3. Keys

<a id="MOK-0001"></a>**MOK-0001 — One drawn seed per record and version; the operator holds it.** The PQZ key of a
group's opening record (class, chain, token, key version) is `KeyGen(seed32)`, `seed32` 32 bytes from the OS
generator. One entry of the operator's wallet draws it inside the wallet's store, installs it as a held key and
lists it in the manifest with the record it is for, before it returns the public keys; no entry returns the seed.
This is CLI-SGN-0050's rule ("an `msig` operator draws each class and version fresh"), built for the first time. The
seed is stored and wiped as a held key is today: the store's arena, `lock()` revokes every handle and waits for a
lease in flight, the `pqz-held:` vault, the wallet's backup and link payloads. One operator at a time, by the
group's own agreement; a member that rebuilds the seed from shares is the next one, as today.
*Tests:* `ua-rs` `draw_installs_before_return` (a failure after the draw leaves no key that is not in the manifest);
`draw_returns_no_secret` (compile-fail rows, as the handle's); `drawn_seed_survives_lock_unlock`; a generator that
fails or leaves zeros: an error, nothing installed.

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
gate, the proving and signing calls of the debits round); only the origin of its two secrets differs: the held
`seed32` and MOK-0002's secret. It is made from a held seed and the group's scoped key record, verified by the
wallet (`check_pqz_scoped_key_record_current`): the record's kind is `msig`, its `pqzKeyHash` is the held key's, its
`openKemHash` is the derived key's, its scope has the opening. Any difference is refused before a secret is used.
The class comes from that record, never from the caller. A held seed listed for an opening record is refused by
the registry-class facade (`Wallet::pqz_held_key`, the proof path's lookup), and a held seed not so listed makes no
such handle: the same seed never reaches both the code that decrypts credits and the code that must not.
*Tests:* `held_handle_needs_its_record` (one changed field of the record at a time: refused, the key counters at
0; the control builds); `held_opening_seed_refused_by_facade` (every command of the facade, counters at 0);
`held_registry_seed_makes_no_opening_handle`; mutants: the `openKemHash` comparison dropped, the manifest's mark
ignored by the facade.

<a id="MOK-0004"></a>**MOK-0004 — Every direct single-key member holds the opening secret; a checker's handle only
checks.** The operator's handle seals the opening secret to each direct single-key member's own KEM key, inside its
lease, in one container per member of a purpose of its own, signed by the operator's UA key, as a share container
is. Its named fields: the group's UA, the class, the chain, the token, the version, both key hashes, the secret.
A member's wallet accepts a container only when its signer is a current member of the group by the member's own
read, the group's record verifies, and the secret's public key hashes to the record's `openKemHash`; else nothing
is kept. It keeps the secret as a held key is kept (a key id of its own, the manifest, a vault, the backup and link
payloads) and gives a **checker's handle**: the holder check ([MOK-0006](#MOK-0006)) and the auditor's read
([MOK-0008](#MOK-0008)), no debit, no proof, no `seed32`. `lock()` revokes it; the library deletes a stored secret
only when its own wallet asks. A member that is itself an `msig` receives none, as it receives no share (owner
2026-11-06). **A group whose direct single-key members cannot reach its threshold gets no opening record from this
wallet** (C5): it could never mark a bad credit, and anyone can send one.
*Tests:* `checker_container_rejects` (a non-member signer, another group, another version, a secret of another key,
a truncated payload: nothing kept); `checker_handle_has_no_debit` (compile-fail rows); `lock_waits_for_checker_check`
(events, no clock); `opening_record_refused_below_threshold` beside its control; `no_oracle` rows for the handle.

<a id="MOK-0005"></a>**MOK-0005 — The k-of-n backup is unchanged.** Shares are of `seed32`, in the built format,
dealt by an entry of the held handle (the facade's handle is refused for such a seed, MOK-0003). A rebuild installs
the seed only if its key hashes to the registered `pqzKeyHash`, as today, and, for an opening record, only if the
derived opening key hashes to the record's `openKemHash`; the record is the one verified for that key hash, which
also gives the class. The built warning for a key with no backup stays a warning.
*Tests:* `rebuild_restores_checks_and_debits` (k members rebuild; the new operator checks a pending credit and
proves a debit; fewer than k: nothing); `rebuild_refuses_foreign_opening_key`; the backup's known answers unchanged.

## 4. Credits

<a id="MOK-0006"></a>**MOK-0006 — Each wallet checks a credit on its own reads.** The operator and every checker run
CLI-SGN-0051's check as built, on the slot and blob their own wallet read, with the auditor's keys from their own
read. No wallet checks, opens or decrypts bytes another member hands it, and no entry takes a credit and an outcome
together. The check is deterministic: honest wallets with the same bytes agree. A check that did not run is an
error, never a skip.
*Tests:* `operator_and_checker_agree` over the rows of `opening.json` (accept with the same amount, skip for every
`rejects` row); `checker_fault_is_not_skip`.

<a id="MOK-0007"></a>**MOK-0007 — A rollover or a mark is signed by members whose own wallets checked.** The operator
proposes the fields of `PqzRollOver`. A cosigner signs through the checked member call, which here also takes the
cosigner's own reads and, before any key use: recomputes `entriesHash` from its own bytes; requires its own outcome
for every index of `[rolled, rolled + n)` to be accepted, TRIVIAL, marked already, or in the proposal's marks;
requires its own outcome for every proposed mark to be a skip, on reads at a finalized block under the
strict-majority option; shows `n`, the marks and their number. Anything else signs nothing. A member without the
opening secret cannot sign one through this call. So a mark, which is permanent, needs the threshold's weight of
members whose wallets each skipped the credit: one member's fault, wrong read or lie marks nothing.
Said plainly: in a group of threshold weight 1 one member marks alone, as it spends alone; and a quorum that signs
through the opaque member call marks whatever it likes (CLI-SGN-0088's accepted risk).
*Tests:* `mark_needs_own_skip` (a proposal marking a good credit: every honest cosigner refuses, nothing signed);
`roll_needs_every_index_accounted` (one unchecked index: refused); `mark_refused_on_unfinalized_or_minority_reads`;
`cosigner_without_secret_refused`; a 2-of-3 group marks a planted bad credit and rolls, on chain, in the on-chain
run (matrix.sh); mutants: the cosigner's own check skipped, a fault counted as a skip, the finality flag ignored.

<a id="MOK-0008"></a>**MOK-0008 — An `msig` auditor reads through a checker's handle.** When the group is a token's
auditor, the operator's and each checker's handle run pqz-ffi's `check_auditor` on their own reads; the outcome
goes to that member alone. The same entry serves a single key's handle, which has none today: whichever round
lands first builds it. The debits round does not refuse a send whose auditor is an `msig`: no value waits on it.
*Tests:* `auditor_read_by_checker` (the three outcomes of `opening.json`'s auditor rows).

## 5. Debits

<a id="MOK-0009"></a>**MOK-0009 — The operator proves; nothing changes in the proof.** Op 1, burn, refresh and the
migration are the debits round's calls on the held handle. The proposal to the cosigners is what goes on chain (the
statement, the proof, the arguments) and, for each hidden leg, its **leg seed** (`seed_leg`, CTR-PQZ-0019's
Change), sealed to each signing member's own KEM key in a container of a purpose of its own: named fields the
group's UA, the token, `sendCounter`, the salt, the recipient, the seed. A member `msig`'s own members receive it
too: it opens one leg and lives as long as one debit. The leg seed reveals that leg's amount and randomness, which
its recipient holds anyway, and nothing of `seed_enc`, the balance or another transfer.
*Tests:* `operator_debit_equals_single_key_debit` (the same inputs: the same statement bytes as a single key's but
for the keys); `leg_seed_sealed_per_cosigner` (no leg seed in any output but the containers).

<a id="MOK-0010"></a>**MOK-0010 — A cosigner checks the amount and the openings itself, or does not sign.** The
checked member call for a debit's `PqzAuth` on an opening token takes the typed data, the statement, the proof,
the arguments and the leg seed. It hashes the body and the proof itself; reads the recipient's and the auditor's
records itself and verifies them; expands the leg seed; and compares, byte for byte, with what it is asked to
sign: `u`; `v_t` and `v_a` re-encrypted to the verified keys with the digits it recovered; `O_t` and `O_a`
recomputed to the verified opening KEM keys. It shows the recipient, the checked amount, the fee and the validity,
then signs. No leg seed, or any difference: one named refusal, nothing signed (C4). So the operator cannot state
one amount and encrypt another, and cannot seal an opening that destroys what is sent. A burn's amount is a signed
word; a refresh has none; a migration is an op 1 to the group's own new version. The call uses no PQZ secret.
It does not check the new balance (the proof's relation fixes it) and does not verify the proof.
*Tests:* `cosigner_amount_is_checked` (a proposal's stated amount differs from the leg's: the wallet shows the
leg's, and a typed term naming the other is refused); `cosigner_refuses_wrong_opening` (one byte of `O_t`, of
`O_a`, an opening to another KEM key: refused); `cosigner_refuses_without_leg_seed`; `cosigner_uses_no_pqz_secret`
(counters at 0); mutants: the opening comparison dropped, the reader's record not verified, the body hash taken
from the caller.

<a id="MOK-0011"></a>**MOK-0011 — The two refusals of the debits round end here.** The release that holds this round
no longer refuses an `msig` recipient on an opening token, and signs an `msig`'s debit and rollover by the two
rules above. A wallet cannot tell whether another group's wallets are of that release: a record made by this
round's rule is all the sender verifies, as for any recipient.
*Tests:* the debits round's refusal tests turn into this round's controls; an `msig` receives, checks, marks,
rolls, sends, migrates and burns on chain in the on-chain run (matrix.sh).

## 6. Changes of the group

<a id="MOK-0012"></a>**MOK-0012 — A change of members or threshold moves no key.** The record stays; its stored
signature is judged by the structure version it names, as today. A new member is sent the opening secret of the
current version and of every older version that still has credits, and the operator deals new shares. A changed
threshold changes who can mark from the next signature on. After a member leaves, the wallet warns that the keys
should be rotated; a warning, never a refusal, as for a missing backup.

**What a member that left can still read, plainly.** It keeps what it held; nothing can take it back.

| It held | It still reads | It still can |
|---|---|---|
| the opening secret of version v | every amount credited to version v, also credits that arrive after it left, until the group's current version moves | nothing: no spend, no mark, no proof |
| k shares of version v together with others that left, or the seed as a former operator | all of the above, the balance and every outgoing amount of version v | prove; never spend, mark or roll, which need the group's signatures |

*Tests:* `new_member_checks_old_versions`; `left_member_warning`; the table's first row as a test (a removed
checker's handle still accepts a credit to version v, and accepts none to v + 1).

<a id="MOK-0013"></a>**MOK-0013 — A rotation: a new seed, then the old account is emptied by the old keys.** The
operator draws version v + 1 (MOK-0001), the members sign its record, the opening secret and the shares are dealt.
Credits go to the current version, so the old version receives none after the record lands. For the old version
the group then checks what is pending, marks and rolls (the signed rollover names the version and has no test of
`current`), and migrates by op 1 to itself (CTR-PQZ-0031): the old handle proves, the cosigners check the leg to the
group's own new keys, the new version's wallets accept the credit. The secrets of an old version are kept until
its account is empty and are never deleted by the library. On `offchain-shared` every shared-key token of the chain
is migrated apart.
*Tests:* `rotation_with_pending_credits` (two good and one bad credit under v: marked, rolled, migrated; the
balance under v + 1 is the two); a forge row that a signed rollover with marks on a stale version is accepted.

## 7. Records and credits from before this round

<a id="MOK-0014"></a>**MOK-0014 — What was sent before becomes spendable where a member still holds the keys.**
No wallet of this repository sends to an `msig` on an opening token before this round (R2); other software may
have. Such a credit is sealed to the opening key of the group's record of that time.
- **A record a member's wallet derived from its own seed** (`Wallet::pqz_scoped_key` with the group's UA, the only
  entry that could make one): that wallet still derives the handle. It checks the credits, seals its opening
  secret to the members (MOK-0004's entry serves it), and the group marks, rolls and migrates to a version of this
  round's rule. Its seed cannot be dealt; if that member is gone, so are the credits.
- **A record whose keys nobody of the group holds:** nothing opens it. The credits stay in state.
- After this round a wallet builds an `msig`'s opening record from a held handle only.

*Tests:* `derived_record_migrates_out`; `msig_record_from_derived_handle_refused` beside its control.

## 8. `offchain-shared`, and the contract

<a id="MOK-0015"></a>**MOK-0015 — `offchain-shared`: the same wallet rules, behind one registry refusal the owner
decides.** Every rule above holds with no token in the scope and MOK-0002's first label. The registry refuses the
record today (`UAPqzHolder`, owner 2026-11-13: "at first"; the format has nothing against it). Lifting it is one
condition in `setPqzScopedKey`'s holder rule and its mirrors (`ua-rs` `check_pqz_scoped_key_record_current`,
`clientkeys` `verifyPqzScopedKeyRecord`). **Cost:** the registry's bytecode moves, so a new registry generation
and, on today's test chains, a reset; the `msig` rows of `PqzThreeKeys.t.sol` and of `portable.json`
(`msigScopedKeyRecords`) flip from refused to accepted; the size gate and the registry's gas pins rerun. **What it
adds to the risk:** one opening secret per chain, in every member's wallet, reads the group's incoming amounts on
every shared-key token of that chain; one operator's fault exposes the group's key on all of them. Until the owner
lifts it, this round builds the wallet side for `offchain-token` and tests the shared label by known answers only.

<a id="MOK-0016"></a>**MOK-0016 — `offchain-token` needs no contract change.** The record, an `msig`'s signature on
`PqzAuth` and on `PqzRollOver`, and the marks are built (CTR-UA-0043, CTR-PQZ-0041). Rows are added to forge, as
measurements and not as changes: the stale-version rollover of MOK-0013; and, signed by the largest `msig` the
registry's authorization bound admits, at each set, an op 1 with the auditor on an opening token and a signed
rollover of `ROLL_MAX` entries with marks (`ROLL_MAX` was sized on the unsigned rollover). That bound counts the cheapest debit (CTR-PQZ-0012), so a group may be
registered that can burn and cannot fit an op 1 in 2^24 gas. If a row does not fit, its figure goes to the owner;
the wallet then refuses that op by the node's name for it, and nothing is disabled without the owner's word.

## 9. No decryption oracle, step by step

| Step | What is applied to what | Who learns the outcome |
|---|---|---|
| The opening secret sent to a member | nothing is decrypted | — |
| A member's check of a credit | the opening KEM secret, then re-encryption with public keys; the PQZ secret never (CLI-SGN-0051). The KEM is outside ARCH-POS-0013 by the owner's ruling of 2026-11-13 | that member; the other members through the proposal; the chain only through a mark, as for a single key |
| A proposal of marks | no secret; it carries the operator's outcomes | members only |
| A cosigner's refusal | its own check disagreed; no secret of the group's PQZ key was used | members only; nothing goes to a node or to the credit's sender |
| The leg seed sent to cosigners | encryption randomness of the group's own leg; nothing is decrypted | members |
| The operator's debit | the PQZ secret, on a `T` made only of its own last ciphertext (its tag verified) and of credits its own handle accepted | the operator; members it tells. A cosigner supplies no ciphertext |
| A rebuild from shares | the shares are opened and combined; the key is installed only if it is the registered one | the rebuilder |
| The auditor's read | as the member's check | that member |

One rule covers what a table cannot: **no member asks another to open, check or decrypt bytes it supplies** (MOK-0006).
*Test:* `no_entry_takes_foreign_credit_bytes` (a source test over the handle's and the checker's entries: a credit's
bytes arrive only in the read structure; no entry returns an outcome for a second party's bytes).

## 10. What each review area should press on

- **Cryptography.** `seed32` now feeds one more HKDF; its other uses are `KeyGen`, `seed_enc` (salt
  `SCAAS-PQZ-ENC-V2`), the `ownTag` and memo keys, the balance cache: are all domains apart? The opening KEM
  secret in n wallets: nothing but CCA decapsulation is asked of it. The leg seed in cosigners' hands: it gives the
  leg's `r`, the KEM coins and so that opening's `kek`, all single-use; does anything else follow from it? The
  cosigner's check rests on the opening being deterministic from the leg seed (K3-0006).
- **Contract.** None changes for `offchain-token`; the forge rows of MOK-0016; the registry change of MOK-0015
  if the owner wants it. `pqzKeyUsed` keeps one key in one record space, which MOK-0003 relies on.
- **Security.** A lying operator (a wrong amount, a wrong opening, a mark on a good credit, a container with
  another secret) and a lying member (a refusal, a false skip) are each stopped by a check a wallet runs itself; a
  member that refuses can only delay. The opaque member call bypasses every check here, by CLI-SGN-0088.
- **Wallet.** A second kind of held secret and three containers; the manifest's mark for a held seed's use; the
  lease around every use; what the user of a checker is shown when its wallet disagrees with the operator.
- **Anonymity.** Nothing new is published: a group's transactions differ from a single key's only by the
  signature form, as today. New inside the group: every checker reads incoming amounts; every cosigner reads the
  amount it signs; a member that left keeps reading until a rotation (MOK-0012).

## 11. Layers

L3 `ua-rs` holds nearly all of it (MOK-0001 to MOK-0014). `clientkeys`: MOK-0002's derivation and its rows, the
containers' digests if it reproduces them. Vectors: the new known-answer rows, read by every signer wrapper that reads
that file today. L4 SDK: the reads, the proposal's transport between members, the warnings, the refusal of C5 at
registration. L2: forge rows only. L0, L1, the node: none. The bindings follow `ua-rs` in their own round.

## 12. For the owner, and still open

1. **C1:** the opening secret derived from the drawn seed, in place of K3-0006b's "draws it fresh".
2. **C4:** on opening tokens a cosigner refuses an amount it cannot check, where CLI-SGN-0089 allows a flag.
3. **C5 and nested groups:** refuse the record when direct single-key members cannot reach the threshold, or send
   the opening secret to a member `msig`'s own members as well (the shares' rule of 2026-11-06 says direct only).
4. **MOK-0015:** lift the registry's refusal of an `msig` on `offchain-shared`, at the cost named there, or leave it.
5. Open, not blocking: the figures of MOK-0016's `msig` rows; which channel carries proposals between members (the
   SDK's round); the bindings.
