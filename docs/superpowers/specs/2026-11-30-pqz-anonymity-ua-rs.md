# PQZ anonymity: the signer layer (`ua-rs`)

**Status:** BUILT on branch `pqz-pool-l3-build` (plan [2026-12-09-pqz-anonymity-l3](../plans/2026-12-09-pqz-anonymity-l3.md)
Tasks 1-25, 2026-12-24; Tasks 0-13 merged by PR #152; the component doc, with what is not built:
[ua-libraries](../../clients/ua-libraries.md), "The PQZ pool's signer layer"); PQP-0126's core side (every build computes all six)
BUILT in `pqz-core` (L2 Task 4b); the CI matrix and the review of Tasks 14-26 pending; **UNAUDITED**. One layer of the PQZ anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings, security,
privacy (§13), the vectors (§15) and the controller calls. Rule ids and section numbers are the design's, unchanged.
PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** the [contract](2026-11-30-pqz-anonymity-contract.md)'s typed structs and typehashes
  (PQP-0109) and the router op of [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md), its purposes and signer checks (§6: `PURPOSE_PQZ_POOL`, `UAPqzHolder`), op 1's `PqzAuth`, the
  payment KEM record (PQP-0080) and the delivery record (PQP-0081); L0's ([core](2026-11-30-pqz-anonymity-core.md))
  `pqz-stmt` builders and `pqz-ffi` `prove` per op 8–12 and 14 (PQP-0111); the verifier-service request
  (`PqzVerifyRequest`, VS-0002, VS-0003); the vectors (PQP-0119).
- **Offers (the layers above):** the seed derivations of PQP-0090 and PQP-0064 inside the key worker, the view keys of PQP-0126 (three tiers, export, import), proving through its
  `pqz` facade with witnesses that never leave it, the signatures of PQP-0112 and PQP-0113, the sealing and opening of
  PQP-0081, the terms shown before each signature (PQP-0114), and the calls every `ua-*` wrapper exposes (PQP-0115).
- **Build when:** L2, the contract layer, is merged (PQP-0107).

## 9. Key classes and the payout's randomness (part of §9; SPECIFIED)

<a id="PQP-0064"></a>**PQP-0064 — Key classes and the payout's randomness** ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)).
A hidden payout's **parent seed** is `seed_out = HKDF(fvkSeed, label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖
keccak256(pk_R) ‖ be64(kv_R) ‖ keccak256(pk_a) ‖ be64(kv_a))`, and its leg seed is derived from it exactly as op 1
derives a leg seed from `seed_enc`: `seed_leg = leg_seed(seed_out, recipient, pk_R)` (CTR-PQZ-0019's Change, K3-0004), for
the encryption, the openings and the recovery alike (Codex R2-2: the guarded `pqz-ffi` `opening::Sealer::seal_leg`
takes the parent seed and derives the leg seed itself, checking it gives the credit's `u`; given a final leg seed it
would derive a second one and refuse, and the unguarded `seal` skips the repeat guard; so a pool payout's openings are
sealed through `seal_leg` with `seed_out` in `seed_enc`'s place and the pool payout's zero `u_f`, `v_f` as the sender's
own leg, PQP-0027). `seed_out` is over the keys and versions the payout actually
encrypts to (`pk_a` empty and `kv_a` 0 without the auditor copy) (review F-1: the per-build salt makes a retry of one
note a fresh `(r, e1, e2)`, so a recipient that saw an attempt that did not land learns nothing from the one that does;
recipient and key inside, as CTR-PQZ-0019's Change, so one recipient's opening never hands it another's leg; Codex
RR-9: step B's salt is fixed at step A, so a step B re-proved after an auditor-only rotation or replacement gets fresh
randomness through the auditor key and version in the seed, never the same `(r, e1, e2)` under another key set, and
CTR-PQZ-0040's seal guard sees another credit; controller call 40), `label` `"SCAAS-PQZ-POOL-OUT-V1"` for withdraws and
`"SCAAS-PQZ-POOL-RQ-OUT-V1"` for a ragequit's hidden payout (a withdraw attempt and a ragequit of one note never share a
seed); `(r, e1, e2)` from `seed_leg` in CTR-PQZ-0019's `Enc` order. Pins (§15): a first build sealed through
`seal_leg`, an identical retry of that credit (the same openings, no `SeedReused`), and an auditor-only rotation
between step A and step B (a new `seed_out`, a new guard entry, another `(r, e1, e2)`). On an opening token the payout carries `openingTo` /
`openingAuditor` from that seed (CTR-PQZ-0040's coins and AEAD), bound by `openingsHash` in `ctx`; the recipient's holder
check (CLI-SGN-0051) applies to it as to any credit. The sink reads nothing, so step 1 carries no `openingTo` (C6).

**Change (2026-12-23, the key-refresh spec, [PKR-0004](2026-12-23-pqz-pool-key-refresh.md#PKR-0004); BUILT (`ua-rs`, key-refresh
Task 2), UNAUDITED; step B's caller is Task 14): a step B's seed also names the auditor and the opening keys.** A step B's `seed_out` takes, after `be64(kv_a)`,
the epoch auditor's UA (zero without the auditor copy) and the `keccak256` of each opening KEM key it seals to, the
recipient's then the auditor's (of the empty string without one), so a rebuild to another opening key, or to another
auditor with equal keys, is not `SeedReused`. A merged withdraw's seed stays as it is, and PQP-0091's read of `w` from a
payout's blob by that seed is the merged form's (a step B's `w` comes from `wMemo`). The pins above and the shared
vector rows move with the build.

**Change (controller 2026-12-22; owner: no, the owner may override): the record's value is checked before a seed is
used.** In step B and in the link, the value the record fixes is checked against the record's commitment (`cw` of
the step-A record, `linkCommit` of the link record, PQP-0036) before the parent seed `seed_out` or the link group's
seed is used for any encryption, sealing or proof. On a mismatch the command returns a named refusal and nothing
else: no ciphertext, no opening and no proof. This holds on every token form, and after a restart of the wallet
too, when the value comes from the kept record and not from the build that made the commitment.

<a id="PQP-0142"></a>**PQP-0142 — One holder key for the three key classes** (controller call 2026-12-29, the owner may
override; SPECIFIED, nothing built; the entry record of the `OFFCHAIN` landing,
`runs/2026-12-29-offchain-pool-landing-entry.txt` §3, found three handles that each serve a part). `ua-rs` has one way
to hold the PQZ key a token reads, for the three classes of
[CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037): the registry key (`PRECOMPILE`), the token's own key
(`OFFCHAIN`, the opening off or on) and the key shared by a chain's shared-key tokens (`OFFCHAIN`, always with the
opening). Every operation that uses the holder's PQZ key takes that one kind of key: a transfer to one and to several
payees, a burn, an unwrap, a refresh, a roll-over, a taxed payment, the balance, the received credit, the memo, the
decoys, the proof of possession of its own record (R_REG), the link's and the auditor's reads, and the pool's step 1,
step 2 and the request that step 1's `pqzAuth` authenticates. This rule states what must hold and how it is tested;
names and signatures are the build's.

**What a held key is.**
- It names its class, its scope (none for the registry key; the token for a token's own key; the chain's shared scope
  for the shared key), its chain (none for the registry key), its version and the hash of its public key, and with
  the opening its opening KEM key. These are fixed when the key is made and no call changes them.
- **The registry key has no chain and no scope**: it is derived from the account, the index and the version alone,
  one key of the UA on every chain, as built, and its vectors do not move. **The two scoped classes** are derived
  from the seed per `(class, chain, scope, version)`: a scoped key of one class, chain or token never equals one of
  another, nor the registry key. The registry refuses a scoped key whose hash it has used; that is a second guard,
  not the first.
- **An `msig` holder's keys are not derived from a seed** and stay as built: its registry key of each version is
  drawn fresh by an operator and installed from its backup, and its key of a token's own scope with the opening is a
  held key, drawn and kept the same way (the `msig` opening-keys spec, MOK-0014). The held key names the same class,
  scope, chain, version and key hash, and passes the same comparisons and gates as a derived one. The list below has
  the `msig` holder's cells: the cells that work today from an installed or held key work on, none is dropped; the
  shared scope is refused by one name before any proof, as the registry refuses it (`UAPqzHolder`); a cell that has
  no path today is a refusal by one name, never a silent absence.
- It holds no secret bytes outside the secret store, as every handle of `ua-rs`
  ([CLI-UAL-0009](../../clients/ua-libraries.md#CLI-UAL-0009)).

**The separation of keys.** No key is accepted under another class, scope, chain or token.
- Every operation is given what the token says of itself (its verify mode, `pqzOwnKey`, `pqzOpening`, its address and
  chain) and compares it with the held key before any secret is used: the class the token reads, the scope, the
  chain (of a scoped key). A difference is a refusal by name with nothing proved, signed, decrypted or sealed. So the
  registry key is refused on every `OFFCHAIN` token, a scoped key on every `PRECOMPILE` token, one token's key on
  another token, the shared key on an own-key token and the reverse, and a scoped key of one chain on another.
- The statement an operation builds names the held key's own public key and version; the caller passes no key bytes
  for the holder's side. What the chain then holds for that holder (its record at the token's scope) is compared by
  the caller of `ua-rs` as today (`LegKeyMismatch`), which stays a second check.
- One list says which operation exists for which class, and it is the list the tests run: a cell is an operation that
  works or a refusal by one name (several payees on an opening token, which the contract reverts `OpUnsupported`; a class
  without an opening KEM key asked for an opening; an `msig` on the shared scope). The list has a column for the
  single-key holder and one for the `msig` holder. No operation has a copy per class: the class is a value the one
  implementation branches on where the relation differs (split randomness, the sealed openings, the proof-system id).

**No new decryption** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The gates each class has today hold for
every operation that is added to it, the pool's steps among them:
- **A key with the opening** never applies its PQZ secret to a credit someone else made. A credit is taken only
  through the holder check (the opening is opened with the KEM key, the leg is derived again, encrypted again and
  compared, [CLI-SGN-0051](../../clients/signers-clientkeys.md#CLI-SGN-0051)); one that fails is skipped by its mark,
  and the public reaction to a failed credit (the mark, the roll-over, the next debit) is the same whatever the
  ciphertext held. The balance of such a key is read inside the handle by decrypting only a total built from exactly
  the parts that passed the holder check and the holder's own shields and debits (as built, `open_debit`); no caller
  sees the seed or chooses that ciphertext.
- **A token's own key without the opening** decrypts only where the holder's acceptance of that key's exposure is
  given with the call, as a named value of that call that names the chain and the token, `(chainUid, token)`
  (CTR-PQZ-0037: the token's verifier can learn that token's key from the holder's public reactions). Without it
  every call that would decrypt a credit, a balance, a memo or an audited credit (the auditor's read under such a
  key) is refused by name before the secret is used. The acceptance is never stored as "given for every token",
  never implied by a configuration and never made by `ua-rs` or the SDK for the holder.
- **The link's read** decrypts a link's ciphertext only after the link's proof (op 14) under this key's own public
  key was verified in this process, on every class; a ciphertext with no such verified proof is refused before the
  secret is used (as built, `proven_link` and its one caller).
- **The auditor's read** follows its key's class: with the opening, through the opening and the holder check, never
  the PQZ secret on the credit; on a token's own key without the opening, the acceptance above.
- **The registry key** is unchanged: the chain proved every credit.
- **The pool's steps add no reader.** Step 1 is a debit to the sink, whose key reads nothing, and takes the balance
  by the class's gate above. Step 2 opens nothing with the holder's PQZ secret: it rebuilds what the wallet itself
  encrypted in step 1 from the seed and proves over it. Neither returns, logs or signs a value that depends on a
  ciphertext another party chose, and a refusal's name does not depend on a decrypted value.

**Tests** (each a required build test; the vectors by `smartcontracts/vectors/`, every reader the same rows).
- The matrix: every operation of the list for every class, from the one list: the working cells produce a proof the
  class's verifier accepts (`pqz-offchain` for the two scoped classes) and the statement the token's view builds;
  each refused cell by its one name. A cell added to the code and not to the list, or the reverse, is red.
- Cross use, each refused by name before a proof, a signature or a decryption, with a recorder of secret operations
  that stays empty: the registry key on an `OFFCHAIN` token; a token's own key on another token of the same holder
  and chain; on the same token address of another chain; the shared key on an own-key token; an own key on a
  shared-key token; a key with the opening on a token without it and the reverse. The control for each: the right
  key lands the same operation.
- Derivation: over the vectors' seeds, the keys of the three classes are pairwise different; those of the two scoped
  classes differ between two tokens and between two chains; the registry key is the same on two chains, as its built
  vectors hold; a version stored again gives the key of its version.
- The `msig` holder: each of its cells from an installed and from a held key, the shared scope refused by its name
  with nothing proved, and every `msig` test of today green without a change.
- The opening class: a credit whose opening does not open, whose opening opens to another leg, and whose ciphertext
  was altered, each skipped with the same mark and the same next statement as the others; none changes the balance;
  the PQZ secret's recorder is empty for all three. Step 1 from a balance that holds such a credit spends what passed
  and no more.
- The own key without the opening, **for each decrypting call apart** (the credit, the balance, the memo, the
  auditor's read): without the acceptance refused by name, the recorder empty; with the acceptance of another token,
  and of the same token address on another chain, refused the same way; the control, with it for this chain and
  token, served and the recorder counting one use.
- The link's read, per class: a ciphertext whose proof was not verified in this process, and one whose proof is of
  another key, refused with the recorder empty; the control, the proof verified first, read and counted once.
- The pool: step 1, step 2 and the request under step 1's `pqzAuth` for each of the three classes against the
  shared vector rows, and a step 2 whose step-1 credit is not the wallet's own (another commitment) refused with
  nothing proved.
- The rows that `PqzScopedKeyUnsupported` and `PqzOpeningUnsupported` answer for the pool's deposit today move to
  the working cells; each name stays only where the list names it.

**Mutants** (each killed by a test above, one change each): the class comparison dropped; the scope compared by the
token's address without the chain; the acceptance read from a stored flag; the acceptance of one token taken for
another; the acceptance not asked by one decrypting call (one mutant per call, the auditor's read among them); the
link's read made before its proof is verified; a total decrypted that holds a part which did not pass the check; a failed
opening answered with another mark than a failed ciphertext; step 2 reading the sink credit with the holder's PQZ
secret; the registry key's derivation used for a scoped class.

**What follows in the code.** `ua-rs`: the three handles of today (the registry-class key, the token's own key, the
`pqz3k` handle) become this one, with the operations each lacks; no built vector moves for an operation a class has
today, and the new cells get rows by the generator. The SDK's debits, reads and pool calls take it
([PQP-0143](2026-11-30-pqz-anonymity-sdk.md#PQP-0143)). The second auditor's client task builds on it and adds no
class of its own.

## 14. Seed derivations (part of §14; SPECIFIED)

<a id="PQP-0090"></a>**PQP-0090 — Seed derivations** (`ua-rs`, the one signer; `clientkeys` for the vectors; bytes in the
Zether anonymity spec's ZAP-0070 names). `poolSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1", info =
"scaas.pqz-pool.v1" ‖ ua (32), L = 32)`, one per UA that owns a pool note, of any kind: `ua` the note owner's UA (the
depositor UA of a self-deposit, the recipient UA of a payment request; a deposit for another owner derives its `ρ` and
creator memo key from the depositor's own `poolSeed`, review R2-1), ZAP-0053's rule, one rule in both designs
(review U-1; controller call 62). Derived in the key worker only, its own branch (never a signing, PQZ, KEM or Zether
key). **An `msig` UA:** the BIP-39 seed is that of the member wallet that builds the deposit or issues the request,
keyed by the `msig`'s `ua`, as that UA's opening KEM key of a scoped record is (the holding wallet's seed with `ua` in
the info, [CLI-SGN-0050](../../clients/signers-clientkeys.md#CLI-SGN-0050)); that wallet alone holds and recovers the
note's secrets. The same holds for a group-key UA (MuSig2, FROST, `bls12381-multi`) that receives: its payment KEM
version is derived from the seed of the participant whose wallet builds it, so it carries none by default and is
registered on the group's explicit choice after PQP-0090's custody terms are shown (ZAP-0054's wallet rule; controller
call 87, review R5-X-3). A restored wallet rebuilds every key of the three tiers (PQP-0126) of each UA from the mnemonic and
that `ua` alone, and two UAs never share a `poolSeed`, so two UAs never hand out the same `a_k`. **Field elements:**
`W_s(info)` takes, for `c = 0, 1, …`, `HKDF-SHA256(ikm = s, salt = ∅, info ‖ u32be(c), L = 64)` as 8 `u64be` words,
masks each to the token's set's `LOG2Q` low bits and keeps it only when `< q`; the first 8 kept words, in order, are the
element. Every derivation of the design's pool secrets (this rule, PQP-0064, PQP-0028, PQP-0036) takes its branch `s` and
its `info` from the table: `W_s(info)` for an element, else `HKDF-SHA256(ikm = s, salt = ∅, info, L)` with `L` the
output length. **Three branches** (owner 2026-12-02, the overview's ruling 17, option O4): `poolSeed` itself is the
spend key's branch and holds what only proving needs; `fvkSeed`, the full view branch, holds what reading a spend
needs; `ivkSeed`, below it, holds the addresses alone; so a view key cannot prove a withdraw, a step B or a link (Q4):

| Value | Branch `s` | `info` | Output |
|---|---|---|---|
| `ask`, the spend secret (one per UA and seed, Codex T-2) | `poolSeed` | `"SCAAS-PQZ-POOL-ASK-V1"` | `W` |
| `fvkSeed`, the full view branch | `poolSeed` | `"SCAAS-PQZ-POOL-FVK-V1"` | 32 B |
| `ivkSeed`, the incoming view branch | `fvkSeed` | `"SCAAS-PQZ-POOL-IVK-V1"` | 32 B |
| `nk`, the nullifier key (one per UA and seed) | `fvkSeed` | `"SCAAS-PQZ-POOL-NK-V1"` | `W` |
| `ivkSeed_v`, the incoming branch of payment KEM version `v` (owner 2026-12-02, review Z-1) | `ivkSeed` | `"SCAAS-PQZ-POOL-IVK-VER-V1" ‖ u64be(v)` | 32 B |
| `d_0` (self-deposits) | `ivkSeed` | `"SCAAS-PQZ-POOL-ADDR-V1" ‖ u32be(0)` | `W` |
| `d_k`, `k ≥ 1` (a receiving address issued under version `v`) | `ivkSeed_v` | `"SCAAS-PQZ-POOL-ADDR-V1" ‖ u32be(k)` | `W` |
| a deposit's `ρ` | `fvkSeed` | `"SCAAS-PQZ-POOL-RHO-V1" ‖ chainUid ‖ token ‖ salt` | `W` |
| an own change's `ρ′` | `fvkSeed` | `"SCAAS-PQZ-POOL-CHANGE-V1" ‖ chainUid ‖ token ‖ nf ‖ salt` | `W` |
| a withdraw's `ρ_w` | `poolSeed` | `"SCAAS-PQZ-POOL-RHOW-V1" ‖ chainUid ‖ token ‖ nf ‖ salt` | `W` |
| the link's `ρ_l` (PQP-0036) | `poolSeed` | `"SCAAS-PQZ-POOL-LINK-V1" ‖ chainUid ‖ token ‖ nf ‖ salt` | `W` |
| the payout parent seed `seed_out` (PQP-0064; the leg seed derived from it) | `fvkSeed` | `label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖ keccak256(pk_R) ‖ u64be(kv_R) ‖ keccak256(pk_a) ‖ u64be(kv_a)`; a step B's also the auditor's UA and both opening KEM keys' hashes (PQP-0064's Change of 2026-12-23) | 32 B |
| the link group's seed (PQP-0036) | `poolSeed` | `"SCAAS-PQZ-POOL-LINK-ENC-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ keccak256(pk_a)` | 32 B |
| `wMemo`'s pad (PQP-0028) | `fvkSeed` | `"SCAAS-PQZ-POOL-WMEMO-V1" ‖ chainUid ‖ token ‖ nf ‖ salt` | 8 B |
| the kept-entries box key (PQP-0112's Change of 2026-12-09) | the handle's own branch: `poolSeed`, `fvkSeed`, `ivkSeed` or `ivkSeed_v` | `"SCAAS-PQZ-POOL-BOX-V1" ‖ ua` | 32 B |
| the creator memo key (PQP-0081) | `fvkSeed` | `"SCAAS-PQZ-POOL-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ id` | 32 B |

The address of `k` is `a_k = C_3(C_14(H_13(ask), nk), d_k)` (PQP-0011's key chain) at the token's set and `hashMatrix`,
so one key set has one address per hash instance (Codex ALL-1); a receiving address is bound to the payment KEM
version it is issued under (`d_k` from `ivkSeed_v`), as the Zether design's. A step B or a link takes `ρ_w` or `ρ_l` with its
encryption randomness, so only the spend branch re-proves one; `seed_out` and the pad stay readable to the full view
key, which reads a hidden payout's `w` from its blob and a step A's from `wMemo`, checked by the change leaf
(PQP-0091), not by `cw` (it has no `ρ_w`); on a line of unknown value (an own hidden deposit's, Q5) the change leaf gives
no check, so that `w` is shown as unverified (review X-4).

Widths: `chainUid` bytes32, `token` addr20, `nf` the nullifier's 8 words as 8 × `u64be` (64 B, PQP-0008's `be8` words),
`salt` 16 B, `recipient` bytes32 (its UA), `keccak256(·)` 32 B. The deposit's salt is fresh per deposit and stored in
its record; `nf ‖ salt` takes the withdraw's fresh salt (review F-1), drawn as PQP-0112 says; the creator memo key's
`id` is the deposit's salt (a deposit) or the spent note's `nf ‖ salt` with the withdraw's fresh salt (a passed change:
a rebuilt withdraw with another `a′` never reuses the single-use key; review F-4, Fable re-review R-7). **Gap limit 20**
per payment KEM version binds issuance only (the next unused `k` a request may name); a delivery seals its `k` (PQP-0081), so an opening never
searches and never refuses a sealed `k` for its size (review U-11). **One custody seed
for the address and the KEM key** (Codex RR-11; the Zether anonymity spec's ZAP-0053 rule taken over, no PQZ cryptography
changed): a payment request names its recipient UA, the payment KEM version and `a_k`; its builder derives the
`pqz-pool` payment KEM seed for that UA and version (PQP-0080's path) from **the same BIP-39 seed** whose `poolSeed`
for that UA derives `a_k`, rebuilds the KEM public key and issues the request only when its `keccak256` equals the registered
`kemPkHash` for `(ua, 2, version)`, the rebuilt key carried in the request as `kemPk` (controller call 64 as restated
by the owner 2026-12-02: the payer reads nothing secret of the payee and may read its public records, PQP-0092). **A
published request** (ZAP-0054, owner 2026-12-02) passes the same check before the wallet signs its
`UAPaymentRequestRecord`: `a_k` and the KEM key from one seed, the version the registered one, the version's
dedication respected (PQP-0126), its `seq` the token's current `paymentRequestCount` (ZAP-0054), its `kemPkHash` by
default the hash of that rebuilt key ([ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash)'s optional
field, owner 2026-12-13: the issuing handle signs a zero one only when the caller asks for it, and no other value;
an `msig` cosigner, which signs the record the issuing member built, accepts zero or the hash of the version's
registered record and refuses any other); it is a note-only request. So for a group UA only the member whose seed made that KEM version issues its
requests, and the member that opens a delivery also rebuilds its leaf and holds the UA's keys. On a view handle
(PQP-0126) the version's KEM seed comes from the export (a per-version key's seed, or derived from the carried root),
and `a_k` from the handle's `o` and `ivkSeed_v`; the check is unchanged. **The same-seed check covers
`a_k` and the family-2 KEM key only** (Codex R4-3), and it is all a **note-only request** needs (Codex R5-6): a request
that offers only a pool note (a deposit or a pass for that owner, delivered through the family-2 KEM and `a_k`) carries
no payout-key bundle, so any registered UA that may publish a family-2 payment KEM key issues it (the shared
eligibility of ZAP-0054's record, the Zether anonymity spec: a `secp256k1` UA included, which can hold no PQZ account key,
CTR-PQZ-0012, accounts.md's PQZ-holder rule); the payer refuses to use a note-only request for a hidden PQZ-account
payout (a merged hidden withdraw or a step A naming it) before the first spend, with zero sends.
**A request offering a hidden PQZ-account payout** carries the bundle, and the checks below apply to it alone:
the request's **payout-key bundle** (PQP-0092) is public and never
rebuilt from the issuer's seed, since an `msig` operator draws each PQZ key version fresh and keeps it in its vault
(CLI-SGN-0049, CLI-SGN-0050), so the issuing member's mnemonic need not reproduce the group's registered payout key. The
issuing wallet takes the bundle from **its own UA's current canonical record** at the token's scope (a read keyed by
its own UA, PQP-0092) or from a copy it verified against that record, and issues such a request only when the bundle
matches the record: its version is the current one, `pqzKeyHash` equal, and on an opening scope `openKemHash` equal, so an opening
key other than the registered one (which the contract would accept by length, CTR-PQZ-0040) is never issued. **That
record read feeds a decryption** (every payer seals the recipient's openings to its `openKem`), so it follows
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)'s rule for such reads (named or default nodes, or discovered nodes only
under the majority option with at least three); nodes that disagree, or a bundle that differs from the record, refuse
the issuance with nothing issued (review U-5). An `msig`'s cosigners approve its deposit, its KEM version or its published request only with the building member's custody attestation (`PqzPoolCustody`,
PQP-0112, with ZAP-0053's fields under `PURPOSE_PQZ_POOL` and this design's record digests; controller call 53); for a
published request (role 3) they also refuse an attestation whose member is not the one that made the request's KEM
version: the member named by the role-2 attestation the cosigner kept in its sealed store when it approved that
version (PQP-0117), never one handed with the request, since any member can sign a role-2 attestation naming itself for
any registered version; a cosigner that kept none for that version (one that joined later, or a restored device)
shows "the version's member is not verified" and approves nothing by default (controller call 83, review R4-X-2).
**A stated limit: the building member attests as itself, with one key** (ZAP-0053's, one rule for both pools). A
member that cannot sign the custody record alone (a nested `msig`, a group-key member, a native member of a kind
other than `evm-eoa`) cannot be the builder of a deposit, a payment KEM record or a published request; such a group
builds through another member. A
group-key UA (MuSig2, FROST, `bls12381-multi`) has no registered member slot, so no `PqzPoolCustody` exists for it: its
participants are shown PQP-0114's custody terms before any of them signs, and that display is its custody confirmation.
Another member's `a_k` under that version yields notes nobody opens and rebuilds, funds lost, not stolen (review
R3-X-2). The attestation is shown with who can spend (that member, by its spend key, for a published
request everything paid to the published address; for a group
deposit **for another owner**, the payee, by its own spend key, Codex R2-4) and who can recover or ragequit (the group by its
threshold; that member's wallet alone holds the openings; under `LINEAGE` a deposit for another owner shows **no
ragequit by the depositor alone** (PQP-0032's limit; the cooperative exit with the payee's proof, PQP-0030), and under `CREATOR` the depositor's ragequit of the line). **Vectors** (ZAP-0053's, in this
design's structs; review U-13): cosigner B receives the correct transaction with the proposal naming member C while A
attested: B shows A; an attestation naming C signed by A, and one bound to another record digest, are refused; for
role 3, one bound to another request record's digest, and A's attestation for a request under a version B made, are
refused (review R3-X-2), and so is B's role-3 attestation for a request under A's version handed with B's own role-2
attestation for that version, the cosigner holding A's (review R4-X-2); a cosigner holding no role-2 attestation for
the version shows its member as not verified; a
two-member `msig` with two seeds, member A's family-2 KEM version published: member B's request for it refused, A's
accepted and its note recovered by A after a restore from A's mnemonic and the `msig`'s `ua`.

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S2-01; BUILT
`ce93dc85a`, UNAUDITED): an `msig`'s signer holds the custody check itself.** One rule with
[ZAP-0053](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)'s Change of the same day, on this design's record
(`PqzPoolCustody`). For an `msig`, `sign_group_kem_record`, `sign_group_request` and `cosign_payment_request` sign
only once `custody_check` has verified, in the signer, the building member's attestation for the record they are asked
to sign: of this `msig`, of role 2 for a KEM record and role 3 for a published request, with the digest the call
rebuilds; role 3 keeps the role-2 check above (none kept: not verified, nothing signed). No attestation, one that does
not verify, or one of another role, `msig` or record: `Argument`, nothing signed. For a request the signer also asks
the caller's statement that its reads agreed (`readsAgreed`), as this family's `custody_check` already does; the Zether
family does not ask it: each family's record calls ask what its own `custody_check` asks. The handle's own
`sign_payment_request`, as an `msig` member, takes no attestation: it holds the seed the attestation speaks for and
signs on its seed check; the rule covers the three calls of a signer that does not hold it. Before it the three took no
attestation and the check was their caller's; a deposit's cosign held it in the signer already (PQP-0112). A group-key
UA (MuSig2, FROST, `bls12381-multi`) stays as above: no `PqzPoolCustody` exists for it, and the shown custody terms
are its confirmation. Tests and mutants: ZAP-0053's list, on this design's records.

<a id="PQP-0126"></a>**PQP-0126 — View keys: tiers, export, import, custody, restore** (owner 2026-12-02, the overview's
ruling 17, option O4 of [2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)). One UA's pool
keys in three tiers, each a handle of the key worker. Each tier's material is the core's (PQP-0011, controller call
118's rule; its consequence table and this table's former "Computes" column withdrawn by the owner 2026-12-02, option
a): any inference from it plus public chain data and the deliveries and openings it can decrypt is possible; the spec
claims nothing further. The last column is what the API refuses, a handle restriction that binds this API, not the
exported bytes:

| Tier | Holds | Derives (PQP-0090, PQP-0011) | The API refuses (handle) |
|---|---|---|---|
| incoming (1) | `o` per hash instance; shared (scope 0): `ivkSeed` and the family-2 payment KEM root (ZAP-0054); one version `v` (scope 1): `ivkSeed_v` and that version's KEM seed | shared: `d_0` and every `ivkSeed_v`, `d_k`, `a_k` of the versions made from the exporting seed, later ones included; one version: that version's `d_k`, `a_k` | a nullifier, `ρ`, proving, signing, an export above its tier |
| full (2) | `fvkSeed`; `ak` per hash instance; the KEM root | adds `nk`, `o`, `ivkSeed`, own deposits' `ρ`, change `ρ′`, `seed_out`, `wMemo`'s pad, the creator memo key | proving, signing |
| spend | the BIP-39 seed and the UA: `poolSeed` and, beside it, the payment KEM root (a sibling derivation from the BIP-39 seed, ZAP-0054's path; Codex S-5) | every value of PQP-0090 | — |

**Per hash instance:** `ak` and `o` depend on the set (PQP-0090's `W` keeps words `< q`) and on `hashMatrix`, so a
view key carries one per instance with a pool, six in PQP-0010's order (`n2304-kmax4096`, `n2560-kmax16384`,
`n2048-kmax1024`, each Cauchy then Poseidon2), and covers every pool of the UA on every chain (Q3; an address carries
no pool). **Every build computes all six** (owner 2026-12-13, question Q1 of the L3/L4 review): every `pqz` build of
`ua-rs` carries the pool hash constants of all three pool sets, public constants only, so an export from any build is
byte-identical; its prover and verifier stay the one set it links. The change is the PQZ L2 plan's Task 4b, a core
change that plan carries (owner 2026-12-14; was: the first task of the L3 round), in the core's pool hash, on a path
the build without Ligero compiles too, and does not touch the verify path of the Nethermind plugin; a test shows the active set's
constants byte-identical to the one-set build's. **BUILT** (the core side, L2 Task 4b): `pqz_ffi::pool::hash` in
`pqz-core/ffi/src/pool_hash.rs`, tests `pqz-core/ffi/tests/pool_hash.rs`; **UNAUDITED**; the export through `ua-rs`
is L3's (its Task 1). **Two incoming keys** (owner 2026-12-02, the overview's ruling 17; review Z-1): `d_k` (`k ≥ 1`) derives from
`ivkSeed_v`, the incoming branch of the payment KEM version `v` the address is issued under, and the payment KEM keys
from one root per UA (ZAP-0054's path), so the **shared** incoming key (scope 0: `ivkSeed` and the KEM root) covers every
version made from the exporting seed, so every pool on every chain, later versions included (Q3), and a **per-version** incoming key (scope 1:
`ivkSeed_v` and that version's KEM seed) covers only the pools whose requests use that version. On an `msig` UA whose
members publish versions from their own seeds (PQP-0090), a version made from another member's seed is outside this
member's shared and full keys (a stated limit; controller call 70, review R2-Z-1); a single-seed UA's root covers
every version. **Dedicated versions**
(a wallet rule, the user's choice): to give a pool (`chainUid`, token) a key of its own, the wallet publishes a new
family-2 version for it (one `setPaymentKemKey`, PQP-0080), records the dedication in its sealed store (PQP-0117) and
issues that pool's requests under that version only: a request for another pool under it, and one for that pool under
another version, are refused (`KemVersionDedicated`, PQP-0116); without a dedication every pool shares a version, and
a key of that version covers them all. A dedication is pool → version, and the same rule covers every request for
that pool, off-chain or published (ZAP-0054): a payment through a published request falls under its version, so a
separate receiving channel is a pool-dedicated version the user publishes under, with no second dimension
(controller call 74, review R3-X-1). The KEM root and `ivkSeed_v` take no chain, so version `v` is one key on every
chain: a dedication is keyed by `(ua, 2, version)` on every chain, the wallet takes a version number unused in every
registry it uses (versions are write-once in any order, so any unused `u64` serves). Only the identical
`(chainUid, token)` can reuse that dedication (review R2-Z-3). **Late dedication** (owner 2026-12-02; owner: yes; a stated
limit): a pool dedicated after it already received under a shared version is seen by the per-version key only from the
dedication point (a block of the pool's chain) onward; its earlier deliveries stay under the shared version, and
showing them takes that version's key too, which opens every other pool on it; requests already issued for the pool
under the shared version stay usable (a request has no expiry or fixed amount, and the payer reads no registry state
for it) and are delivered under it, so the user re-issues a request under the dedicated version to each payer; from
the dedication the wallet issues no new request for the pool under the shared version. For a pool with a
published or signed pending request, the wallet offers to republish under the dedicated version. It sends one
user-confirmed `setPaymentRequest` only after `setPaymentKemKey` is final on that chain (the registry rejects an
unpublished version with `UAPaymentRequestVersion`). The [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice)
names the latest published version only when a request has landed. With only a signed pending request, it shows
that payment by UA is unavailable and warns that anyone may land the request (PQP-0116, controller calls 77, 80, 84).
The spend key and the root view keys see every version. By default the wallet dedicates a version at the pool's
first payment request when the user wants a per-pool key. **The dedications never rest on one device's memory** (controller call 71, review
R2-Z-2): the registry shows how many versions a UA has, never which pool uses which, except through a published
request, which names its token and version (review R3-X-4), so a wallet restored from the seed, and any handle that
holds no dedication list, issues no payment request until the user has confirmed the dedications once, for every
version the registry lists (an empty list is a valid answer), by the SDK's confirm call (`KemDedicationsUnconfirmed`,
PQP-0116); a view-key export carries the dedication entries of its scope (every entry for the shared and the full key,
those of its version for a per-version key), so a view handle refuses a request that breaks them; a per-version handle
issues only for a pool that one of its carried entries dedicates to its version (the Change of 2026-12-14 below). A handle whose
dedications are not confirmed exports no view key (`KemDedicationsUnconfirmed`, PQP-0116; Codex re-read of
2026-12-14, B-1, C-2): its list, empty after a restore from the seed, would be read as complete, every version its `knownVersions` alone names taken as shared. **The export reads first** (Codex fix re-read of 2026-12-14, P-1): before a shared or a
full export the exporting handle makes the issuance's read of its UA's `paymentKemVersions` (below; one final block,
the same read rule) and applies the issuance's rule to it: a listed version outside those its sealed store knows
refuses the export (`KemDedicationsUnconfirmed`) until the user confirms it there (on a view handle, where the confirm call keeps nothing, until a new import: below), and a read that fails exports nothing. So a device that has not scanned since another device of the same seed published and dedicated a version
exports no list that omits it; a version that read cannot see (one published later, or on another chain's registry
alone) is refused at the handle, by the second Change of 2026-12-14 below. A
per-version export carries its own version's entries only and makes no such read. A shared or a full export carries,
beside the entries, the versions its store knows (`knownVersions`, the wire form and that Change below): a version
the import lists is dedicated when a carried entry names it, shared when `knownVersions` alone names it, and
unconfirmed when neither does; the display of a shared or a full import shows every listed version with that status before the handle issues, and an unconfirmed version stops the handle's issuing on that chain until a new export (a per-version import's display is the first Change of 2026-12-14's own, with no such status and no such notice; fix re-read 4, P-11). This replaces, for
issuing, "a listed version that no entry names is taken as shared" and review R3-S-1's stated limit (controller
calls 76 and 81, amended by call 297). Any handle, the spend handle included (the
original wallet when another device of the same seed published a version, or a restored one), refuses a request
under a version first seen, by its scan's or the issuance's read of `paymentKemVersions`, outside the versions its
sealed store knows (its own publications, the versions registered with the UA among them, known to the registering handle as shared, controller call 96, review R5-U-2; its last confirmation or its import), until the user confirms it there
(controller calls 76, 81; reviews R3-S-1, R4-S-1); on a shared or a full view handle the second Change of 2026-12-14
below is the rule instead: the refusal covers every pool of that chain and stands until a new export. **The confirm call** (defined here alone; Codex fix re-read 4 of 2026-12-14, P-10): on the spend handle it adds entries for versions not yet confirmed there; on a view handle of any tier or scope it makes the same checks, shows the entries and keeps nothing, so a view handle's entries and `knownVersions` are those its import carried, changed only by a new import, and the status its import gave a version (dedicated, shared or, on a shared or a full handle, unconfirmed) does not change; on every handle an entry that contradicts one the handle holds is `Argument`. **A well-formed list** (controller call 81, review
R4-S-1): at most one version per pool and, over every chain together, one pool per version (version `v` is one key on
every chain, above); a list that breaks it is `Argument` at
export, at import and at confirm. `ua-rs` carries the entries and decides none of the dedication refusals but the count and the list's form (controller calls 81, 82; review R5-U-2):
the SDK keeps the list and refuses (PQP-0116, PQP-0117; review R2-X-2). **Calls** (beside PQP-0112's): `poolViewKeyExport(ua, tier, version, dedications, knownVersions)` (`version` names a per-version
incoming key, none the shared one or the full key; `dedications` the entries of its scope, from the SDK's store; `knownVersions` the versions that store knows, for the shared or the full key only, none for a per-version one) on the spend handle, on a full handle for either incoming key, or on
a shared incoming handle for a per-version one (no handle exports a tier or scope above its own), returns the wire form below only after PQP-0114's row was shown
and confirmed; `poolViewKeyImport(bytes, ua, chainUid)` returns a view handle of that tier for the pools of that chain, with its dedication entries and its `knownVersions` (the key covers
every chain; another chain is another import of the same bytes; review P-2) after these checks, each a refusal
(`Argument`) with nothing kept: the length, before any parse (PQP-0115's rule), then the wire form's `check` recomputed
over the bytes before it (below), then the bytes' own `ua` equal to the named one (the caller states which UA it imports, so the SDK's reads are keyed by a UA the user was shown, PQP-0116; round-3 reread P3-2), then every key word `< q` of its set; and
the KEM key it carries rebuilt against the registered `kemPkHash` of `(ua, 2, version)` in that chain's registry (a
per-version key: its version; the shared or full key: every version the registry lists for `(ua, 2)` whose
`kemPkHash` the carried root rebuilds, at least one, the others shown as outside the key; controller call 70; so a full
key of a UA for which the exporting seed made no family-2 version (a UA that only deposits to itself, an `msig` member
whose seed published none) imports on no chain: the export's confirmation (PQP-0114) says so and names
`pqz_anon_publish_kem` as the step that makes it importable (a stated limit; call 70 kept; the shared incoming and
the per-version key the same, the Change of 2026-12-22 below)), a read
keyed by the watched UA (the key's `ua`, on a third party's device not the reader's own, so the nodes read learn that
this device watches that UA, which the import shows before it reads) under ARCH-POS-0015's decryption-read rule, as
PQP-0090's issuance check. A shared or full handle reads the watched UA's `paymentKemVersions` again at each scan, so
later versions reach it (the version numbers are sparse and unordered; the import's notice covers this read, under
the same rule), each new version taken only when the root rebuilds its `kemPkHash`, as at import (review R2-Z-4). A view handle has, by type, no proving and no
signing call; on an incoming handle `poolScan` returns no nullifier (in both modes: under `CREATOR` the delivered `ρ`
would give it, PQP-0033) and `poolRecover` does not exist; this is handle hygiene, not hiding: the exported bytes hold the
KEM seeds, so under `CREATOR` the key's holder computes them (ruling 17's stated limit). **Wire form:** `tier` (`u8`, 1 or 2), `scope` (`u8`, 0
shared, 1 one version; 1 only with tier 1), `ua` (32 B), `seed` (32 B, `ivkSeed`, `ivkSeed_v` or `fvkSeed`), `keys`
(6 × 64 B, `o` or `ak`, each 8 `u64be` words), then for scope 0 `kemRoot` (32 B, ZAP-0054's root) and for scope 1
`version` (`u64be`) and `paymentKemSeed` (96 B, ZAP-0054's per-version seed); then `dedications`: a count (`u16be`; at
most 1,024 entries, enforced by `ua-rs` at export and at import, `Argument` above it, before any parse; the SDK's confirm
call takes at most the same number; controller call 82, review R4-U-1) and per entry `chainUid` (32 B), `token` (20 B)
and `version` (`u64be`), 60 B; then, for scope 0 only, `knownVersions` (the second Change of 2026-12-14 below): a
count (`u16be`; at most 2,048, `Argument` above it, before any parse) and per version a `u64be`, strictly ascending,
so with no duplicate; a list out of order or with a duplicate is `Argument` at export and at import, and `ua-rs`
reads nothing else from it (scope 1 has no such field); last, `check` (32 B): `keccak256("SCAAS-PQZ-POOL-VIEWKEY-V2" ‖ every byte before it)` (`-V1` was the form without `knownVersions`, never built or issued: nothing migrates); its length is fixed by `scope` and the two counts, checked before any parse; a scope-1 entry naming another version
is refused (`Argument`). **What `check` is for** (Codex A-1): without it an export whose `o` (or `ak`) was changed to
another canonical word, its KEM material intact, passes the length, the word range and the KEM check, and the handle
then issues addresses the spend key cannot rebuild: a `LINEAGE` payment to one is lost, the cooperative exit included
(PQP-0030 needs the owner's key chain to that leaf). `check` covers `seed`, 32 secret bytes, so nobody who cannot read the bytes
recomputes it: plain corruption, and a field altered by a party that does not hold the bytes, are refused at import.
A party that reads them on their way (the channel that carries them, a place they rested in) replaces `o`, keeps the
KEM material, recomputes `check`, and every import check passes (Codex L3L4 round 2, P-1). **So the two devices
compare `check`** (verdict P-1): the exporting wallet shows the `check` of the bytes it returns, all 32 bytes as 64
hex digits, in PQP-0114's export row; `poolViewKeyImport` returns the `check` it recomputed beside the handle; the
importing device shows it, in the same form, in its import display; and the handle issues no payment request, and
makes no export of its own, until the user has confirmed there that the two values are equal (the SDK's refusal
`ViewKeyCheckUnconfirmed` and its confirm call, PQP-0116; the confirmation is kept with the handle, PQP-0117; a scan
reads without it). Each device hashes the bytes it holds itself: no wire field, key or signed kind is added, and
nothing is decrypted or verified for another party. Changed bytes that show the exporter's value are a second
preimage of keccak256. Stated limits: a user who confirms without comparing; and the exporter: a holder of the key
can form other bytes with their own `check`, which is PQP-0114's stated limit (an incoming key's holder can direct
payments away from the UA), not a new one. A handle's own export (a full handle's incoming key, a shared handle's
per-version one) computes and shows the `check` of the bytes it returns, and its importer compares the same way. The dedication point and the earlier versions stay in the exporting wallet's sealed store as
display data (PQP-0117), never in the bytes: no check reads them and an importer could not verify them (controller
call 75, review R3-U-1); the importing device shows that the key may miss a dedicated pool's earlier deliveries and
that the earlier versions' keys come from the exporter.
**Custody:** the bytes are a secret, carried to the device by the caller (never to a node, never logged); the handle
lives in the importing device's key worker and vault, which never return it except by an export of its own tier or
below. **Restore:** the spend key from the mnemonic and the `ua` (PQP-0090), which exports again; a view handle only from
its export (no seed). **Stated limits:** an export is valid for ever (no key version in the view branch, Q6; leaving
it means moving the notes, the overview's §12); a per-version key covers its version only, so a note delivered under
another version needs another export, and the shared key covers every version of the exporting seed, later ones
included (on an `msig` UA not a version another member's seed made, controller call 70); a per-version key sees a pool
dedicated late only from its dedication point (above); a dedication made after an export reaches that handle only by
a new export (review R3-S-1), and a version published after an export stops a shared or a full handle's issuing on
that version's chains until then (the second Change of 2026-12-14 below); two devices that issue requests for one UA do not see each other's issued `k`, so
the user lets one of them issue (the SDK says so at export) or two payers can be handed one address (the payer-linking
of ZAP-0052 in the Zether anonymity spec). An `msig` UA's view key is exported by the member whose seed holds its keys
(above), keyed by the `msig`'s `ua`.

**Change (owner 2026-12-14; owner: yes): a per-version view handle issues only for a pool its bytes dedicate to it**
(Codex re-read of 2026-12-14, C-1). A per-version export carries the entries of its own version only, so its handle
cannot know that a pool is dedicated to another version, and "a request for that pool under another version is
refused" could not be applied by it. The rule: a per-version (scope 1) view handle issues a payment request only
for a pool that one of the entries its import carried dedicates to its own version; for every other pool the request
is refused (`KemVersionDedicated`, the SDK's, PQP-0116), with nothing issued and no `k` taken. Only the carried
entries count: the confirm call adds none for the handle's own version, so a pool dedicated to it after the export
reaches the handle by a new export (review R3-S-1's limit, unchanged). So a per-version key of a shared version (no
carried entry) watches and issues no request: requests for the pools of a shared version come from the spend handle,
the full key or the shared incoming key, which carry every entry. **No funds are at risk:** the spend key and the root view keys (the full key and the shared incoming key) see every
version, so a payment under any version is found and spent as before; the rule's effect is privacy and the separation
of bookkeeping only. **Rejected:** carrying every dedication entry in a per-version export (the entry of another
version read as "not mine"): it would give a third-party holder of one key the UA's private pool → version map. The scan, the reads and the `check` comparison
are unchanged, and no byte format changes: the wire form, the entries a scope-1 export carries and the import's
refusal of a scope-1 entry naming another version stand (controller call 71). `ua-rs` decides nothing new here: the
import returns the handle's scope, version and carried entries as before, and the SDK refuses. The import's display
names the pools the handle issues for, or says that it watches only; the export's row says the same (PQP-0114). Tests:
the SDK's (PQP-0118).

**Change (owner 2026-12-14; owner: yes): a shared or a full view handle fails closed on a version its bytes do not
know** (Codex fix re-read 3 of 2026-12-14, P-7; the fifth row on the completeness of the carried list, after B-1,
C-2, C-1 and P-1). The export makes one read of one registry, the bytes import on every chain, and registries differ:
a version another device of the same seed published on chain B alone, final before the export, is listed at an import
on B, named by no entry, and was taken as shared, so the handle issued under a version dedicated elsewhere. **The
owner's rule:** when a shared or a full view handle is asked for a payment request for a pool of chain X, the read of
X's `paymentKemVersions` that the issuance already makes decides: if X's registry lists a version the handle's bytes
do not know, the request is refused (`KemDedicationsUnconfirmed`, the SDK's, PQP-0116), for every pool of chain X,
with nothing issued and no `k` taken. The refusal stands until a new export is imported: the confirm call keeps nothing on a view handle (above) and so does not lift it, and the handle's own export (a full handle's, of the shared incoming key), read against such a registry, is refused the same way, before and after a confirm call. **How
the bytes know a version** (controller call 297, which fixes the ruling's reading; owner: no, the owner may
override): the entries name dedicated versions only, so in a list of entries a shared version the exporter knew and
a version it never saw look alike, and the default wallet (version 1 shared, no entry) would never issue. A scope-0
export therefore carries `knownVersions` (the wire form above): every version the exporting handle's sealed store
knows at the export, each with its status confirmed there, the versions its read returned among them by the export's
gate; an export made from a view handle carries the list its own import carried. Version `v` is one key on every
chain, so it is one list, not one per chain. A listed version is known when `knownVersions` or a carried entry names
it: dedicated by the entry, else shared; one that neither names is unconfirmed. At the import, at each scan and at an
issuance an unconfirmed version is shown as such; the handle still watches under it (taken when the root rebuilds its
`kemPkHash`, as before) and issues nothing for that chain's pools. This replaces, for issuing, "a version the import
lists that no entry names is taken as shared" and review R3-S-1's stated limit (controller calls 76 and 81); the
spend handle's rule (a version first seen waits for its confirmation there) is unchanged. **A per-version handle is
unchanged** (the Change above, C-1 (b)): it issues only on a carried entry that dedicates the pool to its own
version, which no unknown version can supply, and no registry read says which pool a version serves; its export carries no `knownVersions` and makes no read. Its import's display is that Change's (the pools it issues for, or that it watches only): it shows no version as unconfirmed and no notice that issuing has stopped, whatever other versions the registry lists (fix re-read 4, P-11). **Cost (stated):** once a version outside the bytes is listed on a
chain (published by any device of the seed, shared or dedicated; on an `msig` by any member), the shared and the full
view handles issue no request for that chain's pools until the user exports again from a handle that knows the
version, and the new bytes are imported and their `check` compared; watching goes on. **No funds are at risk:** the
effect is privacy and the separation of bookkeeping only. **Rejected:** watch-only shared and full keys (delegated
issuing lost); a stated limit only; the rule read over the entries alone (a shared version has no entry, so it is
watch-only for every wallet with a shared version). **Wire form:** `knownVersions` and the `check` domain `-V2`
(above); nothing was built on `-V1`. `ua-rs` carries the list and decides its count and form only; the import returns
it beside the entries, and the SDK refuses. The cap, 2,048, is twice the entries' (each of 1,024 entries can name a
version of its own, and as many shared ones fit beside them); the registry itself bounds no count (its view pages by
100). Tests: the SDK's (PQP-0118); the rows of `viewkeys.json`.

**Change (spec fix 2026-12-22; owner: no, the owner may override): the export's row names the publish step, for
every tier and scope** (reported by the L3 build; verified first, ARCH-POS-0037). The import's KEM check above binds
every export, not the full key alone: the shared incoming and the full key need at least one listed version of
`(ua, 2)` that the carried root rebuilds, a per-version key its own version, each in the registry of the chain the
import names. This rule named the publish step for the full key only, and PQP-0114's export row showed none. The
row now shows, for every export: that condition; the step that meets it, `pqz_anon_publish_kem` on the spend handle
of the exporting seed (a view handle publishes nothing, `AnonTierRefused`, PQP-0116), which sends the registry's
`setPaymentKemKey` with that version's `UAPaymentKemRecord` (ZAP-0054; version 1 by the first-receive row, a
dedicated version by the payment KEM row; on an `msig` or a group-key UA only by the group's explicit choice,
PQP-0090's custody terms shown first, controller call 87), a public and permanent registry write, as that step's
own row shows; that bytes exported before the step landed do not know its version, so the order is publish, then
export: a shared or a full handle made from earlier bytes watches and issues no request on that version's chains
until a new export made after the step is imported (the second Change of 2026-12-14), and a per-version one issues
only by the entries its bytes carry (the first); and, when the exporting handle's sealed store knows no registered
version of the export's scope, that this wallet knows none and that, if none is registered, the bytes import on no
chain until the step has landed (the notice reads the store, never the chain, so it states what the store knows:
a version another device published, or one registered before a restore from the seed, is outside it). Display
text only: the export is not refused for it (call 70's stated limit stands), no read, call, refusal or byte is
added, and `ua-rs` decides nothing new. **The notice, not a refusal** (owner 2026-12-22; owner: yes): this
design deliberately differs from the Zether design, which refuses such an export (`KemKeyNotOwn`, ZAP-0087's "An
export needs a registered version of its seed", Codex L3L4 D-6): the Zether export names one chain and token, so one
registry decides it, while this export's bytes bind no chain (the key covers every chain; the one read a shared or a full
export makes is of one registry among them), so no one registry decides it: it is made and its row shows the notice.
Tests: the SDK's (PQP-0118; L4 Task 16), the row's lines drawn (PQP-0114; L3 Task 20).

## 26. Signing, display and the signer's surface (SPECIFIED)

<a id="PQP-0112"></a>**PQP-0112 — What `ua-rs` signs for the design, and who may sign.** `ua-rs` is the one signer
([CLI-UAL-0001](../../clients/ua-libraries.md#CLI-UAL-0001)): it builds each struct from named fields with the type strings
of PQP-0109 (one builder pair per struct, [CLI-SGN-0042](../../clients/signers-clientkeys.md#CLI-SGN-0042)), signs through
the UA's own path (`uaMessage` under the purpose named; the contract checks it by `requireAuthorized`), and signs a
struct that binds `proofHash` only after the proof exists.

| What | Struct or message | Purpose | Who signs (key kinds) | Rule |
|---|---|---|---|---|
| step 1, op 1 to the sink | op 1's `PqzAuth`, its header carrying the folded `memoHash`; relayed, also the twin's envelope `auth` over `UAPqzPoolDepositHidden` (PQP-0109; as op 1's `UAPqzTransferSingle`, controller call 60) | op 1's, unchanged; the envelope's `PURPOSE_METATX` | the depositor, a [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012) holder (its PQ single-key kinds, or an `msig` whose non-PQ weight is below its threshold) | PQP-0020 |
| public deposit | `PqzPoolPublicDeposit` | `PURPOSE_PQZ_POOL` | the depositor, a CTR-PQZ-0012 holder | PQP-0024 |
| ragequit | `PqzPoolRagequitAuth` | `PURPOSE_PQZ_POOL` | the deposit record's depositor, a CTR-PQZ-0012 holder; in the cooperative exit the note's owner proves and the depositor signs | PQP-0030 |
| ASP root | `PqzPoolAspRoot` | `PURPOSE_PQZ_POOL` | `aspUA`, a CTR-PQZ-0012 holder | PQP-0038 |
| exclusion, relayed | `UAPqzPoolExclude` | the router's: domain `("SCaaS GovernanceRouter", "1", chain id, router, chainUid)`, `PURPOSE_METATX`, fee mode `NONE`, for a derived id the nonce `mtxNonceFor(target, …)` on `registryFor(target)` (CTR-GOV-0033, [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md); review X-12) | a holder of bit 5 `FREEZE`, any kind the registry authorizes | PQP-0037, CTR-GOV-0034 (its vectors include a relayed digest with a non-zero unbound `relayer` and `feeRecipient`, review X-1) |
| payment KEM version | `UAPaymentKemRecord` with family 2 | `PURPOSE_PAYMENT_KEM` | the UA itself, any kind that signs `uaMessage` | PQP-0080 (ZAP-0054) |
| payment KEM entry at UA registration (owner 2026-12-02) | `UAPaymentKemRecord` with family 2, version 1 (the shared version) | `PURPOSE_PAYMENT_KEM`, its own signature beside the PoP, which does not cover it | the registering UA itself, a single-signature kind; an `msig` and the group-key kinds (MuSig2 `0x0110`, `0x0112`, FROST `0x0111`, `0x0113`, `bls12381-multi` `0x0121`) build none by default and sign their version at first receive on the group's explicit choice, after PQP-0090's custody terms are shown (controller call 87, review R5-X-3) | PQP-0080 (ZAP-0054) |
| published payment request (owner 2026-12-02) | `UAPaymentRequestRecord` with family 2 | `PURPOSE_PAYMENT_KEM` | the UA itself, any kind that signs `uaMessage`, after PQP-0090's same-seed check | PQP-0080 (ZAP-0054) |
| custody attestation of a group deposit or KEM version | `PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` in the registry's portable domain, `role` 1 the deposit with its payee (`recordDigest` the hash of `PqzPoolCustodyDeposit`, "Role 1 binds the payee" below, over its signed digest: the `PqzAuth` or `PqzPoolPublicDeposit` digest), 2 the family-2 KEM record, 3 a published family-2 request (`recordDigest` its `UAPaymentRequestRecord` digest, ZAP-0054) | `PURPOSE_PQZ_POOL` (a native member: the typed digest) | the building member, as itself (a native member the typed digest, a UA member `uaMessage(kind, PURPOSE_PQZ_POOL, digest)`; review U-12) | PQP-0090 (controller call 53) |
| a verifier request (`OFFCHAIN`) | `PqzVerifyRequest` | `PURPOSE_PQZ_VERIFY_REQUEST` | by class, PQP-0113 | VS-0002, VS-0003, PQP-0104 |
| step 2, the withdraws, step A, step B, the link | none: their authority is the proof (ruling 4, PQP-0021; the withdraws and step A the proof of the spend secret) | — | — | — |

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S2-03; BUILT `ce93dc85a`,
UNAUDITED): an `msig` that holds `FREEZE` signs an exclusion slot by slot.** One rule with
[ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s Change of the same day, on this design's struct
(`UAPqzPoolExclude`): `poolSignExclude` takes the same optional `by`, answers one slot's member signature, and refuses
the same cases with no key asked. Tests: ZAP-0074's list, through this family's door.

**The custody attestation takes the record, never a digest** (Codex D-2, E-1). A signature over a bare
`recordDigest` would attest custody of a record the signing handle neither built nor can show. The signing call takes
the `msig`, the role and the record's own named fields; the facade rebuilds the digest itself, shows the record
(PQP-0114) and signs only a record its own handle's seed made, else one refusal (`Argument`) with nothing signed:
role 1, the deposit's commitment (`c` of the `PqzAuth`'s step 1, or `p` of the `PqzPoolPublicDeposit`) equals the one
its own derivation gives from the record's salt (PQP-0090's `ρ`, with `a_0` or the paid request's `a_k`); role 2, the
`UAPaymentKemRecord`'s `kemPkHash` is the hash of the key its own payment KEM root gives for `(msig, 2, version)`;
role 3, the `UAPaymentRequestRecord` passes PQP-0090's same-seed check on this handle. The cosigner's check takes the
same record, from the transaction it is asked to approve, with the attestation, and rebuilds the digest too.

**Role 1 binds the payee** (the Zether design's Codex full read of 2026-12-14, C-1: the same gap here; controller call 298). The
deposit's signed digest binds the commitment and the delivery and names no payee, and a cosigner cannot open `c` or
`p`, so with that digest alone as `recordDigest` a proposal could show a cosigner another payee's valid request
beside the same deposit and attestation. Role 1's `recordDigest` is therefore the struct hash of
`PqzPoolCustodyDeposit(bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)`:
the deposit's signed digest, then the five payee terms of PQP-0114 as the paid request carries them (`aK` as
`UAPaymentRequestRecord`'s), the four words zero and `aK` empty for a self-deposit. The attesting call builds it from
the request its role-1 check used; `PqzPoolCustody`'s own type string and roles 2 and 3 are unchanged. The cosigner's
check takes, with the record and the attestation, the payee it is about to show (the proposal's request, or self) and
rebuilds role 1's record with it: a request replaced in the proposal alone is refused (`CustodyAttestationRefused`,
PQP-0116), and the payee a cosigner shows is the attesting member's signed statement, never the proposal's text. A
stated limit: it is that member's statement and no more, since no cosigner can open the commitment; a building member
that attests one payee and builds for another is not caught by the check, and its attestation names it. Tests, for a
hidden deposit (`PqzAuth`) and for a public one: a cosigner handed A's deposit built for payee X with A's attestation
and, in the proposal, payee Y's valid request, then "self": each refused, nothing approved; with X's request approved
and X shown (the control); a self-deposit's attestation approved as self and refused beside any request; each of the
five terms changed alone refused; a mutant that rebuilds the record from the deposit digest alone killed by the swap.

**Change (controller 2026-12-23; owner: no, the owner may override): the amount of a group's hidden deposit.** No
signed word of a hidden deposit holds its amount, and role 1 above binds the deposit's digest and the payee's terms, with no separate amount:
what a cosigner is shown
of the amount, checked from the sender's seed or flagged as the building member's word, is
[CLI-SGN-0089](../../clients/signers-clientkeys.md#CLI-SGN-0089)'s rule, the one place of it, for step 1's credit to
the sink as for the group's op 1 and op 7 transfers. A group's hidden withdraw raises no such question: a note of a
group UA is held and recovered by the one member's wallet whose seed built it (PQP-0090), and the pool's spends are
approved, not signed (PQP-0114), so no cosigner signs one.

**Inside the key worker** (no export but PQP-0126's): `poolSeed` and every derivation of PQP-0090 (the spend secret `ask`, both view branches, `nk`, `d_k`), the imported view handles (PQP-0126), the payout's `seed_out` and leg seed
(PQP-0064, sealed through the guarded `seal_leg`), the link's `ρ_l` and group seed (PQP-0036), `wMemo`'s pad (PQP-0028), the
family-2 payment KEM key and its decapsulation (PQP-0080), the delivery's sealing and opening and the creator memo
(PQP-0081), and **a received note's `ρ` and `seedLeg`** (PQP-0081): the facade opens them, keeps them in `ua-rs`'s vault
keyed by **the delivery's identity** (where PQP-0092's import keeps a resend; Codex A-5, C-4): `(pool, depositNo)` for
a deposit's delivery (`depositNo ≠ 2^64 − 1`), pending or completed, and `(pool, leafIndex)` for a withdraw's change
(`depositNo = 2^64 − 1`), the contract layer's reading of a delivery record (PQP-0009, "The delivery's leaf index":
`2^32 − 1` is no marker of its own, every hidden deposit still in the sink carries it, and it is also the tree's last
leaf), so two pending deposits for one payee never share a key, an entry is never re-keyed when step 2 lands (its leaf
is the deposit record's), and a change at the last leaf never meets a pending deposit; or re-opens the delivery record when the vault lacks
them, and never returns them (under `CREATOR` a received `ρ` gives its note's nullifier; review U-3;
withholding it is the API's restriction, not a limit of an exported key's bytes, which hold the KEM seeds).
**Proving** runs in `ua-rs`'s `pqz` facade (`pqz-ffi` with `prove`, as op 1 today): the caller names the op,
the token, the note or deposit by its public position and the payout; the facade derives the witness (`ask`, `nk`, `d_k`, `ρ`, `ρ′`,
`ρ_w`, `ρ_l`, the encryption randomness) itself, on the spend handle only (PQP-0126) and returns the proof, the statement and the public outputs, never a
secret; an output or link ciphertext is returned as its named fields in the packed wire form the entry takes (the
contract layer's PQP-0027), beside the statement, which holds it expanded
([CLI-UAL-0020](../../clients/ua-libraries.md#CLI-UAL-0020) …
CLI-UAL-0026 hold for every new decrypting or recovering
call: a named location, the leg bound to the handle, one refusal before the key). **The salt** (PQP-0090's 16 bytes;
review U-4): the facade draws it from the OS RNG for every deposit, withdraw, step A and ragequit, as op 1's facade
draws its own, and returns it as a public output; it takes a salt from a record's words only for step B and the link
(whose plaintext the record fixes), and a caller-supplied salt only under the test feature `vectors`
([CLI-UAL-0025](../../clients/ua-libraries.md#CLI-UAL-0025)), never in a release build. The recovery of a step-1 credit's
digits (PQP-0091) re-encrypts and compares, and decrypts nothing (the sink has no secret).

**The reading calls** (review U-3), each over a named location and raw words (CLI-UAL-0021), each returning public
outputs only: **`poolScan`** (PQP-0092's per-record scan: the decapsulation with each own family-2 version, the open, the
leaf rebuild with `a_k`, on a hidden deposit still in the sink the step-1 commitment check, on an opening token the
payee's sink check with `seedLeg`) returns per accepted note its position, `v`, `β`, `k`, the payment KEM version of the
key that opened it, the deposit number and its
nullifier, the one secret-derived value it returns, for matching in the spend pages (none on an incoming handle,
PQP-0126); **`poolRecover`** (PQP-0091: own
deposits by the step-1 digit recovery (the spend handle; a full handle finds them by `c` and the leaf, without the
amount, PQP-0126), each note's line with `ρ′`, the change leaf check, `wMemo`'s inverse checked
against `cw` (on a full handle by the change leaf, or marked unverified on a line of unknown value), the creator memo's open checked against `leaves[changeIndex]`; outgoing deposits by their public identity, Fable
F11-7) returns positions, values, `β` and
`passed`, `k`, deposit numbers, the nullifiers the traversal matches and a recovered `w`, never `ρ`, `ρ′`, `a′`, an owner `a` or a
pad; **`poolImport`** takes a replacement opening (PQP-0115's wire form), checks it as PQP-0092 says (a sealed `k = 0` is
refused, `Argument`, as the scan drops it), keeps it in the vault and returns what `poolScan` returns for an accepted note: its position, `v`, `β`, `k`, the
payment KEM version of the key that opened it, the deposit number (for a pass the sealed one, by the scan's two
calls, below) and, on a handle that returns it, its nullifier, none on an incoming handle (round-2 review P-10;
Codex re-read of 2026-12-14, A-3: the SDK names the label's depositor, checks its exclusion, marks an unpassed
delivery and follows the spend from them, PQP-0092, PQP-0093, PQP-0117); **`poolLinkRead`** (the auditor's handle; review U-2) takes the link record's
location (`chainUid`, `token`, the link record's nullifier key `keccak256(abi.encode(nf))` as its `poolSpends` entry
gives it, the reader's `ua`; never the raw `nf`, which no state page holds), its raw words and SSTORE2 ciphertext, and
the op-14
`proof` with its `PqzPoolLinkOpen` (PQP-0029, PQP-0036): the rebuilt statement's `pk_a` must be the handle's own auditor key, else one refusal before anything else (a valid
proof under another auditor key is a negative, review R2-2); on an `OFFCHAIN` token the facade verifies the proof itself over
the statement it rebuilds from those words (`pqz-ffi`'s verifier, used inside and not exposed: the proof path (B)'s
mechanism, [CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)) before the key is used, and a proof that does not
verify, or none, is one refusal (`Argument`) with the key unused; a verifier that could not run (`pqz-ffi`'s
`NodeFault`: the pool circuit cache not ready or not the statement's variant, a failed self-test, a resource limit;
final review B-1) is another refusal, the facade's
internal-fault error, never `Argument` and never a verdict, the key unused too, so the caller reports PQP-0036's local
verifier fault; the facade runs the pool self-test of its set (PQP-0051) before a process's first verification
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); on a `PRECOMPILE` token the precompile admitted the ciphertext, so
`proof` and `ctx` are empty and the words are read as `auditRead`'s (CTR-PQZ-0024's flow); it returns the deposit number
`n`. **The auditor's sink read** (PQP-0020): the auditor's op-1 read takes the branch the contract layer states for a
credit whose `toUA` is `POOL_SINK`: the recipient-opening slot must be the `OPEN` zero bytes and is not opened; the read
opens `O_a`, re-derives the leg, re-encrypts `v_t` under `pk_pool` and `v_a` under its own key at the recorded version
and returns the digits only when both agree byte for byte and `O_a` is the deterministic opening, else `Unreadable` with
the key unused; every other credit keeps CLI-SGN-0051's recipient-opening check. **A pool payout's location** (review
X-3): for the spender, who holds `nf`, `entryRef` recomputed as PQP-0027
derives it (`keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`, no sender UA or `sendCounter`); for
a reader without `nf`, the nullifier key of the payout's `poolSpends` entry, whose nullifier record's `outBlob` is the
blob and whose `auditorEpoch` is the epoch of its auditor copy (PQP-0009; the auditor reads the epoch from the page and
skips a payout of another epoch before any secret is used; review of 2026-12-13, S-5); beside
CLI-UAL-0021's sender form; `facade_pqz_state.rs` gains a state row that reproduces a pool payout's ciphertext from it.

**A pass's sink check on the first scan** (Codex re-read of 2026-12-14, A-2). A `CREATOR` pass's record carries the
sentinel deposit number and the label's number is sealed (PQP-0081), so no caller can hand the label's step-1 credit
before the record is opened. For such a record on an opening token (elsewhere no sink check runs and one call
serves) `poolScan`, and `poolImport` alike, answer in two calls. The first,
once the leaf rebuilt from the opened note equals `leaves[leafIndex]` (the leaf binds the label, so the number is
the chain's by then), accepts nothing, keeps nothing and returns only that deposit number, marked as needing its
record: the number of a record every reader of the pool holds. The second takes the same record with the deposit
record at that number, the deposit count of the read and, where the record's `source` is a hidden deposit, the
step-1 credit's words; it runs the sink check and accepts or drops the note. The SDK takes those words from the
pages and pointer bytes it already holds (PQP-0092), never by a read the number chooses; without them the record
stays unaccepted. A number at or above the deposit count is a bad record, dropped. Tests: a pass whose label is a
deposit 10,000 positions earlier accepted, the RPC list's call count unchanged between the two calls; the second
call without the words: nothing accepted, nothing kept; with another deposit's credit: dropped; a public-deposit
line accepted on the deposit record alone; a record whose leaf does not rebuild: no number returned (a mutant
that returns the number before the leaf check is killed by it).

**Change (owner 2026-12-24): the sink check runs again at every proving call.** On a token with openings a received
note is the source of a spend (a withdraw, step A, a ragequit, a cooperative exit's included) only after its line's
step-1 credit passes the payee's sink check again, over the words of that call's read, whether its opening comes from
a kept entry or from its delivery record: the recheck of the reads, with the note's `seedLeg` re-encrypted and compared
with the stored ciphertext, the auditor's copy and opening among it. Nothing is decrypted
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The caller hands the line's deposit record, the deposit count and,
of a hidden deposit, the step-1 credit with the auditor's keys, as it hands them to the reads and from the same pages.
Without them the call is refused by a name of its own, `PqzSinkCreditNeeded`; a check that fails is `Argument`; no
proof in either case. A public deposit's record (`source = 2`) settles the line alone, and no seed goes on from it. A
note of the UA's own line has no payee to check for and needs no words. Tests: `received_note_proved_only_with_its_credit`,
`delivered_note_of_a_public_line_passed_without_a_seed`, `line_handed_through_the_door`. BUILT.

**Change (owner 2026-12-09): where a kept `ρ`, `seedLeg` and a replacement opening rest.** `ua-rs` stays I/O-free
([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)) and has no store that outlives the process. The facade
seals the kept entries of one pool, keyed by the delivery's identity (above), into a box and returns the box; the caller (the SDK, PQP-0117) stores it and passes it back as a named input
of the calls that need an entry. "`ua-rs`'s vault" above, in PQP-0092's import and in PQP-0117 reads as this box. No
entry of it is returned in clear. **The box's key and form** (Codex D-3): the box has `seal_balance_cache`'s outer form
(`{iv, ct}`, AES-256-GCM, a fresh 12-byte IV from the OS RNG at every seal and every reseal) and nothing else of it:
that cache's key comes from a PQZ account key, which a view handle and a UA that only receives do not hold, and its
`open_balance_cache` returns the plaintext to its caller, which this box never does. The box key is
`HKDF-SHA256(ikm = s, salt = ∅, info = "SCAAS-PQZ-POOL-BOX-V1" ‖ ua (32), L = 32)` with `s` the handle's own branch of
PQP-0090 (`poolSeed` on the spend handle, `fvkSeed` on a full handle, `ivkSeed` on a shared incoming handle,
`ivkSeed_v` on a per-version one), so every handle has one, a restored device rebuilds it from what it was restored
from, and no handle opens the box of another tier; the associated data is `"pqz-pool-box" ‖ chainUid (32) ‖ token
(20)`, so a box serves one pool. It is opened only inside the pool calls that take it as a named input; no call
returns its plaintext, and `open_balance_cache` refuses it (another key). Each of these is one refusal (`Argument`)
with nothing read: a balance-cache box, a box of another UA, pool or handle tier, a box changed in one byte, and one over
the box's length bound, checked before any parse (PQP-0115's rule; the bound is a constant the plan fixes from the
entry size). A caller with no usable box passes none: the entries are opened again from the delivery records
(above), and a replacement opening it held is gone, PQP-0092's stated limit. The box carries no counter (no rollback
detection, by design): an older box handed back loses the entries added since. Re-opening from the delivery records
restores the opened deliveries' entries (`ρ`, `seedLeg`); the rest added since is gone as after a restore from the
seed: replacement openings, issued requests, dedication records and kept attestations (PQP-0117's sealed records);
PQP-0117's issuance rule keeps an older box from issuing a paid `k` again (round-2 review P-11).

**Change (owner 2026-12-14): the kept entries have no count limit and none is evicted.** It restates the Change of
2026-12-09 above, and PQP-0117's of that day, where they read as one sealed blob with a bound of its own. (1)
**Where they rest.** The kept entries (an opened delivery's `ρ` and `seedLeg`, a replacement opening, the live
opening of a line) rest in the client's store, like the other sealed data: the facade seals each entry on its own,
under the box key and associated data above, and the SDK stores it as an item of the `SecureStore` it was opened
over. "The box" reads as the set of those items for one UA, pool and handle, and "an older box handed back" as an
older entry handed back, or one left out. (2) **What a call takes.** A call takes, as named inputs, only the entries
of the line or the delivery identities it works on, never the set, so a command's size is bounded by the command,
whatever the store holds. The box's length bound above is an entry's length and the count of entries one command
takes, both the plan's. (3) **No limit, no eviction.** The set has no count limit (the L3 plan's limit of 4,096
entries is withdrawn), and no entry is removed, replaced or refused to make room. PQP-0092's recheck stands: an
entry that no longer matches the canonical words is kept apart and never counted. (4) **A line of unknown value.** A
line whose value the handle does not know (a full handle's own hidden deposit, above) is followed across calls by an
authenticated record: a sealed entry that holds no value and is bound to canonical chain data, checked against the
words of each call that uses it. Such a line is barred from proving: no proving call takes that entry. **Why:** three review rounds of the L3 plan's count limit and eviction rules each raised new P2 findings, and a
mechanism whose review does not converge is removed (owner 2026-12-01).
Tests: the L3 plan's (its controller call 11).

**Change (spec fix 2026-12-22; owner: no): how a line crosses two `poolRecover` calls.** The gap
[ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s Change of this day closes is in this text too: nothing
said what a call returns for a line with no spend, or how the caller knows which line a new spend record belongs
to. `poolRecover` is not built for this pool, so the Change corrects the text and the L3 plan only. The L3 plan's
"how a line crosses two calls" stands (a head entry of one fixed length, the canonical words named by index,
unmatched, waiting) and gains, one rule for both pools: (1) every line a call follows that ends live or waiting
returns the sealed entry of its live opening, whether or not the line has a spend (an opened delivery's entry, a
head at the root of an own deposit, a change's head, a head of unknown value), named by public fields, and the
nullifier of its live note, of `poolScan`'s class: kept by the caller to match the spend pages locally, never sent
in a read; (2) a call handed such an entry continues the line from it alone: it takes the leaf count, the records
handed and the words at the entry's position and at each handed spend's change position, named by index, and no
input of the line's root; its result names the line by the handed entry's position and by the public field of
the line the entry holds, and returns no root position the entry does not hold, never the entry's own position in
its place (ZAP-0074 (2), review P2-2); (3) an entry is sealed under the box key and associated data above and is never returned
in clear; it holds the line's live secret (a kept line's `v` and `ρ′`, a passed line's `ρ_i`) with its position,
and a head of unknown value holds no value; an entry of another UA, pool or handle tier, or changed in one byte, is
`Argument` with nothing read; one whose position holds other words, or lies at or above the leaf count, is
unmatched: nothing is derived from it and its line starts again at its root (`ua-rs` deletes nothing; what the
caller deletes on this result is PQP-0117's "not yet visible is not unmatched", fix of 2026-12-22, re-review S2:
the caller hands no entry at or above the leaf count of its read, and restarts no single line: a discarded
checkpoint rereads from position 0, owner 2026-12-22; no behaviour or byte of `ua-rs` moves); (4) the words named by index are at
most one per entry and one per record handed, counted before any is read, and a word that is not canonical (a
coefficient `≥ q`), an index named twice, an index the page given also covers and an index at or above the leaf
count are each `Argument` before any key is used (the four refusals of ZAP-0074 (4)); (5) a recovery in any partition into calls equals one whole
call's over the same read. Tests: ZAP-0074's, in this pool's terms. SPECIFIED.

**The SDK's own records** (Codex re-read of 2026-12-14, A-4; the overview's controller call 294). PQP-0117's kept
records that are no opening (a deposit's public data, the issued requests, the dedication entries, a pending
`setPaymentRequest`, an approved role-2 attestation, a `check` confirmation, a verifier request) are read back by
the SDK, which holds no sealing key and whose `SecureStore` takes ciphertext only. The facade seals them too, in a
second form: the box key and the outer form above, with associated data of its own, `"pqz-pool-record"`, a record
type and a scope. The scope is one pool (`chainUid`, `token`) or the UA as a whole: a dedication list, a role-2
attestation and a `check` confirmation belong to no single pool. The type and scope encodings are the plan's. The
record call returns the plaintext to the SDK, which a kept entry's never does, and the two forms never cross: each
of these is one refusal (`Argument`), nothing returned: a kept entry handed to the record call, a record handed to
a pool call as an entry, a record of another UA, handle tier, type or scope, and one changed in one byte. The SDK
puts no `ρ`, `seedLeg`, seed or secret key in a record (a paid request's public `kemPk` is kept, PQP-0117). A record is outside seed-only recovery, as PQP-0117 says. Tests: a
cosigner's approved role-2 attestation sealed before any token is chosen, the process restarted over a plain
`SecureStore`, opened and used for the role-3 check; that record opened under another UA, as another type and
under a pool's scope, each refused; a kept entry given to the record call and a record given to a proving call,
each refused; a mutant that leaves the type out of the associated data killed by the type case.

**Change (controller call 2026-12-26; owner: no, the owner may override; SPECIFIED): the index of the caller's
store.** The caller's index (which stored item holds which name, and the checkpoints;
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change of this day) is sealed by `ua-rs` too, on the spend
handle, in the form of [ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s Change of 2026-12-25 (the Zether
pool's rule, BUILT): one type for every piece of the index (its own record, its head, each range of names), two calls of
its own that return and take the plaintext, a length bound of each sealed piece and never of the count of names, and two
item names found without an index. What differs here, and nothing else: (i) the seal is this pool's record form above:
the spend handle's box key and the associated data `"pqz-pool-record"` with an **index type** and the scope (a pool's or
the UA's). No record call seals or opens that type, the index calls open no record, and its value is the plan's, with
the other types'. (ii) A refusal is this form's, `Argument`, where ZAP-0074 has `Aead`. (iii) The two names are
`HKDF-SHA256(ikm = poolSeed, salt = ∅, info = "SCAAS-PQZ-POOL-STORE-NAME-V1" ‖ chainUid ‖ token ‖ of, L = 16)`,
`poolSeed` PQP-0090's and `of` as there. **The labels** (checked 2026-12-26 against every label of the specs and the
code): none equals `"SCAAS-PQZ-POOL-STORE-NAME-V1"`, none is a prefix of it and it is a prefix of none; under the box
key the associated data begins `"pqz-pool-box"` or `"pqz-pool-record"`, neither a prefix of the other, and the type is
the one byte after the label. Tests: ZAP-0074's `store_index_is_its_own_form`, in this pool's terms.

<a id="PQP-0113"></a>**PQP-0113 — The verifier request on an `OFFCHAIN` token.** The request is the verifier service's
(plain fields, `requestId` the content hash, VS-0002); `ua-rs` signs its `PqzVerifyRequest` under
`PURPOSE_PQZ_VERIFY_REQUEST` for the classes VS-0003 authenticates by `requestSig`, after PQP-0104's check before a
signature (the statement equals the one its own builder rebuilds, both hashes recompute, verifier and epoch equal its
own reads, the times by VS-0004, the proof known valid):

| Class | Signer | Never |
|---|---|---|
| `transfer` (step 1), `poolRagequit` | none new: the op's own `pqzAuth` / `poolAuth` authenticates the request (PQP-0063) | — |
| `poolNoteIn` (step 2) | the deposit record's depositor, on the wallet side only | a relayer's or the node's key (NODE-GEN-0001) |
| `poolNoteOut` (withdraws, step A, step B, the link) | the struct's `relayer` (its lane key, an EOA) or the recipient | the note's owner |
| `disclose` | VS-0003's subject of the kind: for a pool payout, which has no sender UA, the leg-0 receiver or, where the entry carries the copies, the auditor; sent to the verifier directly, never put on a store (VS-0030) | a relayer's or the node's key |

Nothing is encrypted to the verifier: the request travels in clear on every path, direct or through a store (the
verifier-service spec's VS-0001 and VS-0062), and `ua-rs` seals nothing for it. The assembly of verdict parts (PQP-0099) is a
pure function in `ua-rs`.

<a id="PQP-0114"></a>**PQP-0114 — What is shown before each signature** (the terms checked and then signed,
[CLI-SGN-0027](../../clients/signers-clientkeys.md#CLI-SGN-0027); every named field decoded,
[CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008)), beside §13's row of what the step reveals, with PQP-0093's wallet
rules:

| Signature | Shown, besides the struct's named fields |
|---|---|
| step 1 (`PqzAuth`) | that it is a hidden deposit into the pool of that token and chain; the amount and every fee; the payee (the payment request's recipient UA, its KEM version, `kemPkHash`, `k` and `a_k`, or "self"); under `LINEAGE` a deposit for another owner has no ragequit by the depositor alone (only the cooperative exit with the payee's proof, PQP-0030); under `NAMED_ASP` with `LINEAGE`, for another owner, PQP-0030's lock warning (Fable F10-8); under `CREATOR` that the payee's note stays revocable by the depositor; that step 2 follows unsigned; on a group UA the attesting member from its verified attestation and who can spend, recover and ragequit (PQP-0090), and on an `msig` that a pending hidden deposit is recovered from the mnemonic and the vault or backup entry `(ua, keyVersion, pqzKeyHash)` of the key version it uses, not from the mnemonic alone (PQP-0091's stated limit, CLI-SGN-0049; round-2 review P-2) |
| step 1's relayed envelope (`UAPqzPoolDepositHidden`, review U-12) | the relayer, the outer fee and its recipient, `validUntil`, `mode`; signed only when its fields rebuild the step-1 `PqzAuth` digest shown above, on a group UA the `depositDigest` of the record the verified custody attestation binds (role 1's `PqzPoolCustodyDeposit`, PQP-0112), never the attestation's `recordDigest`, which since controller call 298 is that record's hash (fix re-read of 2026-12-14, P-R1; tests: an honest group deposit's envelope signed; an envelope whose fields rebuild another `PqzAuth` refused, nothing signed; a mutant that compares with `recordDigest` killed by the honest case) |
| public deposit | the denomination, `passed`, the payee or "self", the same mode lines as step 1; on an `msig`, for this row and step 1's, a cosigner's payee is the one the verified attestation binds, shown as that member's statement (PQP-0112, controller call 298) |
| ragequit | the deposit number, the note's value, the payout (public, or a credit at `keyVersion`) to the depositor's own account, that it publishes the deposit and the note, can link the withdraw that created its change (public data), and that earlier hops may be inferable (§13). **The value of a credit** (controller call 2026-12-27, the owner may override; Codex catch-up row S2-04; BUILT `6b3138608`, UNAUDITED): with a credit the struct carries `amount` 0, so no signature holds the value shown; the proving call takes the value the person confirmed as a named field of `to.credit`, as the cooperative exit and the Zether door have it, and refuses another than the opened note's before the proof (`Argument`). Before it the call compared the note's value with itself. Test: a credit ragequit with another value, `Argument` and no proof; with the note's, proved, the control; a mutant that takes the value from the note killed |
| ASP root | the root, the token, `batch` and `nonce`, and the sequence it takes if it lands next (`aspSeq` is assigned at landing and not signed) |
| exclusion | the deposit number, `ref`, the chain word, that it voids every association proof in flight when the deposit's leaf is in the tree, and only bars the deposit's later insertion when it is still pending where `poolAssocStep() = 2` (PQP-0037) |
| payment KEM version | family 2, the version and `kemPkHash` |
| registration with payment KEM entries (owner 2026-12-02) | beside the registration's own rows, per family on: the family, version 1 and `kemPkHash`; that private receiving is on by default and may be switched off per family (then the version is registered at the first receive); that the record is public and write-once and shows that this UA holds a payment KEM key of that family, naming no token; that anyone may copy the record to any chain's registry, so switching a family off on one chain does not keep it off there once it is on anywhere; that each family on asks one more signature (a passkey: one more assertion); when the registration splits, the transactions it takes (review R5-U-2) |
| payment KEM version of a group UA (an `msig`, `0x0110`–`0x0113`, `0x0121`; controller call 87, review R5-X-3) | before any participant signs the `UAPaymentKemRecord`: PQP-0090's custody terms, that the version is derived from the seed of the participant whose wallet builds it, who alone opens and spends what is paid to it, and who can spend, recover and ragequit; that the group registers it by its explicit choice, never by default |
| published payment request (owner 2026-12-02) | the chain, the token, the version and `k`; `kemPkHash` (ZAP-0054, owner 2026-12-13): non-zero, that it names the key of that version the request was issued for; zero on a group UA (an `msig`, `0x0110`–`0x0113`, `0x0121`), that the request names no key, so a node can serve it beside another holder's genuine record of that version and a payment made on it can be undeliverable (stuck, not stolen: ZAP-0054's stated limit); that the request is public, serves every payer and payment, has no amount and no expiry, and cannot be withdrawn (write-once); that it shows everyone that this UA receives this token through the pool (review R3-X-4); that payers using it pay one address (ZAP-0052's payer-linking); under a dedicated version, the dedication it falls under (PQP-0126) |
| custody attestation | the `msig`, the member, the role and the record it attests, its named fields decoded from the record the call was given (PQP-0112: the call takes the record, never a digest); for role 1, the payee it binds, the five terms or "self" (controller call 298); for role 3, that everything paid to the published address is spent by that member alone (ruling 4's spend secret; review R3-X-2) |
| view key export (PQP-0126; confirmed, not signed) | the tier and the UA; the `check` of the bytes (all 32 bytes, 64 hex digits), and that the importing device shows the same value and must be told they are equal before it issues a request (PQP-0126, verdict P-1); in general terms, drawn from the overview's known disclosures (§12's list; owner 2026-12-02, option a: honest and general, no enumeration beyond it): an incoming key, every note delivered to or opened for the UA's addresses of its scope and, under `CREATOR`, those notes' spends and the amounts and changes of those spends and of the other steps of their lines, the line's deposit amount included (`seedLeg`, PQP-0081); a full key, all an incoming key may and the spends, changes and hidden amounts of every note this seed built or received and of their lines (on a group UA, this member's or participant's seed; Codex T-2, U-5) in every pool on every chain, past and future, and that a guessed amount of an own hidden deposit can be confirmed from it; that a public ragequit can link earlier steps of its line (controller call 141); for both, that more may be inferred from the key with public chain data; that an incoming key issues requests in the UA's name, so its holder can direct payments made on its requests away from the UA (a payer cannot check a request's address; review F-4); a per-version incoming key: its payment KEM version, the pools the wallet dedicated it to (else every pool that uses it), that its holder's device issues requests only for the pools the bytes dedicate to it and, with no such entry, watches and issues none (PQP-0126's Change of 2026-12-14), for each, from the sealed store, the dedication point (the block at which the version's `setPaymentKemKey` landed) and the earlier versions that still cover the pool's history (late dedication, PQP-0126; display data, not in the bytes, controller call 75), and that nothing delivered under another version reaches it; the shared incoming and the full key: every version of this seed, later ones included (on an `msig` UA not a version another member's seed made, controller call 70); the dedication entries the bytes carry (controller call 71); that two devices issuing requests for one UA do not see each other's `k`, so one of them issues or two payers can be handed one address (PQP-0126); the publish step, for every tier and scope (PQP-0126's Change of 2026-12-22): that the bytes import on a chain only when that chain's registry lists a family-2 payment KEM version their KEM material rebuilds (the shared incoming and the full key: at least one version this seed made; a per-version key: its own version), that the step which makes them importable there is `pqz_anon_publish_kem` on the spend handle of that seed (PQP-0116: version 1 by its first-receive row, a dedicated version by its own row; on a group UA only by the group's explicit choice, controller call 87; a public, permanent registry write, as its own row shows), that bytes exported before that step landed do not know its version, so a shared or a full handle made from them issues no request on that version's chains until a new export made after it is imported, and a per-version one issues only by the entries its bytes carry (watching goes on; PQP-0126's Changes of 2026-12-14), and, when the exporting handle's sealed store knows no registered version of the export's scope, that this wallet knows none and that, if none is registered, the bytes import on no chain until that step has landed (a notice, never a refusal of the export: PQP-0126's Change of 2026-12-22); all: that it cannot be revoked, that no withdraw is proved from it (no `ask`), and that the wallet's refusals on a view handle bind this API, not the exported bytes |
| verifier request | the class, the entry, the token, the verifier and epoch, `expiresAt` and `verdictValidUntil`, the statement and proof hashes; for `poolNoteIn` the deposit and its leaf; signed by a recipient, that it links the recipient to the withdraw before it lands (§13); for `disclose`, that the request carries the amount in clear to the verifier asked, its RPC nodes and a TLS terminator, and goes on no store (VS-0062; round-2 review P-14) |

**The verifier request's row, class by class** (2026-12-29; BUILT, UNAUDITED, in the SDK's review of an
operation, `verifier.learns`; not for a request signed for another submitter, `pqz_anon_request_auth`, PLANNED with the pool's `OFFCHAIN` landing; the facts are §13's `OFFCHAIN`
row, [VS-0062](2026-11-30-pqz-verifier-service.md#VS-0062) and the subjects of
[VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003), which stay the one place for them). Before any verdict
request is signed or sent on an `OFFCHAIN` token, one line common to every class is shown: the verifier asked, its
RPC nodes, a TLS terminator and every store the request row is put on see the whole request (the statement, the
proof, the entry's arguments, the signature) before the chain does, and keep seeing it if it never lands; they see
who asked, by the request's subject and by the network address it came from; they hold no key and learn no amount
or opening the call data does not show. **On a token of its own key without the opening that last clause is not
shown as it stands**: there the line says that the amounts stay hidden from the verifier only while it has not
recovered the holder's key of that token, which CTR-PQZ-0037 lets a dishonest verifier do from the holder's public
reactions and which the holder accepts by the acceptance of that review (PQP-0142). No screen shows "hidden from the
verifier" beside that acceptance without this condition. Then the line of the class:

| Class and signer | Shown |
|---|---|
| `transfer`, a debit from a balance, step 1 of a hidden deposit included (`pqzAuth`, the payer) | that the request names the payer's own UA as its subject and holds this payment's call data whole, so the verifier learns before inclusion that this UA makes this payment (for step 1: this deposit into the pool, by its commitment and sealed delivery), and learns it also of a payment that is then never sent |
| `poolNoteIn`, step 2 (`requestSig`, the depositor) | the deposit and its leaf (the row above); that the request names the depositor, which the deposit's record on chain names already, so the verifier learns only that step 2 is about to be sent and from which address |
| `poolRagequit` (`poolAuth`, the depositor) | that the request names the depositor and holds the deposit number and the note, which the ragequit publishes when it lands; before it lands, and if it never does, the verifier and those beside it are the only ones that know this exit was begun |
| `poolNoteOut` and the link, signed by a relayer | that the request names the relayer and never the note's owner; that it holds the spend's call data whole (the nullifier, the recipient where the form shows one, the fees), so the verifier can tie that nullifier to that relayer and to the time before inclusion; the verifier sees the network address of whoever sends it the request |
| `poolNoteOut` and the link, signed by a recipient | that it links the recipient to the withdraw before it lands (§13; the row above) |
| `disclose` | the row above: the amount in clear to the verifier asked, its RPC nodes and a TLS terminator, on no store |

A line is shown with the request it belongs to and is no field of any struct. Tests (with the SDK's lines, PQP-0118):
for each class the review of a request on an `OFFCHAIN` token holds its line and the common one, and on a
`PRECOMPILE` token neither; a relayer-signed spend's review never holds the recipient's line and the reverse.

The unsigned spends (withdraws, step A, step B, the link) are approved, not signed: the SDK's confirmation
([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)) shows the recipient, the amount (or "hidden" with its value), every
fee (`fee`, `feeB`, `feeL`) and its recipient, the relayer, the number of transactions (one; two with step B or the
link; three, PQP-0036), and under `CREATOR` the kept or passed change; for a passed change the payee (its request's
recipient UA, KEM version, `kemPkHash`, `k` and `a_k`), the change value it receives (`v − w − fee − feeB − feeL`) and that the pass
publishes a delivery (§13), and, for a hidden-deposit line on an opening token, that the payee learns the line's
deposit number and its step-1 amount through the sealed `seedLeg` (§13, PQP-0081; round-2 review P-13, pinned: that
line shown for such a pass, absent for a public-deposit line and for a token without openings); the proving call takes the shown payee and change value as named fields and refuses
(`Argument`, no proof) when they differ from the request and the change it builds. **The shown payee names the
request's key and index** (Codex re-read of 2026-12-14, A-1): `kemPkHash` and `k` are terms of every payee shown
from a request (step 1, the public deposit, a pass), compared with the request like the others. Without them a
request whose `kemPk` and matching `kemPkHash` were replaced after the confirmation would pass every comparison
and the new key's holder would open the delivery (under `CREATOR` the line with it, `seedLeg` included); a replaced
`k` would make the payee rebuild another leaf and drop the note. **The cooperative ragequit's owner
proof** (PQP-0030;
controller call 127, as the Zether anonymity spec's ZAP-0075) is approved, not signed: the owner's facade proves only
after a confirmation row naming the deposit's depositor as the payee of the whole note by payout 1 and the note's
value, and that the ragequit publishes the note's value (payout 1 is public) and nullifier and can link the withdraw
that created it (§13; Fable F9-8), no other terms; the call takes those two shown terms as named fields and refuses (`Argument`, no proof) when
they differ from the depositor of the deposit's record and the note's value it rebuilds.

<a id="PQP-0115"></a>**PQP-0115 — The signer's surface and its wrappers.** `ua-rs` exports, under its `pqz` feature and
per set (`pqz-set-<set>`): the builders and digests of every struct of PQP-0109, of `UAPqzPoolExclude` (CTR-GOV-0034) and of `PqzPoolCustody` (with role 1's `PqzPoolCustodyDeposit`), and of the registry's two payment records PQP-0112's table signs, `UAPaymentKemRecord` and `UAPaymentRequestRecord` (ZAP-0054; the portable builders `ua-rs` already has; the Zether design's Codex full read of 2026-12-14, A-3); the
signing calls of PQP-0112 and PQP-0113 on a key handle; the payment request's issuance check (PQP-0090's same-seed and
bundle checks) and the payer's checks (PQP-0092); the delivery's seal; the proving calls and the reading calls of
PQP-0112 (`poolScan`, `poolRecover`, `poolImport`, `poolLinkRead`); the view-key calls and handles of PQP-0126 (`poolViewKeyExport`, `poolViewKeyImport`); the seal and open of the SDK's own records (PQP-0112); the verdict assembly (PQP-0099); nothing else that
touches a secret (review U-3). **The payment KEM entry at registration** (owner 2026-12-02; ZAP-0054): `registration_args` takes the families on (both by default) and builds `attrs.paymentKems`, each entry version 1 of that family with its own signature under `PURPOSE_PAYMENT_KEM` (the PoP's digest does not cover it), and the split's `setPaymentKemKey` arguments from the same entry, so both forms carry one signature; for an `msig` or a group-key kind (`0x0110`–`0x0113`, `0x0121`) it builds none by default (controller call 87); tests: a FROST registration by default carrying no entry (review R5-X-3), the PoP's `registrationDigest` equal with and without entries, an entry's signature verified against its record and one over another family or version refused (the `UAUnauthorized` vector), the split's arguments byte-equal to the entry. **Built unsigned, then signed** (owner 2026-12-13; round-5 rereads P5-1, Z5-1): `registration_build` and `registration_sign` are ZAP-0076's, one definition for both families: the first builds the registration's fields, the PQZ key's hedged proof and each payment KEM record unsigned, with no signature; the second signs exactly those fields, its ownership checks input checks and not a binding to one build, as stated there (that binding is ZAP-0077's opaque value; round-6 rereads P6-1, Z6-2); a caller with no registration to sign signs the family-2 record alone, with no PoP, as stated there (round-7 reread P7-3). Round 3's `payment_kem_hash` is withdrawn. Tests, for family 2: the handle's signature count unchanged by `registration_build` with family 2 on (`registration_sign` after it as the control); the family-2 record `registration_sign` signs byte-equal to the built one, its `kemPkHash` included; a family-2 record with another `kemPkHash` or of another version `Argument`, the signature count unchanged. **The public tree calls** (controller call 68; no secret, so outside that rule): the
leaf tree's root from an ordered run of leaf pages, the association root from the `poolDeposits` pages and the
completion log, an ASP list's root, a label's membership path and the exclusion's path, each per set and `hashMatrix`
and read against PQP-0119's hash rows; the ASP calls are sparse (the Zether design's Codex full read of 2026-12-14, C-5: the same gap
here): a list's record names any position below `2^32` (PQP-0038), so its root and a path are computed from the listed
leaves and the empty-subtree hashes for every absent node, in work and memory bounded by the record count times the
depth, never by the highest position (test: a one-record list at position `2^32 − 1`, its root equal to the row and a
wrong root refused, under a fixed memory bound; a mutant that fills the gaps leaf by leaf killed by the bound); the SDK calls them and computes no hash a byte format fixes
([CLI-SDK-0001](../../clients/scaas-sdk.md#CLI-SDK-0001)). **Wire forms** (review U-10): the payment request and the off-chain resend come from
another party, so the facade takes each as named fields of fixed length and refuses by length before any parse
(`Argument`). A payment request: `recipient` (32 B), `family` (`u8`, 2), `kemVersion` (`u64`), `kemPkHash` (32 B),
`chainUid` (32 B), `token` (20 B), `k` (`u32`, at least 1: 0 is the unversioned self address `d_0`, never a request's,
refused `Argument` before any derivation), `a_k` (64 B, 8 words each `< q`), `kemPk` (1,601 B, the canonical
`0x01 ‖ ek ‖ x25519` key; controller call 64) and, only on a request offering a
hidden PQZ-account payout, `bundle`: `scope` (`u8`: 1 `registry`, 2 `offchain-shared`, 3 `offchain-token`),
`version` (`u64`), `pqzKey` (the set's key length), `pqzKeyHash` (32 B, `keyHashOf(0x0142, pqzKey)`) and, on the two
`offchain` scopes, `openKem` (1,601 B on an opening scope, absent otherwise) and `openKemHash` (32 B, zero when the
record carries no opening key), PQP-0092's hashes; a `registry` bundle has neither opening field. A
resend (PQP-0039): `chainUid`, `token`, `depositNo` (`u64`, `2^64 − 1` for a record not written by a deposit),
`leafIndex` (`u32`, `2^32 − 1` while a hidden deposit is still in the sink, as the delivery record's `uint32`; review R2-4), `kemVersion` (`u64`, the request's),
`kemCt` (1,600 B), `sealedNote` (133 B). A published request (ZAP-0054) read from the registry as storage words at the pinned
layout (review R3-C-2): the payer builds the request form above with `chainUid` the word of the registry it read,
`token` the one it asked, the record's `kemVersion`, `k`, `a_k` and that version's key (`bundle` absent), and runs the
same checks (`a_k` words `< q`, `kemPk` against the stored `kemPkHash` of the key record and, when the request
record's own `kemPkHash` word is non-zero, against that word too, `KemHashMismatch`:
[ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash), owner 2026-12-13, Codex L3L4 D-1; a zero word
adds no check); the chain-word and token check is the built
form's, when it is used to pay another pool. Before it, the published-request check (controller call 79, review
R4-X-1; ZAP-0054's payer rule): both digests rebuilt from the words read (`seq` the index read, `kemPkHash` the word read) and both stored
signatures verified over `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)` under key data whose hash is the payee's UA,
by the portable record checks `ua-rs` already has (`ua_portable::check_*`, and `check_*_current` with CTR-UA-0074's
reader rule for an `msig`), the caller passing whether its reads agreed under ARCH-POS-0015's majority option with at
least three nodes (an `msig` payee at any structure version, or one whose quorum uses an `msig` member, refused
without it; controller call 93, review R5-F-1). The key data is the one `registrationOf` returns (for
`bls12381-multi`, `0x0121`, expanded from the pointer's `ua ‖` 48-byte-limb form; for a kind that stores no key (an `msig` among them, whose `keyPtr` after an `updateMsig` holds its current structure) the blob's key data alone; controller calls 102 and 105, reviews R6-U-1 and R7-U-1), hashed whole against the id, the group key taken from inside it,
the stored key alone refused; both signatures in `requirePortable`'s form; a quorum needing an ERC-1271 member
(`NotVerifiable`) refused in every case (controller call 94, review R5-U-1). Any failure `AnonRequestUnverified`,
nothing built. A view key: PQP-0126's form. PQP-0119's delivery and derivation rows carry each form and its malformed variants (every field
one byte short and one long, a `bundle` on a note-only request). **Tests** (review U-13): each guard of this layer has
a negative that can fail, beside its positive control, and a killed mutant run through `scripts/mutant_guard.py`: the
issuance check (a `kemPkHash` of another seed, a bundle off the record, two nodes that disagree under the majority
option), the custody attestation check (PQP-0090's vectors), the custody attestation's input (Codex D-2, E-1; for each role a
record another member's seed built, handed as the record (the call takes the record, never a bare digest), refused with nothing signed: role 1 another
builder's commitment, role 2 another seed's `kemPkHash`, role 3 another seed's `a_k`; the handle's own record of each
role shown and attested as the positive control; a mutant that skips the seed check and attests the digest it rebuilds from the record it is handed killed by the role-2
case; round-2 review P-15), the display check (a shown term that differs from the
struct, PQP-0114, the envelope row included), the salt (a caller salt refused outside `vectors`), `poolLinkRead`'s
verification (in `no_oracle.rs`'s form: a crafted `(u, v)` with no proof and with the proof of another link refused on
an `OFFCHAIN` token with the key unused; the landed pair read as the positive control), the wire forms' length
checks; the kept entries (Codex A-5, C-4, D-3): two pending hidden deposits for one payee imported as replacement
openings and completed in the reverse order, each kept under its own deposit number and read after its step 2 with no
re-keying, and, in separate fixtures each reachable under PQP-0007's capacity rule (round-2 review P-15: the last leaf is not
free while a reservation is outstanding), a change delivered at leaf `2^32 − 1` with no reservation outstanding kept
under `(pool, leafIndex)`, and a pending deposit kept beside a change at a lower leaf (a mutant keying by `leafIndex`
alone loses one of the two pending entries); the box: a balance-cache box, a full handle's box given to the spend
handle of the same UA, a box of another pool and one changed in one byte each refused with nothing read,
`open_balance_cache` refusing a pool box, two seals of one content under two IVs, and a spend handle restored from the
mnemonic opening the box its first install sealed (the positive control); the view keys (PQP-0126): an export refused unconfirmed, an incoming handle's proving, signing and `poolRecover` calls and a full handle's proving calls refused (the spend handle as positive control), `poolScan` on an incoming handle returning no nullifier, a per-version import whose KEM seed is off the registered record refused, a shared import whose root rebuilds no listed version refused, the wire form's `check` (Codex A-1: an export with one word of `o` changed to another canonical word, one with its `seed` changed, one with its tier byte changed and one with a dedication entry changed, each with the genuine KEM material kept and the old `check`, refused at import; the unaltered bytes imported; a mutant that skips the `check` killed by the `o` case; and the substitution with `check` recomputed, verdict P-1: an export with `o` replaced by another canonical word, the KEM material genuine and `check` recomputed over the changed bytes, imports, and the `check` returned beside its handle differs from the one the export's row showed, while the genuine bytes return the shown value, the positive control), `view_key_fields_by_tier` (PQP-0011's G2: the three exportable forms' exact fields against independently expected values, the spend handle as issuer and control; Codex T-11, Fable F9-3), and PQP-0090's two-seed `msig` with member A's shared key imported: A's versions covered, B's shown outside the key (controller call 70), a full handle exporting the incoming tier and refused the full one from an incoming handle; the keys by scope (review Z-1): a per-version key opens nothing delivered under another version, the shared key opens both; the dedication entries carried through an export and an import byte for byte, a scope-1 entry for another version refused (the dedication refusals are the SDK's, PQP-0116; review R2-X-2); `poolScan`'s version binding (review R2-X-1): a note for an `a_k` of version `v` delivered under version `w` fails the leaf check and is dropped (the same note under `v` as positive control), and one `k` under two versions gives two addresses; published requests (owner 2026-12-02): the issuance check before
signing a `UAPaymentRequestRecord` (a request whose `a_k` comes from another seed refused, the own one signed), a
published request for token A refused when paying token B, a stored `kemPk` that does not match its `kemPkHash`
refused (the matching record paid); the request's own `kemPkHash` (ZAP-0054, owner 2026-12-13; a two-seed group UA
with two genuine family-2 records A and B for one version): a request naming key A read with key B's record refused
`KemHashMismatch`, nothing built (red before the check), the same request read with A's record built (the positive
control), a request with `kemPkHash` zero read with either record built as before the field (the stated limit,
shown), the request digest of a zero and of a non-zero word against `payment_request.json`, the wallet's own request
signed with its key's hash and with zero on request, another hash refused by the issuing handle, an `msig` cosigner signing a record whose `kemPkHash` is zero or the version's registered hash (another member's key) and refusing any other; the published-request display of a group UA's request with `kemPkHash` zero showing that limit, the same request with the word set showing the key's hash instead (the control); the role-3 custody attestation (PQP-0090's vector: another request digest, another
member's version, refused; review R3-X-2; a member's own role-2 attestation handed for another's version refused
against the kept one, review R4-X-2); the published-request check (ZAP-0054's vectors, review R4-X-1): a substituted
`aK`, a substituted `kemPk` with its matching hash and key data of another UA, each refused beside the honest read, an
older genuine request verified (the residue), a version-0-tagged record of an `msig` at current version 1 read from one node refused and an `msig` never updated
refused without agreement, verified with it (review R5-F-1), a genuine version-0 record that landed before an
`updateMsig`, read with agreement, verified (review R6-T-1), a MuSig2 payee verified from its full key data and
refused with only `Q`, a quorum needing an ERC-1271 member refused (review R5-U-1), a `bls12381-multi` payee verified
(review R6-U-1); the dedication count
(review R4-U-1): 1,024 entries accepted and 1,025 refused, at export and at import; a list with two versions for one
`(chainUid, token)` and one with one version for two tokens of one chain and one with one version for a pool on each of two chains refused at import (review R4-S-1); the pool reads (Codex A-4, A-6, A-7, A-9): a fresh auditor reading a hidden payout from the pages alone (after an auditor replacement whose two auditors hold equal key versions, a node serving no logs: the payout of its own epoch read, the other epoch's skipped by the record's `auditorEpoch` with no secret used, S-5) and a link on a `PRECOMPILE` token from the pages alone, a node serving no logs, and a link on an `OFFCHAIN` token from the pages with the retained proof and `ctx` of PQP-0036 (round-2 review P-15: without them it stays unread); the sink read: a genuine sink credit read; an altered `O_a`, a non-zero recipient slot on a sink credit, and an ordinary credit with a zeroed recipient opening each unreadable; `poolLinkRead` before the verifier is ready and after a failed self-test, on a build without `test-hooks`: the fault refusal, the key unused; then the landed pair read; a requested and an unsolicited delivery at one `k` under two versions told apart by the returned version; the displays and wire forms (Codex A-3, D-5, D-6): a withdraw whose change payee alone was replaced after the confirmation: no proof; the same with the request's `kemPk` and its matching `kemPkHash` alone replaced, and with its `k` alone replaced: no proof each, the prover-call count 0, the unchanged request proved as the control, and a step 1 with each of the two replaced not signed (Codex re-read of 2026-12-14, A-1); a replacement opening imported for an unreadable pass and for an unreadable hidden delivery: the deposit number and `β` returned, on the spend handle the nullifier too, on an incoming handle no nullifier, and never `ρ` or `seedLeg` (A-3); a full export of a UA with no family-2 version: the limit shown, the import refused; after one publication, imported; a request, a published record and a delivery with `k = 0` each refused, `k = 2^32 − 1` taken; a derived member's custody attestation in the membership-style wrapper refused (Codex A-11). `ua-rs`'s derivation and delivery vector tests also run on wasm32 under Node, through the harness of the
FN-DSA gate ([CLI-UAL-0066](../../clients/ua-libraries.md#CLI-UAL-0066)). Every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`,
`ua-dart-frb`) adds the builders, digests and signing calls beside its PQZ calls (a facade adds custody and the ABI, no
cryptography, [CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006)) and reads PQP-0119's typed, derivation and
delivery rows in its test. An app does not bind `ua-rs` directly: it reaches these calls through the SDK's generated
bindings (UniFFI, `flutter_rust_bridge`, [CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012); PQP-0125).

**Change (owner 2026-12-09): every wrapper carries the full pool surface.** `ua-py`, `ua-go`, `ua-cs`, `ua-qt` and
`ua-dart` each offer every pool call of this rule, as `ua-c`, `ua-cxx` and `ua-dart-frb` do. No wrapper answers "no
entry point" for a pool list, so each reads every pool row of PQP-0119, the refusal lists included
([RFP-0004](2026-12-08-refusal-parity.md#RFP-0004)). `ua-dart`, which links no native code, implements the signing,
the derivations and the delivery in Dart: cryptography in a wrapper, the owner's exception to the clause above for
this wrapper alone. Its implementations read the same rows through their own readers, each with a red-first test and
mutants.

**Change (owner 2026-12-14): no secret in Dart.** This replaces the last two sentences of the Change of 2026-12-09
(`ua-dart` implementing the signing, the derivations and the delivery in Dart). `ua-dart` builds in Dart each pool struct of this rule (the structs of PQP-0109, `UAPqzPoolExclude`, `PqzPoolCustody`
with its role-1 record, and the two payment records PQP-0112's table signs, `UAPaymentKemRecord` and
`UAPaymentRequestRecord`, public records whose rows are `smartcontracts/vectors/ua/payment_request.json`; the Zether design's Codex full read of 2026-12-14,
A-3: "for each signing row" below had no Dart builder for those rows),
both digests of each, and the display check (each shown term against the struct's decoded named field; a differing
term refused, no digest returned), and nothing else of the pool. No seed, no value derived from it, no KEM secret
and no signing key lives on the Dart heap: the derivations, the payment KEM key, the delivery's seal and open, the
creator memo and every signature are made by `ua-dart-frb`, in Rust, through `ua-rs`, where a secret stays
Rust-owned and never crosses the bridge's codec ([CLI-UAL-0005](../../clients/ua-libraries.md#CLI-UAL-0005)). It
follows that `ua-dart` has no proving call and no reading call that decrypts: both need derived secrets. The same rule holds for the Zether pool (ZAP-0076). So
`ua-dart` carries no cryptography over a secret, and the clause it was excepted from holds for it again. For
`ua-dart` alone, a list of PQP-0119 whose call it does not have answers "no entry point", naming `ua-dart-frb`'s
reader: the one exception to "no wrapper answers 'no entry point' for a pool list"; its builder, digest and display
rows keep readers of their own, each with a red-first test and mutants. Tests: every typed row's typehash and
digests built in Dart, byte-equal to `clientkeys`' rows; per display row, the equal terms and one differing term;
for each signing row, the signature `ua-dart-frb` returns verifies over the digest `ua-dart` built from the same
named fields; the package exports no call that takes, returns or derives a secret (a seed, a derived key, a KEM
secret, a signing key) and none that signs, derives, seals, opens or proves; mutants on a builder, a digest and the
display check.

**The same Change: the pool's calls in Dart, and the web** (owner 2026-12-14, stated directly). (1) `ua-dart`
neither proves nor reads the pool: this is the owner's ruling, not only what follows from "no secret in Dart".
(2) On the web, for a JS client and for Dart compiled to the web alike, the pool runs through `ua-rs` compiled to
wasm: the wasm-bindgen browser binding of `ua-rs`, PLANNED
([ua-libraries](../../clients/ua-libraries.md#wasm-browser-binding)), which Dart reaches through
`dart:js_interop`. `ua-dart-frb` has no web build (its `SecretBytes` needs `dart:ffi`), so on the web that binding
stands where `ua-dart-frb` stands elsewhere; beyond `ua-dart`'s public builders, digests and display check there
is no pure-Dart cryptography and no pure-Dart prover. (3) On the web a secret stays in the wasm linear memory
behind an opaque handle, and only public data crosses the JS or Dart boundary, in line with `ua-dart-frb`'s
Rust-owned `SecretBytes` rule of 2026-11-06 ([CLI-UAL-0005](../../clients/ua-libraries.md#CLI-UAL-0005)). The
binding stays PLANNED: this names where the pool runs on the web and builds nothing, and whether a pool proof fits
a browser is not claimed (the bindings spec's §28.10). The same holds for the Zether pool (ZAP-0076).
