# Zether anonymity: the signer layer (`ua-rs`)

**Status:** BUILT on branch `zether-pool-l3-build` (plan [2026-12-09-zether-anonymity-l3](../plans/2026-12-09-zether-anonymity-l3.md)
Tasks 1-26, 2026-12-16; the component doc: [ua-libraries](../../clients/ua-libraries.md), "The Zether pool's signer layer");
the round's CI matrix and review (Task 28) pending; **UNAUDITED**. One layer of the Zether anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings, security,
privacy (§12), the vectors (§14) and the controller calls. Rule ids and section numbers are the design's, unchanged.
Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** the [contract](2026-11-30-zether-anonymity-contract.md)'s statement and signed structs
  with their type strings (§5), `PURPOSE_ZETHER_POOL`, the payment KEM record (ZAP-0054) and the delivery record (ZAP-0055);
  L0's ([core](2026-11-30-zether-anonymity-core.md)) circuits, links and transcripts through the pool crate `zether-pool` (and `zether-prover` for the transfer)
  (ZAP-0073); the vectors (ZAP-0079).
- **Offers (the layers above):** the derivations of ZAP-0053 inside the key worker, the view keys of ZAP-0087 (three tiers, export, import), proving through its `zether` facade
  with witnesses that never leave it, the signatures of ZAP-0074, the sealing and opening of ZAP-0054 and ZAP-0055, the terms
  shown before each signature (ZAP-0075), and the calls every `ua-*` wrapper exposes (ZAP-0076).
- **Build when:** L2, the contract layer, is merged (ZAP-0071).

## 13. Seed derivations (part of §13; SPECIFIED)

<a id="ZAP-0053"></a>**ZAP-0053 — Seed derivations** (`ua-rs`, the one signer, for the SDK; one rule for every client; spec review F-7; byte names of ZAP-0070; layer split 2026-12-01: derived in `ua-rs`'s key worker, ZAP-0074).
`poolSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.zether-pool.v1", info = "scaas.zether-pool.1" ‖ ua (32), L =
32)`, one per UA that deposits or receives in the pool, of any kind (Codex ALL-11): the depositor UA of a deposit (the
Zether UA of a hidden deposit, the registered SIGNING UA, the `msig` or the native id of a public one (a native id is
unregistered and signs with its own key, ZAP-0066; Codex L3L4 A-1), CTR-ZTH-0051) and the recipient UA of a payment
request; its own branch: never derived from or into a signing, Zether, BLS or KEM key (controller call). **A group
signer** (`msig` depositor): the note's secrets come from the BIP-39 seed of the member wallet that builds the deposit,
keyed by the `msig`'s UA id; that wallet alone holds and recovers them (the other members authorize the deposit and its
ragequit by their signatures and hold no opening), and it says so before building. The same holds for a group-key
UA (MuSig2, FROST, `bls12381-multi`) that receives: its payment KEM version is derived from the seed of the
participant whose wallet builds it, so it carries none by default and is registered on the group's explicit choice
after these terms are shown (ZAP-0054's wallet rule; controller call 87, review R5-X-3). Since withdraw authority is the spend
secret alone (ruling 5), that member can also withdraw a self-deposit's note alone (Codex RR-8). **A group-key UA that
deposits** (a SIGNING kind, so a public depositor; Codex L3L4 E-5) is the same case: the note's secrets come from the
seed of the participant whose wallet builds the deposit, who alone holds its opening and alone can withdraw a
self-deposit's note. Its participants have no member key on chain, so no custody attestation can name the builder:
each participant's wallet shows these terms, and the builder's name as a statement of the proposal that is not
verified, before it contributes to the group's signature (ZAP-0075). **Custody attestation**
(Codex R2-3; controller call 42): a cosigner cannot infer the building member from `kemPkHash` or a public deposit's
`rightPair`, so a proposal's member name is not evidence. The building member signs, off chain and as itself (a
native member the typed digest, a UA member `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`; Codex L3L4 A-11),
`ZetherPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` under
the registry's portable domain: `role` 1 a deposit with its payee (`recordDigest` the hash of the typed record "Role 1 binds the payee" below gives, which holds the deposit's signed digest, §5), 2 a payment KEM version
(`recordDigest` the `UAPaymentKemRecord` digest, ZAP-0054), 3 a published payment request (`recordDigest` the
`UAPaymentRequestRecord` digest, ZAP-0054). **The member attests a record it built, never a digest it was handed**
(Codex L3L4 E-2): the attesting call takes the record's named fields (role 1 the prepared deposit: its signed struct, the payee's
request it was built on or none for self, and its delivery; the `UAPaymentKemRecord`; the `UAPaymentRequestRecord`),
rebuilds `recordDigest` itself, shows the decoded record (ZAP-0075) and signs only when its own seed built what the
record commits to: role 1, the deposit's `rightPair` rebuilt from this seed (the `ρ` of this rule for the owner the
display names, own `a_0` or the `a_k` of the given request) and its `deliveryHash` rebuilt from the given delivery,
both equal to the struct's (round-2 review Z-5: the struct alone names no payee); role 2, `kemPkHash` the hash of the key this seed's root gives for that version (ZAP-0054); role 3, the
same-seed check below (`a_k` and the version's key from this seed). Any other record is refused (`Argument`, nothing
signed). **Role 1 binds the payee** (Codex full read of 2026-12-14, C-1; controller call 298): the deposit's struct
names no payee, and a cosigner can rebuild neither `rightPair` nor the delivery's recipient, so with the signed
digest alone as `recordDigest` a proposal could show a cosigner another payee's valid request beside the same deposit
and attestation. Role 1's `recordDigest` is therefore the struct hash of
`ZetherPoolCustodyDeposit(bytes32 depositDigest,bytes32 recipient,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes32 aK)`:
`depositDigest` the deposit's signed digest (§5), then the five payee terms of ZAP-0075 as the request the deposit was
built on carries them, all five zero for a self-deposit. The attesting call builds it from the request it checked
`rightPair` against; `ZetherPoolCustody`'s own type string and roles 2 and 3 are unchanged. The cosigner's check
rebuilds it from the deposit it is asked to sign and the payee it is about to show (the proposal's request, or self),
so a request replaced in the proposal alone is refused (`CustodyAttestationRefused`, ZAP-0077), and the payee a cosigner
shows is the attesting member's signed statement, never the proposal's text. A stated limit: it is that member's
statement and no more, since no cosigner can open `rightPair`; a building member that attests one payee and builds for
another is not caught by the check, and its attestation names it. **A second stated limit: the building member
attests as itself, with one key.** A member that cannot sign the custody record alone (a nested `msig`, a group-key
member, a native member of a kind other than `evm-eoa`) therefore cannot be the builder of a deposit, a payment KEM
record or a published request: the attesting call takes one signer and refuses a key with no member id, and a
cosigner's check verifies under one key only. Such a group builds through another member.
A cosigner's wallet approves the `msig` deposit, KEM record or published
request only with an attestation that verifies under that member's key (a UA member: its registered key; a native
member, which has no registry record, CTR-UA-0006: its own address, over the typed digest; Codex full read A-4), names a member of that `msig`, and
carries the `recordDigest` of the record it is asked to approve (role 1: rebuilt with the payee it shows, above; roles
2 and 3: the exact digest it is asked to sign); the member it shows comes from the verified attestation, never from the
proposal text. For a published request (role 3) it also refuses an attestation whose member is not the one that made
the request's KEM version: the member named by the role-2 attestation this cosigner kept in its sealed store when it
approved that version (ZAP-0078), and only while that kept attestation's `recordDigest` is the digest of the record
now registered for the version, rebuilt from the `kemPkHash` the registry holds (read under the decryption-read rule):
two members can each propose a record for one version and one lands (write-once, `UAKemVersion`), so an approval kept
for the proposal that lost is no evidence and counts as none kept (Codex L3L4 E-3); never one handed with the request, since any member can sign a role-2 attestation
naming itself for any registered version; a cosigner that kept none for that version (one that joined later, or a
restored device) shows "the version's member is not verified" and approves nothing by default (controller call 83,
review R4-X-2). Another member's `a_k` under that version yields notes nobody opens and rebuilds, funds lost, not
stolen (review R3-X-2). The display states apart who can spend (a self-deposit: the attesting member
alone, by its spend key; a deposit for another owner: the payee; a published request: the attesting member alone, for
everything paid to the published address, ruling 5) and who can recover or ragequit (the `msig` authorizes a ragequit by its threshold; the
attesting member's wallet alone holds the opening and the creator memo key). Vector: cosigner B receives the correct
transaction with the proposal naming member C while A attested: B shows A; an attestation naming C signed by A, and
one bound to another record digest, are refused; for role 3, one bound to another request record's digest, and A's
attestation for a request under a version B made, are refused (review R3-X-2), and so is B's role-3 attestation for a
request under A's version handed with B's own role-2 attestation for that version, the cosigner holding A's
(review R4-X-2); a cosigner holding no role-2 attestation for the version shows its member as not verified; A and B
each proposing a record for one version, the cosigner having approved A's: with B's landed, A's role-3 attestation is
refused and the member shown as not verified, with A's landed it is accepted (Codex L3L4 E-3); an attesting call over
a deposit, a KEM record and a request another seed built, each refused with nothing signed, the own ones attested
(E-2); role 1's payee (C-1): cosigner B handed A's deposit built for payee X with A's attestation and, in the proposal,
payee Y's valid request, then "self": each refused, nothing approved; with X's request approved and X shown (the
control); a self-deposit's attestation, its five terms zero, approved as self and refused beside any request; each of
the five terms changed alone refused; a mutant that leaves the payee terms out of the rebuilt record killed by the
swap; a native member's attestation verified against its address, one signed by another address refused (A-4). Field elements: `F_s(info) =
OS2IP(HKDF-SHA256(ikm = s, salt = ∅, info, L = 64)) mod r` (64 bytes as CTR-ZTH-0030, so the bias is negligible);
on a result 0, `u32be(c)` is appended to `info`, `c` from 1 up, until it is non-zero; a vector at each. **Three
branches per token** (owner 2026-12-02, the overview's ruling 14, option O4): `poolSeed` itself is the spend key's,
`fvkSeed = HKDF-SHA256(ikm = poolSeed, salt = ∅, info = "SCAAS-ZAP-FVK-V1" ‖ chainUid ‖ token(20), L = 32)` the full
view branch, `ivkSeed = HKDF-SHA256(ikm = fvkSeed, salt = ∅, info = "SCAAS-ZAP-IVK-V1", L = 32)` the incoming one; so a
view key is per token (Q3). The spend secret `ask = F_poolSeed("SCAAS-ZAP-ASK-V1" ‖ chainUid ‖ token(20))`; the
nullifier key `nk = F_fvkSeed("SCAAS-ZAP-NK-V1")`, one per UA, token and seed (ZAP-0028; Codex T-2, Fable F10-4); the diversifier `d_0 =
F_ivkSeed("SCAAS-ZAP-ADDR-V1" ‖ u32be(0))` for own notes and, for a receiving address `k ≥ 1` (gap limit 20 per
payment KEM version), `d_k = F_{ivkSeed_v}("SCAAS-ZAP-ADDR-V1" ‖ u32be(k))` with `ivkSeed_v = HKDF-SHA256(ikm = ivkSeed, salt = ∅, info =
"SCAAS-ZAP-IVK-VER-V1" ‖ u64be(kemVersion), L = 32)`, the incoming branch of that payment KEM version (owner
2026-12-02, review Z-1): the address `a_k =
hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d_k)` (ZAP-0028's key chain) is bound to the payment KEM version it is
issued with (spec review R-6). Every other value below is derived over `fvkSeed` (`F_fvkSeed`, or HKDF with `ikm =
fvkSeed`). The gap limit binds issuance only (the
next unused `k` a request may name); a delivery seals its `k` (ZAP-0055), so an opening never searches and never refuses
a sealed `k` for its size (review U-11). The payment request's recipient UA is
the UA whose `poolSeed` derives `a_k`, and the KEM record it names is that UA's own `zether-pool` record (ZAP-0054), so a
wallet with several UAs knows which seed rebuilds the leaf. **One seed for both** (Codex RR-8): the request builder
derives `paymentKemSeed` for that UA and version from the same BIP-39 seed as `a_k`, rebuilds the KEM public key and
issues the request, carrying that key (`kemPk`, controller call 64 as restated by the owner 2026-12-02: the payer
reads nothing secret of the payee and may read its public records), only
when its `keccak256` equals the registry's `kemPkHash` for `(ua, 1, version)`; a **published request** (ZAP-0054, owner
2026-12-02) passes the same check, and the version's dedication (ZAP-0087), before the wallet signs its
`UAPaymentRequestRecord`, its `seq` the token's current `paymentRequestCount` (ZAP-0054) and its `kemPkHash` by
default the hash of that rebuilt key ([ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash)'s optional
field, owner 2026-12-13: the issuing handle signs a zero one only when the caller asks for it, and no other value;
an `msig` cosigner, which signs the record the issuing member built, accepts zero or the hash of the version's
registered record and refuses any other); so for an `msig`
UA only the member whose seed made that KEM version issues its requests, and the member that opens a delivery also
rebuilds its leaf. On a view handle (ZAP-0087) the version's KEM seed comes from the export (a per-version key's seed,
or derived from the carried root) and `a_k` from the handle's `o` and `ivkSeed_v`; the check is unchanged. Vector: a two-member `msig` with two seeds, member A's KEM version published, member B's request for
it refused, A's accepted and its note recovered by A after a restore. **A deposit's `ρ`** (Codex ALL-12): `ρ = F_fvkSeed("SCAAS-ZAP-RHO-V1"
‖ chainUid ‖ token(20) ‖ u8(source) ‖ u64be(nonce) ‖ salt (16) ‖ Fr32be(owner))`, `source` and `nonce` the label's
(ZAP-0024), `owner` the leaf's `a` (own `a_0`, a payee's `a_k`), `salt` 16 fresh CSPRNG bytes per build, never
reused by a rebuild (hidden: `t.salt`, which CTR-ZTH-0030 already draws fresh per build, kept in `R`; public: the entry's
`salt`, kept in its record); so a deposit rebuilt for another payee at the same nonce, even with a repeated salt, has
another `ρ`, and the first payee, who saw the first build's delivery record, cannot compute the second's. Under
`LINEAGE` a change note's `ρ′ = F_fvkSeed("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token(20) ‖ Fr32be(nf))`; under `CREATOR` `ρ′ =
hash2(RHO, ρ, 0)` for a passed note (ZAP-0033), else `ρ′_free = F_fvkSeed("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token(20) ‖
Fr32be(nf) ‖ Fr32be(owner2))`, `owner2` the change leaf's owner: `a` for own change, the payee's `a_k` for an in-pool
transfer (spec review R2-2: an attempt that does not land published its delivery record to its payee; a retry of the
note to another payee has another `ρ′`, so the first payee cannot follow the second's note); the creator memo key
`HKDF-SHA256(ikm = fvkSeed, salt = ∅, info = "SCAAS-ZAP-CREATOR-MEMO-V1" ‖ chainUid ‖ token(20) ‖ Fr32be(leaf), L =
32)` (ZAP-0055).

**Recovery from the seed and state alone**, by the reads of ZAP-0056 only (ordered whole pages and the wallet's own UA;
Codex ALL-1). (1) Own deposits: for each own counter (the `sendCounter` history, a pool deposit marked by `R`'s receiver
key `Y_t1 = H_pool` on both disclosure paths, and on commit-reveal also by the memo's `toUA_1 = 0`, ZAP-0015 (7);
`poolNonce(ua)` of a public depositor UA), compute the label and find it in the `poolDeposits` pages (its record gives
the leaf index); rebuild `v` (hidden: `R` by `entryRef`, the wallet's own transfer record, `v` from the memo on
commit-reveal, CTR-ZTH-0050 (by the pool branch of the transfer recovery: the one receiver key equals `H_pool` and the
memo's `toUA_1` is 0, in place of the ordinary `ua_of(Y) == toUA` comparison, which the sink fails; the record rebuilt
from the opened values equals the stored `R`; Codex L3L4 D-4), and from the full record otherwise, `C_out − s·H_pool = [v]G` with `s` rebuilt from the seed
and `R`'s salt, CTR-ZTH-0030, as the sender's recovery of any full-record transfer; spec review R-10; public: the
denomination), the owner (own `a_0`; under `CREATOR` for a deposit for another owner, `a ‖ passed` from the
creator memo, which the wallet finds by opening each delivery record's memo for that record's leaf, one AEAD each;
spec review A-7), then `ρ`, and check the leaf in the leaf pages. **An outgoing deposit** (Codex U-3, Fable F10-1;
controller call 146): under `LINEAGE` a deposit whose leaf does not rebuild with `a_0` is a deposit for another owner
(no creator memo under `LINEAGE`, ZAP-0055, and its `ρ` takes the payee's address, so the seed cannot rebuild it); it is
restored by its public identity, the label, the value and the record's leaf index, its payee (UA, request, address)
and its opening from the sealed store when present, else `unknown`; it is not a read fault (the leaf is state, read
under the decryption-read rule); under `CREATOR` the payee's address and the opening come from the creator memo and
the payee's UA and request from the sealed store, else `unknown`; no byte format changes. **A group UA's deposits**
(an `msig` or a group-key UA; Codex L3L4 A-2): the depositor UA's counters are shared by every member's or
participant's seed and a deposit record names no builder, so a deposit this seed cannot rebuild, of which its sealed
store holds no record and (under `CREATOR`) whose creator memo does not open under its key, is **unattributed**: this
seed's own outgoing deposit whose record went with the device, or another seed's deposit, its self-deposit included.
It is restored by its public identity only (label, value, leaf index), shown as unattributed, never as this wallet's
outgoing payment, and stays outside its history and balance. **A full handle and an own hidden deposit** (Codex L3L4
D-5): the full handle lacks the hidden amount `v` (ZAP-0087), so under `LINEAGE` it cannot rebuild the leaf of a
hidden deposit of its UA and cannot tell a self-deposit from an outgoing one by the rebuild; the delivery record does
not decide it either (a self-deposit may carry a dummy). Such a deposit is **own or outgoing, undetermined** until its
nullifier under the handle's `nk` at the record's leaf index is in the spend pages (then own, followed as (2)), or the
handle's box or the sealed store holds its record. (2) Each note's line,
followed only with its owner's nullifier material (Codex T-3): under `LINEAGE` the owner's `nk` (the spend handle or a
full key of the owner's seed), so an outgoing deposit is not traversed by its depositor, which lacks the payee's `nk`
and for which an unmatched nullifier would prove nothing; under `CREATOR` the line's `ρ`. Each part follows the seed's
role (ZAP-0028; Codex U-5): the deposit's reconstruction the building seed, the delivery's opening the seed whose KEM
version it was sealed to, the traversal the seed that holds its nullifier secret: under `LINEAGE` the note owner's `nk`, under `CREATOR` the line's `ρ` (its builder and each holder of a delivery), so a deposit member B builds on member A's
request is B's outgoing deposit and A's received note. Compute its `nf` from `nsec`
and the index and find it in the `poolSpends` pages (ZAP-0008), its kind read:
the change leaf, `v′ = v − w − fee` with `w` from the record (kind 1) or `w = wMemo − hash2(WMEMO, nsec,
changeLeaf)`, `changeLeaf = leaves[changeIndex]` from the pages (kind 3, ZAP-0064); the owner first (`a`, or for a `CREATOR` in-pool transfer the creator memo of the change leaf's
delivery record), then `ρ′` per the rules above (under `CREATOR` it takes the owner); until a ragequit or a note whose nullifier is not in the spend pages, the line's
live note. A zero change is a note like any other (ZAP-0021 inserts it, and a zero-value withdraw spends it and inserts
the next), so the traversal goes through it and never stops at a value of 0 (Codex full read of 2026-12-14, A-2).
**Where a `CREATOR` line ends for a seed** (ZAP-0028's continuation rule, controller call 157; Codex L3L4 A-3): the
traversal goes on to a successor only when its `ρ′` can be derived (a chained `hash2(RHO, ρ, 0)`, or a `ρ′_free` of
this seed's own `fvkSeed`) or its opening is held. Past a spend whose change took another seed's `ρ′_free` (the holder
of a `passed = 0` delivery spending it) the line is **followed to its last known opening**: the verified history is
kept, that spend is shown by its record's public values, and its successor is `not followed`, a result of the
recovery and not a read fault. (3) Received notes and validated imported openings: ZAP-0056's scan and ZAP-0054's import, a spent one followed as (2)
(spec review A-6); received
hidden credits from the `poolSpends` pages, kind 3 records whose `Y_rcpt` is the
wallet's key, opened as any incoming
transfer (the aggregate `pending` does not give them apart after a roll-over), the amount by the Zether account's read
key (the spend handle) or from a spend the handle reads (its own hidden withdraw's `w` by `wMemo`); a view handle holds
no account read key, so a credit paid from an unrelated note shows with its amount `unknown` (Codex U-13; controller
call 150). Every pool amount found by a discrete log (a full-record deposit's `v`, a received credit, an auditor
copy of a deposit or credit) is held to the device's bound of CTR-ZTH-0019: above it the call returns the record with the amount `above
bound` (the prover's `DecryptBound`), apart from `absent`, `unknown` and 0, and the record is kept (Codex L3L4 D-10).
A test on a fresh install recovers, on a
BUNDLE and a COMPACT token: a hidden deposit, two partial withdraws (one of them hidden-amount) and a ragequit; a
received note after one partial withdraw; under `CREATOR` a deposit for another owner, the payee's partial withdraw and
the creator's ragequit of the change; under `LINEAGE` a deposit for another owner on a private third-party request,
restored from the seed alone: shown outgoing with its label, value and leaf index, the payee `unknown`, no read fault
(Codex U-3, Fable F10-1); member B's deposit on member A's request of a two-seed `msig`: A's restore finds and follows
it, B's shows it outgoing where B's sealed store or (under `CREATOR`) its creator memo attributes it and unattributed
from the seed alone under `LINEAGE`; each member's own self-deposit is unattributed in the other's restore, never
outgoing, and a genuine outgoing payment of B with its record kept is shown outgoing beside them (Codex U-5; Codex
L3L4 A-2); under `CREATOR` an unpassed delivery built by one seed and spent by another: the builder's restore follows
the line to that spend and stops there, successor `not followed`, no read fault, while the spender's follows its
change (A-3); on a full handle under `LINEAGE` an unspent hidden self-deposit with a dummy delivery beside a hidden
deposit for another owner: both undetermined, the first shown own once its nullifier is in the spend pages (D-5); a hidden credit
from an unrelated note: its amount recovered by the spend handle and `unknown` on the full pool handle alone (Codex
U-13); a public deposit by a non-Zether SIGNING UA for another owner under `CREATOR`,
its opening recovered after reinstall (Codex ALL-11); a native id's public deposit, its restore and its ragequit by
the same wallet (Codex L3L4 A-1); a hidden credit received before a roll-over; the pool branch of the transfer
recovery on a COMPACT token as control, refused with a wrong marker and with a changed ciphertext (D-4); an amount at
the device's bound recovered and one above it returned `above bound` with its record kept (D-10); a full withdraw
followed by a zero-value withdraw of its zero change: both spends in the recovered line and the second change its
live note, of value 0, and an unspent zero change shown as the live note (A-2; a mutant that stops the traversal at a
zero change killed by the first). The test's node
serves no logs and records every request; ZAP-0056's privacy check runs on that record.

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S2-01; BUILT
`ce93dc85a`, UNAUDITED): an `msig`'s signer holds the custody check itself.** Above, a cosigner's wallet
approves an `msig`'s KEM record or published request only with the building member's attestation. The three calls that
sign them (`sign_group_kem_record`, `sign_group_request`, `cosign_payment_request`) took none: the check was their
caller's, and a caller that left it out got a signature. New: for an `msig` each of the three signs only once the
cosigner's check (`custody_check`) has verified, in the signer, the building member's attestation for the record it is
asked to sign, as a deposit's cosign does. The attestation is of this `msig` and of the record's role (2 a KEM record,
3 a published request), names a member of the `msig`, and carries the digest the call rebuilds from the record. For
role 3 the check is the one above, unchanged: the member must be the one of the role-2 attestation this cosigner kept
for the version, and with none kept the member is not verified and nothing is signed. No attestation, one that does
not verify, or one of another role, `msig` or record: `Argument`, nothing signed. The handle's own
`sign_payment_request`, as an `msig` member, takes no attestation: it holds the seed the attestation speaks for and
signs on its seed check; the rule covers the three calls of a signer that does not hold it. This family's calls ask
what its own `custody_check` asks, so no statement on the caller's reads, which the PQZ family asks for a request
(PQP-0090's Change). A group-key UA (MuSig2, FROST, `bls12381-multi`) has no member slot on
chain and no custody record: its participants sign as before, on the shown custody terms. One rule for both pools
([PQP-0090](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090)'s Change of the same day). Tests, for each call: no
attestation, one that does not verify, one of another role, of another `msig`, of another record, each `Argument` with
the count of signatures unchanged; role 3 with an attestation by a member other than the version's, nothing signed;
the matching attestation signed, the control; a `bls12381-multi` participant on the shown terms signed as before.
Mutants: the check left out, in each call; the role not compared; the digest not compared.

<a id="ZAP-0087"></a>**ZAP-0087 — View keys: tiers, export, import, custody, restore** (owner 2026-12-02, the overview's
ruling 14, option O4 of [2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)). One UA's pool
keys on one token in three tiers, each a handle of the key worker. Each tier's material is the core's (ZAP-0028,
controller call 118 of the PQZ anonymity spec's §17; its consequence table and this table's former "Computes" column
withdrawn by the owner 2026-12-02, option a): any inference from it plus public chain data and the deliveries and
openings it can decrypt is possible; the spec claims nothing further. The last column is what the API refuses, a
handle restriction that binds this API, not the exported bytes:

| Tier | Holds | Derives (ZAP-0053, ZAP-0028) | The API refuses (handle) |
|---|---|---|---|
| incoming (1) | `o`; shared (scope 0): `ivkSeed` and the family-1 payment KEM root (ZAP-0054); one version `v` (scope 1): `ivkSeed_v` and that version's KEM seed | shared: `d_0` and every `ivkSeed_v`, `d_k`, `a_k` on that token of the versions made from the exporting seed, later ones included; one version: that version's `d_k`, `a_k` | a nullifier, `ρ`, proving, signing but a published request's (below), an export above its tier |
| full (2) | `fvkSeed`, `ak`, the KEM root (so the shared key's reach on other tokens) | adds `nk`, `o`, `ivkSeed`, `ρ`, `ρ′`, `wMemo`'s masks, the creator memo key | proving, signing but a published request's (below) |
| spend | the BIP-39 seed and the UA: `poolSeed` and, beside it, the payment KEM root (a sibling derivation from the BIP-39 seed, ZAP-0054's path; Codex S-5) | every value of ZAP-0053 | — |

A view key is per `(chainUid, token)` (Q3): every branch below `poolSeed` takes both. **Two incoming keys** (owner 2026-12-02, the overview's ruling 14; review Z-1): the address
branches are per token, the payment KEM keys per UA and version (ZAP-0054), so `d_k` (`k ≥ 1`) derives from `ivkSeed_v`,
the incoming branch of the payment KEM version `v` the address is issued under, and the KEM keys from one root per UA.
The **shared** incoming key (scope 0: `ivkSeed` and the KEM root) covers every version made from the exporting seed,
later ones included, and so,
like the full key, which carries the root too, opens the UA's deliveries on every Zether pool token under any such version
(a stated limit, review R2-Z-5: what follows from those deliveries is ZAP-0028's material rule's); a
**per-version** incoming key (scope 1: `ivkSeed_v` and that version's KEM seed) opens only that version's deliveries,
so only the tokens whose requests use it. On an `msig` UA whose members publish versions from their own seeds
(ZAP-0053), a version made from another member's seed is outside this member's shared and full keys (a stated limit;
controller call 70, review R2-Z-1); a single-seed UA's root covers every version. **Dedicated versions** (a wallet rule, the user's choice): to give token `T`
a key of its own, the wallet publishes a new family-1 version for `T` (one `setPaymentKemKey`, ZAP-0054), records the
dedication in its sealed store (ZAP-0078) and issues `T`'s requests under that version only: a request for another
token under it, and one for `T` under another version, are refused (`KemVersionDedicated`, ZAP-0077); without a
dedication every token shares a version. A dedication is token → version, and the same rule covers every request for
that token, off-chain or published (ZAP-0054): a payment through a published request falls under its version, so a
separate receiving channel is a token-dedicated version the user publishes under, with no second dimension
(controller call 74, review R3-X-1). The KEM root takes no chain, so version `v` is one key on every chain: a
dedication is keyed by `(ua, 1, version)` on every chain, the wallet takes a version number unused in every registry it
uses (versions are write-once in any order, so any unused `u64` serves) and refuses that number on another chain
except for the same dedication (review R2-Z-3; the same dedication: the user's explicit choice to put one token on
each of several chains under one version, every pair shown; the list's form below stays per chain; Codex L3L4 E-6).
**Late dedication** (owner 2026-12-02; owner: yes; a stated limit): a
token dedicated after it already received under a shared version is seen by the per-version key only from the
dedication point (a block of the token's chain) onward; its earlier deliveries stay under the shared version, and
showing them takes that version's key too, which opens every other token on it; requests already issued for the token
under the shared version stay usable (a request has no expiry or fixed amount, ZAP-0055, and the payer reads no registry
state for it) and are delivered under it, so the user re-issues a request under the dedicated version to each payer;
from the dedication the wallet issues no new request for the token under the shared version. For a token with a
published or signed pending request, the wallet offers to republish under the dedicated version. It sends one
user-confirmed `setPaymentRequest` only after `setPaymentKemKey` is final on that chain (the registry rejects an
unpublished version with `UAPaymentRequestVersion`). The [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice)
names the latest published version only when a request has landed. With only a signed pending request, it shows
that payment by UA is unavailable and warns that anyone may land the request (ZAP-0077, controller calls 77, 80, 84).
The spend key and the root view keys see every version. By default the wallet dedicates a version at the token's
first payment request when the user wants a per-token key. **The dedications never rest on one device's memory** (controller call
71, review R2-Z-2): the registry shows how many versions a UA has, never which token uses which, except through a
published request, which names its token and version (review R3-X-4), so a wallet restored from the seed, and any
handle that holds no dedication list, issues no payment request until the user has confirmed the dedications once,
for every version the registry lists (an empty list is a valid answer), by the SDK's confirm call
(`KemDedicationsUnconfirmed`, ZAP-0077); a view-key export carries the dedication entries of its scope (every entry for
the shared and the full key, those of its version for a per-version key), so a view handle refuses a request that
breaks them; a per-version handle issues only when one of its carried entries dedicates its token to its version (the
Change of 2026-12-14 below). **An export is made only from confirmed dedications** (Codex L3L4 D-3, E-4): a handle that would refuse a
request with `KemDedicationsUnconfirmed` (a wallet restored from the seed before its confirmation, or any handle that
saw a version outside those its sealed store knows) refuses an export the same way (the SDK's refusal, ZAP-0077),
since the import reads every version its `knownVersions` alone names as shared; before a shared or a full export the
handle first makes the issuance's read of its UA's `paymentKemVersions` (one final block, the same read rule), so a
version another device of the same seed published since its last scan is seen and refuses the export until confirmed (on a view handle, where the confirm call keeps nothing, until a new import: below; fix re-read 4, Z-10), and a read that fails exports nothing; a per-version export carries its own version's entries only and
makes no such read (the class of P-1 of the PQZ design's fix re-read of 2026-12-14, checked here); an empty list is exported only as the
user's confirmed answer. A shared or a full export carries, beside the entries, the versions its store knows
(`knownVersions`, the wire form and the second Change of 2026-12-14 below): a version the import lists is dedicated
when a carried entry names it, shared when `knownVersions` alone names it, and unconfirmed when neither does; the display of a shared or a full import shows every listed version with that status before the handle issues, and an unconfirmed version stops the handle's issuing until a new export (a per-version import's display is the first Change of 2026-12-14's own, with no such status and no such notice; fix re-read 4, Z-9). This replaces, for issuing, "a listed version that no entry names is
taken as shared" and review R3-S-1's stated limit (controller calls 76 and 81, amended by call 297). Any handle,
the spend handle included (the original wallet when another device of the same seed published a version, or a
restored one), refuses a request under a version first seen, by its scan's or the issuance's read of
`paymentKemVersions`, outside the versions its sealed store knows (its own publications, the versions registered with the UA among them, known to the registering handle as shared, controller call 96, review R5-U-2; its last confirmation or
its import), until the user confirms it there (controller calls 76,
81; reviews R3-S-1, R4-S-1); on a shared or a full view handle the second Change of 2026-12-14 below is the rule
instead: the refusal covers every request of the handle and stands until a new export. **The confirm call** (defined here alone; Codex fix re-read 4 of 2026-12-14, Z-10, the class of the PQZ row P-10): on the spend handle it adds entries for versions not yet confirmed there; on a view handle of any tier or scope it makes the same checks, shows the entries and keeps nothing, so a view handle's entries and `knownVersions` are those its import carried, changed only by a new import, and the status its import gave a version (dedicated, shared or, on a shared or a full handle, unconfirmed) does not change; on every handle an entry that contradicts one the handle holds is `Argument`. **A well-formed list** (controller call 81, review R4-S-1): per chain at most one
version per token and one token per version; a list that breaks it is `Argument` at export, at import and at
confirm. `ua-rs` carries the entries and decides none of the dedication refusals but the count and the list's form (controller calls 81, 82; review R5-U-2):
the SDK keeps the list and refuses (ZAP-0077, ZAP-0078; review R2-X-2). **Calls** (beside ZAP-0074's):
`poolViewKeyExport(ua, chainUid, token, tier, version, dedications, knownVersions)` (`version` names a per-version incoming key, none the shared
one or the full key; `dedications` the entries of its scope, from the SDK's store; `knownVersions` the versions that store knows, for the shared or the full key only, none for a per-version one) on the spend handle, on a full handle for either incoming key, or on a shared incoming handle for
a per-version one (no handle exports a tier or scope above its own), returns the wire form below only after ZAP-0075's row was shown and confirmed.
**An export needs a registered version of its seed** (Codex L3L4 D-6): the import binds the bytes to the UA only
through a version their KEM material rebuilds, so while the registry lists no family-1 version of `(ua, 1)` that the
exporting seed made (a per-version export: that version) the export is refused (`KemKeyNotOwn`, the SDK's, by
ZAP-0053's same-seed check; ZAP-0077): a wallet that only deposits (family 1 switched off at registration), and an
`msig` member whose seed made none of the group's versions, register a version first (ZAP-0077's first receive, for a
group on its explicit choice).
`poolViewKeyImport(bytes, ua, chainUid, token, tier, version, kemRecords)` returns a view handle of that tier, with its
dedication entries and its `knownVersions`, after these checks, each a refusal (`Argument`) with nothing kept: the length, before any parse
(ZAP-0076's rule); `check`, the wire form's last field; the bytes' own `tier`, `scope`, `ua`, `chainUid`, `token` and
`version` equal to the named ones (the caller states what it imports; the SDK's call takes them, ZAP-0077); the key
word `< r`; and the KEM key it carries
rebuilt against the registered `kemPkHash` of `(ua, 1, version)` in the registry of the key's `chainUid` (a per-version
key: its version; the shared or full key: every version the registry lists for `(ua, 1)` whose `kemPkHash` the carried
root rebuilds, at least one, the others shown as outside the key; controller call 70). The registered pairs reach the
call as `kemRecords`, named `(version, kemPkHash)` fields: `ua-rs` is I/O-free
([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)), so the SDK reads them before the call, for the named
`ua`, at one final block (Codex L3L4 A-8), a read keyed by the
watched UA (the key's `ua`, on a third party's device not the reader's own, so the nodes read learn that this device
watches that UA, which the import shows before it reads; review P-2) under ARCH-POS-0015's decryption-read rule, as
ZAP-0053's issuance check. A shared or full handle reads the watched UA's `paymentKemVersions` again at each scan, so
later versions reach it (the version numbers are sparse and unordered; the import's notice covers this read, under the
same rule), each new version taken only when the root rebuilds its `kemPkHash`, as at import (review R2-Z-4).
A view handle has, by type, no proving call (the cooperative ragequit's owner proof included, ZAP-0075) and one
signing call, `poolSignPaymentRequest`, on both tiers. The view key signs nothing in it: the signature is the UA's own
signing key's, or an `msig` member's, a separate credential the caller hands the call, of the handle's wallet store
(`Argument` otherwise). The handle gives the check its payment KEM key and its `a_k`, and the check is the spend
handle's: the record's UA, family and pool the handle's, `a_k` the handle's own for the version and `k`, `kemPkHash`
zero or the registered one, `seq` the count read, every shown term. The shown terms carry the statement "this address
is not derived from this wallet's own seed" exactly when the signing key's wallet derives another address for the
request, or holds no seed to compare with; a statement shown when none is due, or missing when one is, is `Argument`,
nothing signed (owner 2026-12-23; BUILT `797bb9575`, UNAUDITED; Codex catch-up row S1-04). On an incoming handle
`poolScan` returns no nullifier (in both
modes: under `CREATOR` the delivered `ρ` would give it) and `poolRecover` does not exist; this is handle hygiene, not
hiding: the exported bytes hold the KEM seeds, so under `CREATOR` the key's holder computes them (ruling 14's stated
limit). **Wire form:** `tier` (`u8`,
1 or 2), `scope` (`u8`, 0 shared, 1 one version; 1 only with tier 1), `ua` (32 B), `chainUid` (32 B), `token` (20 B),
`seed` (32 B, `ivkSeed`, `ivkSeed_v` or `fvkSeed`), `key` (32 B, `o` or `ak`, `Fr32be`), then for scope 0 `kemRoot`
(32 B, ZAP-0054's root) and for scope 1 `version` (`u64be`) and `paymentKemSeed` (96 B, ZAP-0054's per-version seed); then
`dedications`: a count (2 B, big-endian; at most 1,024 entries, enforced by `ua-rs` at export and at import, `Argument`
above it, before any parse; the SDK's confirm call takes at most the same number; controller call 82, review R4-U-1)
and per entry `chainUid` (32 B), `token` (20 B) and `version` (`u64be`), 60 B; then, for scope 0 only,
`knownVersions` (the second Change of 2026-12-14 below): a count (2 B, big-endian; at most 2,048, `Argument` above
it, before any parse) and per version a `u64be`, strictly ascending, so with no duplicate; a list out of order or
with a duplicate is `Argument` at export and at import, and `ua-rs` reads nothing else from it (scope 1 has no such
field); then `check` (32 B), `SHA-256("SCAAS-ZAP-VIEWKEY-V2" ‖ every
byte before it)` (`-V1` was the form without `knownVersions`, never built or issued: nothing migrates); the length is fixed by `scope` and the two counts, checked before any parse; a
scope-1 entry naming another version is refused (`Argument`). **Why `check`** (Codex L3L4 D-1, E-1): the registry
check binds the KEM branch only, and nothing public binds `seed` or `key` to it, so bytes damaged in those fields
beside an intact KEM branch would import and issue addresses the spend wallet cannot rebuild, the notes paid to them
lost. `check` refuses damaged bytes and a field changed by someone who cannot read them. A party that reads them on
their way (the channel that carries them, a place they rested in), or a holder of the same UA's key for another token
(`kemRoot` is per UA, so that holder has a genuine KEM branch), replaces `seed` and `key`, or names this token over
another token's branch, recomputes `check`, and every import check passes (Codex L3L4 round 2, Z-1). **So the two
devices compare `check`** (verdict Z-1): the exporting wallet shows the `check` of the bytes it returns, all 32 bytes
as 64 hex digits, in ZAP-0075's export row; `poolViewKeyImport` returns the `check` it recomputed beside the handle;
the importing device shows it, in the same form, in its import display; and the handle issues no payment request, and
makes no export of its own, until the user has confirmed there that the two values are equal (the SDK's refusal
`ViewKeyCheckUnconfirmed` and its confirm call, ZAP-0077; the confirmation is kept with the handle, ZAP-0078; a scan
reads without it). Each device hashes the bytes it holds itself: no wire field, key or signed kind is added, and
nothing is decrypted or verified for another party. Changed bytes that show the exporter's value are a second
preimage of SHA-256. Stated limits: a user who confirms without comparing; and the exporter: a holder of the key can
form other bytes with their own `check`, and what a key's holder can do with requests is ZAP-0075's stated limit
(review F-4). A handle's own export computes and shows the `check` of the bytes it returns, and its importer compares
the same way. The dedication point and the earlier versions stay in
the exporting wallet's sealed store as display data (ZAP-0078), never in the bytes: no check reads them and an importer
could not verify them (controller call 75, review R3-U-1); the importing device shows that the key may miss a
dedicated token's earlier deliveries and that the earlier versions' keys come from the exporter. So a handle made by an
import holds neither, and its own export (a full handle's, a shared incoming handle's) shows in their place that the
dedication point and the earlier versions are not known on this device and are the spend wallet's to show (Codex full
read of 2026-12-14, A-5; test: a per-version export from a full handle imported on a fresh device: the row says so and
shows no point and no list; the same export from the spend wallet shows both, the control). **Custody:** the bytes are a secret, carried to the device by the
caller (never to a node, never logged); the handle lives in the importing device's key worker and vault, which never
return it except by an export of its own tier or below. **Restore:** the spend key from the mnemonic and the `ua`
(ZAP-0053), which exports again; a view handle only from its export (no seed). **Stated limits:** an export is valid for
ever (no key version in the view branch, Q6; leaving it means moving the notes, the overview's ZAP-0051); a per-version
key covers its version only, so a note delivered under another version needs another export, and the shared key covers
every version of the exporting seed, later ones included (on an `msig` UA not a version another member's seed made,
controller call 70); a per-version key sees a token dedicated late only from its dedication point (above); a dedication made after an
export reaches that handle only by a new export (review R3-S-1), and a version published after an export stops a
shared or a full handle's issuing until then (the second Change of 2026-12-14 below); two devices that issue
requests for one UA do not see each other's issued `k`, so the user lets one of them issue (the SDK says so at export)
or two payers can be handed one address (ZAP-0052). An `msig` UA's view key is exported by the member whose seed holds
its keys (above), keyed by the `msig`'s `ua`.

**Change (owner 2026-12-14; owner: yes): a per-version view handle issues only for a token its bytes dedicate to it**
(the PQZ design's Codex re-read of 2026-12-14, C-1: the same gap here). A per-version export carries the entries of
its own version only, so its handle cannot know that its token is dedicated to another version, and "one for `T`
under another version is refused" could not be applied by it. The rule: a per-version (scope 1) view handle issues a
payment request only when one of the entries its import carried dedicates its own `(chainUid, token)` to its own
version; otherwise the request is refused (`KemVersionDedicated`, the SDK's, ZAP-0077), with nothing issued and no
`k` taken. Only the carried entries count: the confirm call adds none for the handle's own version, so a token
dedicated to it after the export reaches the handle by a new export (review R3-S-1's limit, unchanged). So a
per-version key of a shared version (no carried entry for its token) watches and issues no request: requests under a
shared version come from the spend handle, the full key or the shared incoming key, which carry every entry. **No funds are at risk:** the spend key and the root view keys (the full key and the shared incoming key) see every
version, so a payment under any version is found and spent as before; the rule's effect is privacy and the separation
of bookkeeping only. **Rejected:** carrying every dedication entry in a per-version export (the entry of another
version read as "not mine"): it would give a third-party holder of one key the UA's private token → version map. The scan, the reads and the `check` comparison are unchanged, and no byte format changes: the wire form, the entries
a scope-1 export carries and the import's refusal of a scope-1 entry naming another version stand (controller call
71). `ua-rs` decides nothing new here: the import returns the handle's scope, version and carried entries as before,
and the SDK refuses. The import's display says that the handle issues for its token, or that it watches only; the
export's row says the same (ZAP-0075). Tests: the SDK's (ZAP-0077).

**Change (owner 2026-12-14; owner: yes): a shared or a full view handle fails closed on a version its bytes do not
know** (the PQZ design's Codex fix re-read 3 of 2026-12-14, P-7; one ruling for both designs). A Zether view key
names its chain and its token, and the import refuses another chain (`Argument`), so the PQZ case of a registry the
export never read does not arise here. What the rule closes here is the version the export's read did not return
and the import or a later read lists: published after the export, it was taken as shared when listed at the import
(review R3-S-1's stated limit), though it may be dedicated to another token. **The owner's rule:** when a shared or
a full view handle is asked for a payment request, the read of its chain's `paymentKemVersions` that the issuance
already makes decides: if the registry lists a version the handle's bytes do not know, the request is refused
(`KemDedicationsUnconfirmed`, the SDK's, ZAP-0077), with nothing issued and no `k` taken. The refusal stands until a
new export is imported: the confirm call keeps nothing on a view handle (above) and so does not lift it, and the handle's own export (a full handle's, of the shared incoming key) is refused the same way, before and after a confirm call. **How the bytes know a version** (controller call 297 of the PQZ spec's §17, which fixes the ruling's
reading; owner: no, the owner may override): the entries name dedicated versions only, so in a list of entries a
shared version the exporter knew and a version it never saw look alike, and the default wallet (version 1 shared, no
entry) would never issue. A scope-0 export therefore carries `knownVersions` (the wire form above): every family-1
version the exporting handle's sealed store knows at the export, each with its status confirmed there, the versions
its read returned among them by the export's gate; an export made from a view handle carries the list its own import
carried. A listed version is known when `knownVersions` or a carried entry names it: dedicated by the entry, else
shared; one that neither names is unconfirmed. At the import, at each scan and at an issuance an unconfirmed version
is shown as such; the handle still watches under it (taken when the root rebuilds its `kemPkHash`, as before) and
issues nothing. This replaces, for issuing, "a version the import lists that no entry names is taken as shared" and
review R3-S-1's stated limit (controller calls 76 and 81); the spend handle's rule (a version first seen waits for
its confirmation there) is unchanged. **A per-version handle is unchanged** (the Change above): it issues only when
a carried entry dedicates its token to its own version, which no unknown version can supply, and no registry read
says which token a version serves; its export carries no `knownVersions` and makes no read. Its import's display is that Change's (that it issues for its token, or that it watches only): it shows no version as unconfirmed and no notice that issuing has stopped, whatever other versions the registry lists (fix re-read 4, Z-9). **Cost (stated):** once
a version outside the bytes is listed (published by any device of the seed, shared or dedicated; on an `msig` by any
member), the shared and the full view handles of that chain's tokens issue no request until the user exports again
from a handle that knows the version, and the new bytes are imported and their `check` compared; watching goes on.
**No funds are at risk:** the effect is privacy and the separation of bookkeeping only. **Rejected:** watch-only
shared and full keys (delegated issuing lost); a stated limit only; the rule read over the entries alone (a shared
version has no entry, so it is watch-only for every wallet with a shared version). **Wire form:** `knownVersions`
and the `check` domain `-V2` (above); nothing was built on `-V1`. `ua-rs` carries the list and decides its count and
form only; the import returns it beside the entries, and the SDK refuses. The cap, 2,048, is twice the entries'
(each of 1,024 entries can name a version of its own, and as many shared ones fit beside them); the registry itself
bounds no count (its view pages by 100). Tests: the SDK's (ZAP-0077); the wire rows that Task 5 of the L3 plan generates and its Task 14 reads (fix re-read 4, Z-12).

## 21. Signing, display and the signer's surface (SPECIFIED)

<a id="ZAP-0074"></a>**ZAP-0074 — What `ua-rs` signs for the design, and who may sign.** `ua-rs` is the one signer
([CLI-UAL-0001](../../clients/ua-libraries.md#CLI-UAL-0001)): it builds each struct from named fields with the type strings
of §5 (one builder pair per struct, [CLI-SGN-0042](../../clients/signers-clientkeys.md#CLI-SGN-0042)), signs through the UA's
own path under the purpose named (the contract checks it by `requireAuthorized`), and signs a struct that nests proof
hashes only after the proofs and Σ links exist (§5's two digests).

| What | Struct | Purpose | Who signs (key kinds) | Rule |
|---|---|---|---|---|
| hidden deposit | `ZetherPoolDepositHidden`, nesting `ZetherPoolDepositHiddenStatement` and the typed `ZetherMulti` | `PURPOSE_ZETHER_POOL` | the depositor Zether UA (`kindOf == 0x0141`), its Schnorr | ZAP-0015 |
| public deposit | `ZetherPoolDepositPublic` | `PURPOSE_ZETHER_POOL` | the depositor: any registered SIGNING UA or `msig`, or a native id (Codex L3L4 A-1) (an ML-DSA kind only through the registry's cache or a precompile) | ZAP-0017 |
| ragequit | `ZetherPoolRagequit`, nesting its statement | `PURPOSE_ZETHER_POOL` | the label's recorded depositor; in the cooperative exit the note's owner proves and the depositor signs; under `CREATOR` the depositor may also prove, without the owner, the ragequit of a note it deposited for another owner, from its creator opening (its outgoing entry or the leaf's creator memo), rebuilt to the leaf, its label the record's ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) ruling 11's option; review cx-F-3, cx-F-4) | ZAP-0022 |
| ASP root | `ZetherPoolAspRoot` | `PURPOSE_ZETHER_POOL` | `aspUA`, a registered UA | ZAP-0026 |
| exclusion, relayed | `UAZetherPoolExclude` | the router's: domain `("SCaaS GovernanceRouter", "1", chain id, router, chainUid)`, `PURPOSE_METATX`, fee mode `NONE`, for a derived id the nonce `mtxNonceFor(target, …)` on `registryFor(target)` (CTR-GOV-0033, [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md); review X-12) | a holder of bit 5 `FREEZE` | ZAP-0025, CTR-GOV-0034 (its vectors include a relayed digest with a non-zero unbound `relayer` and `feeRecipient`, review X-1) |
| payment KEM version | `UAPaymentKemRecord` with family 1 | `PURPOSE_PAYMENT_KEM` | the UA itself, any kind that signs `uaMessage`, a Zether UA's Schnorr included | ZAP-0054 |
| payment KEM entry at UA registration (owner 2026-12-02) | `UAPaymentKemRecord` with family 1, version 1 (the shared version) | `PURPOSE_PAYMENT_KEM`, its own signature beside the PoP, which does not cover it | the registering UA itself, a single-signature kind; an `msig` and the group-key kinds (MuSig2 `0x0110`, `0x0112`, FROST `0x0111`, `0x0113`, `bls12381-multi` `0x0121`) build none by default and sign their version at first receive on the group's explicit choice, after ZAP-0053's custody terms are shown (controller call 87, review R5-X-3) | ZAP-0054 |
| published payment request (owner 2026-12-02) | `UAPaymentRequestRecord` with family 1 | `PURPOSE_PAYMENT_KEM` | the UA itself, as the KEM record, after ZAP-0053's same-seed check | ZAP-0054 |
| custody attestation | `ZetherPoolCustody` (role 1 over `ZetherPoolCustodyDeposit`, controller call 298) | `PURPOSE_ZETHER_POOL` (a native member: the typed digest) | the building member, as itself | ZAP-0053 |
| withdraws (both entries) | none: their authority is the proof of the spend secret (ruling 5) | — | — | ZAP-0020, ZAP-0062 |

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S2-03; BUILT `ce93dc85a`,
UNAUDITED): an `msig` that holds `FREEZE` signs an exclusion slot by slot.** `poolSignExclude` takes an optional `by`.
Without it the first signer's own signature, as before. With `by` naming an `msig` (its first structure, the
structures and inner members the path needs, one slot with its signer, and the registry a native member signs in) the
command answers that slot's member signature over the checked exclusion; the caller combines the slots into the
`msig`'s signature, which the registry's rule takes under `PURPOSE_METATX` over the exclusion's digest
([CTR-GOV-0038](../../decisions/CTR-GOV-0038.md): the bit takes any holder). The exclusion is checked and shown as
without `by`. `Argument`, no key asked: an exclusion from another id than the `msig`'s, a disabled slot, a native slot
with no registry, a registry of another chain than the exclusion's on any slot, native or not, a `by` that names no
slot, and, without `by`, a single key for an `msig`. Before it only a single-key holder could sign through the
command. Tests (`tests/support/exclusion_msig.rs`, one list for both pool families): a 2-of-3 `msig` of a native, a
`0x0108` and a `0x0101` key signs by two commands, each key asked once, and the combined signature passes the
registry's rule; each refusal above with no key asked.

**Inside the key worker** (no export but ZAP-0087's): `poolSeed` and every derivation of ZAP-0053 (the spend secret `ask`, both view branches, `nk`, `d_k`), the imported view handles (ZAP-0087), the payment KEM key and its
decapsulation (ZAP-0054), the delivery's sealing and opening and the creator memo (ZAP-0055), and **a received note's `ρ`**
(ZAP-0055): the facade opens it, keeps it in `ua-rs`'s vault keyed `(pool, leafIndex)` (where ZAP-0054's import keeps a
resend) or re-opens the delivery record when the vault lacks it, and never returns it (under `CREATOR` a received `ρ`
gives its note's nullifier; review U-3; withholding it is the API's restriction, not a limit of an
exported key's bytes, which hold the KEM seeds). **Proving** runs in `ua-rs`'s
`zether` facade (`zether-pool` and `zether-prover`, BLS12-381 only): the transfer proof to `H_pool`, the deposit proof, the withdraw and
ragequit proofs, every Σ link and opening PoK with its nonces drawn inside (ZAP-0068); the caller names the entry, the
token, the note by its public position and the payout, and the facade derives the witness itself (`ask`, `nk`, `d`, `ρ`, `ρ′`; on the spend handle only, ZAP-0087) and returns the proofs
and public outputs, never a secret ([CLI-UAL-0020](../../clients/ua-libraries.md#CLI-UAL-0020) … CLI-UAL-0026 for every new
decrypting call). **Proving keys** (review U-7): the PLONK keys come from the release's final transcript (`srs/eip4844-2p15.json`, 3,552,323 bytes, the extracted file `POOL_TRANSCRIPT_SHA256` names),
which reaches the I/O-free library ([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)) as a byte input the caller
supplies; the facade checks its sha256 against `POOL_TRANSCRIPT_SHA256` (ZAP-0009) before use and refuses otherwise.
LegoGroth16 (circuit 19) is specified and not built yet (PLANNED; owner 2026-12-06, ZAP-0043; the L0 plan's call 9): the
facade refuses to prove it, the create-token builder still carries `depositProofSystem` and a creation naming it is
refused by the contract (`DepositProofSystemNotBuilt`, ZAP-0002), and the pin of its
proving key (`LEGO_PHASE1_SHA256`, `LEGO_PHASE2_SHA256`, ZAP-0009) is PLANNED with that option. **Arkworks majors**
([ARCH-POS-0030](../../decisions/ARCH-POS-0030.md); review U-8): the `zether` feature carries two, `zether-prover` on
arkworks 0.6 and the pool crate `zether-pool` on 0.5, held there by `jf-plonk` 0.8.0 (git tag `jf-plonk-v0.8.0`, commit
`b33995b6`; settled 2026-12-02 by `cargo tree` on a scratch crate: every `ark-*` it pulls resolves to 0.5.x, its
workspace manifest requiring `0.5` for each, no 0.4 and no 0.6), under the ARCH-POS-0030 exception for `ark-*` 0.5 in
`scripts/deps_exceptions.toml` with its `path` extended to the pool crate (the L0 plan's call 1: ends with a Jellyfish
release on arkworks 0.6, review 2027-02-28). The two crates exchange bytes only, so no arkworks type crosses between
them or into the facade's key types ([CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006); citation corrected 2026-12-09, it read CLI-UAL-0024, the balance hint's rule); a LegoGroth16 crate on arkworks 0.4 would be a third major; a port on 0.6 would not (ZAP-0043).

**The reading calls** (review U-3), each over a named location and raw words (CLI-UAL-0021), each returning public
outputs only: **`poolScan`** (ZAP-0056's scan: the decapsulation with each own family-1 version, the open, the leaf
rebuild with `a_k`) returns per accepted note its position, `v`, `label`, `passed`, `k`, the payment KEM version of the key that opened its
delivery (`kemVersion`, a public registry number: the SDK's `k` bookkeeping is per version, ZAP-0077; Codex full read of
2026-12-14, B-26; controller call 299; test: two own versions and a delivery under the second, the note returned with
that version in both orders of the version list; a mutant that returns the first version tried killed by the reversed
order) and its nullifier, the one
secret-derived value it returns, for matching in the spend pages (none on an incoming handle, ZAP-0087); **`poolRecover`** (the spend and full handles; the recovery above: own deposits (on a full handle an own hidden deposit's
value excepted, ZAP-0087),
each note's line with `ρ′`, `wMemo`'s inverse, the creator memo's open checked against the leaf, received hidden
credits, their amounts as (3) says; outgoing, unattributed and undetermined deposits by their public identity, a line's end as (2) says) returns positions, values, labels, `passed`, `k` (with `kemVersion` for a note found by a delivery, as `poolScan`), the nullifiers the traversal matches and a recovered `w`,
never `ρ`, `ρ′`, `nsec`, an owner `a` or a pad; **`poolImport`** takes a replacement opening (ZAP-0076's wire form),
checks it as ZAP-0054 says, keeps it in the vault and returns what `poolScan` returns for an accepted note: its
position, `v`, `label`, `passed`, `k`, `kemVersion` (the resend's own field) and, on a handle that returns it, its nullifier, none on an incoming handle
(the same class as the PQZ design's Codex re-read of 2026-12-14, A-3: the SDK checks the label before it shows the
note, marks an unpassed delivery and follows a spent one from them, ZAP-0056, ZAP-0053 (3), ZAP-0078; test: a
replacement opening of an unreadable delivery imported on the spend, the full and an incoming handle: the label,
`passed` and `k` returned on each, the nullifier on the first two only, never `ρ`).

<a id="deposit-auditor-read"></a>
**`zetherPoolDepositRead`** reads one hidden deposit on the auditor's handle. It takes the CLI-UAL-0021
location (including `chainId`, `chainUid`, token, final block and reader UA), the deposit position and the
raw words and code of the ordered deposit, transfer, mode and auditor records at that block. Before any key use
the facade checks the pinned layout, position and hidden source. From [ZAP-0010](2026-11-30-zether-anonymity-contract.md#ZAP-0010)'s
`depositor` as `fromUA` and `sendCounter` it rebuilds both the ZAP-0024 label and the
[transfer reference](../../contracts/zether.md#direct-transfer). Both must match the page. It checks that
`R` at that reference is a multi-recipient record with exactly one leg to `H_pool` (ZAP-0015), including the point and length checks.

The facade returns a typed result to the local auditor only. A valid `OPTIONAL` omission (both auditor points
`O`) gives `absent` without key use. An auditor read under `NONE` is `Argument`. For a present copy it requires `FULL` or `OPTIONAL`, both points present
and a valid `entryAuditorEpoch[entryRef]` whose token key equals the handle's auditor key (CTR-ZTH-0095,
CLI-UAL-0022). Only then does it recover the amount. A match gives the amount, including zero. Only exhaustion
of the valid discrete-log search gives `above bound` with the record kept (ZAP-0053). Invalid inputs, including
a half copy, a required copy missing, a wrong epoch or key and a mismatched reference, give the same `Argument`
before key use. The pool reader takes the typed search result directly. Standalone `openDisclosure` still
maps `DecryptBound` to `Argument` (CLI-UAL-0023). No bare ciphertext, opening,
pad or error detail crosses this interface.

**`zetherPoolLinkRead`** (the
auditor's handle; review X-3) takes a spend record's location (`chainUid`, `token`, its position in the `poolSpends`
pages, the reader's `ua`), its raw words and SSTORE2 bytes: the auditor link `(cA, dA, cCp)` with its `keyEpoch`
(ZAP-0013, ZAP-0040) and, for a hidden-amount withdraw, the credit record `R_w` with its `keyEpoch`, and the labels of the
`poolDeposits` pages the caller holds. The link and the credit are present independently (`auditorLink` may be off on
an audited token): an all-zero link record is returned as link `absent`, with no epoch check and no key use, and the
credit is read under its own `keyEpoch` (Codex L3L4 A-4, C-4). Each present record's `keyEpoch` must name the handle's own auditor key (the token's
auditor key of that epoch, CTR-ZTH-0095, read in the same words, equal to the handle's), else one refusal (`Argument`)
before the key is used (a record of another epoch, or of another auditor key, is a negative; ZAP-0013's R-4). The proof
was checked first, on chain, before the words were written (the link's Σ, ZAP-0040; the credit's Σ, ZAP-0065; ZAP-0062 (9)),
so the words are a proven ciphertext in state, read as `openDisclosure` reads a transfer's (CTR-ZTH-0009's flow,
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); Codex L3L4 C-14); it returns the label whose `[label]G` equals `cA − x_a·dA` (or none)
and, for a credit, checks the copy's presence first (under `OPTIONAL` a withdraw may carry none, stored as `(O, O)`,
ZAP-0062 (7)): absent, it returns an explicit `absent` and decodes nothing; present, `w` from `(C_wa, D_wa)`; never `x_a`
or a pad (Codex T-9); **`poolVerifyRagequit`** (any handle; it reads no secret) takes a ragequit's statement, rebuilt
by the caller from the typed operation and the stored leaf, and its proof bytes, and returns accept or one refusal from
the pool crate's strict entry (ZAP-0073: the key bound to the `circuitId`, the length, ZAP-0036's canonical and
per-element checks, then the reference verifier); ZAP-0077's `…_sign` calls it before it signs (Fable F11-6, controller call 154).

**Change (owner 2026-12-09): where a kept `ρ` and a replacement opening rest.** `ua-rs` stays I/O-free
([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)) and has no store that outlives the process. The facade
seals the kept entries, keyed `(pool, leafIndex)`, into a box under a key of the handle, in the way of
`seal_balance_cache`, and returns the box; the caller (the SDK, ZAP-0078) stores it and passes it back as a named input
of the calls that need an entry. "`ua-rs`'s vault" above, in ZAP-0054's import and in ZAP-0078 reads as this box. No
entry of it is returned in clear. **The box's key and scope** (Codex L3L4 D-9): `seal_balance_cache`'s own key comes
from the Zether account secret `x`, which a view handle and the pool handle of a non-Zether depositor lack, so the pool
box takes that call's form (AES-256-GCM, a fresh 12-byte IV from the OS generator per seal, the box `{iv, ct}`; random
IVs bound one box key to 2^32 seals, NIST SP 800-38D §8.3, review F-6: a key is one handle's per tier, scope, token and
version, and each seal is one entry or record the handle keeps, far below the bound in any wallet; `ua-rs` counts no
seals) and a key of its own: `boxKey = HKDF-SHA256(ikm = branchSeed, salt = ∅, info = "SCAAS-ZAP-BOX-V1" ‖ u8(tier) ‖ u8(scope) ‖
chainUid ‖ token(20) ‖ u64be(version), L = 32)`, `branchSeed` the handle's own top secret for that token (the spend
handle `poolSeed`, `tier` 0; the full handle `fvkSeed`; the shared incoming handle `ivkSeed`; a per-version one
`ivkSeed_v`), `tier` and `scope` ZAP-0087's wire values, `version` 0 unless `scope` is 1; the AAD is
`"SCAAS-ZAP-BOX-V1" ‖ ua (32) ‖ chainUid ‖ token(20) ‖ u8(tier) ‖ u8(scope) ‖ u64be(version)`. So one box serves one
UA, pool and handle, the same handle derived again (a restore from the seed, a second import of the same export)
opens it, and a box of another UA, pool, tier or scope, or a damaged one, is `Aead` with nothing used; a balance-cache box is refused the same way (another key), and a box
over the length bound is `Argument` before any parse (ZAP-0076's rule; the plan fixes the bound from the entry size;
Codex L3L4 CR-3). **An entry is
used only against the canonical leaf** (Codex L3L4 E-10): before a kept `ρ` or a replacement opening is used, shown or
taken as a duplicate, the facade rebuilds its leaf and requires `leaves[leafIndex]` of the pages the caller passes
(the current canonical scan's, ZAP-0056); an entry whose index now holds another leaf (its checkpoint was discarded
after a reorganisation) is dropped from the box, and the SDK drops the note and spend state it had derived from it
(ZAP-0056's checkpoints). Tests: a box sealed by the spend handle refused by a full and an incoming handle of the same
UA and token, and by the spend handle of another token; a box of a shared incoming handle refused by a per-version
incoming handle of the same UA and token, and the reverse (one tier, two scopes; round-2 review Z-14); a balance-cache box refused `Aead` and a box over the length bound refused `Argument` (CR-3); the box opened after a
restore from the seed; an entry whose
index holds another leaf dropped, the entry of the canonical leaf kept.

**Change (owner 2026-12-14): no count limit, no eviction.** [ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s
Change of this day is the rule: each kept entry is sealed on its own under the key and AAD above and rests in the
caller's store; a call takes only the entries of the line or positions it works on; "the box" above reads as the set
of a handle's sealed entries, and its length bound as an entry's length and the count of entries one command takes;
no entry is removed, replaced or refused to make room; a line of unknown value is continued by a sealed entry that
holds no value and is barred from proving.

**Change (spec fix 2026-12-22; owner: no): how a line crosses two `poolRecover` runs.** Found by the L4 build. A
run took one contiguous page of leaf words, started a line only from its root's inputs (a deposit record, a
delivery record, a root entry), advanced it only where the leaf word lay in that page, and kept no entry for a line
with no spend. So a scan from a checkpoint did not follow a note read before it, and a change in a later page than
its note stopped at waiting. The rule, one for both pools
([PQP-0112](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)'s Change of this day). SPECIFIED; the `poolRecover` built
before this Change is corrected by the L3 fix (the L3 plan's Task 22, its addition of this day).
(1) **What a run returns.** For every line it follows that ends live or waiting: (i) the sealed entry of the line's
live opening, which is "the live opening of a line" of ZAP-0078's Change of 2026-12-14 (1), whether or not the line
has a spend: a received note's reopenable entry, as `poolScan` writes it; a head at the root of an own deposit and
of a `CREATOR` deposit the handle follows; a change's head; a head of unknown value where the handle lacks the
value, an undetermined deposit's included. An own deposit's opening may rest sealed: the plan's earlier "never
kept" was economy, not secrecy. The entry is sealed under a key of the handle's own `branchSeed`, which derives
that opening, so at every tier a stolen store gives nothing without the seed and nothing its holder lacks with it;
what grows is the count of sealed entries, one per followed line. A root entry handed (reopenable, imported) is returned as handed and
never replaced. Each entry is named by public fields: its line's root position (a run that started the line at
its root; a continuation names the line as (2) says), its own position, its mark. That name is `ua-rs`'s output to its
caller, not the name of a stored item: the SDK keeps it inside its sealed index (the Change of 2026-12-25 below). (ii)
The nullifier of that live note (for an undetermined deposit, the one under the handle's `nk` at the record's leaf
index). It is of `poolScan`'s class: the one secret-derived output, kept by the caller to match the spend pages
locally, never sent in a read (ZAP-0056). So "the nullifiers the traversal matches" above reads with it. A line the
handle does not follow (an outgoing deposit under `LINEAGE`, an unattributed one) returns neither. A line that ends
waiting names the position whose leaf word or delivery evidence the run lacked.
(2) **What a continuation takes.** The entries of the lines it continues, and from one canonical final read: the
tree's leaf count, the spend records handed, the leaf word at each handed entry's position and at each handed spend
record's change index, **each word named by its index**, beside a contiguous page or without one, and under
`CREATOR`, for the spend of an unpassed own note, the delivery evidence around the change as before. It takes no
input of the line's root (no deposit record, nonce window, transfer words or delivery record of it) and none of the
line's earlier spends: a line continues from its entry alone. **How a continued line is named** (fix of
2026-12-22, review P2-2): by the line's label, which the entry holds inside the seal and the run that started the
line already returned, and by the handed entry's position. A value entry holds no root position (its plaintext,
(3), is unchanged: no byte, box label or vector moves), the continuation is handed none, and `ua-rs` returns none
for such a line, never the entry's own position in its place: the caller's line record keeps the root position
beside the label. A head of unknown value holds its line's root position and returns it. A run over a page still
starts the roots that lie in that page.
(3) **What the entry holds, and how it fails.** An entry is of one fixed length whatever the line's length, sealed
with AES-256-GCM under the box key and associated data above, so it serves one UA, pool, handle tier and scope. Its
plaintext is the mark, the position, and the note's value, label, `ρ`, `passed`, `k` and owner address; a head of
unknown value holds no value: the line's root position, the leaf word read at its own position, `passed`, `k`, the
owner, and `ρ′` under `CREATOR` only (zero under `LINEAGE`). No entry is returned in clear and nothing of one leaves
the facade but the public outputs of the reading calls. An entry of another UA, pool, tier or scope, or changed in
one byte, is `Aead`: the call is refused, nothing of any entry used. An entry of another length, or more entries
than a command takes, is `Argument` before any parse. An entry whose position is at or above the leaf count, or
whose rebuilt leaf (for a head of unknown value, its kept word) is not the word named for its position, is
**stale**: nothing is derived from it, its position is returned as stale, and its line starts
again at its root in a run that is handed the root's inputs. `ua-rs` deletes nothing; what the caller deletes on
this result is [ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s rule, "not yet visible is not stale"
(fix of 2026-12-22, re-review S2; this replaces "the caller drops it", and no behaviour, byte or vector of
`ua-rs` moves): the caller hands no entry at or above the leaf count of its read, so for a scan stale means
another leaf at the position. The SDK restarts no single line: a discarded checkpoint, and a head returned
stale under a canonical one, reread from position 0, where every line starts at its root (owner 2026-12-22,
ZAP-0078). An entry whose word the run was not given is returned
as it was, neither advanced nor stale. A handed spend record whose change index is at or above the leaf count is
`Argument`, decided before any key is used. One whose change index is at or below the position of the note it spends
is `Argument` too (two words of one read contradict), decided when the run has matched that note's nullifier to the
record, so after a key was used; a record no note of the run matches is never held to that order. Neither refusal
asks a source anything (Codex catch-up row S1-05).
(4) **Bounds** (ZAP-0076's counts before elements; [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The words
named by index are at most one per entry handed and one per spend record handed, so their count is bounded by the
command's own bounds, and it is checked before any word is read. A word `≥ r`, an index named twice, an index that
the page given also covers, and an index at or above the leaf count are each `Argument`, before any key is used.
The count limits are the plan's; a command's size stays a command's, whatever the store holds.
(5) **One result.** `ua-rs` holds nothing between calls. A recovery made in any partition into runs, each handed
the entries the run before returned and the spend records their nullifiers match, equals the recovery of one whole
run over the same read, and a fresh wallet's.
(6) **The SDK's own records** below gain two kinds, appended to the type encoding with no value changed: a line's
public outputs and an owed step (ZAP-0078's Changes of this day).
Tests: a received note found unspent in one run, its spend and change handed to a later run whose page holds
neither the note's leaf nor its delivery record: followed; an own deposit the same way, the second run handed no
deposit record, nonce or transfer; a change two pages above its note followed in one continuation, not waiting; an
undetermined deposit settled own by a later run; each line's returned nullifier equal to the `nf` of its later
spend record; the partition property over ZAP-0053's recovery list; each refusal and the stale case of (3) and (4)
alone, the whole input beside it as control; a continuation handed no deposit record names its line by the label
and returns no root position, a head of unknown value its kept one. Mutants: the recheck of a handed entry skipped;
a continued line's root taken from the entry's own position; the page's word taken
for an index named twice; no entry written for a line with no spend; the named words' count read after the words.

**The SDK's own records** (the same class as the PQZ design's Codex re-read of 2026-12-14, A-4; controller call 296
of the PQZ anonymity spec's §17). ZAP-0078's kept records that are no opening (a deposit's public data, the paid
and the issued requests, the dedication entries, a pending `setPaymentRequest`, an approved role-2 attestation, a
`check` confirmation) are read back by the SDK, which holds no sealing key and whose `SecureStore` takes ciphertext
only; the entries above are never returned in clear, and their key is one pool's. The facade seals the records too,
in a second form: the outer form above (AES-256-GCM, a fresh IV per seal), a key and associated data that take the
label `"SCAAS-ZAP-RECORD-V1"` in place of `"SCAAS-ZAP-BOX-V1"`, and in the associated data a record type and a
scope. The scope is one pool (`chainUid`, `token`, as above) or the UA as a whole, with `chainUid` and `token` all
zero in the key and the associated data (on the spend handle; a view handle is per pool, ZAP-0087, and keeps its
records under its pool): a dedication list spans chains and tokens, and a role-2 attestation names a
payment KEM version, which is per UA (ZAP-0054). A taxed payment from the balance names no pool either: what its
payer keeps of it ([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)'s kept record, the payment's
reference among it, whose salt and `payNo` are the payee's alone) is record type 2 under the UA's scope, the type a
note's payment has under its pool's; it is sealed as the pool's records are, and the SDK stores it in `sdk.state`
beside the payment's operations, under the payment's keyed name
([OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010)), that name inside the seal.
The type encoding is the plan's. The record call returns the plaintext to the SDK, which a
kept entry's never does, and the two forms never cross: each of these is one refusal (`Aead` or `Argument`),
nothing returned: a kept entry handed to the record call, a record handed to a pool call as an entry, a record of
another UA, handle tier, type or scope, and one changed in one byte. The SDK puts no `ρ`, seed or secret key in a record (a paid request's public `kemPk` is kept, ZAP-0078).
A record is outside seed-only recovery, as ZAP-0078 says. Tests: the dedication list of a UA with tokens on two
chains sealed under the UA's scope, the process restarted over a plain `SecureStore`, opened and used by a request
on each chain; that record opened under another UA, as another type and under a pool's scope, each refused; a kept
entry given to the record call and a record given to a proving call, each refused; a mutant that leaves the type
out of the associated data killed by the type case.

**Change (owner 2026-12-25; owner: yes; review S-3): the index of the caller's store.** BUILT on branch
`zether-pool-l4-build`, UNAUDITED. The names above are public fields, and a store that showed them tied a deposit to its
later change with no key. So the caller's index (which stored item holds which name, and the checkpoints;
[ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of this day (a)) is sealed by `ua-rs` too, on the spend
handle: the record form above with the spend handle's record key and record type 10 in the associated data, under the
pool's scope or the UA's. Type 10 has its own two calls (`seal_index`, `open_index`), which return and take the plaintext as
a record call does; no record call seals or opens it, and the index calls open no record of types 1 to 9. Type 10 seals
each piece of that index: its own record, its head, and each range of names that the caller rests in an item of its own
(ZAP-0078's Change, "The index in ranges"; no call, byte or vector of `ua-rs` moves). `ua-rs` does not tell one piece from
another: the caller puts each piece's item name in its plaintext and compares it at the open. The length bound is type
10's own, 11 MiB of plaintext, so that the sealed text fits one item of the caller's store: a longer one is `Argument`
before any seal. It bounds each sealed piece, not the count of names an index holds over its pieces. An index of another
wallet, UA, pool or scope, or one changed, is `Aead`; another shape is `Argument`.
**The two names found without an index** (the index's item and its head's): `store_name(of)` returns 16 bytes,
`HKDF-SHA256(ikm = poolSeed, salt = ∅, info = "SCAAS-ZAP-STORE-NAME-V1" ‖ chainUid ‖ token ‖ of, L = 16)`, `of` the
caller's bytes (which item, of which scope). The same seed derives them again after a restore; without the seed they tell
nothing of `of`. Test: `store_index_is_its_own_form` (an index longer than a record may be, opened by a restore of the
same words; refused for another UA, pool, wallet and scope; each record type refused by the index call and the index by
each record call; one byte over the bound `Argument`; the name equal after a restore, different for another UA, pool,
wallet and `of`).
**A third use of the keyed name** (controller call 2026-12-26; owner: no, the owner may override;
[OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010), 1): the name of a taxed payment. The payment's name is an
input kind of its own in the keyed name's derivation: `of` is that kind, then the payee's UA and the caller's payment
id, on the handle of no account and no pool (`ua`, `chainUid` and `token` all zero). So it is one name for both routes
and for every account of the seed, two payees' equal ids are two names, and no payment id gives the name of an index or
of a head. Tests: OPL-0010's `taxpay_name_keyed` and `taxpay_id_is_per_payee`.

**The dummy delivery record** (ZAP-0052's Change of 2026-12-09 (c); Codex L3L4 D-8, E-11). The contract checks a
delivery's lengths only (ZAP-0055), so the dummy is built by the delivery's own seal and differs from a payment's
record in nothing but whose key it is sealed to. The facade draws a scheme-1 key pair from the OS generator (ML-KEM-1024
and X25519, as a payment KEM key's, kept nowhere), encapsulates to it as to a payee's key (`kemCt`, 1,600 B), seals 77
fresh random bytes under `deliveryKey(1, kemSecret, chainUid, token, leaf)` with ZAP-0054's AAD (`sealedNote`, 93 B)
and wipes the key pair and both secrets before it returns; under `CREATOR` the `creatorMemo` is the leaf's real one
(`Fr32be(a_0) ‖ u8(0)` under the creator memo key, 49 B), so recovery opens it as any other. Its `kemCt` and `sealedNote`
hold no sentinel, no fixed byte and no value derived from the seed, and nothing marks the record as a dummy: the
scheme byte and, under `CREATOR`, the real creator memo are what every delivery of the mode carries (round-2 review
Z-12); it is never sealed to one of the UA's own payment KEM
versions (that would give a self-deposit's opening to the incoming tier, ZAP-0087). No scan opens it (ZAP-0056: a
record no own version opens is dropped silently), so it adds no note, receipt or balance; the self-deposit's note is
found by recovery as without it (ZAP-0053 (1)). Its hiding rests on ZAP-0055's assumption for every delivery (the
KEM's key indistinguishability). Tests: a self-deposit with the option set lands with a populated record of the
mode's lengths, under `LINEAGE` and `CREATOR`; the wallet's scan and a restore show the self-deposit's note once and
nothing for the record; no key of the drawn pair is in the handle or the box after the call; a mutant that seals to an
own version, and one that writes fixed bytes, are killed; two builds of one leaf's creator memo byte-identical (a
mutant that draws a fresh nonce for it killed; round-2 review Z-14).

<a id="ZAP-0075"></a>**ZAP-0075 — What is shown before each signature** (the terms checked and then signed,
[CLI-SGN-0027](../../clients/signers-clientkeys.md#CLI-SGN-0027); every named field decoded, the nested transfer included,
[CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008)), beside §12's row of what the step reveals, with ZAP-0052's and ZAP-0059's
wallet rules:

| Signature | Shown, besides the struct's named fields |
|---|---|
| hidden deposit | that it is a hidden deposit into the pool of that token and chain; the amount and the transfer's fee; the transfer's resolved `auditor` choice (`include` or `omit`, CTR-ZTH-0042; Codex L3L4 A-6, B-3, C-3); the payee (the request's recipient UA, KEM version, `kemPkHash`, `k` and `a_k`) or "self"; under `LINEAGE` a deposit for another owner has no ragequit by the depositor alone (only the cooperative exit with the payee's proof, ZAP-0022); under `CREATOR` that the payee's note stays revocable; under `NAMED_ASP`, for another owner, ZAP-0046's lock warning |
| public deposit | the denomination, the payee or "self", the same mode lines; on an `msig` the attesting member and who can spend, recover and ragequit (ZAP-0053), a cosigner's payee being the one the verified attestation binds, shown as that member's statement (controller call 298); on a group-key UA (`0x0110`–`0x0113`, `0x0121`), before any participant signs, ZAP-0053's custody terms: the note's secrets are the building participant's seed's, that participant alone withdraws a self-deposit's note, and the builder named by the proposal is not verified (Codex L3L4 E-5) |
| ragequit | the label, the note's value, the payout to the depositor's own account by the label's source (a Zether credit or public units), that it publishes the deposit and the note, can link the withdraw that created its change (public data), and that earlier hops may be inferable (§12) |
| ASP root | the root, `seq` and the token |
| exclusion | the label, `ref`, the chain word, that it is permanent and voids every association proof in flight |
| payment KEM version | family 1, the version and `kemPkHash` |
| registration with payment KEM entries (owner 2026-12-02) | beside the registration's own rows, per family on: the family, version 1 and `kemPkHash`; that private receiving is on by default and may be switched off per family (then the version is registered at the first receive); that the record is public and write-once and shows that this UA holds a payment KEM key of that family, naming no token; that anyone may copy the record to any chain's registry, so switching a family off on one chain does not keep it off there once it is on anywhere; that each family on asks one more signature (a passkey: one more assertion); when the registration splits, the transactions it takes (review R5-U-2) |
| payment KEM version of a group UA (an `msig`, `0x0110`–`0x0113`, `0x0121`; controller call 87, review R5-X-3) | before any participant signs the `UAPaymentKemRecord`: ZAP-0053's custody terms, that the version is derived from the seed of the participant whose wallet builds it, who alone opens and spends what is paid to it, and who can spend, recover and ragequit; that the group registers it by its explicit choice, never by default |
| published payment request (owner 2026-12-02) | the chain, the token, the version and `k`; `kemPkHash` (ZAP-0054, owner 2026-12-13): non-zero, that it names the key of that version the request was issued for; zero on a group UA (an `msig`, `0x0110`–`0x0113`, `0x0121`), that the request names no key, so a node can serve it beside another holder's genuine record of that version and a payment made on it can be undeliverable (stuck, not stolen: ZAP-0054's stated limit); that the request is public, serves every payer and payment, has no amount and no expiry, and cannot be withdrawn (write-once); that it shows everyone that this UA receives this token through the pool (review R3-X-4); that payers using it pay one address (ZAP-0052's payer-linking); under a dedicated version, the dedication it falls under (ZAP-0087) |
| custody attestation | the `msig`, the member, the role and the record it attests, decoded from the named fields the call was given (Codex L3L4 E-2); for role 1, the payee it binds, the five terms or "self" (controller call 298); for role 3, that everything paid to the published address is spent by that member alone (ruling 5; review R3-X-2) |
| view key export (ZAP-0087; confirmed, not signed) | the tier, the UA and the token; the `check` of the bytes (all 32 bytes, 64 hex digits), and that the importing device shows the same value and must be told they are equal before it issues a request (ZAP-0087, verdict Z-1); in general terms, drawn from the overview's known disclosures (§11's list; owner 2026-12-02, option a: honest and general, no enumeration beyond it): an incoming key, every note delivered to or opened for the UA's addresses of its scope and, under `CREATOR`, those notes' withdraws and the amounts and changes of those withdraws and of later steps of their lines; a full key, all an incoming key may and the withdraws, changes and hidden amounts on that token of every note this seed built or received and of their lines (on a group UA, this member's or participant's seed; Codex T-2, U-5), past and future, and that a guessed amount of an own hidden deposit can be confirmed from it; that a public ragequit can link earlier steps of its line (controller call 141 of the PQZ anonymity spec's §17); for both, that more may be inferred from the key with public chain data; that an incoming key issues requests in the UA's name, so its holder can direct payments made on its requests away from the UA (a payer cannot check a request's address; review F-4); a per-version incoming key: its payment KEM version, the tokens the wallet dedicated it to (else every token that uses it), that its holder's device issues requests only when the bytes dedicate the token to it and, with no such entry, watches and issues none (ZAP-0087's Change of 2026-12-14), for each, from the sealed store, the dedication point (the block at which the version's `setPaymentKemKey` landed) and the earlier versions that still cover the token's history (late dedication, ZAP-0087; display data, not in the bytes, controller call 75; on an imported handle, whose store holds neither, that they are not known on this device), and that nothing delivered under another version reaches it; the shared incoming and the full key: every version of this seed, later ones included (on an `msig` UA not a version another member's seed made, controller call 70), and the UA's deliveries on every other Zether pool token under them (review R2-Z-5); the dedication entries the bytes carry (controller call 71); all: that it cannot be revoked, that no withdraw is proved from it (no `ask`), and that the wallet's refusals on a view handle bind this API, not the exported bytes |

The withdraws are approved, not signed: the SDK's confirmation ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009))
shows the leg, the recipient, the amount (or "hidden" with its value, and whether the auditor reads it, ZAP-0077's
`auditorCopy`; Fable F9-7), the relayer and fee, under `CREATOR` an in-pool
transfer as terms of its own (Codex L3L4 A-7): its payee (the request's recipient UA, KEM version, `kemPkHash`, `k` and `a_k`), which
may be another UA than the payout's recipient, and the amount that payee receives, `v − w − fee`, and that the rest of
the note leaves the pool in the same transaction (ZAP-0033), and ZAP-0052's warnings
(a full public withdraw of a known value, a recipient linked to the depositor). **The shown payee names the
request's key and index** (the same class as the PQZ design's Codex re-read of 2026-12-14, A-1): `kemPkHash` and `k`
are terms of every payee shown from a request (the hidden deposit, the public deposit, a `CREATOR` in-pool
transfer), and a deposit's checked call compares them, with the others, against the checked request its seal takes
(`Argument`, nothing signed and nothing sealed, when one differs). Without them a request whose `kemPk` and matching
`kemPkHash` were replaced after the confirmation passes the payer's only key check on an off-chain request
(ZAP-0056: `keccak256(kemPk)` against the request's own `kemPkHash`), the delivery is sealed to the new key and its
holder opens it (under `CREATOR` with `ρ`, so the note's nullifier); a replaced `k` is sealed into the note, so the
payee rebuilds another leaf and drops it. Tests: a hidden and a public deposit whose request's `kemPk` and matching
`kemPkHash` alone were replaced after the terms were given, and one whose `k` alone was: nothing signed, nothing
sealed, each; the unchanged request signed as the control; a mutant that leaves either term out of the comparison
killed by its case. **A withdraw's in-pool payee is compared too** (Codex fix re-read of 2026-12-14, Z-1; as the PQZ
design's proving call, PQP-0114): under `CREATOR` the proving call of a withdraw, public or hidden-amount, takes the
shown payee (the five terms) and the amount it receives as named fields and refuses (`Argument`, no proof,
nothing sealed) when they differ from the request its delivery is sealed to and the change it builds. The first
proof is made before the review, so its call takes the terms proposed for it, the ones the review then shows; a proof made again takes the five terms the user approved, kept with the operation (re-read 3, Z-5), and the amount under that build's fee: the approved amount while the approval covers the fee, and at another fee the amount that fee leaves, which that fee's confirmation shows (ZAP-0059; fix re-read 4, Z-13); when the payer chose the change, the chosen `q` on every build, so a fee that changes the residual fails this comparison (ZAP-0059's chosen change; re-review 4, Z-16). The comparison runs
on both calls, and the confirmation's order is unchanged. A proof made again under the same
approval (another relayer at the confirmed fee, a stale root; ZAP-0059, ZAP-0060) would otherwise seal to whatever
request it is handed: one with the same UA, version and `a_k` but another `kemPk` and its matching hash passes the
payer's checks, and its holder opens the delivery, `ρ′` included. Tests: for each of the two withdraws a second
proof asked with the request's `kemPk` and matching `kemPkHash` replaced, then with `k` alone replaced, the
confirmed terms unchanged: no proof and nothing sealed, each; the unchanged request proved again as the control; a
mutant that leaves either term out of the comparison, and one that skips it on the hidden-amount withdraw, each
killed by its case. **The cooperative ragequit's owner
proof** (ZAP-0022; review U-6) is approved, not signed: the owner's facade proves only after a confirmation row naming
the label's depositor as the payee of the whole note and the note's value, and that the ragequit publishes the
note's value and nullifier and can link the withdraw that created it (§12; Fable F9-8), no other terms; the call takes those two
shown terms as named fields and refuses (`Argument`, no proof) when they differ from the depositor of the label's
record and the note's value it rebuilds.

<a id="ZAP-0076"></a>**ZAP-0076 — The signer's surface and its wrappers.** `ua-rs` exports, under its `zether` feature: the
builders and both digests of every struct of §5 and of `UAZetherPoolExclude` and `ZetherPoolCustody` (with role 1's
`ZetherPoolCustodyDeposit`, ZAP-0053), and of the registry's two payment records ZAP-0074's table signs,
`UAPaymentKemRecord` and `UAPaymentRequestRecord` (ZAP-0054; the portable builders `ua-rs` already has; Codex full read
of 2026-12-14, A-3); the signing calls of
ZAP-0074 on a key handle; the payment request's issuance check (ZAP-0053's same-seed check) and the payer's checks
(ZAP-0054, ZAP-0055); the delivery's seal; the proving calls and the reading calls of ZAP-0074 (`poolScan`,
`poolRecover`, `poolImport`, `zetherPoolDepositRead`, `zetherPoolLinkRead`, `poolVerifyRagequit`); the view-key calls and handles of ZAP-0087 (`poolViewKeyExport`,
`poolViewKeyImport`); the seal and open of the SDK's own records (ZAP-0074); nothing else that touches a secret (review U-3). **The payment KEM entry at registration** (owner 2026-12-02; ZAP-0054): `registration_args` takes the families on (both by default) and builds `attrs.paymentKems`, each entry version 1 of that family with its own signature under `PURPOSE_PAYMENT_KEM` (the PoP's digest does not cover it), and the split's `setPaymentKemKey` arguments from the same entry, so both forms carry one signature; for an `msig` or a group-key kind (`0x0110`–`0x0113`, `0x0121`) it builds none by default (controller call 87); tests: a FROST registration by default carrying no entry (review R5-X-3), the PoP's `registrationDigest` equal with and without entries, an entry's signature verified against its record and one over another family or version refused (the `UAUnauthorized` vector), the split's arguments byte-equal to the entry. **Built unsigned, then signed** (owner 2026-12-13; round-5 rereads Z5-1, P5-1; one definition for both families): `registration_build` takes what `registration_args` takes and returns the registration's named fields with no signature made: the key data, the attributes (the PQZ key with its hedged `R_REG` proof and `pqzPopHash`, made here; the chat KEM commit and its fill) and, for each family on, its payment KEM record unsigned (family, version 1, the key and `kemPkHash`). `registration_sign` takes those fields on the same key handle, the payment KEM records among them being the list of records still to sign (a record its caller holds signed is not passed and is placed by the caller unchanged; round-13 reread Z13-2), checks that the key, the PQZ key and each payment KEM record are this handle's (`Argument` otherwise, nothing signed), and returns the PoP over their `registrationDigest` and each listed record's signature under `PURPOSE_PAYMENT_KEM`; it changes no field and makes no proof. A caller with no registration to sign (a registered UA that misses a payment KEM record) does not call it: it signs the record alone, by the payment KEM version row's signature (the signing table above), so no PoP is made (round-7 reread P7-3; test: a built record signed alone, one signature, byte-equal to `registration_sign`'s for that record, the PoP count unchanged). Those three checks are input checks, not a binding to one build: `ua-rs` holds no review and already signs a PoP over the digest of whatever fields its caller gives, so a caller holding the handle gains nothing by a second build; what binds the signed bytes to the reviewed ones is ZAP-0077's opaque value, which the SDK keeps and no caller can rebuild. No build token bound to the handle exists at this layer (round-6 rereads Z6-2, P6-1). `registration_args` stays, as the two in one call. The SDK's `review_register` and `prepare_register` call them (ZAP-0077). Round 3's `payment_kem_hash` is withdrawn: the unsigned record carries the hash and no other reader needed it. Tests: the handle's signature count unchanged by `registration_build` (`registration_sign` after it as the control); two builds of one registration give two proofs, and the fields signed are the first build's, byte-equal, the proof and `pqzPopHash` included; two records built and one passed: one signature for it and the PoP, counted apart, the PoP byte-equal to the one with both passed under the test's fixed signing randomness (the shorter list refused, or a second record signature: the red case; both passed, two: the control); the two calls' result verifies as `registration_args`'s does; a field altered between the calls, each in its own case (another key, another `kemPkHash`, another family or version), `Argument` with the signature count unchanged. **The public
tree calls** (controller call 68, review X-5; no secret, so CLI-SDK-0001's rule puts them here): the note tree's root
from a run of leaf pages and a leaf's path (ZAP-0007), the association root from the `poolDeposits` pages and a label's
path, which is also an exclusion's `siblings` (`ref` is the issuer's own non-zero case reference, an input; ZAP-0012, ZAP-0025;
Codex L3L4 A-10, C-2), and an ASP list's root and, from that verified list, a label's position and 32
siblings (the ASP chooses positions, so deposit order gives no path; ZAP-0026; Codex L3L4 A-5); the ASP calls are sparse
(Codex full read of 2026-12-14, C-5): a record names any `u32` position, so the root and a path are computed from the
listed leaves and the empty-subtree hashes `z_i` (ZAP-0007) for every absent node, in work and memory bounded by the
record count times the depth, never by the highest position (a dense tree to position `0xffffffff` is 2^32 field
elements); ZAP-0079's tree and
root rows are their vectors, among them a sparse ASP list in non-deposit order and a path under an older ring root
(A-5), and a one-record list at position `0xffffffff`: its root and path equal to the row and a wrong root refused, the
call run under a fixed memory bound, a mutant that fills the gaps leaf by leaf killed by the bound (C-5). **Wire forms** (review U-10): the
payment request and the off-chain resend come from another party, so the facade takes each as named fields of fixed
length and refuses by length before any parse (`Argument`). A payment request (ZAP-0055): `chainUid` (32 B), `token`
(20 B), `recipient` (32 B), `family` (`u8`, 1), `kemVersion` (`u64be`), `kemPkHash` (32 B), `kemPk` (1,601 B,
controller call 64), `k` (`u32be`, `≥ 1`: ZAP-0053's `d_0` is the own-note address, so the payer's check refuses `k = 0`
(`Argument`) and the payee's open refuses a delivered `k = 0` as a note that does not rebuild its leaf; review F-4),
`a_k` (32 B, `< r`). A resend (ZAP-0054's import): `chainUid`, `token`, `leafIndex` (`u64be`), `kemVersion` (`u64be`, the request's),
`kemCt` (1,600 B, split as a delivery record's, [ZAP-0055](2026-11-30-zether-anonymity-contract.md#ZAP-0055); Codex L3L4 D-7), `sealedNote` (93 B). **What the payer resends** ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md);
Codex full read of 2026-12-14, A-1, B-25, C-3): the resend is the delivery's own seal (ZAP-0055) made again, on the
spend handle, for a leaf this handle built for another owner: a deposit's leaf, or under `CREATOR` the change leaf of a
withdraw of either form with an in-pool transfer (ZAP-0033), whose record is the spend's and whose position is its
`changeIndex`. Its inputs are the payee's checked request, which the payer kept (ZAP-0078), with the `kemPkHash` kept
with that payment as a named term the request's must equal (`Argument` otherwise; review E-9: the leaf binds `a_k`
only, so a request of the same `a_k` and `k` with another key would pass the other checks), and the leaf's opening as
recovery rebuilds it (ZAP-0053 (1) a deposit's; (2) a change's: the owner the request's `a_k`, `v′` by the landed
record's `fee`, `ρ′` by its rule); the leaf rebuilt from them must equal `leaves[leafIndex]` of the pages the caller
passes before anything is sealed, so an opening of an attempt that did not land (another fee, another payee) is
`Argument`, nothing sealed. No form and no key is added: it is the wire form above with `leafIndex` the change's, read
by `poolImport` as any resend. Tests: under `CREATOR`, a public-amount and a hidden-amount withdraw, each with an
in-pool transfer whose delivery the payee cannot open: the resend built after a restart from the kept request is
imported and the payee's note is that change; the same withdraw built at fees 2 and 5, the second landed: the resend
carries the opening at fee 5, and one asked for the fee-2 attempt's change is `Argument`; a deposit's resend as the
control; a mutant that skips the leaf comparison for a change killed by the fee-2 case. A published request (ZAP-0054) read from the registry as storage words at the pinned layout (review R3-C-2): the
payer builds the request form above with `chainUid` the word of the registry it read, `token` the one it asked, and
the record's `kemVersion`, `k`, `aK` and that version's key, and runs the same checks (`a_k < r`, `kemPk` against the
stored `kemPkHash` of the key record and, when the request record's own `kemPkHash` word is non-zero, against that
word too, `KemHashMismatch`: [ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash), owner 2026-12-13,
Codex L3L4 D-2; a zero word adds no check); the chain-word and token check is the built form's, when it is used to pay another pool. Before
it, the published-request check (controller call 79, review R4-X-1; ZAP-0054's payer rule): both digests rebuilt from
the words read (`seq` the index read, `kemPkHash` the word read) and both stored signatures verified over `uaMessage(kind,
PURPOSE_PAYMENT_KEM, digest)` under key data whose hash is the payee's UA, by the portable record checks `ua-rs`
already has (`ua_portable::check_*`, and `check_*_current` with CTR-UA-0074's reader rule for an `msig`), the caller
passing whether its reads agreed under ARCH-POS-0015's majority option with at least three nodes (an `msig` payee at
any structure version, or one whose quorum uses an `msig` member, refused without it; controller call 93, review
R5-F-1). The key data is the one `registrationOf` returns (for `bls12381-multi`, `0x0121`, expanded from the
pointer's `ua ‖` 48-byte-limb form; for a kind that stores no key (an `msig` among them, whose `keyPtr` after an `updateMsig` holds its current structure) the blob's key data alone; controller calls 102 and 105, reviews R6-U-1 and R7-U-1),
hashed whole against the id, the group key taken from inside it, the stored key alone refused; both
signatures in `requirePortable`'s form; a quorum needing an ERC-1271 member (`NotVerifiable`) refused in every case
(controller call 94, review R5-U-1). Any failure `AnonRequestUnverified`, nothing built. A view key: ZAP-0087's form. ZAP-0079's delivery and derivation rows carry each form and its malformed variants (every field one
byte short and one long), the integers big-endian, pinned by a version `0x0102030405060708` and a dedication count
of 258 (Codex L3L4 A-9, C-6), and `kemCt`'s two parts pinned, the reversed order failing to open the authenticated delivery (`sealedNote`'s
AES-256-GCM-SIV tag), not required to fail decapsulation: ML-KEM's implicit rejection returns a key there (D-7;
round-2 review Z-11). **Tests** (review U-13): each guard of this layer has a negative that can fail, beside its
positive control, and a killed mutant run through `scripts/mutant_guard.py`: the issuance check (ZAP-0053's two-member
vector), the custody attestation check (ZAP-0053's vector), the display check (a shown term that differs from the
struct, ZAP-0075, the cooperative ragequit's row included; a withdraw paying one UA and sending its change to another
UA's request, both payees and both amounts shown, Codex L3L4 A-7), the proving-key digest (a transcript one byte off refused; a circuit-19 request refused),
the wire forms' length checks, `zetherPoolLinkRead`'s copy check (a nonzero payout without the copy returned
`absent`, a genuine zero payout with it returned as 0; Codex T-9) and its epoch check (in `no_oracle.rs`'s form: a link and a
credit of another `keyEpoch` refused with the key unused; the landed records read as the positive control; a kind-3
spend with a credit copy and no link, at a non-zero auditor epoch: link `absent`, `w` returned, Codex L3L4 A-4, C-4), the tree
calls against ZAP-0079's rows; the view keys (ZAP-0087): an export refused unconfirmed, an incoming handle's proving, signing and `poolRecover` calls and a full handle's proving calls refused (the spend handle as positive control), `poolScan` on an incoming handle returning no nullifier, a per-version import whose KEM seed is off the registered record refused, a shared import whose root rebuilds no listed version refused, an export with one byte changed in `seed`, in `key` and in a dedication entry, its KEM branch intact, refused by `check` beside the genuine one imported (Codex L3L4 D-1, E-1), the substitution with `check` recomputed (verdict Z-1): an export with `seed` and `key` replaced, and one made from the same UA's shared key for another token with this token named, each with a genuine KEM branch and `check` recomputed over the changed bytes, import, and the `check` returned beside the handle differs from the one the genuine export's row showed, while the genuine bytes return the shown value, the positive control, an import whose named `ua`, token or tier differs from the bytes' refused, and one given no `kemRecords` pair refused (A-8), `view_key_fields_by_tier` (ZAP-0028's G2: the three exportable forms' exact fields against independently expected values, the spend handle as issuer and control; Codex T-11, Fable F9-3), and ZAP-0053's two-seed `msig` with member A's shared key imported: A's versions covered, B's shown outside the key (controller call 70), one for another token refused for this token's pool; the keys by scope (review Z-1): a per-version key opens nothing delivered under another version, the shared key opens both; the dedication entries carried through an export and an import byte for byte, a scope-1 entry for another version refused (the dedication refusals are the SDK's, ZAP-0077; review R2-X-2);
published requests (owner 2026-12-02; the payment records' rows are `smartcontracts/vectors/ua/payment_request.json`,
Codex L3L4 C-15): the issuance check before signing a `UAPaymentRequestRecord` (a request whose
`a_k` comes from another seed refused, the own one signed), a published request for token A refused when paying token
B, a stored `kemPk` that does not match its `kemPkHash` refused (the matching record paid); the request's own
`kemPkHash` (ZAP-0054, owner 2026-12-13; a two-seed group UA with two genuine family-1 records A and B for one
version): a request naming key A read with key B's record refused `KemHashMismatch`, nothing built (red before the
check), the same request read with A's record built (the positive control), a request with `kemPkHash` zero read with
either record built as before the field (the stated limit, shown), the request digest of a zero and of a non-zero
word against `payment_request.json`, the wallet's own request signed with its key's hash and with zero on request,
another hash refused by the issuing handle, an `msig` cosigner signing a record whose `kemPkHash` is zero or the version's registered hash (another member's key) and refusing any other; the published-request display of a group UA's request with `kemPkHash` zero showing that limit, the same request with the word set showing the key's hash instead (the control); the role-3 custody
attestation (ZAP-0053's vector: another request digest, another member's version, refused; review R3-X-2; a member's
own role-2 attestation handed for another's version refused against the kept one, review R4-X-2); the published-request
check (ZAP-0054's vectors, review R4-X-1): a substituted `aK`, a substituted `kemPk` with its matching hash and key data
of another UA, each refused beside the honest read, an older genuine request verified (the residue), a
version-0-tagged record of an `msig` at current version 1 read from one node refused and an `msig` never updated
refused without agreement, verified with it (review R5-F-1), a genuine version-0 record that landed before an
`updateMsig`, read with agreement, verified (review R6-T-1), a MuSig2 payee verified from its full key data and
refused with only `Q`, a quorum needing an ERC-1271 member refused (review R5-U-1), a `bls12381-multi` payee verified
(review R6-U-1); the dedication count (review R4-U-1): 1,024 entries accepted and 1,025
refused, at export and at import; a list with two versions for one `(chainUid, token)` and one with one version for
two tokens of one chain refused at import (review R4-S-1); a hidden deposit whose `t.beneficiaryUA` is a non-zero
native id (T35), beside the derived and the zero case (Codex L3L4 A-12); a genuine seed-derived family-1 key and
address row for the request → payment → delivery → recovery control (`ua/payment_request.json`'s key is a hashing
fixture and fails the FIPS 203 modulus check; Codex L3L4 D-12). `ua-rs`'s derivation and delivery vector tests also run on wasm32 under Node, through
the harness of the FN-DSA gate ([CLI-UAL-0066](../../clients/ua-libraries.md#CLI-UAL-0066)). Every signer wrapper (`ua-c`, `ua-cxx`,
`ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) adds the builders, digests and signing calls beside its
Zether calls (a facade adds custody and the ABI, no cryptography, [CLI-UAL-0006](../../clients/ua-libraries.md#CLI-UAL-0006))
and reads ZAP-0079's typed, derivation and delivery rows in its test. An app reaches these calls through the SDK's
generated bindings ([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012); ZAP-0086).

**Change (owner 2026-12-09): every wrapper carries the full pool surface.** `ua-py`, `ua-go`, `ua-cs`, `ua-qt` and
`ua-dart` each offer every pool call of this rule, as `ua-c`, `ua-cxx` and `ua-dart-frb` do. No wrapper answers "no
entry point" for a pool list, so each reads every pool row of ZAP-0079, the refusal lists included
([RFP-0004](2026-12-08-refusal-parity.md#RFP-0004)). `ua-dart`, which links no native code, implements the signing,
the derivations and the delivery in Dart: cryptography in a wrapper, the owner's exception to the clause above for
this wrapper alone. Its implementations read the same rows through their own readers, each with a red-first test and
mutants.

**Change (owner 2026-12-14): no secret in Dart.** This replaces the last two sentences of the Change of 2026-12-09
(`ua-dart` implementing the signing, the derivations and the delivery in Dart). `ua-dart` builds in Dart each pool struct of this rule (the structs of §5, `UAZetherPoolExclude`, `ZetherPoolCustody`
with its role-1 record, and the two payment records ZAP-0074's table signs, `UAPaymentKemRecord` and
`UAPaymentRequestRecord`, public records whose rows are `smartcontracts/vectors/ua/payment_request.json`; Codex full
read of 2026-12-14, A-3: "for each signing row" below had no Dart builder for those rows),
both digests of each, and the display check (each shown term against the struct's decoded named field; a differing
term refused, no digest returned), and nothing else of the pool. No seed, no value derived from it, no KEM secret
and no signing key lives on the Dart heap: the derivations, the payment KEM key, the delivery's seal and open, the
creator memo and every signature are made by `ua-dart-frb`, in Rust, through `ua-rs`, where a secret stays
Rust-owned and never crosses the bridge's codec ([CLI-UAL-0005](../../clients/ua-libraries.md#CLI-UAL-0005)). It
follows that `ua-dart` has no proving call and no reading call that decrypts: both need derived secrets. So
`ua-dart` carries no cryptography over a secret, and the clause it was excepted from holds for it again. For
`ua-dart` alone, a list of ZAP-0079 whose call it does not have answers "no entry point", naming `ua-dart-frb`'s
reader: the one exception to "no wrapper answers 'no entry point' for a pool list"; its builder, digest and display
rows keep readers of their own, each with a red-first test and mutants. Tests: every typed row's typehash and
digests built in Dart, byte-equal to `clientkeys`' rows; per display row, the equal terms and one differing term;
for each signing row, the signature `ua-dart-frb` returns verifies over the digest `ua-dart` built from the same
named fields (the ragequit's too: its struct carries the proof's hash and the label the deposit's record rebuilds,
neither a proving run), one row excepted (review B-8): the hidden deposit, signed by the Zether key, a signature
`ua-dart` has no verifier for; for it the typed row's digest, built in Dart byte-equal to `clientkeys`', is the check; the package exports no call that takes, returns or derives a secret (a seed, a derived key, a KEM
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
a browser is not claimed (the bindings spec's §23.10). The same holds for the PQZ pool (PQP-0115).
