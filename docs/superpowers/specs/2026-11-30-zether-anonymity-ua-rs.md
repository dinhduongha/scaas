# Zether anonymity: the signer layer (`ua-rs`)

**Status:** SPECIFIED; nothing built; **UNAUDITED**. One layer of the Zether anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings, security,
privacy (§12), the vectors (§14) and the controller calls. Rule ids and section numbers are the design's, unchanged.
Zether ≠ PQZ.

- **Consumes (the layer below):** the [contract](2026-11-30-zether-anonymity-contract.md)'s statement and signed structs
  with their type strings (§5), `PURPOSE_ZETHER_POOL`, the payment KEM record (ZAP-54) and the delivery record (ZAP-55);
  the [prover](2026-11-30-zether-anonymity-prover.md)'s circuits, links and transcripts through `zether-prover`
  (ZAP-73); the vectors (ZAP-79).
- **Offers (the layers above):** the derivations of ZAP-53 inside the key worker, proving through its `zether` facade
  with witnesses that never leave it, the signatures of ZAP-74, the sealing and opening of ZAP-54 and ZAP-55, the terms
  shown before each signature (ZAP-75), and the calls every `ua-*` wrapper exposes (ZAP-76).
- **Build when:** the prover layer is merged (ZAP-71).

## 13. Seed derivations (part of §13; SPECIFIED)

<a id="ZAP-53"></a>**ZAP-53 — Seed derivations** (`ua-rs`, the one signer, for the SDK; one rule for every client; spec review F-7; byte names of ZAP-70; layer split 2026-12-01: derived in `ua-rs`'s key worker, ZAP-74).
`poolSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.zether-pool.v1", info = "scaas.zether-pool.1" ‖ ua (32), L =
32)`, one per UA that deposits or receives in the pool, of any kind (Codex ALL-11): the depositor UA of a deposit (the
Zether UA of a hidden deposit, the SIGNING UA or `msig` of a public one, CTR-ZTH-51) and the recipient UA of a payment
request; its own branch: never derived from or into a signing, Zether, BLS or KEM key (controller call). **A group
signer** (`msig` depositor): the note's secrets come from the BIP-39 seed of the member wallet that builds the deposit,
keyed by the `msig`'s UA id; that wallet alone holds and recovers them (the other members authorize the deposit and its
ragequit by their signatures and hold no opening), and it says so before building. Since withdraw authority is `nk`
alone (ruling 5), that member can also withdraw a self-deposit's note alone (Codex RR-8). **Custody attestation**
(Codex R2-3; controller call 42): a cosigner cannot infer the building member from `kemPkHash` or a public deposit's
`rightPair`, so a proposal's member name is not evidence. The building member signs, off chain and as itself (as it
signs `acceptMembership`, CTR-UA-37: a native member the typed digest, a UA member `uaMessage(kind,
PURPOSE_ZETHER_POOL, digest)`), `ZetherPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` under
the registry's portable domain: `role` 1 a deposit (`recordDigest` its signed digest, §5), 2 a payment KEM version
(`recordDigest` the `UAPaymentKemRecord` digest, ZAP-54). A cosigner's wallet approves the `msig` deposit or KEM record
only with an attestation that verifies under that member's registered key, names a member of that `msig`, and carries
the exact digest it is asked to sign; the member it shows comes from the verified attestation, never from the proposal
text. The display states apart who can spend (a self-deposit: the attesting member alone, by `nk`; a deposit for
another owner: the payee) and who can recover or ragequit (the `msig` authorizes a ragequit by its threshold; the
attesting member's wallet alone holds the opening and the creator memo key). Vector: cosigner B receives the correct
transaction with the proposal naming member C while A attested: B shows A; an attestation naming C signed by A, and
one bound to another record digest, are refused. Field elements: `F(info) =
OS2IP(HKDF-SHA256(ikm = poolSeed, salt = ∅, info, L = 64)) mod r` (64 bytes as CTR-ZTH-30, so the bias is negligible);
on a result 0, `u32be(c)` is appended to `info`, `c` from 1 up, until it is non-zero; a vector at each. `nk_0 =
F("SCAAS-ZAP-NK-V1" ‖ chainUid ‖ token(20) ‖ u32be(0))` for own notes and, for a receiving address `k ≥ 1` (gap limit
20 per payment KEM version), `nk_k = F("SCAAS-ZAP-NK-V1" ‖ chainUid ‖ token(20) ‖ u32be(k) ‖ u64be(kemVersion))`: the
address is bound to the payment KEM version it is issued with (spec review R-6). The payment request's recipient UA is
the UA whose `poolSeed` derives `a_k`, and the KEM record it names is that UA's own `zether-pool` record (ZAP-54), so a
wallet with several UAs knows which seed rebuilds the leaf. **One seed for both** (Codex RR-8): the request builder
derives `paymentKemSeed` for that UA and version from the same BIP-39 seed as `a_k`, rebuilds the KEM public key and
issues the request only when its `keccak256` equals the registry's `kemPkHash` for `(ua, 1, version)`; so for an `msig`
UA only the member whose seed made that KEM version issues its requests, and the member that opens a delivery also
rebuilds its leaf. Vector: a two-member `msig` with two seeds, member A's KEM version published, member B's request for
it refused, A's accepted and its note recovered by A after a restore. **A deposit's `ρ`** (Codex ALL-12): `ρ = F("SCAAS-ZAP-RHO-V1"
‖ chainUid ‖ token(20) ‖ u8(source) ‖ u64be(nonce) ‖ salt (16) ‖ Fr32be(owner))`, `source` and `nonce` the label's
(ZAP-24), `owner` the leaf's `a` (own `a` from `nk_0`, a payee's `a_k`), `salt` 16 fresh CSPRNG bytes per build, never
reused by a rebuild (hidden: `t.salt`, which CTR-ZTH-30 already draws fresh per build, kept in `R`; public: the entry's
`salt`, kept in its record); so a deposit rebuilt for another payee at the same nonce, even with a repeated salt, has
another `ρ`, and the first payee, who saw the first build's delivery record, cannot compute the second's. Under
`LINEAGE` a change note's `ρ′ = F("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token(20) ‖ Fr32be(nf))`; under `CREATOR` `ρ′ =
hash2(RHO, ρ, 0)` for a passed note (ZAP-33), else `ρ′_free = F("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token(20) ‖
Fr32be(nf) ‖ Fr32be(owner2))`, `owner2` the change leaf's owner: `a` for own change, the payee's `a_k` for an in-pool
transfer (spec review R2-2: an attempt that does not land published its delivery record to its payee; a retry of the
note to another payee has another `ρ′`, so the first payee cannot follow the second's note); the creator memo key
`HKDF-SHA256(ikm = poolSeed, salt = ∅, info = "SCAAS-ZAP-CREATOR-MEMO-V1" ‖ chainUid ‖ token(20) ‖ Fr32be(leaf), L =
32)` (ZAP-55).

**Recovery from the seed and state alone**, by the reads of ZAP-56 only (ordered whole pages and the wallet's own UA;
Codex ALL-1). (1) Own deposits: for each own counter (the `sendCounter` history, a pool deposit marked by `R`'s receiver
key `Y_t1 = H_pool` on both disclosure paths, and on commit-reveal also by the memo's `toUA_1 = 0`, ZAP-15 (7);
`poolNonce(ua)` of a public depositor UA), compute the label and find it in the `poolDeposits` pages (its record gives
the leaf index); rebuild `v` (hidden: `R` by `entryRef`, the wallet's own transfer record, `v` from the memo on
commit-reveal, CTR-ZTH-50, and from the full record otherwise, `C_out − s·H_pool = [v]G` with `s` rebuilt from the seed
and `R`'s salt, CTR-ZTH-30, as the sender's recovery of any full-record transfer; spec review R-10; public: the
denomination), the owner (own `a` from `nk_0`; under `CREATOR` for a deposit for another owner, `a ‖ passed` from the
creator memo, which the wallet finds by opening each delivery record's memo for that record's leaf, one AEAD each;
spec review A-7), then `ρ`, and check the leaf in the leaf pages. (2) Each note's line: compute its `nf` from `nsec`
and the index and find it in the `poolSpends` pages (ZAP-8), its base kind `kind & 0x7f` and bit 7 decoded first: a
terminal spend (ZAP-69) ends the line with `w = v − fee` (base kind 3, `wMemo = 0`) and follows no `changeIndex`;
otherwise the change leaf, `v′ = v − w − fee` with `w` from the record (base kind 1) or `w = wMemo − hash2(WMEMO, nsec,
changeLeaf)`, `changeLeaf = leaves[changeIndex]` from the pages (base kind 3, ZAP-64); the owner first (`a`, or for a `CREATOR` in-pool transfer the creator memo of the change leaf's
delivery record), then `ρ′` per the rules above (under `CREATOR` it takes the owner); until a ragequit, a terminal spend
(ZAP-69) or a zero change. (3) Received notes: ZAP-56's scan, a spent one followed as (2) (spec review A-6); received
hidden credits from the `poolSpends` pages, base kind 3 records (terminal ones included) whose `Y_rcpt` is the
wallet's key, opened as any incoming
transfer (the aggregate `pending` does not give them apart after a roll-over). A test on a fresh install recovers, on a
BUNDLE and a COMPACT token: a hidden deposit, two partial withdraws (one of them hidden-amount) and a ragequit; a
received note after one partial withdraw; under `CREATOR` a deposit for another owner, the payee's partial withdraw and
the creator's ragequit of the change; a public deposit by a non-Zether SIGNING UA for another owner under `CREATOR`,
its opening recovered after reinstall (Codex ALL-11); a hidden credit received before a roll-over. The test's node
serves no logs and records every request; ZAP-56's privacy check runs on that record.

## 21. Signing, display and the signer's surface (SPECIFIED)

<a id="ZAP-74"></a>**ZAP-74 — What `ua-rs` signs for the design, and who may sign.** `ua-rs` is the one signer
([CLI-UAL-01](../../clients/ua-libraries.md#CLI-UAL-01)): it builds each struct from named fields with the type strings
of §5 (one builder pair per struct, [CLI-SGN-42](../../clients/signers-clientkeys.md#CLI-SGN-42)), signs through the UA's
own path under the purpose named (the contract checks it by `requireAuthorized`), and signs a struct that nests proof
hashes only after the proofs and Σ links exist (§5's two digests).

| What | Struct | Purpose | Who signs (key kinds) | Rule |
|---|---|---|---|---|
| hidden deposit | `ZetherPoolDepositHidden`, nesting `ZetherPoolDepositHiddenStatement` and the typed `ZetherMulti` | `PURPOSE_ZETHER_POOL` | the depositor Zether UA (`kindOf == 0x0141`), its Schnorr | ZAP-15 |
| public deposit | `ZetherPoolDepositPublic` | `PURPOSE_ZETHER_POOL` | the depositor: any registered SIGNING UA or `msig` (an ML-DSA kind only through the registry's cache or a precompile) | ZAP-17 |
| ragequit | `ZetherPoolRagequit`, nesting its statement | `PURPOSE_ZETHER_POOL` | the label's recorded depositor; in the cooperative exit the note's owner proves and the depositor signs | ZAP-22 |
| ASP root | `ZetherPoolAspRoot` | `PURPOSE_ZETHER_POOL` | `aspUA`, a registered UA | ZAP-26 |
| exclusion, relayed | `UAZetherPoolExclude` | the router's: domain `("SCaaS GovernanceRouter", "1", chain id, router, chainUid)`, `PURPOSE_METATX`, fee mode `NONE`, for a derived id the nonce `mtxNonceFor(target, …)` on `registryFor(target)` (CTR-GOV-33, [CTR-GOV-34](../../decisions.md#CTR-GOV-34); review X-12) | a holder of bit 5 `FREEZE` | ZAP-25, CTR-GOV-34 |
| payment KEM version | `UAPaymentKemRecord` with family 1 | `PURPOSE_PAYMENT_KEM` | the UA itself, any kind that signs `uaMessage`, a Zether UA's Schnorr included | ZAP-54 |
| custody attestation | `ZetherPoolCustody` | `PURPOSE_ZETHER_POOL` (a native member: the typed digest) | the building member, as itself | ZAP-53 |
| withdraws (both entries) | none: their authority is the proof of `nk` (ruling 5) | — | — | ZAP-20, ZAP-62 |

**Inside the key worker** (no export): `poolSeed` and every derivation of ZAP-53, the payment KEM key and its
decapsulation (ZAP-54), the delivery's sealing and opening and the creator memo (ZAP-55). **Proving** runs in `ua-rs`'s
`zether` facade (`zether-prover`, BLS12-381 only): the transfer proof to `H_pool`, the deposit proof, the withdraw and
ragequit proofs, every Σ link and opening PoK with its nonces drawn inside (ZAP-68); the caller names the entry, the
token, the note by its public position and the payout, and the facade derives the witness itself and returns the proofs
and public outputs, never a secret ([CLI-UAL-20](../../clients/ua-libraries.md#CLI-UAL-20) … CLI-UAL-26 for every new
decrypting call). The facade takes the proving keys only from the release's pinned transcript, checked against
`POOL_TRANSCRIPT_SHA256` (ZAP-9) before use.

<a id="ZAP-75"></a>**ZAP-75 — What is shown before each signature** (the terms checked and then signed,
[CLI-SGN-27](../../clients/signers-clientkeys.md#CLI-SGN-27); every named field decoded, the nested transfer included,
[CLI-SDK-08](../../clients/scaas-sdk.md#CLI-SDK-08)), beside §12's row of what the step reveals, with ZAP-52's and ZAP-59's
wallet rules:

| Signature | Shown, besides the struct's named fields |
|---|---|
| hidden deposit | that it is a hidden deposit into the pool of that token and chain; the amount and the transfer's fee; the payee (the request's recipient UA, KEM version and `a_k`) or "self"; under `LINEAGE` a deposit for another owner has no ragequit; under `CREATOR` that the payee's note stays revocable; on kinds 10 / 11 or under `NAMED_ASP`, for another owner, ZAP-46's lock warning; on an `msig` the attesting member and who can spend, recover and ragequit (ZAP-53) |
| public deposit | the denomination, the payee or "self", the same mode lines |
| ragequit | the label, the note's value, the payout to the depositor's own account by the label's source (a Zether credit or public units), that it reveals the deposit, the note and the line's earlier withdraws (§12) |
| ASP root | the root, `seq` and the token |
| exclusion | the label, `ref`, the chain word, that it is permanent and voids every association proof in flight |
| payment KEM version | family 1, the version and `kemPkHash` |
| custody attestation | the `msig`, the member, the role and the record it attests |

The withdraws are approved, not signed: the SDK's confirmation ([CLI-SDK-09](../../clients/scaas-sdk.md#CLI-SDK-09))
shows the leg, the recipient, the amount (or "hidden" with its value), the relayer and fee, under `CREATOR` an in-pool
transfer and that the rest of the note leaves the pool in the same transaction (ZAP-33), ZAP-52's warnings (a full
public withdraw of a known value, a recipient linked to the depositor), and ZAP-69's terminal-spend statement.

<a id="ZAP-76"></a>**ZAP-76 — The signer's surface and its wrappers.** `ua-rs` exports, under its `zether` feature: the
builders and both digests of every struct of §5 and of `UAZetherPoolExclude` and `ZetherPoolCustody`; the signing calls of
ZAP-74 on a key handle; the payment request's issuance check (ZAP-53's same-seed check) and the payer's checks
(ZAP-54, ZAP-55); the delivery's seal and open; the proving calls of ZAP-74. Every signer wrapper (`ua-c`, `ua-cxx`,
`ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) adds the builders, digests and signing calls beside its
Zether calls (a facade adds custody and the ABI, no cryptography, [CLI-UAL-06](../../clients/ua-libraries.md#CLI-UAL-06))
and reads ZAP-79's typed, derivation and delivery rows in its test. An app reaches these calls through the SDK's
generated bindings ([CLI-SDK-12](../../clients/scaas-sdk.md#CLI-SDK-12); ZAP-83).
