# PQZ anonymity: the signer layer (`ua-rs`)

**Status:** SPECIFIED; nothing built; **UNAUDITED**. One layer of the PQZ anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings, security,
privacy (§13), the vectors (§15) and the controller calls. Rule ids and section numbers are the design's, unchanged.
PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-22's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** the [contract](2026-11-30-pqz-anonymity-contract.md)'s typed structs and typehashes
  (PQP-109) and the router op of [CTR-GOV-34](../../decisions.md#CTR-GOV-34), its purposes and signer checks (§6: `PURPOSE_PQZ_POOL`, `UAPqzHolder`), op 1's `PqzAuth`, the
  payment KEM record (PQP-80) and the delivery record (PQP-81); L0's ([core](2026-11-30-pqz-anonymity-core.md))
  `pqz-stmt` builders and `pqz-ffi` `prove` per op 8–14 (PQP-111); the verifier-service request
  (`PqzVerifyRequest`, VS-2, VS-3); the vectors (PQP-119).
- **Offers (the layers above):** the seed derivations of PQP-90 and PQP-64 inside the key worker, proving through its
  `pqz` facade with witnesses that never leave it, the signatures of PQP-112 and PQP-113, the sealing and opening of
  PQP-81, the terms shown before each signature (PQP-114), and the calls every `ua-*` wrapper exposes (PQP-115).
- **Build when:** L2, the contract layer, is merged (PQP-107).

## 9. Key classes and the payout's randomness (part of §9; SPECIFIED)

<a id="PQP-64"></a>**PQP-64 — Key classes and the payout's randomness** ([CTR-PQZ-37](../../contracts/pq-zero-knowledge.md#CTR-PQZ-37)).
A hidden payout's **parent seed** is `seed_out = HKDF(poolSeed, label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖
keccak256(pk_R) ‖ be64(kv_R) ‖ keccak256(pk_a) ‖ be64(kv_a))`, and its leg seed is derived from it exactly as op 1
derives a leg seed from `seed_enc`: `seed_leg = leg_seed(seed_out, recipient, pk_R)` (CTR-PQZ-19's Change, K3-4), for
the encryption, the openings and the recovery alike (Codex R2-2: the guarded `pqz-ffi` `opening::Sealer::seal_leg`
takes the parent seed and derives the leg seed itself, checking it gives the credit's `u`; given a final leg seed it
would derive a second one and refuse, and the unguarded `seal` skips the repeat guard; so a pool payout's openings are
sealed through `seal_leg` with `seed_out` in `seed_enc`'s place and the pool payout's zero `u_f`, `v_f` as the sender's
own leg, PQP-27). `seed_out` is over the keys and versions the payout actually
encrypts to (`pk_a` empty and `kv_a` 0 without the auditor copy) (review F-1: the per-build salt makes a retry of one
note a fresh `(r, e1, e2)`, so a recipient that saw an attempt that did not land learns nothing from the one that does;
recipient and key inside, as CTR-PQZ-19's Change, so one recipient's opening never hands it another's leg; Codex
RR-9: step B's salt is fixed at step A, so a step B re-proved after an auditor-only rotation or replacement gets fresh
randomness through the auditor key and version in the seed, never the same `(r, e1, e2)` under another key set, and
CTR-PQZ-40's seal guard sees another credit; controller call 40), `label` `"SCAAS-PQZ-POOL-OUT-V1"` for withdraws and
`"SCAAS-PQZ-POOL-RQ-OUT-V1"` for a ragequit's hidden payout (a withdraw attempt and a ragequit of one note never share a
seed); `(r, e1, e2)` from `seed_leg` in CTR-PQZ-19's `Enc` order. Pins (§15): a first build sealed through
`seal_leg`, an identical retry of that credit (the same openings, no `SeedReused`), and an auditor-only rotation
between step A and step B (a new `seed_out`, a new guard entry, another `(r, e1, e2)`). On an opening token the payout carries `openingTo` /
`openingAuditor` from that seed (CTR-PQZ-40's coins and AEAD), bound by `openingsHash` in `ctx`; the recipient's holder
check (CLI-SGN-51) applies to it as to any credit. The sink reads nothing, so step 1 carries no `openingTo` (C6).

## 14. Seed derivations (part of §14; SPECIFIED)

<a id="PQP-90"></a>**PQP-90 — Seed derivations** (`ua-rs`, the one signer; `clientkeys` for the vectors). `poolSeed =
HKDF-SHA256(BIP-39 seed, salt "scaas.ua.pq.v1", info "scaas.pqz-pool.v1" ‖ u32(account) ‖ u32(i))`, derived in the key
worker only, its own branch (never a signing, PQZ, KEM or Zether key). Field elements from it by `HKDF-Expand` to
8-byte words masked to the set's `LOG2Q` bits, accepted below `q`: `nk_k` (`"SCAAS-PQZ-POOL-NK-V1" ‖ u32(k)`; `k = 0`
self-deposits, `k ≥ 1` receiving addresses, gap limit 20); a deposit's `ρ` (`"…-RHO-V1" ‖ chainUid ‖ token ‖ salt`, the
16-byte salt fresh per deposit and stored in the record); an own change's `ρ′` (`"…-CHANGE-V1" ‖ chainUid ‖ token ‖
nf ‖ salt`); a withdraw's `ρ_w` (`"…-RHOW-V1" ‖ chainUid ‖ token ‖ nf ‖ salt`), its payout parent seed `seed_out` (PQP-64; the leg seed derived from it), the
link's `ρ_l` and its group's seed (PQP-36; the latter with the auditor key's hash) and `wMemo`'s pad (PQP-28), each over `nf ‖ salt` with the withdraw's fresh salt (review
F-1); the creator memo key `HKDF(poolSeed, "SCAAS-PQZ-POOL-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ id)` with `id` the
deposit's salt (a deposit) or the spent note's `nf ‖ salt` with the withdraw's fresh salt (a passed change: a rebuilt
withdraw with another `a′` never reuses the single-use key; review F-4, Fable re-review R-7). **One custody seed
for the address and the KEM key** (Codex RR-11; the Zether anonymity spec's ZAP-53 rule taken over, no PQZ cryptography
changed): a payment request names its recipient UA, the payment KEM version and `a_k`; its builder derives the
`pqz-pool` payment KEM seed for that UA and version (PQP-80's path) from **the same BIP-39 seed** whose `poolSeed`
derives `a_k`, rebuilds the KEM public key and issues the request only when its `keccak256` equals the registered
`kemPkHash` for `(ua, 2, version)`. So for a group UA only the member whose seed made that KEM version issues its
requests, and the member that opens a delivery also rebuilds its leaf and holds `nk_k`. **The same-seed check covers
`a_k` and the family-2 KEM key only** (Codex R4-3), and it is all a **note-only request** needs (Codex R5-6): a request
that offers only a pool note (a deposit or a pass for that owner, delivered through the family-2 KEM and `a_k`) carries
no payout-key bundle, so any registered UA that may publish a family-2 payment KEM key issues it (the shared
eligibility of ZAP-54's record, the Zether anonymity spec: a `secp256k1` UA included, which can hold no PQZ account key,
CTR-PQZ-12, accounts.md's PQZ-holder rule); the payer refuses to use a note-only request for a hidden PQZ-account
payout (a merged hidden withdraw or a step A naming it) before the first spend, with zero sends.
**A request offering a hidden PQZ-account payout** carries the bundle, and the checks below apply to it alone:
the request's **payout-key bundle** (PQP-92) is public and never
rebuilt from the issuer's seed, since an `msig` operator draws each PQZ key version fresh and keeps it in its vault
(CLI-SGN-49, CLI-SGN-50), so the issuing member's mnemonic need not reproduce the group's registered payout key. The
issuing wallet takes the bundle from **its own UA's current canonical record** at the token's scope (a read keyed by
its own UA, PQP-92) or from a copy it verified against that record, and issues such a request only when the bundle
matches the record: its version is the current one, `pqzKeyHash` equal, and on an opening scope `openKemHash` equal, so an opening
key other than the registered one (which the contract would accept by length, CTR-PQZ-40) is never issued. A group's cosigners approve a
group deposit or a group KEM version only with the building member's custody attestation (`PqzPoolCustody`,
PQP-112, with ZAP-53's fields under `PURPOSE_PQZ_POOL` and this design's record digests; controller call 53), shown with who can spend (that member, by `nk`; for a group
deposit **for another owner**, the payee, by its own `nk`, Codex R2-4) and who can recover or ragequit (the group by its
threshold; that member's wallet alone holds the openings; under `LINEAGE` a deposit for another owner shows **no
ragequit**, PQP-32's limit, and under `CREATOR` the depositor's ragequit of the line).

## 26. Signing, display and the signer's surface (SPECIFIED)

<a id="PQP-112"></a>**PQP-112 — What `ua-rs` signs for the design, and who may sign.** `ua-rs` is the one signer
([CLI-UAL-01](../../clients/ua-libraries.md#CLI-UAL-01)): it builds each struct from named fields with the type strings
of PQP-109 (one builder pair per struct, [CLI-SGN-42](../../clients/signers-clientkeys.md#CLI-SGN-42)), signs through
the UA's own path (`uaMessage` under the purpose named; the contract checks it by `requireAuthorized`), and signs a
struct that binds `proofHash` only after the proof exists.

| What | Struct or message | Purpose | Who signs (key kinds) | Rule |
|---|---|---|---|---|
| step 1, op 1 to the sink | op 1's `PqzAuth`, its header carrying the folded `memoHash`; relayed, also the twin's envelope `auth` over `UAPqzPoolDepositHidden` (PQP-109; as op 1's `UAPqzTransferSingle`, controller call 60) | op 1's, unchanged; the envelope's `PURPOSE_METATX` | the depositor, a [CTR-PQZ-12](../../contracts/pq-zero-knowledge.md#CTR-PQZ-12) holder (its PQ single-key kinds, or an `msig` whose non-PQ weight is below its threshold) | PQP-20 |
| public deposit | `PqzPoolPublicDeposit` | `PURPOSE_PQZ_POOL` | the depositor, a CTR-PQZ-12 holder | PQP-24 |
| ragequit | `PqzPoolRagequitAuth` | `PURPOSE_PQZ_POOL` | the deposit record's depositor, a CTR-PQZ-12 holder | PQP-30 |
| ASP root | `PqzPoolAspRoot` | `PURPOSE_PQZ_POOL` | `aspUA`, a CTR-PQZ-12 holder | PQP-38 |
| exclusion, relayed | `UAPqzPoolExclude` | the router's: domain `("SCaaS GovernanceRouter", "1", chain id, router, chainUid)`, `PURPOSE_METATX`, fee mode `NONE`, for a derived id the nonce `mtxNonceFor(target, …)` on `registryFor(target)` (CTR-GOV-33, [CTR-GOV-34](../../decisions.md#CTR-GOV-34); review X-12) | a holder of bit 5 `FREEZE`, any kind the registry authorizes | PQP-37, CTR-GOV-34 |
| payment KEM version | `UAPaymentKemRecord` with family 2 | `PURPOSE_PAYMENT_KEM` | the UA itself, any kind that signs `uaMessage` | PQP-80 (ZAP-54) |
| custody attestation of a group deposit or KEM version | `PqzPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)` in the registry's portable domain, `role` 1 the deposit (`recordDigest` its signed digest: the `PqzAuth` or `PqzPoolPublicDeposit` digest), 2 the family-2 KEM record | `PURPOSE_PQZ_POOL` | the building member, as itself (as it signs `acceptMembership`) | PQP-90 (controller call 53) |
| a verifier request (`OFFCHAIN`) | `PqzVerifyRequest` | `PURPOSE_PQZ_VERIFY_REQUEST` | by class, PQP-113 | VS-2, VS-3, PQP-104 |
| step 2, the withdraws, step A, step B, the link | none: their authority is the proof (ruling 4, PQP-21) | — | — | — |

**Inside the key worker** (no export): `poolSeed` and every derivation of PQP-90, the payout's `seed_out` and leg seed
(PQP-64, sealed through the guarded `seal_leg`), the link's `ρ_l` and group seed (PQP-36), `wMemo`'s pad (PQP-28), the
family-2 payment KEM key and its decapsulation (PQP-80), the delivery's sealing and opening and the creator memo
(PQP-81). **Proving** runs in `ua-rs`'s `pqz` facade (`pqz-ffi` with `prove`, as op 1 today): the caller names the op,
the token, the note or deposit by its public position and the payout; the facade derives the witness (`nk`, `ρ`, `ρ′`,
`ρ_w`, `ρ_l`, the encryption randomness) itself and returns the proof, the statement and the public outputs, never a
secret ([CLI-UAL-20](../../clients/ua-libraries.md#CLI-UAL-20) … CLI-UAL-26 hold for every new decrypting or recovering
call: a named location, the leg bound to the handle, one refusal before the key). The recovery of a step-1 credit's
digits (PQP-91) re-encrypts and compares, and decrypts nothing (the sink has no secret).

<a id="PQP-113"></a>**PQP-113 — The verifier request on an `OFFCHAIN` token.** The request is the verifier service's
(plain fields, `requestId` the content hash, VS-2); `ua-rs` signs its `PqzVerifyRequest` under
`PURPOSE_PQZ_VERIFY_REQUEST` for the classes VS-3 authenticates by `requestSig`, after PQP-104's check before a
signature (the statement equals the one its own builder rebuilds, both hashes recompute, verifier and epoch equal its
own reads, the times by VS-4, the proof known valid):

| Class | Signer | Never |
|---|---|---|
| `transfer` (step 1), `poolRagequit` | none new: the op's own `pqzAuth` / `poolAuth` authenticates the request (PQP-63) | — |
| `poolNoteIn` (step 2) | the deposit record's depositor, on the wallet side only | a relayer's or the node's key (NODE-GEN-01) |
| `poolNoteOut` (withdraws, step A, step B, the link) | the struct's `relayer` (its lane key, an EOA) or the recipient | the note's owner |

Nothing is encrypted to the verifier: the request travels in clear on the direct path or sealed to a store as the
verifier-service spec says, and `ua-rs` seals only what that spec seals. The assembly of verdict parts (PQP-99) is a
pure function in `ua-rs`.

<a id="PQP-114"></a>**PQP-114 — What is shown before each signature** (the terms checked and then signed,
[CLI-SGN-27](../../clients/signers-clientkeys.md#CLI-SGN-27); every named field decoded,
[CLI-SDK-08](../../clients/scaas-sdk.md#CLI-SDK-08)), beside §13's row of what the step reveals, with PQP-93's wallet
rules:

| Signature | Shown, besides the struct's named fields |
|---|---|
| step 1 (`PqzAuth`) | that it is a hidden deposit into the pool of that token and chain; the amount and every fee; the payee (the payment request's recipient UA, its KEM version and `a_k`, or "self"); under `LINEAGE` a deposit for another owner has no ragequit; under `CREATOR` that the payee's note stays revocable by the depositor; that step 2 follows unsigned; on a group UA the attesting member from its verified attestation and who can spend, recover and ragequit (PQP-90) |
| public deposit | the denomination, `passed`, the payee or "self", the same mode lines as step 1 |
| ragequit | the deposit number, the note's value, the payout (public, or a credit at `keyVersion`) to the depositor's own account, that it publishes the deposit and the line's earlier spends (§13) |
| ASP root | the root, its sequence and the token |
| exclusion | the deposit number, `ref`, the chain word, that every association proof in flight is voided |
| payment KEM version | family 2, the version and `kemPkHash` |
| custody attestation | the `msig`, the member, the role and the record it attests |
| verifier request | the class, the entry, the token, the verifier and epoch, `expiresAt` and `verdictValidUntil`, the statement and proof hashes; for `poolNoteIn` the deposit and its leaf; signed by a recipient, that it links the recipient to the withdraw before it lands (§13) |

The unsigned spends (withdraws, step A, step B, the link) are approved, not signed: the SDK's confirmation
([CLI-SDK-09](../../clients/scaas-sdk.md#CLI-SDK-09)) shows the recipient, the amount (or "hidden" with its value), every
fee (`fee`, `feeB`, `feeL`) and its recipient, the relayer, the number of transactions (one; two with step B or the
link; three, PQP-36), and under `CREATOR` the kept or passed change.

<a id="PQP-115"></a>**PQP-115 — The signer's surface and its wrappers.** `ua-rs` exports, under its `pqz` feature and
per set (`pqz-set-<set>`): the builders and digests of every struct of PQP-109, of `UAPqzPoolExclude` (CTR-GOV-34) and of `PqzPoolCustody`; the
signing calls of PQP-112 and PQP-113 on a key handle; the payment request's issuance check (PQP-90's same-seed and
bundle checks) and the payer's checks (PQP-92); the delivery's seal and open; the proving calls of PQP-112; the
verdict assembly (PQP-99). Every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`,
`ua-dart-frb`) adds the builders, digests and signing calls beside its PQZ calls (a facade adds custody and the ABI, no
cryptography, [CLI-UAL-06](../../clients/ua-libraries.md#CLI-UAL-06)) and reads PQP-119's typed, derivation and
delivery rows in its test. An app does not bind `ua-rs` directly: it reaches these calls through the SDK's generated
bindings (UniFFI, `flutter_rust_bridge`, [CLI-SDK-12](../../clients/scaas-sdk.md#CLI-SDK-12); PQP-125).
