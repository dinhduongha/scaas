> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Watch-only (view) keys for the anonymity pools, PQZ and Zether (2026-12-02)

Research of 2026-12-02 for the owner, who asked for a watch-only note (no decision yet). Background:
[2026-12-02-naest-faest.md](2026-12-02-naest-faest.md) §4.2, which found that neither pool has a real watch-only split.
Scope: the PQZ pool ([overview](../superpowers/specs/2026-11-30-pqz-anonymity.md), [L0](../superpowers/specs/2026-11-30-pqz-anonymity-core.md),
[`ua-rs`](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md), [SDK](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md))
and the Zether pool ([overview](../superpowers/specs/2026-11-30-zether-anonymity.md), [L0](../superpowers/specs/2026-11-30-zether-anonymity-core.md),
[`ua-rs`](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md), [SDK](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md)),
kept apart throughout (PQZ ≠ Zether). Cover delivery records for deposits were declined by the owner (2026-12-02) and
are not proposed here. Nothing here is built, specified or ruled; every relation named is **UNAUDITED**. Every figure
names its source or is marked **[estimate]**; no build, measurement or timing run was made for this note.

## Summary

- **Today, both pools have one secret per address, `nk_k`, that is at once the spend authority, the nullifier key and
  the preimage of the address** (`a = H_3(nk)` in PQZ, `a = hash2(OWNER, nk, 0)` in Zether). A device that may see
  spends must hold `nk`, and `nk` alone withdraws. Every other secret of a note (`ρ`, `ρ′`, pads, payout seeds, the
  creator memo key) comes from the same per-UA `poolSeed`. The only key that can be handed out without spend authority
  is the payment KEM key `dk`: it sees notes paid by others, not own deposits, not spends, and it cannot issue a request.
- **Three capability tiers** are wanted: (T1) incoming only, (T2) incoming plus spends (a full view), (T3) issuing payment
  requests without spend rights. Users: an accountant (T2), a monitoring device (T2, or T1 plus spend alerts), a
  cold-wallet setup (T2 on the hot device, proving on the cold one), a merchant terminal (T1 + T3), an auditor that is
  not the token's auditor (a scoped T2, or per-note disclosure).
- **Options compared** (§4): O1 exports with no key change (an address batch, a nullifier and note-table sync, per-note
  disclosure); O2 a view branch of `poolSeed` (L3 only); O3a a NAEST-shaped split and O3b a Zcash-FVK-shaped split, each
  one more hash inside the withdraw and the `LINEAGE` ragequit; O4 a three-tier split (Zcash's IVK / FVK / spend), two
  more hashes; O5, a separate spend-authorization signature as in Zcash, not taken (it contradicts the rulings that the
  proof alone is the withdraw authority, and PQ signatures have no standard re-randomisation).
- **The `CREATOR` mode needs no relation change for a full view:** its nullifier is `H_2(ρ)` (PQZ) or
  `hash2(NF, ρ, …)` (Zether), with no `nk`, so O2's view branch already sees every spend. `LINEAGE` (the default) is
  where the nullifier needs `nk`, and only O3 or O4 closes it.
- **Cost [estimate]:** PQZ, ≈ 0.7 Ligero rows, ≈ 0.5–0.8 KB of proof and ≈ 0.03–0.05 M gas per added permutation
  where the calldata floor binds, in ops 9, 10 and 12 (`C0`) only; the tightest fitting row (`n2560-kmax16384`, hidden
  ragequit, ≈ 0.15 M under 2^24) keeps ≈ 0.10 M (O3) or ≈ 0.05 M (O4). Zether, ≈ 195 gates per `hash2`; the base
  `LINEAGE` withdraw (8,186 gates, 6 under 2^13) moves to the 2^14 domain (proving time ×2), the largest variant
  (≈ 15.1 k) stays under 2^14; on-chain verify gas ≈ unchanged.
- **Privacy limits:** a key that sees spends is a full history disclosure of every note behind it, past and future, and
  it cannot be revoked; for PQZ it covers every pool on every chain (one static address per UA), for Zether one
  `(chainUid, token)`.
- **Recommendation (research only):** if the owner wants watch-only pools, decide before the L0 build starts (nothing is
  built, so a relation change now costs no second `proofSystemId`, key set or catalogue release); the candidate is O2 +
  O3b (+1 permutation / +1 `hash2`, per-address scoping), with O4 only if a T1 + T3 device (a merchant terminal) is
  wanted. O1's exports need no decision on keys and can come with the SDK at any time. Open questions in §9.

## 1. Today's secrets and what each opens

| Secret | Derived from | PQZ use | Zether use |
|---|---|---|---|
| `poolSeed` | BIP-39 seed, keyed by the note owner's `ua` ([PQP-0090](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090), [ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)) | the root of every row below except `dk` | the same |
| `nk_k` | `poolSeed`; PQZ: `"SCAAS-PQZ-POOL-NK-V1" ‖ k` (no pool in it: "one static address serves every pool", [PQP-0011](../superpowers/specs/2026-11-30-pqz-anonymity-core.md#PQP-0011) tag 3); Zether: bound to `chainUid`, `token`, `k`, `kemVersion` | address `a = H_3(nk)`; `LINEAGE` nullifier `C_10(ρ, nk)`; **withdraw authority** (ruling 4) | address `hash2(OWNER, nk, 0)`; `LINEAGE` nullifier `hash2(NF, nk, index + 2^32·poolId)`; `LINEAGE` `wMemo` mask; **withdraw authority** (ruling 5) |
| `ρ`, `ρ′`, `ρ_w`, `ρ_l` | `poolSeed` (PQZ: per deposit, change, withdraw, link; Zether: per deposit and change) | note secrets; `CREATOR` nullifier `H_2(ρ)`; `ρ′ = H_8(ρ)` on a passed line | note secrets; `CREATOR` nullifier `hash2(NF, ρ, …)`; `CREATOR` `wMemo` mask |
| pads, payout seeds, creator memo key | `poolSeed` | `wMemo`'s pad, `seed_out` of a hidden payout ([PQP-0064](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)), the link's group seed, the creator memo ([PQP-0081](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0081)) | the creator memo key |
| `dk` (family 2 PQZ, family 1 Zether) | BIP-39 seed, its own path ([ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054), PQP-0080) | opens delivery records: `(v, β, ρ, depositNo, k, seedLeg)` | opens delivery records |
| op-1 / transfer randomness | PQZ: `seed_enc` from `pqzKeySeed` ([CTR-PQZ-0019](../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)); Zether: `s` from the Zether seed ([CTR-ZTH-0030](../contracts/zether.md#CTR-ZTH-0030)) | the amount of an own hidden deposit (step-1 credit recovery, PQP-0091) | the amount of an own hidden deposit (ZAP-0053's recovery (1)) |

What a device can do with each subset today:

| Holds | Notes paid by others | Own deposits | Spends of any note | Issue a request | Withdraw |
|---|---|---|---|---|---|
| `dk` only | yes, given the `a_k` of each sealed `k` to rebuild the leaf | no (a self-deposit has no delivery) | under `CREATOR`, a received line (`β = 1`) is followable from its `ρ`; under `LINEAGE` no | no (`a_k` needs `nk_k`) | no |
| `poolSeed` | yes | yes, except an own hidden deposit's amount (it needs the op-1 randomness; under `CREATOR` it follows after the first spend from `vMemo`) | yes | yes | **yes** |
| BIP-39 seed | everything | everything | everything | yes | yes |

So the gap is two separate things: (a) the **derivation tree** puts spend secrets and view secrets under one
`poolSeed` (an L3 matter, no relation involved); (b) under **`LINEAGE`** the **nullifier key is the spend key**, so no
holder of the nullifier key can be denied withdraw authority without a relation change (L0).

## 2. What watch-only would give, and to whom

| Tier | Sees | Cannot | Typical user |
|---|---|---|---|
| T1 incoming | notes paid to the UA (value, `k`, deposit number, so the depositor UA public in the deposit record), own deposits | spends, change values, withdraw | a payment-notification device; with T3 a merchant terminal |
| T2 full view | T1 + every spend (time, recipient, public amount, hidden amount via `wMemo` / payout seed), every change note, the deposit → withdraw link of each own note | withdraw, ragequit (needs the depositor UA's signature) | an accountant; a monitoring device that alarms on a spend; the hot side of a cold-wallet setup; an auditor the holder chooses |
| T3 issue requests | issues payment requests for new `a_k` (with the registered `kemPk`) | anything T1 / T2 do not give it | a merchant terminal; a shop server; an invoicing service |

- **Monitoring** wants T2's spend alerts, or at least a spend alert per known note (O1's nullifier sync).
- **Cold wallet:** the proof is the authority (PQZ ruling 4, Zether ruling 5), so the **prover runs where the spend
  secret is**. The cold device must run the Ligero or PLONK prover (PQZ proofs ≈ 165–227 KB at the design set,
  [§10](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#10-gas-specified-calibration-open) of the PQZ contract
  spec; the wasm32 peak memory is not yet recorded, [PQP-0052](../superpowers/specs/2026-11-30-pqz-anonymity-core.md#PQP-0052)):
  an air-gapped computer, not a hardware signer. Zcash's split where the hot device proves and the cold one only signs
  needs a separate spend signature (O5, not taken).
- **An `msig` UA** ([PQP-0090](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090), ZAP-0053): the building
  member's seed alone holds the note secrets; cosigners see nothing. A T2 export from that member to the group would
  make custody visible without moving spend authority.
- **An auditor that is not the token's auditor** (the token's auditor reads amounts and, with the link option, which
  deposit each withdraw spends): the holder may disclose voluntarily, per note (O1) or per address (O3b), or in full.
  Under `CREATOR` the line's creator already sees its payees' spends by design (PQP-0033,
  [ZAP-0033](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0033)); a payee's own view key adds nothing to what
  the creator sees.

## 3. Prior art

- **NAEST** (Localhost Research, 2026-11-30; [2026-12-02-naest-faest.md](2026-12-02-naest-faest.md) §2): a root spending
  secret `sk`; a hidden viewing value `y0 = AES(sk, x0)`; children from a PRF seed `s`; the watch-only descriptor
  `(y0, s)` derives and recognises outputs; a spend proves `sk → y0 → child` with `y0` hidden. No security proof and no
  benchmark yet (its authors).
- **Zcash Sapling** (protocol specification §4.2.2; ZIP 32): spending key → `ask`, `nsk`, `ovk`; `ak = [ask]G`,
  `nk = [nsk]H`; the incoming viewing key `ivk = CRH(ak, nk)`; the full viewing key `(ak, nk, ovk)`; diversified
  addresses `(d, [ivk]·g_d)` from one `ivk`; nullifiers keyed by `nk`. Spend authority is a separate RedJubjub signature
  under a per-spend re-randomised key `rk = ak + [α]G`; the proof generation key `(ak, nsk)` lets another device prove
  without spend authority. **Orchard** (§4.2.3): `ask`, `nk`, `rivk`, `ivk = Commit_rivk(ak, nk)`, the same split.
  ZIP 316 packs unified full and incoming viewing keys.
- **Monero** (Moneropedia, "view key", "key image"): the private view key detects incoming outputs; spends are marked by
  key images that need the private spend key, so a view-only wallet sees its true balance only after the spending wallet
  exports key images to it. **This is our pools' state today** (`dk` ↔ view key, nullifiers ↔ key images), and O1's
  nullifier sync is its key-image import.

The prior art was cited from the published specifications for this note, not re-read on 2026-12-02 (§10).

## 4. Options

Notation: PQZ `H_t` a sponge, `C_t` a tagged compression (PQP-0011), each one permutation over `F_q`; new tags are left to
the spec. Zether `hash2(tag, x, y)`, one Poseidon permutation (ZAP-0027). "Spend branch" and "view branch" are two HKDF
children of `poolSeed`.

### O1 — Exports, no key change (L3, L4)

1. **Address batch** for T3: the full wallet exports `(k, a_k)` for a range of `k` and the registered `kemPk`; the
   device issues requests for that range only, checking the KEM record by a read keyed by its own UA, as PQP-0090's
   issuance check does. Disjoint ranges per device; the gap limit (20) binds issuance only and a delivery seals its `k`,
   so ranges need no rule change.
2. **Note-table sync** for T2 by assistance (Monero's key-image import): the full wallet's `poolScan` / `poolRecover`
   already return per note its position, value, `k`, deposit number and nullifier (PQP-0112); the wallet sends that table
   and every new row to the watch device, which then sees each spend in the `poolSpends` pages. It stops seeing new change
   notes until the full wallet syncs again.
3. **Per-note disclosure** for an outside auditor: the opening of chosen notes, verified by the viewer against the leaf
   pages. Without `nk` the viewer cannot check that a nullifier the holder gives belongs to the note, so spend status is
   the holder's claim.

No relation, no record, no `proofSystemId`; the exported table is a secret (it links notes) and travels encrypted to the
device.

### O2 — A view branch of `poolSeed` (L3 only)

`poolSeed → spendSeed` (only `nk_k`, and under O3/O4 the spend secret) and `poolSeed → viewSeed` (every other row of
PQP-0090's and ZAP-0053's tables: `ρ`, `ρ′`, `ρ_w`, `ρ_l`, the pads, `seed_out`, the link seeds, the creator memo key). The
export is `(viewSeed, dk versions)`. What it gives:

- **Under `CREATOR`, a full view** (T2) with no relation change: every nullifier is `H_2(ρ)` / `hash2(NF, ρ, …)`, kept
  change `ρ′` and the `vMemo` pad derive from `viewSeed`, a passed line follows `H_8(ρ)`. It cannot withdraw (needs
  `nk`) or ragequit (needs the depositor UA's signature).
- **Under `LINEAGE`**, T1 plus own deposits: the nullifier needs `nk`, and so does the change `ρ′` (derived over `nf`),
  so the line stops at the first spend; with O1's sync it follows on.
- **Own hidden deposits' amounts** (under `LINEAGE` at all, under `CREATOR` until the first spend's `vMemo`) still need the op-1 randomness (CTR-PQZ-0019's `seed_enc`
  from `pqzKeySeed`; Zether's `s`, CTR-ZTH-0030), which also covers the account's other transfers. Moving the sink leg's
  randomness onto `viewSeed` would be a wallet-side change to an owner rule (CTR-PQZ-0019 applies CTR-ZTH-0030's salt rule);
  it is an open question (§9), not proposed.

Changes PQP-0090's and ZAP-0053's derivation tables and their vectors only; nothing on chain or in a circuit.

### O3a — NAEST-shaped split (L0, +1 hash)

`ask` from the spend branch; a hidden viewing value `vk = H_s(ask)`; per address `t_k` from `viewSeed`; `a_k =
C_t(vk, t_k)`; nullifier `C_10(ρ, vk)` (PQZ `LINEAGE`). The withdraw proves `ask` with `vk = H_s(ask)` and `a = C_t(vk,
t)`, `vk` and `t` witnesses. Zether: `vk = hash2(VK, ask, 0)`, `a = hash2(OWNER, vk, t)`, `nf = hash2(NF, vk, index +
2^32·poolId)`. Net **+1** permutation (`H_s`; `C_t` replaces `H_3`). Watch-only `(vk, viewSeed, dk)` gives T1 + T2 + T3,
unbounded. One nullifier key for every address: no disclosure scoped to an address.

### O3b — Zcash-FVK-shaped split (L0, +1 hash)

`ask` from the spend branch, `ak = H_s(ask)`; `nk_k` from `viewSeed` (PQP-0090's / ZAP-0053's inputs unchanged);
`a_k = C_t(ak, nk_k)` in place of `H_3(nk_k)`; nullifiers unchanged (`C_10(ρ, nk)`, `hash2(NF, nk, …)`). The withdraw
proves `ask` and `nk` with `ak = H_s(ask)` and `a = C_t(ak, nk)`. Zether: `ak = hash2(AK, ask, 0)`, `a = hash2(OWNER, ak,
nk)` (still one permutation, its third input now used). Net **+1**. The FVK `(ak, viewSeed, dk)` gives T1 + T2 + T3,
unbounded; **`(ak, nk_k)` for chosen `k` is a T2 scoped to those addresses** (under `LINEAGE` a change keeps its owner,
so the line stays on the address), which a third-party auditor can verify (`a_k` recomputes, nullifiers bind). The
shift rule of PQP-0011 holds: in `C_t(ak, nk)` the owner chooses both inputs. The Zether `LINEAGE` `wMemo` mask stays keyed
by `nk`, so the FVK reads hidden amounts as the owner does.

### O4 — Three tiers (L0, +2 hashes)

`ak = H_s(ask)`, one `nk` per UA (Zether: per token) from `viewSeed`, `o = C_o(ak, nk)`, per address `d_k` from an
address branch, `a_k = C_t(o, d_k)`. The withdraw proves `ask`, `nk`, `d` along that chain. Net **+2**. IVK `(o, address
branch, dk)`: T1 + T3, no spends (`o` is one-way in `nk`); FVK adds `ak`, `nk` and `viewSeed`: T2. A global `nk` gives no
per-address scoping (as Zcash).

### O5 — A spend-authorization signature (not taken)

Zcash's other half: the proof binds a public key, a signature by `ask` authorizes. It would let a hot device prove and
a cold signer authorize, but (1) both pools' rulings make the proof alone the withdraw authority, with no signature;
(2) the key must be re-randomised per spend or it links every spend of an owner, and no standard PQ signature offers
that; (3) an ML-DSA check on chain is ≈ 0.24 M on the precompile but ≈ 5.81 M cached without it (PQZ contract spec §10),
far over the merged hidden withdraw's ≈ 0.92 M of headroom. Not pursued.

### Comparison

| | T1 | T2 | T3 | Scoped disclosure | L0 change | PQZ cost / Zether cost [estimate] |
|---|---|---|---|---|---|---|
| Today (`dk`) | others' notes | no | no | no | — | — |
| O1 exports | with `dk` | assisted, needs sync | a fixed batch | per note, spend status unverified | none | none |
| O2 view branch | yes | `CREATOR` yes; `LINEAGE` no | no | no | none | none |
| O3a NAEST-shaped | yes | yes | unbounded | no | +1 hash in withdraw, `LINEAGE` ragequit | +1 permutation / +1 `hash2` |
| O3b FVK-shaped | yes | yes | unbounded | per address, verifiable | the same | +1 / +1 |
| O4 three tiers | IVK | FVK | IVK, unbounded | no | +2 hashes | +2 / +2 |
| O5 spend signature | — | — | — | — | contradicts PQZ ruling 4, Zether ruling 5 | not taken |

O3a and O3b cost the same; O3b keeps PQP-0090's per-address `nk_k` and the nullifier formulas, and adds verifiable
per-address scoping, so it dominates O3a here.

## 5. What each option changes, by layer

| Layer | O1 | O2 | O3a / O3b / O4 |
|---|---|---|---|
| **L0** core | — | — | PQZ: tag 3 replaced by the new chain (one or two new tags); ops 9 (withdraw, step A), 10 (merged hidden) and 12 under `C0` (`LINEAGE` ragequit) prove `ask` (§7.3, §7.4, §7.6 of [L0](../superpowers/specs/2026-11-30-pqz-anonymity-core.md)); ops 8, 11, 14 and the `C1` ragequit prove no `nk` and are unchanged. Statement layouts unchanged (new values are witnesses). The hash note's per-use table gains the new uses. Zether: [ZAP-0028](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0028)'s owner hash; the 16 withdraw variants ([ZAP-0030](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0030), ZAP-0033, [ZAP-0064](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0064)) and the `LINEAGE` ragequit ([ZAP-0031](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0031)); the deposit circuit is unchanged |
| L0 ids, vectors, gate | — | derivation rows of [PQP-0119](../superpowers/specs/2026-11-30-pqz-anonymity.md#PQP-0119) / [ZAP-0079](../superpowers/specs/2026-11-30-zether-anonymity.md#ZAP-0079) | PQZ: a relation change means a new pool `proofSystemId`, new vectors in every client and the full gate ([PQP-0111](../superpowers/specs/2026-11-30-pqz-anonymity-core.md#PQP-0111)); **before the first build it is the first id, and the first build's gate**. Zether: new verifying keys and `POOL_KEY_DIGESTS` ([ZAP-0009](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009)), no new ceremony while every circuit stays under 2^14 ([ZAP-0034](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0034)) |
| L1 verification | — | — | PQZ: `pqz-ffi`'s one pool dispatch, the precompile and `scaas-pqz-verifier` take the relations as built; no extra rule. Zether has no L1 file (EIP-2537) |
| **L2** contract | — | — | **no record, state or entry change**; the token's pool id (PQZ) or key libraries (Zether) are those of the release; gas rows move as §6; after a build the change is a new catalogue version and existing pools never gain it (nothing deployed is upgraded) |
| **L3** `ua-rs` | export calls (address batch, note table, per-note opening) under PQP-0114's display rule | PQP-0090 / ZAP-0053 tables split; a **view handle** in the key worker that offers `poolScan` / `poolRecover` and refuses every proving and signing call by type; the export shown as a full, irrevocable disclosure before it leaves | O2's, plus the spend secret in the spend branch; the facade derives `ask` inside the key worker; the issuance check (PQP-0090) runs on the view handle with `ak` (O3b) or `o` (O4); `msig`: the building member exports for the `msig`'s `ua` |
| **L4** SDK | a sync format and a watch-only mode that builds nothing | a watch-only mode: the scans of [PQP-0092](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0092) / [ZAP-0056](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0056) unchanged (whole pages, so a watch device's reads equal the full wallet's and tell a node nothing new); balances and pending obligations shown, never re-proved | the same; the merchant mode issues requests |

Two side effects to settle in the spec: (1) step B and the link prove no `nk` (op 11 and op 14 witnesses are `w`,
`ρ_w`, `ρ_l` and the encryption randomness), so a view branch holding `ρ_w`, `ρ_l` and `seed_out` could re-prove a
pending step B or link; its outcome is fixed by the step-A or withdraw record, so this completes, never redirects, but
whether a view handle may do it is a choice (§9); (2) PQZ ruling 4 and Zether ruling 5 say "the proof of `nk` alone";
O3 and O4 make it "the proof of `ask`", a change of an owner ruling's wording.

## 6. Cost [estimate]

**PQZ** (design set `n2304-kmax4096` unless named). Per permutation inside a relation: 576–594 committed slots
([2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §6), "≈ 0.7 rows" and "≈ 0.05 M" at the floor (the PQZ
contract spec §10, the hash row of its byte table). Cross-check: the association path adds 15,696 B of proof for 21 rows
and 33 permutations (§1 of the same note: 201,960 − 186,264 B, 59 − 38 rows), ≈ 476 B per permutation, ≈ 0.03 M at
64 gas per byte [computed]. So **≈ 0.5–0.8 KB and ≈ 0.03–0.05 M gas per added permutation** where the floor binds.

| Row (contract spec §10) | Today | O3 (+1) | O4 (+2) | Under 2^24 after O4 |
|---|---|---|---|---|
| Withdraw, public, `ALL` | ≈ 12.05 M | ≈ 12.08–12.10 M | ≈ 12.11–12.15 M | ≈ 4.6 M |
| Merged hidden, `LINEAGE` | ≈ 15.86 M (0.92 M under) | ≈ 15.89–15.91 M | ≈ 15.92–15.96 M | ≈ 0.82 M |
| Merged hidden, `CREATOR` pass | ≈ 16.05 M (0.73 M under) | ≈ 16.08–16.10 M | ≈ 16.11–16.15 M | ≈ 0.63 M |
| Ragequit hidden, `LINEAGE` | ≈ 14.67 M | ≈ 14.70–14.72 M | ≈ 14.73–14.77 M | ≈ 2.0 M |
| `n2560-kmax16384` ragequit hidden, opening token + EOA verdict or `OFFCHAIN` `mldsa65` | ≈ 16.63 M (0.15 M under) | ≈ 16.66–16.68 M | ≈ 16.69–16.73 M | **≈ 0.05 M** |

The last row is the tightest that fits today; the ragequit has no two-step form, so O4 leaves it ≈ 0.05 M under
2^24 before the calibration sets the precompile price (PQP-0053) [estimate]. (The table assumes the spec's ragequit rows
are the `C0` relation, which proves `nk`; a `C1` ragequit is unchanged.) Proving time grows with the row count, ≈ 1–4 %
for 0.7–1.4 rows over 38–60 [estimate]. Steps 2 and B, the link and every deposit are unchanged.

**Zether.** `hash2` ≈ 195 gates (ZAP-0064). The base `LINEAGE` withdraw is 8,186 gates with 6 under 2^13 (ZAP-0030,
ZAP-0034): O3 → ≈ 8,380, O4 → ≈ 8,580, both in the 2^14 domain, which doubles that variant's proving time (ZAP-0034 records
this as a cost, not a stop). The largest variant (`CREATOR`, association, link, hidden, ≈ 15.1 k) → ≈ 15.3 k (O3) or
≈ 15.5 k (O4), under 16,384. The `LINEAGE` ragequit (≈ 5 `hash2`, domain 2^10, ZAP-0031) → 6–7 `hash2`, likely the 2^11
domain. On chain the PLONK / KZG verify on EIP-2537 depends on the domain only through scalar-field work: verify gas
≈ unchanged; the verifying keys keep their shape and size.

**O1 / O2:** nothing on chain; HKDF derivations in the key worker; the watch device's scan costs as the wallet's
(PQP-0092: a first scan of 10^6 entries ≈ 14–19 GB, ≈ 30 GB on an opening token; one hybrid decapsulation per record).

## 7. Privacy limits

- **A view key that sees spends is a full history disclosure:** every note, its value, each spend's time, recipient and
  amount, the change notes, and the deposit → withdraw link of each own note, which the pool otherwise shows only to the
  token's auditor with the link option. Past and future: the derivations are deterministic.
- **Scope:** a PQZ address carries no pool (tag 3's `dom = 0`) and `nk_k` no chain or token, so a PQZ view key covers
  every PQZ pool of the UA on every chain; a Zether `nk_k` is bound to `(chainUid, token, k, kemVersion)` (ZAP-0053), so a
  Zether view key exported per token stays per token. Per-pool PQZ scoping would bind the address to the pool (a change
  of tag 3's rule, §9).
- **No revocation.** Nothing on chain knows the key, and the holder can compute every nullifier forever. Only forward
  rotation exists: new key material (a new UA, or a version index in the view branch, which a restore then searches), and
  the notes moved: under `LINEAGE` a change keeps its owner, so leaving a disclosed key means a withdraw out of the pool
  and a new deposit (public, linkable by time and amount); under `CREATOR` one pass to a new own address, once.
- **Incoming views** show the deposit number of each received note, so the depositor UA (public in the deposit record)
  is linked to the payee for the viewer.
- **ARCH-POS-0013** ([decisions](../decisions/ARCH-POS-0013.md)): a watch device decapsulates the hybrid KEM (outside the
  rule, its Change of 2026-11-13), computes hashes, and recovers hidden amounts by re-derived randomness and comparison
  or by memo pads; it never decrypts a PQZ or Zether ciphertext with a PQZ or Zether key, drops a bad record silently and
  sends nothing back to its source. The rule's "viewer the key holder names" is the watch device; what it forwards to a
  server (an accountant's) is the accepted notes only.
- **Nodes:** the watch device reads whole ordered pages as the wallet does (PQP-0092, ZAP-0056), so the reads tell a node
  nothing new; a second device scanning from another network location is an operational fingerprint, not a protocol
  one.
- **Compromise of a view key** is a disclosure, never a loss of funds; compromise of the spend branch is a loss, as
  today. Under O3 / O4 a lost watch device needs no action on funds.

## 8. Recommendation (research only)

1. **Timing.** Both pools are SPECIFIED and unbuilt, L0 first (build order (b)). A relation change before the L0 build is
   a spec edit: the first `proofSystemId`, the first verifying keys, the first vectors, the first full gate. After the
   build it is a new id or key set, a new catalogue version, and existing pools without it for good.
2. **If the owner wants watch-only pools:** O2 + O3b in both designs, one rule for `LINEAGE` and `CREATOR` (the address
   form must not depend on the mode). It costs one permutation (PQZ) or one `hash2` (Zether) in the withdraw and the
   `LINEAGE` ragequit, keeps every record, statement layout and nullifier formula, gives an unbounded full view and
   unbounded issuance from one export, and per-address disclosure a third party can verify. O4 only if a device that
   issues and sees incoming notes but not spends (a merchant terminal) is wanted; its second permutation leaves the
   tightest PQZ row ≈ 0.05 M under 2^24 [estimate].
3. **If not:** no L0 change. O2 still separates view from spend secrets at the derivation level (a full view under
   `CREATOR` at no circuit cost), and O1's exports serve monitoring and invoicing by assistance.
4. **Either way**, O1's exports are L3 / L4 work that needs no key decision. O5 is not pursued.

## 9. Open questions for the owner

1. Are watch-only pools wanted, and which tiers: full view (T2), incoming + issuance without spends (T1 + T3, O4), or
   both?
2. Should the withdraw authority wording of PQZ ruling 4 and Zether ruling 5 become "the proof of the spend secret"
   (O3 / O4)?
3. Should one view key cover every PQZ pool of a UA (today's static address), or should a PQZ address be bound to its
   pool so a view key can be per pool, as Zether's already is per token?
4. Should a view handle re-prove a pending step B or link (completion only, §5), or only show it?
5. Own hidden deposits' amounts (under `LINEAGE` never visible to a view key, under `CREATOR` until the first spend): should the sink leg's randomness come from the pool's view
   branch (a wallet-side change to CTR-PQZ-0019's derivation for that leg, and the Zether counterpart of CTR-ZTH-0030's `s`),
   or stay out of view keys?
6. Is a key version in the view branch (forward rotation without a new UA) worth a restore that searches versions?
7. Is a proof-based per-note disclosure (spend status proven without `nk`, like CTR-PQZ-0014 for transfers) wanted for
   outside auditors, beyond O1's unverified spend status and O3b's per-address key? It would be another relation.

## 10. Sources

- In this repository: the PQZ pool specs (PQP-0003, PQP-0011, PQP-0052, PQP-0064, PQP-0081, PQP-0090, PQP-0092, PQP-0111, PQP-0112,
  PQP-0115, PQP-0119, §7, §10 of the contract file, §12 and §13 of the overview) and the Zether pool specs (ZAP-0009, ZAP-0027,
  ZAP-0028, ZAP-0030, ZAP-0031, ZAP-0033, ZAP-0034, ZAP-0053, ZAP-0054, ZAP-0056, ZAP-0064, ZAP-0079), all at this branch's head;
  [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §1 and §6 (slots, rows, proof bytes);
  [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) §4 (slots per permutation);
  [2026-12-02-naest-faest.md](2026-12-02-naest-faest.md) §2, §4.2; [ARCH-POS-0013](../decisions/ARCH-POS-0013.md);
  [CTR-PQZ-0019](../contracts/pq-zero-knowledge.md#CTR-PQZ-0019), [CTR-ZTH-0030](../contracts/zether.md#CTR-ZTH-0030),
  [CTR-PQZ-0014](../contracts/pq-zero-knowledge.md#CTR-PQZ-0014).
- Zcash Protocol Specification, §4.2.2 (Sapling key components) and §4.2.3 (Orchard key components):
  https://zips.z.cash/protocol/protocol.pdf; ZIP 32 (shielded hierarchical deterministic wallets):
  https://zips.z.cash/zip-0032; ZIP 316 (unified addresses and viewing keys): https://zips.z.cash/zip-0316.
- Monero, Moneropedia "view key" and "key image": https://www.getmonero.org/resources/moneropedia/viewkey.html,
  https://www.getmonero.org/resources/moneropedia/keyimage.html.
- External sources were cited from their published structure and not re-fetched for this note; no figure here comes
  from them.
