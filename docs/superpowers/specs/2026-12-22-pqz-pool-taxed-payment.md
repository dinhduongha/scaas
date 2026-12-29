# PQZ taxed confidential payment, part 2: from the PQZ anonymous pool, `R_NOTE_OUT_TAX`

**Status:** SPECIFIED; built, UNAUDITED: the relation and its statement (L0, plan Tasks PA1 to PA7), op 17 in the Nethermind plugin at
the calibrated prices of `n2304-kmax4096` (L1, B1; [CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration)), the token entry on kinds 12 and 13 (L2, PC1 to PC6) and, in `ua-rs`, the checked build, the confirmation's values and the readers (L3, PD1 to PD3), with the blob's
reader in `clientkeys`; the L4 SDK (PE1 to PE3), the node's job (PF1, PF2; its allow-lists hold the entry) and the verifier service's row
(PV1) are not built. Sizes and counts at `n2304-kmax4096` are measured by a research spike
(§10); the transaction's gas by `PqzPoolTaxGas.t.sol`, op 17's prices by the calibration of 2026-12-26. Reviewed once by Fable in two areas and by Codex in three runs
(the relation and its keys, the contract side, the wallet and privacy) and three closing runs, each P1 and P2 verified
before its fix (ARCH-POS-0037); not re-reviewed since the third closing run's fixes. Every relation, derivation and format here is
**UNAUDITED** design. Date 2026-12-22. PQZ only: the Zether pool's taxed payment is its own later spec and is never
lumped with this one (PQZ ≠ Zether).

**Goal.** A buyer pays a seller out of a note of the PQZ anonymous pool and pays the tax in the same payout. The
seller reads the net, the tax account's holder reads the tax, a relayer may be paid a hidden fee, and nobody learns
which deposit or which UA paid. A buyer who underpays the tax has no valid proof.

**Source.** [Part 1](2026-12-22-pqz-taxed-payment.md) (the shared rules `PTX-*` and its ruling table R1 to R29);
[research/2026-12-22-pqz-scalar-tax.md](../../research/2026-12-22-pqz-scalar-tax.md) §6 (the pool route, measured in
§6.8) and §8 (questions 16, 25 and 26); the pool as specified and built
([overview](2026-11-30-pqz-anonymity.md), [L0 core](2026-11-30-pqz-anonymity-core.md),
[L1 verify](2026-11-30-pqz-anonymity-verify.md), [L2 contract](2026-11-30-pqz-anonymity-contract.md),
[L3 `ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md), [L4 SDK](2026-11-30-pqz-anonymity-sdk.md), the
[node](2026-12-08-pqz-anonymity-node.md), the [verifier service](2026-11-30-pqz-verifier-service.md)); the spike
`pqz-core/research/pool-spike/src/tax.rs` and its summary `runs/2026-12-22-note-out-tax.txt`. Their decisions are
settled and are specified here, not reopened; where this spec differs, or where an input conflicts with the built
code, [§13](#13-deviations) says so and why.

**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6
CLI and bindings → L7 clients; the node and the verifier service are side services.

- **Consumes:** part 1's rule block and configuration (PTX-0001 to PTX-0016, PTX-0041), the fee-leg seats and the
  key rule of PTX-0033, the blob record of PTX-0034 and the key cache of PTX-0043, unchanged but where
  [PPX-0001](#PPX-0001) says, and the build read of PTX-0043 with this route's assignments
  ([PPX-0013](#PPX-0013)); the pool's step A and its records
  ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028), [PQP-0009](2026-11-30-pqz-anonymity-contract.md#PQP-0009));
  the pool hash and gadgets ([PQP-0011](2026-11-30-pqz-anonymity-core.md#PQP-0011)); the sealed opening
  ([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)).
- **Offers:** the relation `R_NOTE_OUT_TAX` with its ids, op and tags (§4); one token entry, its typed struct, the
  widened blob record and its reads (§7); vectors (§9.9).
- **Rule ids:** `PPX-NNNN`, defined once at their anchor here; the register entry is in §12. A shared rule is named
  by its `PTX` id and never repeated.

## 1. Rulings specified here (owner 2026-12-22)

Part 1's table holds for this route: R21 (bit 34 `TAX_ACCOUNT` holds the per-seller tax account and nothing
else; bit 21 is not used), R22 (the fee-leg seats; on this route the payee is read too, P11), R24 (how a KEM key
is read), R25 (`minAmt`: one value per token, set by `setConfMinAmt` under bit 23 `TAX`, PTX-0005), R27 (the
builder's registration check and the wallet's public-key cache) and R29 (the contract never sees a seller's
request; the class comes from the off-chain invoice, PTX-0015; P10 here) among them. R23 and R26 concern
signatures this route does not have; R28 (`proofStore` value 2) is route (1)'s.
The rulings below are the pool's own.

| # | Decided content | Note § |
|---|---|---|
| P1 | The taxed payment from the pool is a new relation `R_NOTE_OUT_TAX` beside `R_NOTE_OUT`: the taxed step B. It has its own circuit and its own proof id beside `poolPsid`. Step A and the untaxed step B are unchanged | §6.2, Q16 |
| P2 | Offered: tax modes T1, T2, T3; fee modes (a) none, (b) public, (c) hidden `F ≥ F_min`, (d) hidden `≥ p_min`; several tax classes: the payer names a live class of the token, bound by the proof's context (PTX-0015) | Q19, Q27, part 1 R11 |
| P3 | On a registry-key token the hidden fee leg **shares the payment group**. The token refuses two parties of a group with the same account or the same public key (payee, tax account, fee payee, auditor). The hint margin at `n2304-kmax4096` (96 hints, dual − offset β about 453 against 450, a heuristic) is named for the cryptography review | Q25, second answer |
| P4 | On a sealed-opening token the fee leg keeps its own group. That form exceeds today's limits and is specified all the same. No form is removed for a chain's limit: the contract accepts it, and the SDK and the node refuse by name at send time (PTX-0041) | Q26 |
| P5 | `payNo` is `bytes32`: the envelope under the payment KEM record of family `pqz-pool` on a registry-key token; `sealedRef` for the payment group on an opening token, where the tax account's holder and the auditor may always read it | part 1 R13, R18 |
| P6 | The buyer stays hidden from the seller, the tax account and the relayer | §6.4 |
| P7 | Sizes and fits are judged at `n2304-kmax4096` only; soundness bounds hold at every set the pool supports | part 1 R12 |
| P8 | A pool token with feature 23 `TAX` is always two-step: the merged form is never chosen for it (it answers O1) | [PPX-0002](#PPX-0002) |
| P9 | The taxed step B stays open under `PAUSE` (it answers O3) | [PPX-0040](#PPX-0040) |
| P10 | **The contract never sees or checks a seller's request.** The payer names a live class of the token in the struct `ctx` hashes; the entry checks that the class is live and the proof that the tax meets it. The invoice is off chain and carries the class; the seller's signature on it is an option that only the buyer's wallet checks. The seller compares `taxClass`, the amount and `payNo` before it delivers. No request, no require-request switch, no standing request, no per-seller class set (part 1's R29, owner 2026-12-22; it replaces the earlier answer to O4) | [PPX-0031](#PPX-0031) |
| P11 | The taxed step B reads the payee as the untaxed step B does, and refuses with `PoolRecipientRefused` where that one refuses; otherwise a denied seller would be paid through the taxed form. Route (1) keeps R22, the payee not read (it answers O7) | [PPX-0042](#PPX-0042) step 6 |
| P12 | Op 17's price rows belong to the one complete pool row set: no tax set of its own, no start-up case and no release order for a chain that holds only the earlier rows, and no probe at `initialize`. A chain without the rows refuses to start, as for any other row (it answers O5) | [§9.2](#92-l1-precompile-and-plugin-specified) |
| P13 | An unsigned hidden-fee job whose guaranteed fee is under the node's quote is refused by default; the operator can accept (it answers O6) | [PPX-0061](#PPX-0061) |

## 2. Scope

**In (SPECIFIED):** the relation (§4), its two-step form (§5), authorization without a payer UA (§6), the token
entry (§7), privacy (§8) and every layer the change reaches (§9).

**Not here:**

- The shared rules. They are part 1's; [PPX-0001](#PPX-0001) lists what the pool changes in each.
- The Zether pool: its own spec.
- A payment that hides the seller (a transfer inside the pool): not in the pool's design
  ([research note](../../research/2026-12-22-pqz-scalar-tax.md) §6.5).
- The merged one-transaction hidden withdraw: it has no room for the rows (0.13 M gas from `2^24`) and gains
  nothing here.
- Other families (Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos): PLANNED, each with its family's pool round
  ([PQP-0108](2026-11-30-pqz-anonymity-contract.md#PQP-0108)).

## 3. What the pool takes from part 1, and what it changes (SPECIFIED)

<a id="PPX-0001"></a>**PPX-0001 — One rule block for both routes; the pool changes what this table names and nothing else.**

| Part 1 rule | In the pool |
|---|---|
| PTX-0001, the twelve words, their order and ranges | unchanged, with two sources that differ: word 0 `payee` is the step-A record's `recipient` (state), not a call argument; there is no payer signature, so "the call, signed" reads "the call, bound by `ctx`" ([PPX-0030](#PPX-0030)) |
| PTX-0002, the rule (L), (U), (M), (F) | unchanged. **(R) differs:** the pool statement has no public fee word, and the sum is an equation, `N + T + F = w` with `w < 2^64` the amount step A committed ([PPX-0015](#PPX-0015)); `F = 0` without a fee leg |
| PTX-0003, PTX-0004, tax and fee modes | unchanged. Fee mode (b) is the pool's public `feeB`, fixed at step A and paid to the taxed step B's `feeRecipient`; a fee leg requires `feeB = 0` ([PPX-0042](#PPX-0042)) |
| PTX-0005 to PTX-0009, PTX-0014, configuration and features | unchanged: the same state, setters, bits and refusals serve both entries of a token (`minAmt` as PTX-0005 has it; the per-seller tax account under bit 34 `TAX_ACCOUNT`, which holds that mapping only, R21). **One difference:** a disable of feature 23 refuses bit 23's setters and route (1)'s entry as PTX-0014 says, and does not refuse this route's entry, which finishes a note already spent ([PPX-0042](#PPX-0042) step 1, O8); what stays settable and what is final after it is [PPX-0021](#PPX-0021)'s |
| PTX-0015, the class | unchanged: the payer names a live class of the token; the contract sees no seller's request; the invoice is off chain. Here the class is a field of the struct `ctx` hashes, where route (1) has it under the buyer's signature ([PPX-0031](#PPX-0031)) |
| PTX-0010, PTX-0011, `payId` and the envelope | unchanged; the family is `pqz-pool` (2); the version is the one `paymentKemLatest(ua, 2)` names; `seedPay` is the payment seed of [PPX-0013](#PPX-0013) |
| PTX-0016, the sealed reference | unchanged in key, plaintext and bytes, over the pool's `seed_grp(1)`; `auditorUA` is the auditor of the step-A record's epoch. The payee's, the tax account's and the auditor's reading order is unchanged. **The payer's differs:** a pool blob's `ownTag` is zero, so the payer, and the holder of an exported full view key, read the reference after their own re-encryption of the group equals the stored bytes ([PPX-0013](#PPX-0013)) |
| PTX-0012, refusals | the builder names carry over but `BALANCE_BELOW_TOTAL` (no balance); builder names are added ([PPX-0046](#PPX-0046)) |
| PTX-0013, known answers | the rows with `fee = 0` are read unchanged with `w = N + T + F`; a section `pool` is added ([§9.9](#99-vectors-specified)) |
| PTX-0022, groups, seeds, openings, the seal guard | the group seed, the openings with their leg index and the guard carry over; which leg is in which group is [PPX-0012](#PPX-0012) |
| PTX-0034, blobs and the record `taxedBlob` | the record, its `auditorEpoch`, its `auditorUA` and `taxedEntry` unchanged; it gains two flags; the pool blob holds no sender object and keeps the terms it landed under ([PPX-0043](#PPX-0043), [PPX-0044](#PPX-0044)). `proofStore` and its value 2 `NONE_FEE` (R28) are route (1)'s: this entry writes no proof log and no fee slot under any value, and a hidden `F` is recovered from the fee leg |
| PTX-0041, the fit at send time | unchanged, decided before **step A** is sent ([PPX-0060](#PPX-0060)) |
| PTX-0033 step 1, the fee-leg seats (R22) | unchanged for the tax account and the hidden-fee payee. **The payee is read here**, as the untaxed step B reads it (P11, [PPX-0042](#PPX-0042) step 6) |
| PTX-0033 step 3, every key with a verified `R_REG` proof | unchanged, for the pool's four keys (there is no sender key), the builder's own check before it encrypts (`KEY_REGISTRATION_UNVERIFIED`) included ([PPX-0012](#PPX-0012), [PPX-0013](#PPX-0013), [PPX-0063](#PPX-0063)) |
| PTX-0042, PTX-0044, the checked calls (R23, R26) | not used: the pool has no buyer signature and the entry takes no seller's signature. One path proves op 17 ([PPX-0030](#PPX-0030)) |
| PTX-0043, the build read and a key authenticated before a seal (R24) | unchanged, with this route's assignments: the tax account of the seller, step A's recipient, and the auditor of the record's epoch. It is taken once, before step A, and kept with the pending operation; the link and step B are built from that record (PTX-0043's "once per payment", part 1's R31; [PPX-0013](#PPX-0013)); what the record and the payment's rows guarantee is [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010) |
| PTX-0020 to PTX-0023, PTX-0030 to PTX-0032, the rest of PTX-0033, PTX-0035, PTX-0040 | route (1)'s own (`R_TX_TAX`, PQZL, `mtxConfidentialPayWithTax`); not used here but where a rule of this spec names one |

*Tests:* `rule.json`'s layout row read by the pool prover (`pqz-stmt` `pool_tax_block_order`: the encoder's bytes
equal the row's offsets word by word for a statement whose twelve words all differ; a rate word and a party word
swapped is refused by the rate's range. Two party words swapped still decode, so that case is tested by the exact
bytes and not by a refusal); the configuration tests of part 1 run once and serve both entries;
`PqzPoolTax.t.sol` `test_sameStateBothRoutes` (one class, account and floor change is seen by a payment of each
route in the same block).

<a id="PPX-0002"></a>**PPX-0002 — Where it is offered.** On kinds 12 `NORMAL_PQZ_REGULATED` and 13
`WRAPPED_PQZ_REGULATED` whose pool is on ([PQP-0001](2026-11-30-pqz-anonymity-contract.md#PQP-0001)) and whose
feature 23 `TAX` is set, on every key class, at every set with a pool (`n2048-kmax1024`, `n2304-kmax4096`,
`n2560-kmax16384`; `n2816-kmax65536` has no PQZH and no pool).

**The hidden withdraw of such a token is two-step.** The taxed payout is a step B and needs a step A.
[PQP-0003](2026-11-30-pqz-anonymity-contract.md#PQP-0003) gives a kind 12 or 13 token the merged form when its
association mode is `ALL`, it has no link, its matrix is Cauchy, it is `PRECOMPILE` and its set allows the merge;
on such a token step A is refused (`PoolWithdrawForm(1)`), so the taxed route would not exist there. So the form
rule gains one condition: **the merged form is chosen only when, besides PQP-0003's conditions, feature 23 is not
set at creation.** Feature 23 cannot be enabled later (PTX-0014), so the form is still fixed at `initialize`, and a
later disable leaves it two-step. Cost: on a pool token with the tax feature an untaxed hidden withdraw takes two
transactions, as on every token with an association set, a link, the Poseidon2 matrix or a verifier. Gain: every
hidden withdraw of the token starts with the same step A, so a taxed purchase is not told from any other hidden
withdraw to that recipient until its step B ([PPX-0050](#PPX-0050)). The research note took kinds 12 and 13 as
always two-step; the built rule says otherwise, and this is the change that makes the note's premise true (ruled, P8).
*Tests:* `PqzPoolInit.t.sol` `test_form_taxFeature_twoStep` (kind 12, `ALL`, no link, Cauchy, `PRECOMPILE`, at
`n2304-kmax4096`: with feature 23 `poolWithdrawForm() = 2`, without it 1, the control);
`test_form_taxDisabledLater_staysTwoStep`. Mutant: the condition left out turns the first red.

## 4. `R_NOTE_OUT_TAX` (SPECIFIED; PQZH)

### 4.1 Forms and ids

<a id="PPX-0010"></a>**PPX-0010 — One relation, three circuit shapes.** `R_NOTE_OUT_TAX` is `R_NOTE_OUT`
([core §7.5](2026-11-30-pqz-anonymity-core.md#75-r_note_out-op-11-note-out-flags-u-step-b)) with two or three output
ciphertexts in place of one and the rows of [PPX-0015](#PPX-0015). Legs, as PTX-0020: leg 0 the payee (`N`), leg 1
the tax account (`T`), leg 2 the fee payee (`F`) only when `feePayee ≠ 0`. No decoy leg, no sender leg (a pool
payout has no sender ciphertext) and no change output (the change is step A's, [PPX-0020](#PPX-0020)).

A payment's form is `(S, F, G, A)`: `S` = 1 on a sealed-opening token; `F` = 1 with the fee leg; `G` the number of
randomness groups, 1 or 2 ([PPX-0012](#PPX-0012)); `A` = 1 when the token carries the auditor copy
(`auditorMode ≠ NONE`, [PQP-0035](2026-11-30-pqz-anonymity-contract.md#PQP-0035)). The circuit depends on
`(F, G, A)` only: openings are outside the circuit, bound through `ctx`. One circuit serves every tax mode and both
hidden fee modes, which are settings of the block's words (PTX-0003, PTX-0004).

| Shape | `<NAME>` | Legs, groups | Used by |
|---|---|---|---|
| two legs | `NOTE-OUT-TAX` | `N`, `T` in one group | fee modes (a) and (b), every key class |
| three legs, one group | `NOTE-OUT-TAX-FEE` | `N`, `T`, `F` in one group | fee modes (c) and (d) on a registry-key token (P3) |
| three legs, two groups | `NOTE-OUT-TAX-FEE2` | `N`, `T` in the payment group, `F` in the fee group | fee modes (c) and (d) on an opening token (P4), and the case of [PPX-0012](#PPX-0012) where one group cannot hold three audited legs |

<a id="PPX-0011"></a>**PPX-0011 — Its own pool id, op and tags.**

- **Ids.** Per PQZH set and `hashMatrix`, one id generated by `gen_set.py` into every generated header and `PqzSet`
  (`PQZH_POOL_TAX_ID_MDS`, `PQZH_POOL_TAX_ID_P2`): `keccak256("scaas/pqz/pqzh-pool-tax/ligero-fq<log2q>-n<n>k<k>t<t>-
  <mds|p2>-keccak256-zk-proven/v1")` at the set's preset, with its own row in `id-digests.json` over the same
  inputs as the pool row of [PQP-0051](2026-11-30-pqz-anonymity-verify.md#PQP-0051) and the ordered layout of the
  six tags below. No hash is written by hand. The token shows its id by the view `poolTaxPsid()`: the constant of its
  `hashMatrix`, derived from that stored word as `poolPsid()` is, so it adds no storage. At a set without a pool both
  constants are zero.
- **Op.** Precompile op 17 `OP_POOL_NOTE_OUT_TAX` (ops 1 to 15 are taken; part 1 takes 16). A tax pool id serves
  op 17 only, and no other id serves op 17: a pool id, a PQZL id and a PQZH value id refuse it, and a tax pool id
  refuses ops 1 to 16, in the precompile and in `pqz-offchain` alike.
- **Tags.** `opTag = keccak256("SCAAS-PQZ-OP-POOL-<NAME>-A0C0L0U<0|1>-V1")`, in the four-letter form of
  [PQP-0041](2026-11-30-pqz-anonymity-core.md#PQP-0041), the form in `<NAME>` as `RAGEQUIT-PUB` and `RAGEQUIT-HID`
  have it; only `U` varies [computed; the generator pins them]:

  | Preimage | `opTag` |
  |---|---|
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-A0C0L0U0-V1` | `0x09ff7605cca5baae0987943bd478380bf9e376baafc8316c93c41566cee50bb9` |
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-A0C0L0U1-V1` | `0xbb4db1b707f9ca007c5962e35d90de6cac5989a453e000a699971be6fe84efbb` |
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE-A0C0L0U0-V1` | `0x3976a1d168afd9c417152777999161aea93c3a9b08ed69169e3419ea261b9ad0` |
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE-A0C0L0U1-V1` | `0xbc61ec11e18bb40d5cb867cac36c0eca9e7ea1ff15752c9185fefc8fbb2ebbe6` |
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE2-A0C0L0U0-V1` | `0x06eb8a08e7854cd812ae568d9df36852a25e9f440d20eb0ba6dc10fc3916202c` |
  | `SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX-FEE2-A0C0L0U1-V1` | `0xa0c0e125b545f74f5715a1ad2b5ff7799f7f636ffb842272618b62e8f3621631` |

  At `n2048-kmax1024` the tag `…-TAX-FEE-A0C0L0U1-V1` is not generated: its group would hold three audited legs and
  the set allows two ([PPX-0012](#PPX-0012)).
- **Transcript.** The pool's, unchanged: `keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖ stmt)`, then
  the Fiat–Shamir chain of the set's `PQZH_ID` ([PQP-0052](2026-11-30-pqz-anonymity-core.md#PQP-0052)). Its domain
  for this relation is the op byte 17, absorbed directly after the label, and the statement's first two words, the
  tag and the tax pool id. A proof of op 11 under `poolPsid` is so no proof here and the reverse.
- **What does not move:** `poolPsid`, its label and digest row, its 31 tags, every statement length of the core's
  §7.7, every vector under `smartcontracts/vectors/pqz-pool/`, step A and the untaxed step B (P1).

*Tests:* `pqz-stmt` `pool_tax_id_serves_only_tax` (each statement is valid but for its id word, one change each:
ops 8 to 12 and 14 with a valid tag of theirs under a tax pool id, and op 17 with a valid tag under each pool id,
each PQZL id and the PQZH value id. The pool decoder, which checks the tag and then the id before the length,
answers `Reject::Id` for each, op 17's decoder as the built `decode_pool`; the generic decoder keeps its
`ProofSystemId` where a caller enters through it. The control is op 17 under its own id);
`pool_tax_tags` (the six preimages and hashes; at `n2048-kmax1024` five); `pqz-vectors --check` and
`pqz_kat.py --check` with every existing pool line byte-identical; the existing rows of `id-digests.json`
unchanged; a `PqzSet` test that the pool ids and the tax pool ids of a set are pairwise distinct; the positive
control of the hash computation is the built tag `SCAAS-PQZ-OP-POOL-NOTE-OUT-A0C0L0U1-V1` =
`0xb336cb67…ab0d4`, recomputed by the same generator code.

### 4.2 Legs, groups and randomness

<a id="PPX-0012"></a>**PPX-0012 — Groups per key class. A group never holds more hints than the set's built
bound.**

| Token | Payment group | Fee leg (`F = 1`) |
|---|---|---|
| Registry-key (`S = 0`) | legs 0 and 1 and their auditor copies; one `(r, e1)`, one `u_pay`; no seed is handed out | **in the payment group** (P3) when `R_TXM`'s group rule admits three legs in one group: without the auditor (groups of 4), or with it where `S_AUD ≥ 3` (`n2304-kmax4096`, `n2560-kmax16384`). Otherwise its own group |
| Opening (`S = 1`) | the same; one sealed opening each to the payee and the tax account, and one to the auditor when on | **its own group** always (P4): its own `(r, e1)`, `u_fee`, one opening to the fee payee and one to the auditor when on |

- **The group rule is the built one.** [CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026) groups the
  legs of a multi-recipient transfer by `s = S_AUD` with the auditor and 4 without, because a group of `s` audited
  legs gives malicious recipient keys at most `32·S_AUD` hints on one `(r, e1)`
  ([CTR-PQZ-0004](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0004)). On a registry-key token the pool's legs
  follow that rule at `M = 2 + F`: `G = ⌈M / S_AUD⌉` with the auditor, `⌈M / 4⌉` without. So `G = 1` everywhere
  but one case: `n2048-kmax1024` with the auditor and a fee leg, where `S_AUD = 2` and the fee leg is alone in a
  second group (the shape `NOTE-OUT-TAX-FEE2`). P3 holds wherever the hint bound allows it; where it does not, the
  bound wins (P7; the controller's call C1, [§14](#14-owner-questions)).
- **Auditor windows.** The copy of a leg sits at the window of the leg's index **in its group**: payee 0, tax
  account 1, fee payee 2 in a shared group and 0 in its own. No two copies of a group share a window (finding R0-1).
- **The hint margin, named for the cryptography review (P3).** At `n2304-kmax4096` the shared group with the
  auditor is three legs and three copies: `6 × 16 = 96` hints on one `(r, e1)`, exactly `32·S_AUD`, the largest
  instance the set admits. The set's record gives DDGR20 463.04 and dual − offset 453.04 / 456.04 for 96 hints,
  against the 450 margin: 3 β, resting on the dual − offset heuristic, with no hinted dual estimate
  ([§4.5 of pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md#shared-randomness)). The pool adds no new
  instance: it uses the one `R_TXM` already has. What is new is **who** holds the hints: the third key is a
  relayer's, a party any payer can name and that takes payments from many payers. The review checks (1) that the
  estimate holds when one key recurs across many groups of different payers (each group has fresh `(r, e1)`);
  (2) that the pool circuit proves op 1's exact norms `BETA_S`, `BETA_E`, `BETA_2` for the group
  ([PQP-0040](2026-11-30-pqz-anonymity-core.md#PQP-0040)), the bounds the estimate assumes; (3) the 3 β margin
  itself. `n2560-kmax16384`: 96 hints of a budget of 128. `n2048-kmax1024` without the auditor: 48 of 64; with the
  auditor its two-leg group is `4 × 16 = 64` hints, exactly that set's `32·S_AUD`.
- **The 3 β margin is not what protects a pool group** [derived]. A pool group has no sender leg: its `(r, e1)`
  protects `N`, `T` and `F` and nothing else. The auditor reads all three, and the payee, the tax account's holder
  and the fee payee together know all three. So a coalition that still has something to learn holds at most two
  of the three leg keys and not the auditor's: 32 hints, the instance of a plain transfer, not 96. The 96-hint
  instance is met only by an adversary that already holds every amount of the group. A relayer key that recurs
  across payers changes nothing: each build draws a fresh `(r, e1)` (PPX-0013), so hints do not add up over
  payments. Point (1) above is answered by this; points (2) and (3) stay for the review.
- **Premise of both statements above: every key of a group carries a verified `R_REG` proof** (PTX-0033 step 3,
  its table unchanged, for the payee's, the tax account's, the fee payee's and the auditor's key). The hint record
  counts norm-bounded keys, and `KeyReused` compares bytes, which a *related* key passes: a fee payee key
  `X^{-16}·pk_a` puts `v_F` on the window of the auditor's copy `v_aT`, so `v_F − v_aT = Δ·(d_F − d_T)` and noise is
  public; a fee payee key `pk_payee + δ` with a small `δ` gives `v_F − v_N = δᵀr + Δ·(d_F − d_N)` and noise. The
  relayer knows `F`, so it reads `T` or `N`, against [§8.1](#81-who-learns-what). Only the proof of possession
  excludes such a key: its secret would be the other party's. Who verified it, per token class:

  | Token class | Who verified `R_REG` for each of the four keys | Where a key without it stops |
  |---|---|---|
  | `PRECOMPILE` | the registry, on chain, when the version was stored (`proven`) | the token's key read (`_usable`: `proven` and the set's length) for each party and the auditor: `AccountNotRegistered(ua)` ([PPX-0042](#PPX-0042) step 5) |
  | `OFFCHAIN`, with or without the opening | the token asks for no proof: it takes any stored scoped key of the set's length. (The registry may all the same hold `proven` for such a key, where the chain has the `R_REG` verifier and the key is of its set; the token does not read it) | the builder before it encrypts, from `proven` or the stored proof ([PPX-0013](#PPX-0013)); then the verifier service before it signs, for all four keys, each by its own check whatever the registry holds ([PPX-0063](#PPX-0063)); zero verdicts otherwise |

  The shared group (`S = 0`) is where a related fee payee key opens something; on an opening token the fee leg is
  its own group and a related key across the groups opens nothing, but the payee and the tax account still share
  one. One rule for four keys on every class.
- **What sharing reveals and to whom** (accepted with P3): nothing to a reader, since no seed is handed out on a
  registry-key token and each party decrypts only its own `v`. Colluding leg-key holders pool their hints, and a
  leaked `r` opens `N`, `T` and `F` of that one payment: no key, no balance and no other payment.
- **Distinct parties and keys** (P3's first condition) are checked by the token on every key class and whatever
  the group: [PPX-0042](#PPX-0042) step 5. A payee can so not be the fee payee of its own payment: a seller does
  not relay its own sale under a hidden fee.

*Tests:* `pqzh` `tests/pool_tax.rs` `groups_per_form` (for each set and each `(S, F, A)`: the groups the builder
gives equal this table; at `n2048-kmax1024` with `A = 1`, `F = 1`, `S = 0` the fee leg is in group 2);
`auditor_windows` (with the auditor on, `v_aN − v_aT` is not `Δ·(d_N − d_T)` plus small noise, and in the shared
group neither is `v_aT − v_aF`; a mutant that puts two copies at one window turns it red); `test_gen_set.py`
`pool_tax_hint_budget` (for each set and tag the group's hint count `≤ 32·S_AUD` with the auditor and `≤ 64`
without; a tag over the budget fails the generator, which is why the `n2048-kmax1024` tag is absent). **Related
keys:** `scaas-pqz-verifier` `pool_tax_keys_all_checked` ([PPX-0063](#PPX-0063)); `PqzPoolTax.t.sol`
`test_unprovenKey_precompileToken_refused` (per party and for the auditor, a stored key without `proven` on a
`PRECOMPILE` token: `AccountNotRegistered`, the record unconsumed; the control with proven keys lands; a mutant that
reads the tax account's key without `_usable` turns its case red); `ua-rs` `pool_tax_key_registration_checked`
(PTX-0033's builder test on a pool build: on an `OFFCHAIN` token a tax account's key with no `proven` and stored
proof bytes that fail `R_REG`: `KEY_REGISTRATION_UNVERIFIED`, the encryption called 0 times; the control with a
valid stored proof builds; a mutant that leaves the check to the verifier service builds the first); `pqz-ffi` **`pool_tax_related_key_leaks`** under
`test-hooks`, the reason kept as a test (in the shared group a fee payee key made from the auditor's public key
shifted by one window, and one made from the payee's public key plus a small `δ`, neither with any secret: both
pass the encryption's comparison of bytes, and from the published ciphertexts alone the test decodes every digit of
`d_F − d_T`, then of `d_F − d_N`; the control with an independent fee payee key decodes no digit; the original
key's stored `R_REG` proof does not verify for either related key's bytes).

<a id="PPX-0013"></a>**PPX-0013 — Seeds, openings, the guard and the reference.**

- **The payment seed.** `seed_pay = HKDF(fvkSeed, "SCAAS-PQZ-POOL-TAX-OUT-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖` for
  each leg in leg order `(UA_j ‖ keccak256(pk_j) ‖ be64(kv_j)) ‖ keccak256(pk_a) ‖ be64(kv_a))`, the labelled
  HKDF of [PQP-0090](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090) and the shape of
  [PQP-0064](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)'s `seed_out` widened to the legs (`pk_a` empty and `kv_a`
  0 without the auditor copy). Its label is used nowhere else, so a taxed and an untaxed attempt on one step-A
  record never share a seed.
- **`salt` is the taxed step B's own, fresh per build** (`bytes16`, a field of the typed struct,
  [PPX-0041](#PPX-0041)), not step A's. It is drawn from the prover's own source by the prover's rules: the OS source
  natively, and on wasm32, which has none, the host's source of `prove_with_host_randomness`, where a reported
  failure and an all-zero buffer are each refused with nothing built. Across processes it is the only defence (the
  guard below is in memory): after a restart, a repeated salt with another split would put one `(r, e2)` on two
  amounts. `seed_pay` cannot take the amounts instead, because recovery reads the amounts from it. The untaxed step B may reuse step A's salt because every attempt encrypts
  the same `w`. A taxed attempt can be rebuilt with **another split** of the same `w` (terms changed between the
  steps, [PPX-0021](#PPX-0021)); under an unchanged seed the two attempts would encrypt two amounts with one
  `(r, e2)`, and whoever saw both (a relayer, a verifier) would read `v − v′ = Δ·(d − d′)`: every digit difference.
  A fresh salt gives each build fresh randomness. No release build takes a caller-supplied salt. Resending built
  bytes unchanged is the same payment and no new build.
- **Group seeds.** PTX-0022's function with `seed_pay` in `seed_enc`'s place, on **both** key classes:
  `seed_grp(g) = SHAKE256("SCAAS-PQZ-ENC-TAXGRP-V1" ‖ seed_pay ‖ be4(g) ‖ (UA_j ‖ keccak256(pk_j))` for the group's
  legs in leg order`)[0..32)`, `g = 1` the payment group (the fee leg in it when shared), `g = 2` the fee group.
  `Enc` draws `r_g`, `e1_g`, then `e2` of each leg in leg order, then each auditor copy's `e2` in leg order.
- **Openings (`S = 1`):** PTX-0022's, unchanged: the roles, the leg index in the coins and the `kek`, the labels,
  1,648 B each. The recipient's check is the holder check on its own leg (CLI-SGN-0051): unseal, re-derive the
  group, re-encrypt, compare `u_g` and its `v`; it never applies its PQZ secret. `openingsHash` in `ctx` binds
  every opening ([PPX-0041](#PPX-0041)).
- **The seal guard** is PTX-0022's payment guard with the pool's fingerprint: the sender's objects empty (there
  are none), `nf` and `salt` after the form, then the groups' `P(u)`, the legs, the auditor as a party, `payId` and
  the reference's inputs as there. **Every build of a taxed pool payment goes through the guard, on every key class, the build with no opening, no
  envelope and no reference included**: the encryption itself is the guarded call. The guard computes the
  fingerprint itself, derives `seed_pay`'s groups itself, and **reserves or compares the fingerprint before it
  returns any ciphertext**; another fingerprint under a recorded seed is `SeedReused` and returns nothing. A build
  that adds an envelope to a payment first built without one is another fingerprint, so it needs a new salt. It shares the table of the single
  transfer's guard and has its reach (in memory, 4,096 seeds, no eviction).
- **The reference.** On a registry-key token the envelope of PTX-0011 with `seedPay = seed_pay` and family 2. On an
  opening token `sealedRef` of PTX-0016 under `seed_grp(1)`, with `ctx = chainUid ‖ token(20) ‖ payee ‖ taxAccount
  ‖ auditorUA ‖ payId` and `auditorUA` the auditor of the step-A record's epoch (0 when off). Readers there, by
  P5: the payee, the tax account's holder, that auditor, and the payer.
- **Who a payment encrypts to is read under PTX-0043's build read, with this route's assignments, once, before
  step A** (R24; once per payment, part 1's R31). The token cannot do it for the builder: what it refuses, it
  refuses after the ciphertexts were handed over, and it checks no KEM key of an opening at all. So before
  step A, and before anything is encrypted, sealed or proven, the builder takes **one read at one block**:
  - *the assignments:* `taxAccountOf(seller)`, the seller being the recipient the payer is about to commit in
    step A; the token's auditor mode, its auditor UA and that auditor's epoch. The auditor that reads the
    payment is the one of the epoch current when step A **lands**, which step A's struct does not name: the
    payer learns that epoch from its spend log page ([PPX-0044](#PPX-0044)), never from a read keyed by its
    `nf`, and compares it with the read's before it builds on it ([PPX-0030](#PPX-0030)). An auditor replaced
    after the landing is still the one of that epoch;
  - *per party it encrypts to* (the seller, the tax account, a fee payee, the auditor): the current version of
    its PQZ key at the token's class and scope, the key, **its registration evidence** and, on an opening token,
    its opening KEM key;
  - *per envelope:* `paymentKemLatest(ua, 2)` and the record at that version, with the `msig` state it is
    checked against;
  - *the terms:* the live classes with their words, the floors, `minAmt`, and what is announced for each.

  It is served as PTX-0043 says: by a named or a default node alone, or by discovered nodes under the agreement
  of at least three; one answer for all of it, never mixed from two nodes; else `TAX_READ_UNVERIFIED` with
  nothing encrypted, sealed or proven. **Nothing is built until every item is there** (PTX-0043): an item the
  payment uses that is missing, or a sub-call that failed, is `TAX_READ_UNVERIFIED` for the whole read, with
  nothing encrypted, proven or sent, step A included, and no item taken from elsewhere in its place. Checking the keys does not replace it: a node that answers its own UA as
  the tax account or as the auditor serves that UA's genuine keys, every key check passes, and `TaxAccountMismatch`
  comes after that UA's holder was handed `T`, on an opening token `N` and `payNo`, as the auditor every amount.
  The fee payee is the caller's input, named by the relayer; whoever is named reads `F`. Then, on the read's
  answer:
  1. *Registration* (PTX-0033 step 3, R27): for each of the four keys `proven`, or on an `OFFCHAIN` token the
     stored proof bytes verified as `R_REG` in software, else `KEY_REGISTRATION_UNVERIFIED`. On an `OFFCHAIN`
     token the verifier service's check comes after the ciphertexts left the wallet.
  2. *The envelope's payment KEM record* (`S = 0`): `check_payment_kem_record_current` for the recipient UA, the
     family, the version `paymentKemLatest` names and the key bytes, else `PAY_ENVELOPE_KEY_UNVERIFIED`; an
     `msig` recipient's record, and one whose quorum has an `msig` member, only under the agreement of at least
     three nodes.
  3. *An opening KEM key* (`S = 1`) has no local check (its record's signature is in the registry's event, not
     in state): the build read is its only guard. **Equal opening KEM keys across the groups** are PTX-0016's
     `EQUAL_OPENING_KEYS` (the fee payee's against the payee's, the tax account's and the auditor's), with its
     custody assumption.
  4. *An `msig` as a credited party* (`S = 1`): the payee, the tax account or a hidden fee's payee that is an `msig`
     on an opening token is refused (fail closed) before any key use, `MsigRecipient`, as part 1's payment is
     ([MOK-0011](2026-12-23-pqz-msig-opening-keys.md#MOK-0011)); controller call 2026-12-24, the owner may
     override. An `msig` auditor is sealed to.

  A wallet may take the immutable key bytes and the result of their check from PTX-0043's key cache (R27); the
  assignments, the current versions, the evidence compared and `paymentKemLatest` come from the payment's read.
- **The read is kept, and step B is built from it** (owner 2026-12-22; PTX-0043's "once per payment"). The
  builder keeps the read with the pending operation in the sealed store, beside what
  [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117) keeps for re-proving: the seller, the tax account, the
  auditor with its epoch, the fee payee, their keys, versions and registration evidence, the KEM records with
  the `msig` state they were checked against, the terms, and per live step-A attempt the roots and the
  candidate snapshot of the warning ([PPX-0050](#PPX-0050)). The link, the taxed step B, a retry and a rebuild are built from that
  record: **continuing a payment asks a node nothing about the seller.**
  - **A new read is taken only when the record cannot serve:** the landed step A shows another auditor epoch
    than the record's ([PPX-0030](#PPX-0030)); for a link or step B still pending, PQP-0092's read of the
    pending record shows a current key version (the recipient's, the epoch auditor's) other than the record's;
    the contract, a simulation, the node's proof check or the
    verifier service refuses the built link or step B (`TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch`, `ConfTaxClassRetired`,
    `StaleKeyVersion`, a fee-leg seat, or `ProofRejected`, the node's `POOL_NOT_ADMITTED: proof` and the service's
    statement mismatch, which is how a
    key the auditor rotated inside its epoch shows, since the struct names no auditor version); the person
    changes an input the record does not hold (an envelope added); or the record
    is lost (a restore from the mnemonic). It is PTX-0043's read again, in full and at one block, no older than the latest
    completed scan that shows the pending record, a recovery scan included (else `TAX_READ_UNVERIFIED`), a **direct read**; only another relayer's fee payee is read alone, its keys, and confirmed (PTX-0043), never an account
    a token assignment selects (the tax account, the auditor): no schedule hides it, and the node that serves it sees that this client asks about that seller
    while a record to it is pending. The wallet may ask about several accounts in one batch, so that the read
    does not name the one being paid (PTX-0043's option, no rule on how many or which; no guarantee: the
    pending record names its seller in public state), and chooses the
    nodes as PTX-0043 allows: its own, one it trusts, or discovered ones under the agreement. The person is
    shown what changed and confirms before anything is encrypted from the new read ([PPX-0030](#PPX-0030)).
  - **What a reused record cannot notice until the contract refuses.** Between the read and step B's landing
    the wallet sees no change of a mapping, a term or a seat, and of a key version only what the scan shows. Each of those is a named refusal
    with nothing consumed, but the refused payment's ciphertexts were handed to a relayer, and on an `OFFCHAIN`
    token to the verifier, under the record's keys: after a remap the account that was the tax account at the
    read can be handed `T`, on an opening token `N` and a `payNo`; after a rotation the same party's earlier
    key. Each was the right reader when the person confirmed. A payment that waits long between its steps
    carries this for as long as it waits.
  - **A change of a recipient's quorum that the contract does not refuse.** An envelope is sealed to the
    payment KEM record the read checked against the `msig` state of that block. If the seller's or the tax
    account's quorum changes afterwards, the token still checks only that the envelope's KEM version exists
    (PTX-0043), so the payment lands with that envelope: **whoever holds that record's KEM secret opens it** and
    reads `payNo`, whatever the quorum is by then: for an `msig`, the member whose wallet built the version, not
    the quorum that approved it ([PQP-0090](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090)). No amount is in an envelope. A
    payer that wants the later quorum reads again before step B; the wallet does not do it unasked.
- **The payer reads its own payment back from state**, by the page-driven reads of [PPX-0044](#PPX-0044), with its
  full view branch: the blob's `salt`, the parties and the key versions of the tail, with the keys of those
  versions, give `seed_pay`, so `r_g` and each `e2`, so `Δ·d = v − pkᵀr − e2` for every leg: `N`, `T`, `F`. So
  does the holder of an exported full view key ([PQP-0126](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126)); it
  cannot prove a step B (`ρ_w` is on the spend branch). **The payer's check is the re-encryption, not `ownTag`**
  (a pool blob's is zero, and PTX-0016's sender condition cannot be met): the reader derives the groups from its
  `seed_pay`, encrypts again and compares each `u_g` and every `v` with the stored bytes. Equal: the payment is
  its own, and it then opens an envelope from its coins or `sealedRef` from `seed_grp(1)`. Not equal: the blob is
  another payer's, and nothing of it is read. No KEM secret of a recipient is used.
- **What "the reference" recovers.** `payId` is in the blob of every payment that carries one. **`payNo` is in
  state only where the payer put a carrier there**: an envelope (`S = 0`) or `sealedRef` (`S = 1`), both off by
  default ([PPX-0060](#PPX-0060)). A default payment gives `payId` alone, and `payNo` lives in the payer's and the
  seller's own order records: a mnemonic does not restore it. The same holds for the seller.

*Tests:* `derive.json` rows for `seed_pay` and both group seeds (read by `clientkeys` and every `ua-*`);
each group seed pinned by its own row, so a mutant that derives the fee group's seed from `seed_grp(1)` through
any function fails that row's bytes;
`ffi/tests/pool_tax_groups.rs` `payment_seed_does_not_open_fee` and the reverse, each beside its passing control; **`rebuild_other_split_fresh_randomness`** (two
builds of one step-A record with the same parties and two splits of `w`: `u_pay` differs, and `v_N − v_N′` is not
`Δ·(d − d′)` plus small noise; a mutant that takes step A's salt turns it red); `taxed_and_untaxed_seeds_apart`; `ua-rs` **`pool_tax_salt_source`** (two builds draw two salts; on wasm32 a host
source that reports a failure, and one that leaves the buffer all zero: refused, nothing built; a mutant that takes
a constant or step A's salt when the source fails turns it red); PTX-0043's and PTX-0012's tests on a pool build
with family 2, under the names `pool_tax_envelope_kem_record_checked`, `pool_tax_envelope_msig_record_majority`,
`pool_tax_envelope_version_latest` (versions 5 then 3 published: sealed to 3),
`pool_tax_key_reads_discovered_node` (one discovered node: `TAX_READ_UNVERIFIED` before any seal; a named node: built; three
discovered nodes of which one returns another opening KEM key for the tax account: built from the two that agree; a
mutant that lets one discovered node serve turns the first case red), **`pool_tax_assignment_false_genuine_keys`**
(one discovered node answers `taxAccountOf(seller)` with its own UA `X`, a holder of proven keys, and everything
else truthfully; in a second case it names `X` as the auditor of the record's epoch: each `TAX_READ_UNVERIFIED`,
the encryption, the seal and the prover called 0 times, by counters; three nodes of which that one lies: built
for the account the two agree on, and `X`'s secrets open nothing; the control, a named truthful node, builds; a
mutant that puts only the keys under the rule returns ciphertexts under `X`'s keys),
**`pool_tax_read_once_kept`** (against a counting RPC: after the read before step A, the link, the taxed step B,
a retry with a new proof and a rebuild with another split are built with 0 calls that name the seller, the tax
account, the auditor or the fee payee, 0 calls keyed by its own `nf`, and the sealed store's record holds every item listed above; the tax
account remapped between the steps: the step B built from the record is `TaxAccountMismatch`, then one read,
the new account shown, and nothing encrypted to it before the answer, by counters; the record deleted, as
after a restore: one read and the whole payment shown again; the control, no change, lands with no second
read; mutants: one that reads the seller's keys again at step B and one that calls `poolStepA(nf)` before the
rebuild turn the first case red, and one that rebuilds silently after the refusal turns the second), **`pool_tax_read_partial_refused`** (the read's answer
lacks one item, one case each for the tax account's evidence, the auditor's opening KEM key, an envelope's
`msig` state and the class's words, and one sub-call that reverts: `TAX_READ_UNVERIFIED`, the encryption and
the prover called 0 times and step A sent 0 times; the control with the whole answer builds; a mutant that
fills the missing item from the key cache builds the first), **`pool_tax_envelope_quorum_at_read`** (an `msig`
seller whose quorum changes between the read and step B with its payment KEM record unchanged: the payment
lands, the envelope opens for member A, whose seed made the version, also after A's removal, and not for
member B of the quorum that approved it, and the changed quorum is reported only by a read the
caller asks for; the control with a newer payment KEM version published and read again seals to the newer),
`pool_tax_key_cache`
(PTX-0043's `tax_key_cache` on a pool build: a cached key whose current evidence differs is checked again) and `pool_tax_equal_opening_keys` (the fee
payee's opening KEM key equal to the payee's, to the tax account's and to the auditor's, one case each:
`EQUAL_OPENING_KEYS`; the payee's equal to the tax account's builds, with two different `kek`);
`ffi/tests/pool_tax_guard.rs` `guard_registryKey_noEnvelope_stillGuarded` (form `(0, 0, 1, 0)` with `payId = 0`,
which seals nothing: the same seed with another amount is `SeedReused` with no ciphertext returned; an identical
rebuild passes twice, the control; the same seed with one envelope added is `SeedReused`; a mutant that calls the
guard only where something is sealed turns the first case red), and PTX-0022's table-driven guard
cases with a fixed parent seed and `nf` and `salt` as fingerprint fields, one field changed per case (through the
public builder a changed `nf` or `salt` changes `seed_pay` and so the guard's key, which shows nothing about
the comparison; the fresh-build tests stay apart); `ua-rs` `pool_tax_recover_from_state` (a wallet restored from
the mnemonic and state alone returns `N`, `T`, `F` and `payId` of a payment of each form; `payNo` for a payment
with an envelope and for one with `sealedRef`, and "not in state" for the default payment, which carries
neither; a full view handle returns the same and refuses to prove, `AnonTierRefused`),
**`pool_tax_payer_reads_by_reencryption`** (the spend handle and the full view handle, holding no recipient KEM
secret, each read their own payment and its reference; given another payer's taxed blob of the same seller and
token, the negative control, the comparison fails and nothing is returned; a mutant that accepts on the zero
`ownTag` returns digits for the foreign blob).

### 4.3 Statement

<a id="PPX-0014"></a>**PPX-0014 — The statement.** The pool's 192-byte header
([PQP-0040](2026-11-30-pqz-anonymity-core.md#PQP-0040)) with word 0 a tag of PPX-0011 and word 1 the token's tax
pool id, then:

```text
body   = π (6 be8) ‖ cw (8 be8) ‖ rule block (12 words of 32 B, PTX-0001's order)
         ‖ pk_payee ‖ pk_tax ‖ [pk_fee]_F ‖ [pk_a]_A ‖ u_pay ‖ [u_fee]_{G=2}
         ‖ v_N ‖ [v_aN]_A ‖ v_T ‖ [v_aT]_A ‖ [v_F ‖ [v_aF]_A]_F
length = 688 + 8n·(2 + F + A + G) + 128·(2 + F)·(1 + A)            n = the set's ring dimension
```

A key and a `u` are `n` `be8` coefficients, a `v` 16, as every pool statement. **Every word is supplied by the
token** from its state or computed from the entry's named arguments, never taken as statement bytes from calldata:

| Field | Source |
|---|---|
| `π` | state ([PQP-0006](2026-11-30-pqz-anonymity-contract.md#PQP-0006)) |
| `cw` | the step-A record of `nf` |
| block word 0 `payee` | the step-A record's `recipient` |
| word 1 `taxAccount` | `taxAccountOf(payee)` in force; the call's value must equal it (PTX-0009) |
| words 3 to 7, the tax words and `minAmt` | the class's words and `minAmt` in force; the call's values must equal them (PTX-0009) |
| words 8 and 9, the fee words | with a fee leg the floors in force, which the call's values must equal (`FeeFloorMismatch`); **without a fee leg 0, whatever the floors in force** (PTX-0001), and a non-zero value in the call is `BadPayload` |
| word 2 `feePayee`, word 10 `payId` | the call, bound by `ctx` |
| word 11 `envHash` | computed by the token from the envelopes or `sealedRef` of the call (PTX-0011, PTX-0016) |
| `pk_payee`, `pk_tax`, `pk_fee` | the registry: each party's current key at the token's scope, at the version the call names |
| `pk_a` | the key, at its **current** version at landing, of the auditor UA of the record's epoch, as step B: the epoch names a UA, not a key version |
| every `u`, `v` | the call's packed fields, expanded as [PQP-0027](2026-11-30-pqz-anonymity-contract.md#PQP-0027)'s wire form |
| `ctx` | the bare `hashStruct(PqzPoolPayWithTax)` ([PPX-0041](#PPX-0041)), with no domain separator and no `0x1901` prefix, as the built step B's |

The block words are 32-byte big-endian words, as the header's words and the ragequit's `depositor` are: one layout
row of `rule.json` then serves both routes, and it is the layout the spike measured. **Decoder order**
(`pqz-stmt`): op 17; the tag, which gives `(F, G, A)`; the id a tax pool id; the length equals the formula; the
`token` word's 12 zero bytes; `π` and `cw` words `< q`; each block word in its range (PTX-0001), with `feePayee ≠ 0`
exactly when the tag has the fee leg and `feeRateLo = feeFloor = 0` without it; every coefficient `< q`.

Lengths [derived from the formula; the `n2304-kmax4096` values with the auditor equal the spike's measured
statements]:

| Set | `n` | two legs, `A` 0 / 1 | three legs, one group, `A` 0 / 1 | three legs, two groups, `A` 0 / 1 |
|---|---|---|---|---|
| `n2048-kmax1024` | 2,048 | 50,096 / 66,736 | 66,608 / not generated | 82,992 / 99,760 |
| `n2304-kmax4096` | 2,304 | 56,240 / 74,928 | 74,800 / 93,616 | 93,232 / 112,048 |
| `n2560-kmax16384` | 2,560 | 62,384 / 83,120 | 82,992 / 103,856 | 103,472 / 124,336 |

All are inside `MAX_INPUT` 524,288 B with a proof at `MAX_PROOF_PQZH` 327,680 B (the largest measured input is
112,048 + 249,448 + 5 = 361,501 B at `n2304-kmax4096`). *Tests:* `pqz-stmt` `pool_tax_len` (the formula against
the encoder, three sets, every generated tag, both matrices); `pqz_kat.py --check` rebuilds every vector statement
independently; decoder negatives, one per rule above, each one change from a valid statement; forge
`test_statementView_equalsBuilder` (the token's view equals `pqz-stmt`'s bytes for each form);
`test_noFeeLeg_floorsInForce_wordsZero` (a token with `feeFloor = 7` and a payment without a fee leg: words 8 and
9 of the statement are 0 and it lands; the same call with `feeFloor = 7` in the struct is `BadPayload`; a mutant
that writes the floors in force turns the first red, `ProofRejected`), with its row in `stmts.json`.

### 4.4 Witness and rows

<a id="PPX-0015"></a>**PPX-0015 — Rows, each with its integer bound.** Witness: `w` as two 32-bit limbs and `ρ_w`
(8 field words); per group `r_g`, `e1_g`; per leg its 16 digits `d_N`, `d_T`, `[d_F]` and `e2`; with the auditor
one `e2` per copy; the carry `c` of the sum; the digits and carries of the bound rows. All rows are constraints
over `F_q`, the field of the ciphertexts; a range is a sum of boolean wires and is exact.

| Row | Constraint | Proven ranges | Largest absolute value of a side, against `q` |
|---|---|---|---|
| E1, per group | `u_g = Aᵀ r_g + e1_g` | op 1's exact norms `BETA_S`, `BETA_E` | an equation of `R_q` by nature |
| E2, per leg | `v_j = pk_jᵀ r_g + e2_j + Δ·d_j` (16 coefficients) | `BETA_2`; `d_j[i] ∈ [0, 16)` | the same |
| E3, per copy | `v_{a,j}[i] = (pk_aᵀ r_g)[16·win_j + i] + e2_{a,j}[i] + Δ·d_j[i]` | `BETA_2`; the same digit wires as E2 | the same |
| S (sum) | `Σ_j lo_j = w_lo + 2^32·c`, `Σ_j hi_j + c = w_hi`, with `lo_j = Σ_{i<8} 16^i·d_j[i]`, `hi_j = Σ_{i≥8} 16^{i−8}·d_j[i]` | `w_lo, w_hi ∈ [0, 2^32)`; `c ∈ [0, m)` exactly, `m` the number of legs | `3·(2^32 − 1) + 2 < 2^34` |
| C | `cw = H_4(w_lo, w_hi, ρ_w; π)`, two permutations | field words | a hash in `F_q` |
| L, U, M, F | PTX-0023's rows L, U, M and (with the fee leg) F: the same positions (22, 22, 16, 22), public constants `κ`, `τ`, `μ`, `φ` and rate words, and end carries fixed to 0 | `y, z, x, w′ ∈ [0, 16)`; the carries of L, U, F in `[−2^21, 2^21)`; the borrow of M one bit | L, U, F: `3·15·10^6 + 30 + 2^21 + 2^25 = 80,651,614 < 2^27`; M: 62 |

- **The digits are one set of wires.** `d_N`, `d_T`, `d_F` enter E2, E3, S and the bound rows as the same committed
  wires, not copies; above index 15 they are the constant 0 in rows L, U, F, not witness.
- **The public coefficients** (`ρ_lo`, `ρ_hi`, `p_lo`, and the digits of `taxFloor`, `taxCap`, `minAmt`,
  `feeFloor`, `10^6 − 1`) are computed by prover and verifier from the decoded, range-checked block words.
- **A cached verifier circuit depends on every public word that scales a form.** The pool's circuit cache keeps
  the terms of a variant's zero statement and adds, per statement, the terms that two salt words multiply: those
  were the only statement values that scale a form. Here `ρ_lo`, `ρ_hi` and `p_lo` multiply the digit wires of
  rows L, U and F, so a cache built by that rule would verify every statement at rates of 0. Either op 17's
  verifier rebuilds the circuit per statement, as the spike does, or its cached combination adds the terms of
  each of the three rate words times its decoded value, as it adds the salt's; the floors, `minAmt` and the cap
  enter constants only. Whichever is built, **the combination and the verdict equal the rebuilt circuit's** for
  every statement, and the cache files are regenerated and pinned.
- **No row wraps at any set with a pool** [derived from the sets' `q`]:

  | Set | `q` | `q` / 80,651,614 (rows L, U, F) | `q` / `2^34` (row S) |
  |---|---|---|---|
  | `n2048-kmax1024` | 4,398,046,510,889 | 54,531 | 255 |
  | `n2304-kmax4096` | 61,275,424,977,257 | 759,754 | 3,566 |
  | `n2560-kmax16384` | 1,125,899,864,532,089 | 13,960,041 | 65,535 |

  So S reads over the integers `N + T + F = w` with `w < 2^64`: this is (R), and it is why no builder check of a
  balance exists. L, U, M, F read (L), (U), (M), (F) of PTX-0002, by PTX-0023's telescoping.
- **The implementation's sign of row M** is the borrow `−m` in one bit, `d_N[i] − μ[i] + b[i−1] = w′[i] + 16·b[i]`
  with `b ∈ {−1, 0}`; it is PTX-0023's row M with `b = −m`.
- **Bound-row witness bits** [derived by counting, as PTX-0023]: L and U 550 each, M 79, F 550. In the Ligero
  matrix the whole circuit is 63, 64 and 121 rows for the three shapes with the auditor at `n2304-kmax4096`
  [measured, §10]; the bound rows cost at most one row of 720 B.

*Tests:* `pqzh` `tests/pool_tax.rs`: a valid proof per generated tag, set and matrix, for each of T1, T2 with and
without the upper bound, T3, and fee modes (c) and (d). Per row one witness that violates only that row, through
the honest prover's refusal **and** through a test-hook prover that skips the witness check, where the verifier
must reject: `T` one below (L), one above (U), `N = minAmt − 1`, `F` one below each floor, `cw` opening to one unit
more than the legs' sum; **and, for every shape, another amount in each leg `j`, the payee's leg 0
included, in each auditor copy `j`, and each group's `u` under another `r`, one case per `j` and per `g`** (the
spike's `Lie::Leg(j)`, `Copy(j)`, `U(g)`). Without the case on leg 0 a circuit that leaves `v_N` unbound passes
every other test here, and a seller would be credited any amount against a `w` of 1. Each beside the accepted
proof of the same statement family. Mutants through `scripts/mutant_guard.py`: one per constant and range (`10^6`,
`κ`, the range widths, the window of each copy, row S's carry range), each turning its negative red; **one per
E-row removed** (E1 of each group, E2 of each leg, E3 of each copy), each killed by its `U(g)`, `Leg(j)` or
`Copy(j)` case; and two for values that are constants of the circuit and so cannot be a lying witness: the digits
at positions 16 to 21 of a bound row freed, and the end carry freed, each killed by a test-hook witness that uses
the freed wire (`T` one below (L) with a high position set; a `T` one below (L) whose row closes only with an end
carry of −1), which the unmutated circuit rejects. An end carry of +1 is not a case: it needs a side of at least
`16^22`, above every value a row can take. **Row S's carry range** is tested on the gadget alone (`c = m` with
limbs chosen freely is refused by the range and by nothing else), since in the whole relation `c = m` also
breaks the low-limb equation (`Σ lo_j ≤ m·(2^32 − 1) < 2^32·m`); the relation keeps the pool's conservation
test with the range mutant. Each mutant is shown beside its accepted control. **The cache:**
`tests/pool_tax_cache.rs` `pool_tax_cache_equals_rebuild` (for each shape and **each rate word that shape
carries**: `ρ_lo` and `ρ_hi` on every shape, `p_lo` on the two shapes with the fee leg only, a two-leg
statement's word 8 being 0 by the decoder ([PPX-0014](#PPX-0014)). Successive statements differ in that one
word, from 0 to a non-zero value and between two non-zero values, the other rate words that shape carries
non-zero and fixed: the
cached combination equals the rebuilt circuit's, coefficient for coefficient, at the same challenge, and both
verify the statement's proof; on the preload, the file and the on-demand provider, native and wasm32. **One
mutant per word**, a cache that leaves out that word's terms: each turns the comparison red on the statements
that vary its word, with the terms of the other words that shape carries present, so no mutant is covered by
another. The comparison
is what kills them: no proof is said to tell a mutant cache from the true one unless the run shows that mutant
accepting it. End to end, a proof the test-hook prover makes for a tax one below (L) at the true rate is
rejected by the cached and by the rebuilt verifier, beside the accepted proof of the same statement family).
The cheat rows are in the vectors (`cheat.json`, as the pool's `cheat_noteout_cw`).

### 4.5 Why a wrong payment cannot verify

<a id="PPX-0016"></a>**PPX-0016 — Soundness, case by case.** Under the pool's assumptions
([core, PQP-0011](2026-11-30-pqz-anonymity-core.md#PQP-0011): A3 the hash, A5 knowledge soundness and the binding
of `cw`, A6 simulation extractability, which is UNAUDITED):

| Attempt | What stops it |
|---|---|
| A tax below the class's floor, or above its cap | rows L and U over the digit wires that E2 binds to `v_T` and `v_N`; no witness exists, so no proof but with the proof system's soundness error |
| A tax ciphertext that encrypts another amount than the rows read | E2: one set of digit wires; the ciphertext binds its digits (Module-SIS for `[Aᵀ ❘ I]` at twice op 1's bounds and `Δ/2 > ‖e2‖∞`, as [`R_NOTE_IN`](2026-11-30-pqz-anonymity-core.md#72-r_note_in-op-8-note-in-flags-c) states it per set) |
| The tax to another account, or the net to another payee | `pk_tax` and `pk_payee` are statement words the token reads from the registry for `taxAccountOf(recipient)` and the record's `recipient`; the prover chooses neither. A proof for other keys is a proof of another statement |
| Paying out more than the note gave (`N + T + F > w`), or less with the rest lost | row S is an equation, and `cw` is the record's: `w` is the amount step A took out of the note under its own conservation |
| A wraparound that turns a large `T` or a negative difference into a valid row | the bounds of PPX-0015: every side is below `q` by a factor of at least 255 |
| A proof of `R_NOTE_OUT`, of `R_TX_TAX` or of another shape presented here | the op byte, the tag and the tax pool id are in the transcript; PPX-0011's refusals |
| A second payout from one step A | the record's `consumed`, set by whichever step B lands first ([PPX-0020](#PPX-0020)) |
| Another opening of `cw` | the binding of `H_4` (A5) |
| Terms the payer likes better | the term words are the token's, compared with state before any proof work (PTX-0009). The class is the one the payer names among the live ones, public in the record; a seller that wants another class sees it before it delivers ([PPX-0031](#PPX-0031)) |

On an `OFFCHAIN` token a verdict stands for the proof: a false verdict admits a wrong tax as it admits any wrong
payout there ([PQP-0060](2026-11-30-pqz-anonymity-contract.md#PQP-0060), T27, accepted). *Tests:* PPX-0015's
negatives are the tests of the first, second, fourth and fifth rows; PPX-0011's of the sixth; PPX-0042's of the
third, seventh and ninth.

## 5. The two steps (SPECIFIED)

<a id="PPX-0020"></a>**PPX-0020 — How the tax is bound to the note that is spent.**

```mermaid
flowchart LR
  NT["note, value v"] -->|"step A (unchanged): nf spent,<br/>w + fee + feeB + v′ = v"| RA["step-A record of nf:<br/>cw = H_4(w, ρ_w), recipient, feeB"]
  NT -->|"change v′"| TR["tree"]
  RA -->|"untaxed step B (unchanged):<br/>Enc(w) to recipient"| X["consumed"]
  RA -->|"taxed step B: N + T + F = w,<br/>the rule over N, T, F"| X
```

- **Step A is the pool's, unchanged** ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028)): op 9
  `WITHDRAW-COMMIT` under `poolPsid`. It spends the nullifier, inserts the change `v′`, and records `cw`, the
  `recipient`, `feeB` and the auditor's epoch. Its conservation `w + fee + feeB + feeL + v′ = v` is the only place
  the note's value is counted. The seller is step A's `recipient`.
- **`cw` commits to `w` alone** (`cw = H_4(w_lo, w_hi, ρ_w; π)`). The recipient and `feeB` are fields of the
  record, bound by step A's `ctx`; the research note's "a commitment to `w`, the recipient and the fee" is not what
  the code builds, and the code decides ([§13](#13-deviations), D1).
- **The taxed step B consumes that record.** Its statement takes `cw` and the payee from the record of the `nf`
  its `ctx` names, and proves `N + T + F = w` for the `w` that `cw` opens to. So the three credits are exactly the
  amount this note gave up for this recipient: no value enters or leaves between the steps, and `feeB` leaves
  `SHIELD_POOL` at step B as today.
- **The change is step A's.** A taxed step B has no change output: what the payer does not want to pay stays in
  `v′`, chosen before step A. So the payer computes `N`, `T` and `F` first and commits `w = N + T + F`.
- **One record, one payout.** Both step B entries require the record unconsumed and set `consumed`; whichever
  lands first ends the other.

*Tests:* `PqzPoolTax.t.sol` `test_stepA_thenTaxedStepB` (the ledger of PQP-0009 after each receipt: a note of 2,000
spent by step A with `w = 1,107`, `feeB = 0`, change 893; after the taxed step B with `N = 1,000`, `T = 100`,
`F = 7`: waiting for step B 0, paid out 1,107, three pending slots; `balanceOf(SHIELD_POOL) ==
totalShielded·shieldScale` with `shieldScale ≠ 1`); `test_taxedThenUntaxed_consumed` and
`test_untaxedThenTaxed_consumed` (`PoolStepAConsumed()`, nothing moved; each beside the first step B landing);
`test_stepA_unchanged` (step A's statement, typehash and `ctx` of a payment that ends taxed equal the built
vector's).

<a id="PPX-0021"></a>**PPX-0021 — Between the steps.**

- **Nothing marks a step-A record as taxed.** A record can be finished by either step B. The payer chooses, as it
  chooses between the plain confidential transfer and `mtxConfidentialPayWithTax` on route (1): there is no
  merchant flag (part 1 R2), and a seller that must be paid with tax checks the landed payment
  ([PPX-0045](#PPX-0045)) before it delivers. What the relation guarantees is that a payment which **is** taxed
  carries a tax no lower than its class's floor.
- **An observer** sees step A as any hidden withdraw to that recipient: `nf`, the root, the change leaf, the
  recipient, `cw`, `fee`, `feeB`. It cannot prove either step B: it has no opening of `cw` (G1 of the core), and
  watching the payer's proofs gives it none (A6). It cannot cancel or consume the record.
- **A relayer** that holds a taxed step B can refuse or delay it. It cannot change a word, the class, an opening,
  an envelope or a payee: all are in the statement or in `ctx`, and it has no witness for another statement. It
  cannot send the untaxed form in its place, for the same reason. No argument it could exchange is outside both: the
  payment lands as the payer proved it or not at all. A delay past `validUntilBlock`
  costs the payer a new proof. A resubmission of the same bytes by anyone lands the same payment once.
- **The token's authorities** can change the ground between the steps, as on route (1): a class's words, a
  retirement, the tax account, a floor, `minAmt` (a raise
  after its notice, PTX-0005), a key rotation, the seats' checks. Each is a named refusal with nothing consumed (PTX-0009, [PPX-0042](#PPX-0042)); the record has no
  deadline. The payer then builds the taxed step B again against the state in force, with a new split of the same
  `w`. **A raised `minAmt` is treated as a changed class is:** the proof made for the old value is refused by
  PTX-0009's name for it, and a new split needs `N ≥` the new value, which `w` may not leave (below).
- **Three more changes.** (1) **Feature 23 is disabled between the steps: this entry stays open**
  ([PPX-0042](#PPX-0042) step 1, O8). A disable is final (PTX-0014), and from then on **bit 23's setters are
  refused for good**: the class setter, the retirement, the default tax account and `setConfMinAmt`. **Two
  setters stay available**, each while its own feature is set: a seller's tax account under bit 34 and the fee
  floors under bit 33 (PTX-0014's rows), so a mapping and a floor can still change under a record.
  **What was announced before the disable matures at its `eta` as announced** (a tightened class, a retirement,
  a raised `minAmt`), and can no longer be cancelled, since the setter that would cancel it is refused: the rule
  PTX-0014 writes for the floors under feature 33, read here for feature 23, where part 1 does not say (C6,
  [§14](#14-owner-questions)). So a taxed step B after the disable is proven against the terms in force at its
  landing. **Bit 23's terms** (the class's words, its retirement and `minAmt`) differ from those at the disable
  only by what was already announced. A seller's tax account and the fee floors are not bit 23's: they keep
  the rules of bits 34 and 33 and can change after the disable with no earlier announcement, a lowered floor
  and a remap at once. The disable itself so refuses no step B; route (1)'s entry is closed by it
  (PTX-0014). (2) A second
  live class is added: nothing changes for a payment, which names its class ([PPX-0031](#PPX-0031)). (3) The tax account is the auditor of the record's epoch though no longer the
  current auditor (the setter checks the current `auditorUA` only): `AuditorAsParty` on every record of that
  epoch, until the mapping is changed.
- **A new split may not exist.** `w` is fixed. Under T1 the payable totals are `N + ⌊ρ·N/10^6⌋`, which skip
  values (at 10 % no `N` gives 1,110: `N = 1,009` gives 1,109 and `N = 1,010` gives 1,111), and a changed rate
  moves the skipped values; a raised fixed floor (T3's `T_min`, `F_min`) or a raised `minAmt` can exceed what `w`
  leaves. The builder then refuses `POOL_TAX_SUM` and names the ways out that exist: a hidden fee leg that takes
  the remainder (`F` has no upper bound) where the payment is relayed that way; another live class whose terms
  `w` meets, which the seller will see in the record; or the untaxed step B, which pays `w` in one credit.
- **A class can be retired between the steps:**
  `ConfTaxClassRetired(taxClass)` at step 4, or `ConfTaxNotConfigured()` at step 1 when it was the last live
  one; the payer names another live class, or none is left.
- **The ways out of a record, and what can hold each.** A step-A record is finished by one of two entries, and
  the money goes to the seller either way; nothing returns it to the payer. Every refusal leaves the record
  unconsumed, with no deadline. This spec adds no hold to the untaxed step B; the holds the pool has for it
  today are inherited. What can make a payer wait:

  | | The untaxed step B | The taxed step B |
  |---|---|---|
  | The seller is denied or not eligible, and not frozen | `PoolRecipientRefused`, until the issuer allows it again or freezes it (pool ruling 16: an issuer that never acts holds the payout, accepted) | the same refusal, by the same read (P11) |
  | The seller rotated its key; the link is pending; on `OFFCHAIN` the verifier refuses a key or is not reachable | re-prove at the new version; wait for the link; wait for the verifier | the same |
  | No live class; the tax account frozen, denied, not eligible, the epoch's auditor, or without a usable key; no split of `w` | not concerned | refused by its name until the holder of bit 23 or 34, the issuer or the account's holder acts; **for good** where the act needs a setter whose feature is disabled, or a class id when all sixteen are used (below); a fee payee's seat is met by another relayer |
  | On an `OFFCHAIN` token with a transferable verifier, the administrator revoked the verifier | `PqzVerifierRevoked`, until the administrator transfers a new verifier; **for good** where no administrator is left to do it (inherited, below) | the same |
  | `PAUSE`; a disable of feature 23 | open | open (P9; step 1) |
  | The chain's limits (below) | by the form's size | by the form's size |

- **A wait, or closed for good.** A hold of the table ends when someone acts. Where the act is a setter and the
  setter's feature is disabled, nobody can act again, because a disable is final (PTX-0014): feature 23 for a
  class, the default tax account and `minAmt`; feature 34 for a seller's entry. The same holds where nobody
  holds the setter's bit and no administrator is left to grant it. **The taxed form of a record is
  then closed for good.** The cases: no live class with feature 23 off (the last class retired before the
  disable, or its announced retirement maturing after it), since no class can be added again; **no live class
  with all sixteen class ids used, feature 23 set or not**, since an id is never given to another class
  (PTX-0006); a tax account that is the record's epoch auditor and can no longer be remapped; terms that leave
  `w` no split and can no longer be relaxed.
- **What this spec guarantees: the tax adds no hold to the untaxed form.** The untaxed step B's checks are the
  pool's, unchanged (PQP-0028): it reads no class, account, floor, `minAmt` or tax feature, and this spec adds
  no check to it. **So no order of tax configuration actions (the setters and the features of bits 23, 33 and
  34) leaves a record without a payout: whatever they do to the taxed form, the untaxed step B stands as it
  would on a token without the tax.** The guarantee is that and no more. It does not say that the untaxed form
  always lands: the pool's own holds are **inherited**, each as it is today for every hidden withdraw:
  - a denied or not eligible seller, until the issuer allows or freezes it (pool ruling 16); a pending link; a
    compliance registry that returns no decision; a verifier that is not reachable;
  - **on an `OFFCHAIN` token whose verifier is transferable, the administrator's revocation of the verifier**
    ([CTR-PQZ-0028](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0028)): it applies at once, and every
    proof-carrying entry, both step B forms among them, then refuses `PqzVerifierRevoked` until the
    administrator transfers a new verifier. Nobody else can. An administrator that renounces after it revoked
    leaves **both forms closed for good**, and `w` with them. This is so before this spec for every step-A
    record of such a token and is not changed here; the wallet says it before step A
    ([PPX-0060](#PPX-0060)). A token with a fixed verifier, and a `PRECOMPILE` token, have no such hold;
  - a chain's block limit, next.

- **The fits, per token class, at `n2304-kmax4096` with the auditor** ([§10](#10-numbers), against a per-transaction
  cap of `2^24` and the example block of 60 M): on a **registry-key** token every form fits (untaxed 35.7 M,
  taxed 36.5 M and 37.1 M). On an **opening** token the untaxed step B is 61,418,052 and does not fit; the taxed
  two-leg form is 44,589,252 and fits; the taxed form with a fee leg fits neither limit. So on an audited
  opening token under that block **the taxed two-leg form is the only one the chain holds**, and whatever
  refuses it there (the last class retired, the tax account frozen, no split of `w`) leaves a record that waits
  for the authority to act or for a block limit of at least 61,418,052; where the taxed form is closed for good
  (above), for that block limit alone. That gap exists **only because of the
  block limit**: no tax rule closes the untaxed form, and no form is removed for a limit (P4). The
  untaxed form does not fit that block today, before this spec. Without the auditor the untaxed step B of an
  opening token is about 58.6 M [estimate: the audited figure less the auditor's copy, opening and version,
  1,748 stored bytes], under 60 M. The wallet computes both fits from the connected chain's limits and says,
  before step A, when the untaxed form does not fit ([PPX-0060](#PPX-0060)).
- **With the auditor link** ([PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036)) the taxed step B waits
  for the link as the untaxed one does (`PoolLinkPending()`).

*Tests:* `PqzPoolTax.t.sol`, each beside its passing control with the state hash unchanged:
`test_between_classTightened_oldProofRefused_newSplitLands` (class T1 8 % raised to 10 % after its notice: the
proof made for 8 % is `TaxTermsMismatch`; a new split of the same `w` lands), `test_between_accountChanged`,
**`test_between_minAmtRaised`** (`minAmt` raised after its notice, between the steps: the old proof is refused by
PTX-0009's name; with a `w` that leaves `N ≥` the new value a new split lands; with a `w` that does not, no taxed
proof exists and the untaxed step B lands; a lowered `minAmt` refuses the old proof too and the same split lands
again under the new word), **`test_between_featureDisabled_taxedStillLands`** (feature 23 disabled after step A: the taxed step B lands on
the terms in force and the tax account is credited; `setConfMinAmt` and a class setter are `FeatureNotSet(23)`;
in a fresh state the untaxed step B lands; a step A made after the disable is finished taxed too; the control
of the refusal is a token created without feature 23, which has no class: `ConfTaxNotConfigured`; a mutant that
puts the entry behind `requireFeature(23)` turns the first case red),
**`test_between_lastClassRetired_thenDisabled_untaxedLands`** (after step A the last live class is retired and
its notice passes, then feature 23 is disabled: `setConfTaxClass` for a new id is `FeatureNotSet(23)`, the taxed
step B is `ConfTaxNotConfigured`, and the untaxed step B of the same record lands; the same with the disable
first and the announced retirement maturing after it; the control is the taxed step B landing before the
retirement; a mutant that puts the untaxed step B behind a live class or behind `requireFeature(23)` turns it
red), **`test_between_announcedMaturesAfterDisable`** (a class tightened from 8 % to 10 % and a raise of
`minAmt`, each announced, then feature 23 disabled before either `eta`: before the `eta` the proof made for
8 % lands; after it that proof is `TaxTermsMismatch` and one made for 10 % and the new `minAmt` lands; the
class view reads the same words as the entry at both times; a mutant that keeps the words of the disable lands
the 8 % proof after the `eta`), **`test_between_featureDisabled_otherSettersOpen`** (after the disable of
feature 23 a holder of bit 34 remaps the seller and a holder of bit 33 lowers a floor: each old proof is
refused by PTX-0009's name and a new one lands, the remapped account credited; with feature 34 disabled too
the remap is `FeatureNotSet(34)`, the control of the refusal; neither change was announced before the
disable, which the rule allows for bits 34 and 33 only: the same test's class setter stays
`FeatureNotSet(23)`), **`test_between_allClassIdsUsed_taxedClosed`** (feature 23 set throughout; after step A
the sixteenth class id is used and the last live class retired, its notice passed: `setConfTaxClass` is
`ConfTaxClassRetired` for each of the sixteen ids and `ConfTaxClassUnknown` for 17, the taxed step B is
`ConfTaxNotConfigured`, and the untaxed step B of the same record lands; the control, fifteen ids used and
the live one retired: a class added under the unused id, and the taxed step B naming it lands; a mutant that
lets a retired id be set again lands the taxed step B in the first case),
`test_between_noHolderNoAdmin_taxedClosed` (feature 23 set; after step A the last live class is retired, bit
23's holder revoked and the administrator renounced: the class setter is refused for every caller, the taxed
step B is `ConfTaxNotConfigured` and the untaxed step B lands; the control, the administrator kept: a holder
it grants adds a class and the taxed step B lands),
**`test_between_verifierRevoked_bothFormsHeld`** (the inherited hold, on an `OFFCHAIN` token with a
transferable verifier: after step A the administrator revokes the verifier: the taxed and the untaxed step B
are each `PqzVerifierRevoked`, the record unconsumed; a new verifier transferred: each lands in a fresh state
under the new verifier's verdict; with the administrator renounced after the revocation: `setVerifier` is
`NotAdmin` and both stay refused; the control, a token with a fixed verifier: `revokeVerifier` is
`PqzVerifierFixed` and both land; a mutant whose taxed entry skips the verdict check lands the taxed step B
under the revoked verifier),
`test_between_secondClassAdded` (the payment, which names class 1, lands in class 1),
`test_between_classRetired` (the named class retired with another live: `ConfTaxClassRetired`, then lands
naming the other; the last live class retired: `ConfTaxNotConfigured`, and the untaxed step B lands),
**`test_between_payeeDenied_bothForms`** (the seller denied after step A: the taxed and the untaxed step B are
each `PoolRecipientRefused`, the record unconsumed; allowed again, each lands in a fresh state; frozen instead,
each lands and `FREEZE` holds the credit),
`test_between_taxAccountIsEpochAuditor` (`AuditorAsParty`; lands after the mapping is changed),
`test_between_keyRotated` (`StaleKeyVersion`, then lands at the new version),
`test_between_linkPending`, **`test_relayer_cannotSwap`**, built so that each case reaches the proof: for each of
`feePayee`, `payId`, an opening, an envelope, `feeRecipient`, `salt` and `validUntilBlock`, two
payments that are each valid against the state and differ in that one input; the proof of the first with the
arguments of the second is `ProofRejected` on `PRECOMPILE` and the verdict's statement mismatch on `OFFCHAIN`, and
each with its own proof lands in a fresh state (the control). A changed `taxAccount`, tax word or `taxClass` alone
never reaches the proof as a mismatch with state: a changed `taxAccount` or tax word is `TaxAccountMismatch` or
`TaxTermsMismatch` at step 4 (PTX-0009's tests), and a changed `taxClass` with its own class's words is another
`ctx`, `ProofRejected`, which `test_ctx_eachFieldBound` covers. `test_observer_cannotFinish` (a taxed and an untaxed step
B built from a wrong opening: rejected); `ua-rs` `pool_tax_no_split_refused` (`w = 1,110` at T1 10 %:
`POOL_TAX_SUM`, the ways out named; the controls `w = 1,109` and `w = 1,111` build, with `N = 1,009` and
`N = 1,010`).

## 6. Authorization (SPECIFIED)

<a id="PPX-0030"></a>**PPX-0030 — No payer UA signs; the proof of the committed amount's opening is the payer's
authorization, and `ctx` carries what the payer would have signed.** A pool spend has no payer UA: no
`PqzTaxAuth`, no `fromUA`, no `sendCounter`, no registry check of a payer.

- **Who can authorize.** Whoever holds an opening `(w, ρ_w)` of the record's `cw`. `ρ_w` is derived on the spend
  branch of the pool seed from `nf` and step A's salt (PQP-0090), so that is the note's spender and nobody else:
  no view key holds it (G1, G2), and observing honest proofs yields no proof of another statement (A6).
- **What is bound, and where.** Everything `PqzTaxAuth` names on route (1) is bound here by the proof:

  | On route (1), signed in `PqzTaxAuth` | Here |
  |---|---|
  | chain, token, registry, the op | the header's six words: the tag, the tax pool id, `chainId`, `token`, `chainUid`, `ctx`. It holds no registry word: the registry is bound through the token, whose environment fixes it at creation. Op 17, the tag and the id are in the transcript |
  | `fromUA`, `sendCounter` (replay) | none; the record of `nf` is consumed once, and `nf` is in `ctx` |
  | the twelve block words | statement words; the ones the call passes are also fields of `ctx`'s struct |
  | `taxClass` | a field of `ctx`'s struct, the class the payer names: a relayer cannot swap it (PTX-0015, [PPX-0031](#PPX-0031)) |
  | `bodyHash`, `proofHash` | the transcript absorbs the whole statement; the proof is the authorization itself |
  | the openings (`memoHash` there) | `openingsHash`, a field of `ctx`'s struct |
  | `validUntilBlock`, the relayer | fields of `ctx`'s struct, with `feeRecipient`, `salt` and the three key versions |

- **Typed data.** `ctx` is the bare EIP-712 `hashStruct(PqzPoolPayWithTax)` ([PPX-0041](#PPX-0041)): the
  typehash and the encoded fields, hashed once, with no domain separator and no `0x1901` prefix, exactly as the
  built step B computes its `ctx`. The chain and the token are fields of the struct and words of the header, so
  the domain adds nothing. The token computes it from the named arguments and puts it in the statement, as every
  pool entry does. Nobody signs it, and the call carries no signature of a party: on an `OFFCHAIN` token only the verifier's verdict.
- **Nothing is signed for `PqzPoolPayWithTax`, and one path proves op 17.** `ua-rs` signs `PqzPoolPayWithTax`
  under no purpose: its digest is a statement word and a signature over it would authorize nothing. The
  authorization here is a proof, so what must be closed is every route that derives `ρ_w` and proves for a
  statement a caller supplies: **the checked build command is the only path that proves op 17 on the spend
  handle.** It takes named fields and builds the statement, `ctx` and the witness itself; no other export (the
  pool's generic prove, a caller's statement bytes, a caller's witness) reaches the op 17 prover with a `ρ_w` the
  handle derived.
- **One confirmation of the complete operation, before step A.** After step A the seller and `w` are committed
  and cannot be taken back, so a confirmation asked at step B would come too late for everything that matters.
  The builder prepares both steps (and the link where the token has one), returns the values to show, and
  **nothing is sent or proven, step A included, before the caller's confirmation carries them back unchanged**; a
  difference is `PolicyRefused` with no prover called. Shown, from the same values the structs and the witness
  take:
  - the chain and the token; the seller (step A's `recipient`); the tax account, from the build read
    ([PPX-0013](#PPX-0013)); whether the token has an auditor and a link, and the auditor's UA **at the build
    read, with the line that the auditor in force when step A lands is the one that reads the payment** (below);
  - the class the payment names, with its mode and bounds, and `minAmt`; a change or a retirement of that
    class and a raise of `minAmt` already announced, each with its `eta`, as the build read's views give them;
  - **the amounts of the whole operation:** the note spent and its value, `w`, `N`, `T`, **the fee payee and `F`,
    a hidden fee included, as an amount and as a share of `w`**, step A's public `fee` and its recipient, `feeB`
    and `feeRecipient`, the link's `feeL`, and the change `v′`; they add up to the note's value on the screen as
    they do in step A's proof;
  - the fee mode; each transaction's bound `relayer` or "anyone" and its `validUntilBlock`; **the number of
    transactions** (two; three with the link) with the fit of each ([PPX-0060](#PPX-0060));
  - `payId`; who reads a `payNo` (each envelope's recipient; on an opening token the tax account's holder and
    the auditor); the key versions encrypted to;
  - what the payment makes public and the warnings of [PPX-0050](#PPX-0050).

  **The confirmation covers every input the person can judge.** It is bound to all of the above, and to the
  values the builder returns without display (the key versions, each `salt`, the commitments and the roots).
  Every field of step A's struct, of `PqzPoolPayWithTax` and of the link's struct is among the returned
  values, **but the two hashes of ciphertexts, `openingsHash` and `linkHash`**. Those need the openings and
  the link ciphertext, which do not exist at the confirmation. The checked builder derives the two afterwards, from the ciphertexts it makes of the
  confirmed values; they are not shown for confirmation, and no caller supplies one. The list of derived
  fields is pinned at those two: a field of a struct that is neither returned nor on it fails the test
  below. **A changed build asks again:**
  a rebuild of step B after a refusal (a new split, another tax account, a rotated key, another class) shows
  the changed values and waits, the warnings of [PPX-0050](#PPX-0050) counted again for the rebuilt payment's
  class and fee mode among them; an unchanged resend does not. A step B built with a new `validUntilBlock`, after
  the confirmed one has passed, is not a changed build and asks nothing: the last block is no value the person
  confirmed, and every confirmed value is the same (as built, `PqzAnonTaxContinue.valid_blocks`).
- **The auditor is fixed when step A lands, not when it is confirmed.** Step A's struct names no auditor and no
  epoch; the token records the epoch current at landing (PQP-0028). An auditor replaced after the confirmation
  and before step A lands is so the record's auditor, and the link and either step B encrypt to it. No field of
  step A can bind the confirmed one, and step A is unchanged (P1), so the wallet holds the rule: **the
  continuation compares before it builds.** Once step A's record is on a page, the builder compares its
  `auditorEpoch` with the epoch of the kept read ([PPX-0013](#PPX-0013)), before a step B is
  encrypted, proven or released: a page's word against the record, with no read about any party. **The link
  goes with step A**, built after the confirmation to the kept read's auditor: the node takes a step A of a
  link token only with its link and checks that link's proof first ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032)). Equal: it
  goes on from the record, while it can serve, with no second question. Different: the record cannot serve, the read is taken
  again, the new auditor is shown and it waits, as for any changed build; nothing is encrypted to the new
  auditor before the answer. **What is disclosed by then is step A**, its public words ([§8.1](#81-who-learns-what): the seller, `cw`, the fees, the change leaf and
  its index), with `w` committed to the seller for good, **and that link**: handed to the relayer under the
  confirmed auditor's key, it lands only if the record's auditor resolves to that same key (PQP-0029's
  statement) and, still pending, is built again after the answer. A new auditor without that key has read nothing of this payment. The
  payer then finishes under the new auditor, which reads `N`, `T`, `F` and with the link the deposit, or leaves
  the record unfinished: no entry returns `w` ([PPX-0021](#PPX-0021)). A key the same auditor rotated inside the
  epoch is the lesser case: the same reader, a new version. The scan's read of the pending record shows it,
  else the refusal of what was built from the record does, and the rebuild shows the rotated key
  ([PPX-0013](#PPX-0013)). `F` has no upper bound
  ([§8.5](#85-residual-risks)), so a caller above the SDK could send `w − N − T` to a UA of its own behind the
  word "fee": **the builder warns when `F` is above the relayer's quote for this payment or, without a quote,
  above the public floor `feeFloor + ⌊feeRateLo·N/10^6⌋`.** PTX-0015's warning before a `payId` is paid twice
  holds here too ([PPX-0031](#PPX-0031)).

*Tests:* `test_PqzPoolPayWithTaxTypehashIsPinned`; `typed.json` rows (type string, typehash, `ctx`) reproduced by
`clientkeys`, `ua-rs` and forge, with a negative row: a statement whose `ctx` word is the domain-wrapped digest
(`keccak256(0x1901 ‖ domainSeparator ‖ hashStruct)`) of the same struct is `ProofRejected`, and a mutant token
that wraps turns the positive rows red; `PqzPoolTax.t.sol` `test_ctx_eachFieldBound` (per field of the struct two state-valid calls that differ in
that field alone, the proof of one under the other: `ProofRejected`; a mutant that drops the field from the type
string turns its case red; the fields the token compares with state first are named with the refusal they reach
instead); `ua-rs` `pool_tax_view_handle_refused` (a full view
and an incoming view handle asked to build: `AnonTierRefused`; the spend handle builds),
**`pool_tax_shown_values_complete`** (the values the builder returns cover, field by field, every field
of step A's struct, of `PqzPoolPayWithTax` and of the link's struct but `openingsHash` and `linkHash`, the
pinned list of fields derived after the confirmation, and the witness amounts `w`, `N`, `T`, `F`, `v′`
and the readers of the reference: a test over the three structs' field lists, so a field added to one and
neither returned nor on the list fails it; **when the values are returned the encryption of a leg, an opening
or the link and an envelope's seal were called 0 times, by counters**, step A's `delivery` of a passed change
under `CREATOR` being the pool's and among the returned values, non-empty, the second case, and a mutant that computes `openingsHash` or `linkHash` for the confirmation
turns that red; the step B and the link built after the confirmation carry the confirmed value in every
other field and, in those two, the hashes of the ciphertexts the builder made, the control; a caller that
supplies either hash is refused; `fee + feeB + feeL + w + v′` shown equals the note's value; a confirmation in which `feePayee`, `F`, `relayer` or `validUntilBlock` differs from what
was shown, one case each: `PolicyRefused`, the prover never called (a counter); `F` above the quote: the warning
is returned before the prover is called and the payment is built only after the confirmation; `F` at the quote:
no warning; a mutant that leaves `feePayee` out of the shown values turns it red),
SDK **`pool_tax_one_confirmation`** (against anvil: before the confirmation step A is sent 0 times and no prover
is called, by counters; after it step A, the link where on, and step B are sent with no second question; a key
rotation of the tax account between the steps: the step B built from the record is `StaleKeyVersion`, and the
rebuilt one is shown and waits; a mutant that sends step
A and asks at step B turns the first case red, and one that rebuilds silently the third),
**`pool_tax_auditor_replaced_before_landing`** (the confirmation shows auditor A; B replaces A after it and
before step A lands, so the record holds B's epoch: step B is not built, the encryption and the
prover called 0 times after step A's group by counters, B is shown and the flow waits; on a link token the
link sent with step A to A's key does not land; after the answer the link and step B are built to B's key
and land; the control with no replacement goes on with no second question and with no read that names a
party. Apart from it, A rotates its key inside the epoch after step A landed and after the continuation's last scan: the step B built from the
record is `ProofRejected` on a `PRECOMPILE` token and `422 POOL_NOT_ADMITTED: proof` at the node on an
`OFFCHAIN` one, and with the rotation before the link landed it is the link that is refused; in each the
read is taken once, the rotated version is shown and it waits. A grouped release, step A landed and the
rotation final before the link is released, the job `dead` with `POOL_REPROVE`: the scan's version differs
from the record's, one read, and zero proofs under the old key, where a mutant that takes nothing from the
scan proves from the record again; that read answered at a block after step A landed and before the rotation,
showing the superseded version, is `TAX_READ_UNVERIFIED` with no proof, after a restore too, and so
is an answer between two scans once the later one showed another rotation, which a mutant that keeps the first
scan's block accepts; the control at the scan's block builds, and a mutant without the comparison proves under the
superseded version it was served. Mutants: one that continues
with the record's auditor without asking turns the first case red; one that builds for the confirmed auditor
A is refused at landing, the statement holding B's key: `ProofRejected` on a `PRECOMPILE` token),
**`pool_tax_only_checked_build_proves`** (each other exported route that reaches a prover with the spend handle,
asked for op 17 with a caller's statement, a caller's witness and through the pool's generic prove, one case each:
refused, the prover never called; the control is the checked build, which proves once; a mutant that admits op 17
on the generic route turns it red), and `pool_tax_no_generic_signing` (the digest of `PqzPoolPayWithTax` through
each generic route of PTX-0042: refused, no signature returned).

<a id="PPX-0031"></a>**PPX-0031 — The payer names a live class of the token; the contract never sees a seller's
request (P10; PTX-0015).** The struct's `taxClass` is the class of the payment. The entry checks that it is live
(`ConfTaxClassUnknown`, `ConfTaxClassRetired`, PTX-0009) and that the struct's term words are that class's in
force; the proof shows that the tax meets them. Nothing else decides the class: the entry has no request
argument, no seller's signature, no switch that asks for one and no per-seller set of classes. Bit 34 holds the
seller's tax account only.

- **Bound by the proof's context.** `taxClass` is a field of the struct `ctx` hashes, and the terms are statement
  words, so whoever submits the call cannot change the class: another class is another `ctx` and other words,
  and the proof does not verify.
- **The invoice is off chain** (PTX-0015): the QR `pay-request` (CLI-QR-0002) with the tax as a rate (`tax_rate_ppm`) or as an amount (`tax_amount`) and `meta` or
  `pay_id`. Its seller's signature is an option that **only the buyer's wallet checks**; no contract, node or
  verifier reads it, and nothing of it but the class, the payee, the token and `payId` reaches a call.
- **What the wallet does**, as PTX-0015 has it: it maps the invoice's rate or amount to a live class; a signature that does
  not verify is `QrSignatureInvalid` with nothing built; an unsigned invoice is shown as unsigned and the buyer
  may go on; with no invoice the person picks from the token's live classes (`confTaxClasses()`). The builder
  never picks a class: `TAX_CLASS_REQUIRED` with none given, `TAX_CLASS_NOT_LIVE` for one not live in the build
  read, `TAX_NO_MATCHING_CLASS` for a live class the invoice's rate or amount does not match.
- **What protects the seller is the record.** The token does not stop a payer from naming a live class the
  seller did not mean. The class is public and in state: the seller reads `taxClass` from the record of its
  credit ([PPX-0045](#PPX-0045)) and compares it, the amount it opens and `payNo` with its invoice **before it
  delivers**. A payment in another class is a payment the seller does not honour, not one the token refuses.
- **The seller does not learn at step A which record is its customer's**; it learns from the landed credit
  (`taxClass`, `payId`, the amount it opens, `payNo`). There is no round trip with the seller on chain and no
  input of the entry that can name the buyer. **An invoice tied to one customer still links:** the seller knows
  whom it gave an invoice, a `payId` or a `payNo` to (a `pay-request` may even name its `payer`), and so ties
  the pool payment that carries its reference to that customer ([§8.1](#81-who-learns-what)).
- **What the token does not promise** is PTX-0015's: not that an order is paid in full, nor once, nor in the
  class the seller meant. **The wallet warns before it pays a `payId` it has already paid**, from its own record
  of its taxed pool payments (recovered from the pages and its seed, [PPX-0044](#PPX-0044)).
- **Sellers are PQZ holders.** A payee holds a PQZ key of the token's class, which a standalone EOA or an
  ERC-1271 contract cannot (CTR-UA-0016): a single PQ signing key, or an eligible `msig`.

*Tests:* `PqzPoolTax.t.sol`, each one change from its passing control, state hash unchanged:
**`test_class_named_lands`** (one live class, and two: a payment that names class 2 lands in class 2, and
`taxedBlob` of the seller's credit reads class 2); `test_class_unknownOrRetired_refused`;
`test_wordsOfAnotherClass_refused` (class 1 named with the words of class 2: `TaxTermsMismatch`);
**`test_class_boundByCtx`** (two live classes and two state-valid payments of one record, in class 1 and in
class 2: the proof of the first with the arguments of the second is `ProofRejected`; a mutant that drops
`taxClass` from the type string turns it red); **`test_entry_takesNoRequest`** (the entry's ABI holds no request
and no signature argument, by the selector and the generated type string; the built route (1) fixtures are not
read); `test_sellerWithoutPqzKey_refused` (an EOA and an ERC-1271 seller: `AccountNotRegistered` at step A; the
control with a single PQ key seller lands). `ua-rs` `pool_tax_warns_paid_payId` (a second taxed pool payment
under a `payId` the wallet's own record holds: the warning is returned before the prover is called; a first
payment gives none); `pool_tax_class_from_invoice` (PTX-0015's `tax_invoice` cases on a pool build: the builder
names the class the invoice's rate or amount maps to; a caller's class it does not match is `TAX_NO_MATCHING_CLASS`; a signature that does not
verify is `QrSignatureInvalid`, the prover called 0 times and step A unsent; an unsigned invoice carries the
unsigned Caution and builds after the confirmation; a class that is not live is `TAX_CLASS_NOT_LIVE`; none
given, `TAX_CLASS_REQUIRED`); `pool_tax_invoice_nothing_onchain` (step A's and step B's calldata, the node job
and the verifier request hold no byte of the invoice's signature).

## 7. The token entry (SPECIFIED; EVM)

### 7.1 One entry

<a id="PPX-0040"></a>**PPX-0040 — One operation, one declared entry, relayable.** Kinds 12 and 13 declare
`mtxPoolPayWithTax` in their ABI ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); its body in a linked external
library first). It is relayed as the untaxed step B is
([PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)): a direct call by anyone, with `relayer ≠ 0` only from
that address, at a fee of 0 too (fee mode (a)). It is **not** on `mtxSelectors()` or `_uaAllowed`, so no envelope
signer is published beside an anonymous spend, and it is refused in `mtxBatch` (`MtxNotBatchable`) by the
kinds' `_batchable`, which excludes its selector.
Its `selector_audit/` class is `PERMISSIONLESS(a proof of the recorded obligation; ctx binds every payee)`. It
stays open under `PAUSE` (bit 7), as both step B entries do: the note is already spent, and a pause that closed
only the taxed form would leave the untaxed one as the way out (ruled, P9). *Tests:* `PqzPoolTax.t.sol`
`test_direct_anyone`, `test_relayerBound` (`PoolNotRelayer()`), `test_feeModeA_lands`, `test_batch_refused`
(the entry inside `mtxBatch`: `MtxNotBatchable`, asserted by its name; a mutant that leaves the selector out
of `_batchable` loses that name and is stopped by the ordinary selector allow-list's refusal instead, since
the entry is not on `_uaAllowed`: the batch does not run it either way), `test_openUnderPause`; `selector_audit/` and the node's allow-list equality tests in both directions.

<a id="PPX-0041"></a>**PPX-0041 — Named, typed parameters; nothing packed.** The arguments are the typed struct
`PqzPoolPayWithTax`, the output object `PqzPoolTaxOutput`, `bytes proof`, and
`PqzSignedVerdict pqzVerdict` last (empty on `PRECOMPILE`).

`PqzPoolPayWithTax`, hashed as a bare EIP-712 `hashStruct` ([PPX-0030](#PPX-0030)); its type string is generated
and its typehash pinned. **The Solidity type of every field is fixed here**, since two types that hold the same
range give two type strings and two selectors: a UA word is `bytes32`, a rate `uint32`, an amount `uint64`, as
`setConfMinAmt(uint64 …)` (PTX-0005) and the blob's `terms` have them. One word must have one type in both
routes' structs. Part 1 writes a type for `minAmt` only: PTX-0032 and the setters of PTX-0006 to PTX-0008 are to
state these same types, and until they do this table is the reference:

| Group | Fields, in this order |
|---|---|
| Pool | `bytes32 chainUid`, `address token`, `PqzPoolDigest nullifier`, `bytes16 salt` |
| Parties | `bytes32 taxAccount`, `bytes32 feePayee` (0 without a fee leg), `uint64 payeeKeyVersion`, `uint64 taxKeyVersion`, `uint64 feeKeyVersion` (0 without a fee leg) |
| Class | `uint8 taxClass` |
| Terms the payer proved against | `uint32 taxRateLo`, `uint64 taxFloor`, `uint32 taxRateHi`, `uint64 taxCap`, `uint64 minAmt`, `uint32 feeRateLo`, `uint64 feeFloor` (the two fee words 0 without a fee leg) |
| Reference | `bytes32 payId` |
| Bound objects | `bytes32 openingsHash` |
| Relay | `address relayer`, `bytes32 feeRecipient` (of the public `feeB`), `uint64 validUntilBlock` |

`PqzPoolTaxOutput`, in no typehash (the statement binds the ciphertexts and `envHash`, `ctx` binds
`openingsHash`); every ciphertext field in the wire form of PQP-0027, each component in its own named field:

| Group | Fields |
|---|---|
| Payment group | `bytes uPay`, `bytes vNet`, `bytes vTax`; with the auditor `bytes vNetAuditor`, `bytes vTaxAuditor` |
| Fee leg | `bytes vFee`, with the auditor `bytes vFeeAuditor`; `bytes uFee` only when the fee leg is its own group |
| Openings (opening token only) | one `PqzOpening` each: `openingPayee`, `openingTax`, `openingAuditor`, `openingFee`, `openingFeeAuditor`; `openingsHash = keccak256(abi.encode(`the five in this order`))`, 0 on a token without the opening |
| Reference | on a registry-key token `bytes envPayee` with `uint64 envPayeeKemVersion` and `bytes envTax` with `uint64 envTaxKemVersion` (each empty or complete); on an opening token `bytes sealedRef` (empty or 80 B) |

The payee is not an argument: it is the record's `recipient`. A field its form does not use is empty or 0, else
`BadPayload`; an opening or `openingsHash` on the wrong token class is `PoolFieldForMode()`, as step B. Node JSON
carries the same names in Solidity's spelling, as PTX-0031 has it (`taxClass`, `sealedRef`, never `pay_ref`; no request field); a hex or packed form is `HEX_ARGS_REFUSED`. *Tests:* `PqzPoolTax.t.sol`
`test_unusedField_refused` (one case per optional field and form); `test_openingsHash_bound`;
`typed.json` and an ABI row pin the complete type string and the entry's calldata for one payment per form
(a rate declared `uint256` gives another typehash and another selector, the negative row);
`test_packed_noUnusedBit` covers the new fields; the node's `guard.rs` rule.

### 7.2 Checks, in order

<a id="PPX-0042"></a>**PPX-0042.** Cheap first; every refusal moves nothing and leaves the record unconsumed.

1. The pool's common checks ([contract §6](2026-11-30-pqz-anonymity-contract.md#6-entry-points-built-on-branch-pqz-pool-l2-unaudited-the-runs-on-a-chain-with-the-precompile-specified):
   `PoolDisabled()`, `PoolTokenMismatch()`, `ChainUidMismatch`, `PoolExpired()`, `PoolNotCanonical()`); a live
   class exists (`ConfTaxNotConfigured()`). **The entry does not read feature 23** (O8): a token that never had
   the feature has no class, since bit 23's setters are refused there (those of bits 33 and 34 are not, where
   their features are set, and without a class this entry reaches nothing they set), and stops at
   `ConfTaxNotConfigured()`; a token
   whose feature was disabled keeps the classes in force, with what was announced before the disable maturing
   as announced, and this entry, so the disable closes no way out of a note already spent
   ([PPX-0021](#PPX-0021)). PTX-0014's rows for features 33 and 34 read the same way.
2. The record: known and unconsumed (`PoolStepAUnknown()`, `PoolStepAConsumed()`); with the link, landed
   (`PoolLinkPending()`); `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer()`).
3. The fee mode: with `feePayee ≠ 0` the record's `feeB` is 0, else `PoolFieldForMode()` (a payment is one fee
   mode, PTX-0004); the pool's fee rules on `feeB` with `feeRecipient`, as step B (`PoolFeeTooHigh()`,
   `PoolFeeRecipient()`, the destination checks).
4. The class, the account and the terms against state, with `payee` the record's `recipient` (PTX-0009:
   `ConfTaxClassUnknown`, `ConfTaxClassRetired`, `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch`);
   there is no request to check ([PPX-0031](#PPX-0031)).
5. **Parties and keys.** `payee`, `taxAccount` and a non-zero `feePayee` pairwise distinct (`DuplicateRecipient`;
   `payee = taxAccount` is `TaxRecipientIsPayee`); none a reserved id
   ([PQP-0005](2026-11-30-pqz-anonymity-contract.md#PQP-0005)); each a registered PQZ holder of the token's class
   whose current key version at the token's scope is the one the struct names (`AccountNotRegistered`,
   `PqzhHolderKind`, `StaleKeyVersion`); with the auditor copy none is the auditor of the record's epoch
   (`AuditorAsParty`; the payee's was decided at step A, the other two are new here) and that auditor's key is
   usable. **The keys the statement names** (the payee's, the tax account's, the fee payee's, `pk_a`) are pairwise
   distinct by their bytes, else `KeyReused(ua)` naming the UA of the later key in that order: `R_TXM`'s rule
   (`_distinct`, the code hash of each key pointer), applied to every pair whatever the group, on every key class.
   This is P3's condition. **Every one of the four keys carries a verified `R_REG` proof**, as PTX-0033 step 3
   has it: on a `PRECOMPILE` token each is read through `_usable` (`proven` and the set's length), else
   `AccountNotRegistered(ua)`; on an `OFFCHAIN` token the verifier service checks all four before it signs
   ([PPX-0063](#PPX-0063)). A comparison of bytes does not exclude a related key; the proof does
   ([PPX-0012](#PPX-0012)). There is no sender key and no `SelfTransfer`.
6. **The regulated checks: the fee-leg seat for the tax account and the fee payee, as PTX-0033 step 1 (R22),
   and the payee read as the untaxed step B reads it (P11).** The pool's `_poolMove` carries no hook and a
   confidential transfer's hooks do not look at shielded recipients, so the entry calls each check itself,
   before any effect:
   - **the tax account and a non-zero `feePayee`** take the fee-leg seat, the built `_feeRecipient(ua)`: frozen is
     `FeeRecipientFrozen(ua)`; under the deny list `Denied(ua)` (kinds 12 and 13 have no allow list,
     CTR-GOV-0017, so `NotAllowed` does not occur); with KYC on, not eligible is `NotEligible(ua, 0)`. **It is
     called at every payment, a tax or a fee of 0 included:** the amount is hidden, so the seat is taken whenever
     the leg exists. It is not reached through `_regFeeTo` or `_feeToDecision`: both read nothing at a public fee
     of 0, and beside a fee leg the public fee is `feeB = 0` (step 3), so through them a frozen or denied relayer
     would be credited. One account so has one refusal name on both routes (PTX-0008's
     `FeeRecipientFrozen(ua)`). A decision against the fee payee **reverts the payment**: a credit proven under
     the fee payee's key cannot be paid to another. The payer builds again with another relayer or without a fee
     leg;
   - **the payee and `feeB`'s recipient: one call, the untaxed step B's** (the built `_deferred(payee, true,
     feeRecipient, feeB)`). It reads whether `feeB`'s recipient is refused by a decision, and then the payee's
     receiver decision, **on every payment**: a payee that is denied or not eligible, and not frozen, is
     `PoolRecipientRefused(payee)` with nothing consumed; a frozen payee passes and `FREEZE` holds the credit
     (pool ruling 16, CTR-AS-0005). The record then waits as it does for the untaxed form, until the issuer
     allows the seller again or freezes it. So no form of step B pays a denied seller, and the two forms cannot
     be told apart by this read. **The redirect follows from the same call:** a `feeB` whose recipient is
     refused goes to the payee's public balance with `PoolFeeRedirected`, and the payee has passed the receiver
     read in that very call, so a redirected fee never reaches an account the read refuses. Route (1) keeps R22,
     the payee not read ([§13](#13-deviations), D13).

   An outcome of the compliance registry that is no decision (unavailable, gas-starved) reverts with it, as in
   the pool's fee rules.
7. Shapes: every field of its form present and of its stored length (`BadPayload`); coefficients `< q`
   (`PoolNotCanonical()`); no `u` all zero (`ZeroU`); the openings and `openingsHash`; the reference (PTX-0011,
   PTX-0016: `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`, `PayEnvelopeLength`).
8. The statement, built by the token ([PPX-0014](#PPX-0014)); then the proof: on a `PRECOMPILE` token `PQZ(17, statement ‖ proof)`, on an `OFFCHAIN` token
   the verdict `pqzVerdict`, the entry's last argument. **The id of a taxed verdict is `poolTaxPsid()` in every
   place that names one:** the token's verdict check for this entry passes the tax pool id, not the `poolPsid` the
   pool's shared check passes today, so field 2 of a verdict under `poolPsid` is `PqzVerdictMismatch(2)`
   ([PQP-0061](2026-11-30-pqz-anonymity-contract.md#PQP-0061)); the node and the verifier service choose the id
   by the entry ([PPX-0061](#PPX-0061), [PPX-0063](#PPX-0063)). No verifier fee: no pool entry but step 1 carries
   one.

The entry has no gas, block or set condition (PTX-0041). The view `poolPayWithTaxStatement(b, out)` returns the
exact statement bytes for the node and the verifier service; it repeats no authorization or state check. A wallet
never calls it: it builds the statement with `pqz-stmt` from what it holds and from page-driven reads, because the
view is a read keyed by its own `nf` ([PPX-0044](#PPX-0044)).
*Tests:* `PqzPoolTax.t.sol` one negative per check with the state hash unchanged and the record unconsumed, each
beside the passing control; `test_equalParties_refused` (the payee as tax account and as fee payee, the tax
account as fee payee, the epoch's auditor as each: one case each); **`test_keyReused_eachPair`** on an `OFFCHAIN`
token, where two UAs can store one key: with pairwise distinct UAs, one case per pair of (payee, tax account, fee
payee, auditor) holding equal key bytes, each `KeyReused` with the later UA; the control with four distinct keys
lands; for the shared group and for two groups. Mutant: `_distinct` left out turns every case red.
`test_feeLeg_withFeeB_refused` and its control; **`test_creditSeats_pool`**: for the tax account (frozen after it
was mapped; denied; not eligible) and for the fee payee (the same three), one case each on a payment with
`feeB = 0` that is valid in everything else, each reverting by part 1's name with the record unconsumed and no
`PoolFeeRedirected`, beside the control that lands; creating a kind 12 or 13 token with `ALLOWLIST` is refused,
which is why no `NotAllowed` case exists. Mutants: the fee payee's seat called through
`_regFeeTo(feePayee, feeB)` turns its three cases red (at `feeB = 0` the payment lands); the seat left off the tax
account turns its three red. **`test_payee_readAsUntaxed`**: for a payee denied, and one made not eligible,
after step A, the taxed and the untaxed step B of the same record are each `PoolRecipientRefused(payee)`, the
state hash unchanged; frozen, each lands in a fresh state; with the compliance registry unavailable each reverts
with the registry's error; **with a redirect:** `feeB ≠ 0` and a frozen `feeRecipient`, the payee allowed: the
payment lands, `feeB` is in the payee's public balance and `PoolFeeRedirected` is emitted; the same with the payee
denied: `PoolRecipientRefused`, nothing moved and no event; and through the link's redirect, the same two cases.
Mutants: the payee's read left out lands the denied case; the read made only when a fee is redirected lands the
denied case at `feeB = 0`. **Backstops no entry sequence reaches** (the payee as the epoch's auditor, decided at
step A; a `feeB` above `maxFee`, refused at step A) are tested with the record written by the test's own storage
write, apart from the entry tests. **First refusals:** `test_refusalOrder` pins, for a call that breaks two
checks, the earlier one: a retired class beside a stale key version is `ConfTaxClassRetired`; no live class is
`ConfTaxNotConfigured` whatever a later step would refuse, once the pool's common checks of step 1 pass (an
expired call on a token with no live class is `PoolExpired`, its own case). `test_verdict_idBound` (on an `OFFCHAIN` token, for
each matrix: a verdict whose field 2 is the token's `poolTaxPsid()` lands; the same verdict bytes signed with
`poolPsid` in field 2, and one with the token's PQZL id, are `PqzVerdictMismatch(2)`; a mutant that passes
`poolPsid` to the check turns the positive red); `test_noGasCondition_inEntry` (the form `(1, 1, 2, 1)` lands under a block limit
that holds it, at each set with a pool; that the entry's code holds no length, gas or set branch is a review item
of the build, not this test's claim).

### 7.3 Effects and storage

<a id="PPX-0043"></a>**PPX-0043 — Every ciphertext, opening, envelope and sealed reference stays in contract
state.**

- **Credits:** one pending slot per leg, in leg order, each one unit of its recipient's `K_MAX`, never refused for
  a full queue (CTR-PQZ-0008), each with the built four-argument `Credited(ua, index, keyVersion, entryRef)`,
  `keyVersion` the recipient's version encrypted to, which the node's indexer reads;
  `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`, the pool payout's, and
  `entryAuditorEpoch[entryRef]` the record's epoch. Rollover is the existing one; on an opening token the
  holder-signed one with skip marks (CTR-PQZ-0041).
- **Pool records:** the step-A record `consumed`; the nullifier record's `outBlob` the main blob and its
  `auditorEpoch`; a spend log entry with **event 6, "taxed step B landed"** (PQP-0009 has 1 to 5), so a reader of
  the ordered pages knows before it fetches a blob which layout it holds; `totalShielded −= feeB` and `feeB` to
  `feeRecipient` out of `SHIELD_POOL`, as step B. `N`, `T` and `F` stay shielded. In the ledger of PQP-0009 the
  record's `w` moves from "waiting for step B" to "paid out", as one amount.
- **The main blob** (one SSTORE2; `[x]` only in the form named; `f = 1` when the fee leg is in the payment
  group):

  ```text
  R    = salt(16) ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)]_A ‖ payee(32) ‖ P(v_T) ‖ [P(v_aT)]_A ‖ taxAccount(32)
           ‖ [P(v_F) ‖ [P(v_aF)]_A ‖ feePayee(32)]_f ‖ payId(32) ‖ terms(44)
           ‖ [env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖ be8(kemVersion_1)]      (S = 0 only)
           ‖ [sealedRef(80)]                                                (S = 1 only)
  main = R ‖ [O_payee ‖ O_tax ‖ [O_aud]_A]_S ‖ ownTag(32) ‖ kv(8·n) ‖ u8(n),   n = 2 + f + A
  ```

  `salt` is the struct's. `terms` is the seven term words the payment landed under, at their own widths:
  `be4(taxRateLo) ‖ be8(taxFloor) ‖ be4(taxRateHi) ‖ be8(taxCap) ‖ be8(minAmt) ‖ be4(feeRateLo) ‖ be8(feeFloor)`
  (the fee words 0 without a fee leg). `kv` holds the key versions encrypted to: the payee's, the tax account's, the fee
  payee's when `f = 1`, the auditor's when on. `ownTag` is 32 zero bytes, as on every pool payout blob. `R` to
  `taxAccount` (to `feePayee` with `f = 1`) is an op 7 `R` at `M = 2 + f`, `G = 1`.
- **Why the terms are kept.** A class's words and the floors change (PTX-0006, PTX-0007), and state keeps only
  the words in force. Without `terms` a reader that comes later has `taxClass` and no way to know which rate that
  class had when the payment landed: the tax account's holder could not turn a `T` into its range for `N`, and a
  seller could not show under which terms it was paid. With `terms` and the blob's parties, `payId`, key versions
  and ciphertexts, the record's flags, and the step-A record's `cw`, every word of the landed statement but `ctx`
  is in state. **No reader of the pool re-verifies a landed proof:** no pool entry stores or logs its proof (a
  PQZH proof is about 204 KB) and this one adds no log, so `ctx` and the relay fields under it are not kept.
  Route (1) keeps its landed block in the proof log's header or in calldata, where its statement is rebuilt
  (PTX-0034); the pool has neither, so the pool's home for the terms is the blob. `minAmt` is one of the seven
  words here as it is a word of the block, whatever sets it (PTX-0005).
- **It holds no sender object.** Today's payout blob keeps op 1's layout and stores a zero `P(u_f)` and `P(v_f)`
  at full width (`P(v_f)` alone on a token without the opening): 13,340 B at `n2304-kmax4096` on an opening
  token, 20,410,200 of state gas for zeros. The taxed blob leaves both out **on every key class**; the tail stays
  the built tail (`ownTag ‖ kv ‖ u8(n)`, the blob's last byte the number of key versions), so the versions are
  read as on every op blob.
- **The fee blob** (a second SSTORE2, only when the fee leg is its own group) is PTX-0034's, unchanged:
  `P(u_fee) ‖ P(v_F) ‖ [P(v_aF)]_A ‖ feePayee(32) ‖ [O_fee ‖ [O_audF]_A]_S ‖ kv(8·n) ‖ u8(n)`, `n = 1 + A`. The
  fee payee's pending slot points into it.
- **Offsets** [derived; `U` the packed `u` (10,752 / 13,248 / 16,000 B per set), `V` the packed `v` (84 / 92 /
  100 B), `a = A`, an opening 1,648 B]:

  | Object | Main blob offset |
  |---|---|
  | `salt`, `P(u_pay)` | 0, 16 |
  | `P(v_N)`, `P(v_aN)` | `16 + U`, `16 + U + V` |
  | `payee` | `16 + U + (1 + a)·V` |
  | `P(v_T)`, `P(v_aT)` | `48 + U + (1 + a)·V`, `48 + U + (2 + a)·V` |
  | `taxAccount` | `48 + U + (2 + 2a)·V` |
  | `P(v_F)`, `P(v_aF)`, `feePayee` (`f = 1`) | `80 + U + (2 + 2a)·V`, then `V` further, then `80 + U + (3 + 3a)·V` |
  | `payId` | `80 + U + (2 + 2a)·V + f·(32 + (1 + a)·V)` |
  | `terms` | 32 after `payId` |
  | `Y` = end of the fixed part of `R` | 76 after `payId` |
  | `env_0`, `env_1`, `sealedRef` | at `Y` as PTX-0034 places them; `E` their bytes: 0, 1,688, 3,376 or 80 |
  | `Z` = the length of `R` | `Y + E` |
  | `O_payee`, `O_tax`, `O_aud` (`S = 1`) | `Z`, then 1,648 and 3,296 further |
  | `ownTag` | `Z + S·1,648·(2 + a)` |
  | `kv` (`8·n` B), `u8(n)` | 32 after `ownTag`; `u8(n)` the last byte |
  | length | `189 + U + (2 + 2a)·V + f·(32 + (1 + a)·V) + 8·n + E + S·1,648·(2 + a)` |

  The fee blob's offsets and length are PTX-0034's (`33 + U + (1 + a)·V + 8·(1 + a) + S·1,648·(1 + a)`).
- **Sizes** [derived from the layout, the auditor on, no envelope and no reference; not measured], main + fee:

  | Set | `S=0`, no fee leg | `S=0`, fee leg | `S=1`, no fee leg | `S=1`, fee leg |
  |---|---|---|---|---|
  | `n2048-kmax1024` | 11,301 | 11,301 + 10,969 (its own group) | 16,245 | 16,245 + 14,265 |
  | `n2304-kmax4096` | 13,829 | 14,053 (shared) | 18,773 | 18,773 + 16,777 |
  | `n2560-kmax16384` | 16,613 | 16,853 (shared) | 21,557 | 21,557 + 19,545 |

- **Ceiling.** The build assert of PTX-0034 covers these blobs: each under the 64 KiB line of a stored blob and
  the pending slot's 16-bit offsets, at every set with a pool, with both envelopes or the reference. The largest
  is 21,557 + 80 B.
- **No memo.** A pool payout has no sender memo; the payer recovers by its seed ([PPX-0013](#PPX-0013)).

*Tests:* `PqzPoolTax.t.sol` `test_blob_layout` (for each form and each combination of envelopes or the reference:
every object read back at the offset the table gives from the record's fields, never from the length),
**`test_terms_readAfterChange`** (a payment in class 1 at T1 8 % with fee floor 7; then the class is changed to
10 % and the floor to 9 and both mature: the blob's `terms` still read 8 % and 7, the class view reads 10 % and 9;
a mutant that leaves `terms` out, or writes the words in force at read time, turns it red),
`test_blob_noSenderObject` (the main blob's length equals the formula; a mutant that writes the zero `P(v_f)`
turns it red), **`test_tail_onEveryForm`** (the last byte is `2 + f + A`, the `8·n` bytes before it the key
versions read from the registry at landing, the 32 before them zero), `test_credits_oneSlotPerLeg` (each slot's
blob and offsets decrypt to the amount sent), `test_spendLog_event6`, `test_supply_feeBOnly`,
`test_blobSize_underCeiling` (run also at a ceiling lowered under the largest blob, where the assert must fail);
`PqzPoolTaxInvariants.t.sol`: the ledger of PQP-0009 and `balanceOf(SHIELD_POOL) == totalShielded·shieldScale`
after any sequence of deposits, step A, both step B forms and the link; no slot deleted; `unitsOf ≤ K_MAX`.

<a id="PPX-0044"></a>**PPX-0044 — The blob record, and every built reader correct on a taxed pool blob or kept
from it.**

- **The record.** `taxedBlob(address blob)` is PTX-0034's, one word per blob, with two more flags: **`pool`** (the
  blob is a taxed pool payout: it holds no sender object) and **`feeShared`** (the fee leg is in the main blob).
  Its other fields are part 1's, unchanged: `part` (1 the main blob, 2 the fee blob), `opening`, `auditorOn`,
  `feeLeg`, `envelope0`, `envelope1`, `sealedRef`, `taxClass`, `auditorEpoch`, `other`, and the returned
  `auditorUA`. The word is an address, a `uint8`, a `uint32`, a two-bit part and eight flags (210 bits: part 1's
  208 and the two flags).
- **The auditor at landing is PTX-0034's `taxedBlob(blob).auditorUA`**, resolved by the token from the record's
  `auditorEpoch`, which here is the step-A record's epoch, on both blobs. A reader that starts from a pending slot
  so has it from state after any replacement, with no `entryRef`; no other view is added for it. The payee, the
  tax account's holder and the fee payee need it for the holder check of an audited credit (the auditor's key
  enters the group's `Enc` stream and its opening) and for `sealedRef`'s context ([PPX-0013](#PPX-0013)).
  `entryAuditorEpoch[entryRef]` is written too, as today. With the offsets of PPX-0043 the record places every
  object; no reader infers anything from a blob's length.
- **Why a reader cannot go on as before.** The built `rOf` takes the number of key versions from the last byte
  and subtracts the tail, `P(v_f)`, the openings and, on an opening token, `P(u_f)`. On a taxed pool blob that
  subtracts 92 B, or 13,340 B, that are not there: it would return a short `R` and hash the wrong bytes.
- **The three built paths over `entryPtr[entryRef]`** (`transferCiphertextHash`, `transferEntry`, disclosure)
  **read the record before `rOf`.** With `pool` set, `R` is the blob's first `Z` bytes, `Z` from the record's
  flags; `transferCiphertextHash = keccak256(R)` and `transferEntry` is `R`: a pool payout has no memo, and the
  built view returns `R` whenever the memo is empty, under either storage mode.
  A blob with `part = 0` goes to `rOf` unchanged, so an untaxed payout and every other op blob read as today.
- **Disclosure** (CTR-PQZ-0014's relations, kinds and refusals unchanged) addresses a leg by its index and finds
  it by the record and the offsets: legs 0 and 1 in the main blob, leg 2 in the main blob when `feeShared`, else
  in `other`. **The kinds are the ones the token's key class has, as built:**
  - on a **registry-key** token, `RECEIVER_X` (kind 1) by the leg's owner and `AUDITOR` (kind 2) by the auditor of
    the entry, whose copy's window is the leg's index in its group ([PPX-0012](#PPX-0012)): 0, 1, 2 in the
    shared group, and 0 for a fee leg in its own group. **`SENDER_S` (kind 0) is the built view's too:** the
    relation takes the leg owner's key, the group's `u` and the leg's `v`, and no sender key
    ([CTR-PQZ-0014](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0014)), so the token builds the kind-0
    statement of the selected leg as for any entry, with no window. Whoever re-derives `r_g` and the leg's `e2`
    can prove it: the payer from `seed_pay`, and the bytes of its full view key (whose handle refuses to prove,
    PQP-0126). It discloses an amount its prover chose itself, and shows that the prover holds the payment's
    randomness. What a pool payout lacks is not the capability but a **subject**: the verifier service
    authenticates no role 1 for it ([PPX-0063](#PPX-0063)), so on a registry-key `OFFCHAIN` token no kind-0
    verdict of a pool entry is signed, and on a `PRECOMPILE` token the view verifies the proof itself;
  - on an **opening** token, the one kind `SENDER_S` (kind 0), which a holder of the leg's seed proves: the
    leg's owner, and the auditor from its opening. Kinds 1 and 2 are `OpUnsupported()` there before any blob is
    read (CTR-PQZ-0014's Change), so no window applies.

  Who may ask the verifier service for which leg is [PPX-0063](#PPX-0063).
- **The fee blob is never given to `rOf`:** no `entryPtr` names it.
- **Readers off chain: the read set, and what a wallet never reads.** PQP-0092's Privacy rule holds unchanged: a
  wallet reads whole ordered pages and reads keyed by its own UA, and never a read keyed by a nullifier of its own
  notes, by its own blobs or by its own `cw`: no `poolNullifier(nf)`, no `poolStepA(nf)`, no `taxedEntry` of its own
  `entryRef`, no statement view with its `nf`. A node that saw such a read beside the reader's UA-keyed reads
  would link that UA to `nf`: the buyer.
  - **The read set of a scan.** For **every** event-6 entry of every page it scans, in position order, matched or
    not: the nullifier record as the page gives it, the main blob's bytes (`outBlob`), its record `taxedBlob`,
    and, where `other ≠ 0`, the fee blob's bytes and record. Each is cached as PQP-0092 caches a pointer's bytes.
    Matching is local. A payer and a non-payer that scan the same pages make the same reads.
  - **The keys, on the same schedule** (PQP-0092's "Which keys", extended to the taxed blob's parties). For
    every event-6 entry, matched or not: the key bytes of every `(ua, version)` its blobs' tails record (the
    payee's, the tax account's, the fee payee's, and the key of the auditor of the record's epoch), and for
    each envelope the payment KEM record of its recipient at the `kemVersion` the blob names. `seed_pay` takes
    those key hashes and an envelope is re-opened from that public key, so without this a payer would fetch
    them for its own payments only, and that read would point at them. A cache miss is filled on this schedule
    for the whole page, never for one entry. **The schedule covers landed payments: the scan and the recovery
    of history.** It adds no read for a payment in progress (owner 2026-12-22); PQP-0092's reads for a pending
    record, every wallet's alike ([PKR-0002](2026-12-23-pqz-pool-key-refresh.md#PKR-0002) since 2026-12-23), are not changed by this spec, and the builder takes from them only that a key version
    differs from its record's ([PPX-0013](#PPX-0013)).
  - **The payer between the steps builds from its kept record** ([PPX-0013](#PPX-0013)) and reads nothing
    about the seller. It holds `nf`, `w`, `ρ_w`, `cw` and the recipient from its own step A; that step A
    landed, and under which auditor epoch, it learns from its spend log pages (event 3 and the step-A
    record), which every wallet reads. When the record cannot serve, the read is PPX-0013's **direct read**,
    keyed by the seller, the tax account, the auditor and the fee payee, and never by `nf`, a blob or `cw`.
    No schedule hides it: the node that serves it learns that this client asks about that seller while a
    record to it is pending, the limit of the read before step A carried past it. A batch over several
    accounts, a node the person trusts or its own are the wallet's means against it (PTX-0043).
  - **Before step A the seller is in no page.** The build read then asks for `taxAccountOf(seller)` and
    that account's keys: a read keyed by the destination, which the untaxed flow avoids by the payout-key
    bundle (PQP-0092). The node that serves it, or the three under the agreement option, learn that this client
    prepares a payment to that seller, and when. It is a stated limit ([PPX-0050](#PPX-0050)). **The bundle
    does not replace the read for the seller's own key either:** it carries a version, the key bytes and the
    opening KEM key, and neither registration evidence nor proof that its version is still the current one,
    both of which [PPX-0013](#PPX-0013) takes from the protected read. So the same read returns the seller's
    current key record, its evidence and, where an envelope is asked, its payment KEM record; it names the
    seller already and so tells the node nothing more. The builder encrypts to what the read returns; a bundle
    that differs from it (a version, key bytes, an opening KEM key) is not used and the difference is shown
    with the key versions of the confirmation.
  - **A reader keyed by its own UA** (a pending slot of the payee, the tax account's holder or the fee payee)
    reads `taxedBlob` of the slot's blob before it parses. The slot's `(blob, uOff, vOff)` is correct unchanged
    for decrypting a credit; what needs the record is everything else: the opening (the payee's is the first, the
    tax account's the second), the parties, `payId`, the reference, the tail. Reads keyed by the seller, the tax
    account or the fee payee name parties the payment already makes public.

  | Reader | Path, all in state |
  |---|---|
  | Payer (recovery from its seed) | the spend log pages → every event-6 entry's nullifier record → `outBlob` → `taxedBlob` → `other` → the keys of the tails and the envelopes' KEM records, all of them; its own are the ones whose re-encryption under `seed_pay` equals the stored bytes ([PPX-0013](#PPX-0013)). It recovers `N`, `T`, `F`, `payId`, and `payNo` where a carrier is in the blob |
  | Payee, tax account's holder | its pending slot → the main blob → `taxedBlob` → `taxClass`, `auditorUA`, its `v`, its opening, `payId`, the envelope of its role or `sealedRef`. Its amount and `payId` always; `payNo` only from a carrier it can open |
  | Fee payee | its pending slot → the main blob (`feeShared`) or the fee blob (`part = 2`, then `other` for the parties and `payId`): `F` |
  | Auditor | the spend log pages → every event-6 entry's nullifier record → `outBlob` → `taxedBlob`, whose `auditorEpoch` tells it which are its own → its copies and opening, `sealedRef`; `other` for the fee group. It does not start from `entryRef`: a page gives the record's key, a hash of `nf`, and `entryRef` needs `nf` itself; a disclosure of a leg so needs a reference it does not get from the pages ([PPX-0045](#PPX-0045)). What the link adds (which deposit) it reads under PQP-0036's rule, on an `OFFCHAIN` token only with the verified op 14 evidence that rule asks |
  | The verifier service, a disclosure of any leg, and a reader that already holds `entryRef` | `entryRef` → `taxedEntry` (`entryPtr`) → the main blob and its record; `other` for the fee group |

*Tests:* **`test_builtReaders_onTaxedPoolEntry`** (for each form, with and without envelopes or the reference:
`transferCiphertextHash(entryRef)` equals `keccak256` of an `R` the test builds from the objects it sent, and
`transferEntry(entryRef)` that `R`; the controls are the same two views on an untaxed step B's entry and on an
op 1 entry of the same token, unchanged; **a mutant that sends a taxed pool blob to `rOf` turns both red**, and
one that writes `pool = false` does too); `test_taxedBlob_record_pool` (the fields of every form; `other` in both
directions; an untaxed payout and an op 1 blob give `part = 0`); `ua-rs`
**`pool_tax_restore_after_auditor_replaced`** (an audited payment of form `(1, 1, 2, 1)` with a reference lands
under auditor A at key version 0; A is replaced by B and B by C, each at version 0; with no log read and nothing
from the payer, the payee, the tax account's holder and the fee payee each restore from their pending slot, take
the epoch from the record of **their** blob, resolve A, pass the holder check and, for the first two, open the
reference; the control is the same restore with no replacement; a mutant that uses the current auditor fails the
holder check and the reference, and one that leaves the epoch out of the fee blob's record turns the fee payee's
case red); `test_disclosure_taxedPoolEntry_byRecord` (on a registry-key token, kinds 1 and 2 of each leg: the
auditor's windows 0, 1, 2 in the shared group at `n2304-kmax4096`, and 0, 1, 0 at `n2048-kmax1024`, where the fee
leg is its own group; on a payment with one envelope and one with none. On an opening token kind 0 of each
leg, by its owner and by the auditor, and kinds 1 and 2 `OpUnsupported`. **Kind 0 on a registry-key
`PRECOMPILE` token:** for each leg a proof made from the payment's `seed_pay` verifies for the true amount and
is rejected for the amount plus one, the control; the statement the view builds holds the leg owner's key and
no sender key. Mutants: the window fixed at 0 turns
the shared group's legs 1 and 2 red; the window taken as the leg index `j` turns the two-group fee leg red;
leg 2 looked for in `other` when `feeShared` turns it red); `ua-rs` **`pool_tax_reader_checks_record`** (a tax account's wallet on an opening token: with the
record it takes the second opening and accepts the credit; the control reader of an untaxed payout is unchanged; a
mutant that parses a taxed blob in op 1's layout takes the payee's opening, fails the holder check and turns the
test red); SDK **`pool_tax_read_trace_payer_equals_nonpayer`** (two wallets scan the same pages of a token with
taxed payments, one the payer of some and one of none: the ordered list of RPC calls of the two is equal, call
for call, and holds no call keyed by a nullifier, a blob chosen by a match, or the statement view; **the same
after a party of a landed payment rotated its key and with both caches empty**, and after the payer re-opened
its envelopes. The trace is the scan's: a continuation and a rebuild are not in it. From the kept record
they make no call that names a party, and when the record cannot serve their direct read is keyed by the
parties and never by a nullifier, a blob or `cw` (`pool_tax_read_once_kept`, [PPX-0013](#PPX-0013)).
**A page whose only entry is a pending step A:** both wallets make PQP-0092's reads for it and no read of a
tax account or a class. Mutants, each turning it red: one that fetches only the matched entries' blobs, one
that fetches a tail's key version or an envelope's KEM record for matched entries only, and one that drops
the pending record's reads on a token with feature 23); `ua-rs` **`pool_tax_bundle_not_evidence`** (before step A, a seller's
bundle at key version 1 while the read gives version 2 as current: the build encrypts to version 2 and shows
the difference; a bundle whose key the read returns with no `proven` and stored proof bytes that fail `R_REG`:
`KEY_REGISTRATION_UNVERIFIED`, the encryption called 0 times; the control, a bundle equal to the read, builds;
a mutant that takes the seller's key from the bundle alone encrypts to version 1 and builds the second); `test_reads_recoverWithoutEvents` (after one payment of each form and with no log read, each reader of
the table reaches its objects by views alone; the auditor from the pages and never from an `entryRef` it was
handed; **the starting point of a disclosure:** the payee, the tax account's holder, the fee payee and the
auditor, with the views alone, hold no `entryRef`: a disclosure asked with the page's record key in its place
is `UnknownEntry`, and with the `entryRef` of the `Credited` log of that credit it verifies, the control. **The
restored payer is not among them:** it derives `nf` from its seed and so `entryRef`, and a disclosure asked
with that derived reference reaches the entry, the second control).

### 7.4 Events, reads and refusals

<a id="PPX-0045"></a>**PPX-0045.** Events carry no amount but the public `feeB`: one `Credited` per leg as today,
and `PoolPaidWithTax(nf, payee, taxAccount, feePayee, feeB, payId, taxClass, blob, feeBlob)`. **No reader needs an
event to read what it was paid, what it audits or what it paid.** A disclosure is another matter: it names its
entry by `entryRef`, which is a hash over `nf`, and state gives `nf` to nobody: a page holds the record's key
`keccak256(abi.encode(nf))`, and no blob or slot holds `entryRef`. The payer holds `nf`. The payee, the tax
account's holder and the fee payee take `entryRef` from the `Credited` log of their credit, the auditor `nf`
from this event, or each is handed it; a wallet restored from state alone reads its amounts and starts a
disclosure only once it has that reference. Reads, all from state: `poolTaxPsid()`; the statement view (the node and the verifier service; never a
wallet, [PPX-0044](#PPX-0044)); `taxedBlob` with the auditor of the landing, and `taxedEntry(entryRef)`
(PTX-0034); a blob's bytes by its address, the fee blob's too (the code of an SSTORE2 pointer after its one-byte
prefix, the read the built clients use for every pending slot's pointer; as in PTX-0035, no view is added for
it); part 1's class, account, floor and `minAmt` views; the pool's views unchanged
([PQP-0042](2026-11-30-pqz-anonymity-contract.md#PQP-0042)). A seller checks a landed payment by its own pending
slot: the blob's record gives `part ≠ 0` and `taxClass`, the blob gives `payId` and the tax account; what it knows
of the tax is PTX-0015's result, `bound` under T2 or T3 when `S = 0`. *Tests:*
`test_events_noAmount`; `test_feeBlob_readByAddress` (from the main blob's `other` and from the fee payee's slot,
by the code read alone; its record has `part = 2`, and a mutant that leaves the fee blob's record unwritten turns
it red); `test_seller_checksTaxed` (a seller's reader tells a taxed credit in class 2 from an untaxed payout of
the same `w`, from state alone).

<a id="PPX-0046"></a>**PPX-0046 — Named refusals.** PTX-0012's table holds (`EQUAL_OPENING_KEYS`,
`PAY_ENVELOPE_KEY_UNVERIFIED`, `TAX_READ_UNVERIFIED`, `KEY_REGISTRATION_UNVERIFIED` and PTX-0015's class names
among its builder names, unchanged), with these rows changed or added. A
witness outside the rule has no valid proof: on chain that is `ProofRejected` or the verdict's refusal, never a
named tax error.

| Where | Name | When |
|---|---|---|
| Builder | `POOL_TAX_SUM` | a candidate with `N + T + F ≠ w` for the step-A record's `w`; or, asked to split a `w`, no split meets the terms in force ([PPX-0021](#PPX-0021)). It takes the place of `BALANCE_BELOW_TOTAL`. A candidate is checked line by line first: one that breaks a bound is refused by that bound's name before any search |
| Builder | `AMOUNT_RANGE` | `N`, `T` or `F` `≥ 2^64`, or `N + T + F ≥ 2^64` (no public fee is in the pool's sum); the sum is computed in a wider integer before any `w` is formed |
| Builder | `POOL_TAX_FEE_MODE` | a fee leg asked for on a step A with `feeB ≠ 0`, or `feeB ≠ 0` asked for with a fee leg |
| Builder | `EQUAL_KEYS` | two of the four keys (payee, tax account, fee payee, auditor) have equal bytes |
| Token | the pool's: `PoolStepAUnknown`, `PoolStepAConsumed`, `PoolLinkPending`, `PoolNotRelayer`, `PoolFeeTooHigh`, `PoolFeeRecipient`, `PoolFieldForMode`, `PoolNotCanonical`, `PoolExpired` | [PPX-0042](#PPX-0042) |
| Token | part 1's: the class, account, terms and envelope names; `DuplicateRecipient`, `TaxRecipientIsPayee`, `AuditorAsParty`, `KeyReused(ua)`, `StaleKeyVersion`; the fee-leg seat's names `FeeRecipientFrozen(ua)`, `Denied`, `NotEligible`; the pool's `PoolRecipientRefused(payee)` for the payee | PTX-0009, PTX-0015, PTX-0014, PTX-0011, [PPX-0042](#PPX-0042) |
| SDK, node | `TX_EXCEEDS_CHAIN_LIMIT` | PTX-0041, [PPX-0060](#PPX-0060) |

No token error is new. *Tests:* each builder name has a row of `rule.json`'s section `pool` or, for
`POOL_TAX_FEE_MODE` and `EQUAL_KEYS`, a builder
test beside its control (`ua-rs`
`pool_tax_equal_keys`: one case per pair of the four keys); each token name has its negative in
`PqzPoolTax.t.sol`.

## 8. Privacy (SPECIFIED)

### 8.1 Who learns what

Public for every taxed pool payment, whatever the modes: at step A what any two-step withdraw shows (`nf`, the
root, the change leaf and its index, the seller as recipient, `cw`, `fee`, `feeB`, the relayer, the time); at step
B that it is a taxed payment, the tax account, the class and its words, `minAmt`, whether `payId`, envelopes or `sealedRef` are present, the fee mode, the key versions, the relayer, and the
time between the steps. Beside it, as for the whole pool: every public deposit's denomination and depositor.
**What the pool hides** is which deposit and which UA paid, the note's value and the change, **among the
deposits that remain possible** ([PPX-0050](#PPX-0050)); it is not hidden from a party the pool's own stated
limits give it to (below).

The table states **what each party is able to compute** from what it holds. It promises no party's conduct: a
row that depends on how a compliant node or relayer behaves says so.

| Party | Able to learn | Not able to learn |
|---|---|---|
| Public | the above; `N ≥ minAmt`; in T1 the rate; the feasible deposits of [PPX-0050](#PPX-0050), down to one where the public values leave one | `N`, `T`, `F`, `w` beyond the public bounds; which of several feasible deposits paid; whether ten payments to a seller come from ten buyers or one, where their feasible sets do not tell |
| Seller | `N`; `payNo` when given on chain; `payId`, so which order when it gave that `payId` to one customer; on an opening token also `T`. **A seller that created the spent note for its customer** (a deposit for another owner under `CREATOR`, PQP-0033) recognizes its spend and reads the amounts and the change of its line, for the notes whose `ρ` it knows ([PPX-0050](#PPX-0050)); under `LINEAGE` it does not | the buyer's UA and deposit otherwise; `F` |
| Tax account's holder | `T`, the seller, the class. `N`: in T1 within `10^6/ρ` units, in T2 within the bounds, in T3 only `N ≥ minAmt`; on an opening token exactly, with `payNo` when given (P5). On a registry-key token `payNo` only with the second envelope | the buyer and the deposit, unless it holds the auditor-link key or is the feasible set's last member; `F` |
| Fee payee | `F`, **from the moment it holds the payment's bytes**: a fee payee that is also the relayer has them before inclusion and can open its leg then; any other from wherever the bytes are available to it: on an `OFFCHAIN` token a verifier request is plain, and a request row on a public store shows the ciphertexts before the payment lands ([VS-0062](2026-11-30-pqz-verifier-service.md#VS-0062)); else at landing. In (d) `minAmt ≤ N < 10^6·(F + 1)/p_min`; in (c) nothing about `N` from `F` alone. Both hold with every key proven ([PPX-0012](#PPX-0012)) | `T` and `payNo` on every token class; the buyer on chain |
| Relayer, the gateway it runs | the public data; in (b) `feeB`, in public; **the transport:** the submitter's network address and the time of every submission, refused and failed ones included, and that steps A and B came from one client when they did | every amount it is not the fee payee of; the buyer's UA from the chain |
| An RPC node the wallet reads from | the reads of [PPX-0044](#PPX-0044): before step A the seller this client asks about, and again after it when the kept record cannot serve (a refusal, a restore; [PPX-0013](#PPX-0013)); the client's address and timing | from the scan, which landed payment is the reader's (the read set is the same for every wallet) |
| Auditor (when on) | `N`, `T`, `F`; on an opening token `payNo` when given; every deposit amount with its depositor, so the feasible set at its narrowest; with the link, which deposit | without the link, the deposit where several stay feasible |
| Verifier of an `OFFCHAIN` token | every verdict request, landed or not, and who asked ([VS-0062](2026-11-30-pqz-verifier-service.md#VS-0062)); the amount of every disclosure it is asked to verify, a cleartext field of that request, with the leg and the party that asked | every amount of a payment it verifies and of a leg no disclosure names; `payNo`; the buyer |
| The holder of an incoming view key of the payer's UA; of a full view key | what the pool's stated limits give them (the notes delivered to the UA and, under `CREATOR`, their spends; the full key the whole history), this payment included | — |

By fee mode the relayer learns: (a) nothing and earns nothing; (b) `feeB`, public at step A; (c) `F`; (d) `F` and
the range for `N` (accepted, Q14). **The node's rule not to open a fee leg before inclusion** ([PPX-0061](#PPX-0061))
limits what the node's relay decision reads; it does not limit what the fee key's holder can compute.

**Every party intersects its bounds.** A party's range for an amount is the intersection of the row above with
everything else it knows: the public bounds, the amounts it reads, `N + T + F = w`, and the note values that are
feasible. Example: the only feasible deposit is a public denomination of 1,200, the class is T1 at 10 %,
`minAmt = 1,000`, the public fees are 0 and the fee payee reads `F = 100` in mode (c). Then `w ≤ 1,200`,
`N ≥ 1,000` and `T = ⌊N/10⌋` leave `N + T ≤ 1,100`, so `N = 1,000` and `T = 100`: the fee payee knows both, though
mode (c) alone tells it nothing about `N`.

**Amounts are hidden only as far as the public bounds leave room.** `N ≥ minAmt`, the class's floor, the fee
floor, `w ≤` the note's value and the token's `maxShielded` are public, and so is a public deposit's
denomination. Where they leave one value, the amounts are public: a token with `maxShielded = 1,100`,
`minAmt = 1,000` and T1 at 10 % admits only `N = 1,000`, `T = 100`. The tooling that sets `minAmt` and
the floors warns when they leave a narrow interval under `maxShielded` or under a denomination; the wallet shows the interval the
public words leave before it sends.

**P6, and where it ends.** The buyer's UA and deposit are hidden from the seller, the tax account and the relayer
by the pool, within the feasible set of [PPX-0050](#PPX-0050). These lie outside the chain's hiding and are
stated, not solved: **the seller knows whom it gave an invoice, a `payId` or a `payNo` to**, so an invoice tied to one customer links the pool payment that carries its reference to that customer, for the seller; a token that names the state as auditor gives it every deposit amount with
its depositor and every payout amount, so unique amounts link for it
([overview §13](2026-11-30-pqz-anonymity.md#13-privacy-what-each-step-reveals-specified)), and with the link key
it names the deposit outright; a payer that relays its own step B from an address tied to its UA publishes
itself ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)); and **a later act can name an earlier
purchase**: a ragequit of the change, with either payout, publishes its `depositNo` and `leafIndex`
(`PoolRagequit`), and that index equals step
A's public `changeIndex`, so the deposit behind the purchase is then public (overview §13, the ragequit row).

### 8.2 What splits the anonymity set

<a id="PPX-0050"></a>**PPX-0050 — A taxed payment hides its origin among the deposits that remain feasible;
public values narrow that set; the wallet warns before step A when it is small. No input of the entry names the
buyer.**

- **The feasible set of a step A** is every deposit that could have funded it, to an observer of public data.
  A deposit is feasible only if all of these hold:
  1. it is in the tree under the root step A names, and admitted by the association set step A used; a deposit
     completed after that root, between the steps included, is not;
  2. **its value can leave the payment.** Once step B shows the payment is taxed, the note gave up at least
     `need = fee + feeB + feeL + w_min`, with `w_min = minAmt + taxFloor + ⌊taxRateLo·minAmt/10^6⌋` and, with a
     fee leg, `+ feeFloor + ⌊feeRateLo·minAmt/10^6⌋`: all public words. A **public deposit** has a public denomination: one
     below `need` is excluded. A **hidden deposit**'s amount is hidden from the public, so it stays, bounded
     by `maxShielded` only; the auditor reads its amount and excludes it the same way;
  3. **its line has not ended in a ragequit.** A ragequit, with the public or the hidden payout, publishes
     its `depositNo` and `leafIndex` in `PoolRagequit`, so the public knows which deposit's line ended. No
     other spend names its deposit, so no other excludes one by this rule.
- **So the set can be one.** With public deposits of 1,000 and 1,200 as the only admitted ones, `minAmt = 1,000`,
  T1 at 10 % and no fees, `need = 1,100`: only the 1,200 deposit is feasible, and its depositor is public. A
  2,000 deposit that arrives between the steps does not help. The depositor is not always the buyer: a deposit
  made for another owner names the depositor, and the note's owner spent it.
- **What the set does not cover**, each a stated limit of the pool carried here. **Under `CREATOR` only**,
  whoever knows a note's `ρ` computes its nullifier and so recognizes its spend: the creator of a note it
  delivered (a deposit for another owner, a pass), the holder of an incoming view key of the payer for the
  notes delivered to that UA, and both for every later note whose `ρ′` follows by `H_8`; not for the kept
  successor of a delivery that was not passed on, whose `ρ′` is free
  ([PQP-0033](2026-11-30-pqz-anonymity-contract.md#PQP-0033),
  [overview §13](2026-11-30-pqz-anonymity.md#13-privacy-what-each-step-reveals-specified)). Under `LINEAGE` the
  nullifier takes the owner's `nk` ([PQP-0032](2026-11-30-pqz-anonymity-contract.md#PQP-0032)), and neither
  recognizes a spend. The auditor with the
  link names the deposit; a later ragequit of the change, with either payout, names it for everyone
  ([§8.1](#81-who-learns-what)).
- **The wallet warns before step A**, in the one confirmation ([PPX-0030](#PPX-0030)), from the pages it already
  holds and with no further read and no log. **Its count is what a wallet restored from state can compute, and
  where the pages do not tell, it takes the smaller set.** Rules 1 and 2 it applies as the public does. Rule 3
  it cannot: a page's nullifier record holds no `depositNo` and no `leafIndex` (they are in the `PoolRagequit`
  log, which no reader needs), so the pages show that a ragequit happened and not which deposit it ended. So
  from the deposits feasible by rules 1 and 2 the wallet takes away **one for every ragequit entry** (event 2)
  of the spend log that precedes its step A, whichever deposit it ended; a result of one or less is one. A
  ragequit of the wallet's own note is the exception: the wallet knows the deposit it ended and excludes that
  one, as rule 3 says. The public's set is never smaller than this count by rule 3; it is
  larger where a ragequit ended a deposit that rules 1 and 2 had excluded already. Then:
  - a count of **one** needs its own confirmation, in one of two wordings. Where rules 1 and 2, with the
    wallet's own ragequits, leave one deposit, it is a demonstrated singleton: "this payment shows which
    deposit paid". Where only the taking away of foreign ragequits brought the count to one, it is a possible
    singleton: "this payment may show which deposit paid", since the public may still hold more candidates;
  - a count under the wallet's threshold (default 10, the caller's to set) is shown with its size;
  - on a `CREATOR` token, a spend of a note whose `ρ` someone else knows (a note delivered to the wallet by
    another party, or one that follows from it by `H_8`) is shown as "its creator will recognize this payment",
    and so is one whose origin the wallet cannot establish; a kept successor with a `ρ′` the wallet drew
    itself, and every note of a `LINEAGE` token, carries no such line;
  - on a token with an auditor it says that the auditor's set is narrower than the public one.

  **The count is a warning count, a bound in neither direction.** The public's set can be larger (a ragequit
  ended a deposit that rules 1 and 2 had excluded already), and an observer with more knowledge (the auditor,
  a party to earlier spends) or more inference over earlier spends excludes more, so the set it faces can be
  smaller. The count decides which warning is shown and promises nothing.
- **The snapshot is kept, and a rebuild counts from it.** With each live step-A attempt of the pending
  operation ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)) the wallet keeps what it
  counted from ([PPX-0013](#PPX-0013)'s record): that attempt's `root` and `aspRoot`, every deposit of rule 1,
  before rule 2, with its number and its denomination or hidden mark, the deposits its own ragequits ended,
  and the number of foreign ragequit entries. The one that counts is the landed attempt's, by the record's `salt`. State does
  not give them back: the step-A record and the nullifier record hold neither root, and a wallet drops an
  association list once its root has left the ring ([PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)).
  Another class or a fee leg added between the steps changes `need`, so the rebuilt payment is counted again
  **from the snapshot** and shown with the changed values ([PPX-0030](#PPX-0030)). **With no snapshot of the
  landed attempt (a restore) the count is unknown.** The wallet says so, gives no number, and asks the possible singleton's
  own confirmation before it rebuilds. It does not count from the present tree, which holds deposits made
  after step A's root and may no longer have the list step A used.
- **Before a ragequit.** The wallet also warns before a ragequit, with either payout, of a change that came
  from a hidden withdraw: it names that withdraw's deposit.
- **Each public property sorts payments into classes.** Payments that agree on all of them look alike; a rare
  combination is a small class of payments. A row marked "values" also feeds rule 2.

| Property | Classes | Narrows the feasible deposits? | Rule for the wallet |
|---|---|---|---|
| Taxed or not | two, visible at step B only; step A is the same for both ([PPX-0002](#PPX-0002)) | yes, through `w_min` once step B shows it | — |
| The seller, the tax account | per seller; the account follows from the seller | no | — |
| The tax class | per class: buyers in class 1 and in class 2 are told apart (accepted, part 1 R11) | values: its floor enters `w_min` | names the class the seller gave it, never one by its terms (PTX-0015) |
| The tax mode's words, `minAmt`, the floors | the token's, one value per class or token | values: they are `w_min` | cannot mark a payment through them |
| `fee`, `feeB`, `feeL` | public amounts | values: they are in `need` | one fee schedule per token ([PQP-0118](2026-11-30-pqz-anonymity-sdk.md#PQP-0118)) |
| The fee mode | (a), (b) with its `feeB`, (c), (d); (a), (c) and (d) show `feeB = 0` at step A and part at step B | values in (c), (d): the fee floor | a rare mode is a small class |
| The invoice | off chain: nothing of it is public but what the payment carries (the class, `payId`) | no. An invoice tied to one customer links the payment to that customer for the seller | names the invoice's class; shows before step A that the seller will recognize the payment by its reference |
| `payId` present | two | no | on by default, a fresh salt each time (a reused `payId` links the payments that carry it, ARCH-POS-0017) |
| An envelope to the payee; a second to the tax account; `sealedRef` | present or absent, each | no. On chain `payNo` reaches the seller, and on an opening token the tax account's holder and the auditor: whoever maps `payNo` to a customer then knows the buyer off chain | off unless asked; before it sends a `payNo` on an opening token the wallet says who will read it |
| The key class, the auditor, the link | the token's | no | — |
| The root and the time of step A | which deposits are in the tree: rule 1 | yes | the newest root; deposit early and keep notes, since a deposit just before a purchase is the newest member of a set others can date |
| The time between the steps; the submitter's address | fingerprints, as for every hidden withdraw; a relayer sees the address | no | step B directly after step A; a relay not tied to the UA ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)) |
| A public denomination next to a known price | the deposit's value: rule 2 | yes | the warning above |

**What a node learns from a wallet's reads** is bounded by the read set of [PPX-0044](#PPX-0044) and the
direct read of [PPX-0013](#PPX-0013): before step A that names the seller, and after it only when the kept
record cannot serve. *Tests:* SDK `pool_tax_read_trace_payer_equals_nonpayer` (PPX-0044);
**`pool_tax_feasible_set_warning`** (a token whose admitted deposits are the public denominations 1,000 and
1,200, `minAmt = 1,000`, T1 at 10 %: the confirmation carries "one feasible deposit" and step A is sent 0 times
until that warning is confirmed on its own; with twelve deposits of 1,200: no warning; with nine: the size 9
is shown; a 2,000 deposit completed after the root does not change the count; a mutant that counts every
admitted deposit without rule 2 gives 2 and no warning in the first case, and one that counts deposits after
the root turns the fourth red. **From state alone:** two admitted deposits of 1,200 and one ragequit entry of
another depositor in the spend log, the wallet restored from its mnemonic with no log read: the count is one
and the possible singleton's confirmation is asked; without the ragequit entry it is 2, the control; with the
ragequit instead the wallet's own, of a third deposit of its own, that deposit is excluded and the count is 2;
a mutant that ignores ragequit entries gives the size-2 line in the first case and asks no confirmation of its
own, which is what the case asserts. **The two singletons:** the first case above, where rule 2 leaves one
deposit, carries "shows which deposit paid"; two admitted deposits of 1,200 beside an admitted 1,000 deposit
that rule 2 excludes and whose line a foreign ragequit ended carry "may show", the public still holding two;
each asks its own confirmation, and a mutant with one wording for both turns one of the two red. **A
rebuild:** the count of a payment rebuilt between the steps in a class with a higher floor, which excludes
one more denomination, is shown again and waits; a mutant that keeps the first count turns it red. **From
the snapshot:** the same rebuild after thirty later association roots displaced step A's and its list was
dropped: the count equals the one made with the list at hand, and a mutant that counts from the present
tree counts a deposit completed after the root. **A lower floor:** a rebuild in a class whose `need` falls
from 1,100 to 1,000 counts the 1,000 deposit again; a mutant that keeps only the first count's deposits
misses it. **The older attempt lands:** two live attempts under association roots that admit one deposit and
twelve, the first lands: the rebuild counts from the first; a mutant that uses the latest snapshot whatever the landed `salt`
counts twelve. **After a restore:** a pending step A restored from the
mnemonic, the record gone: the count is reported unknown with no number, and the possible singleton's
confirmation is asked before any rebuild; the control is the same rebuild with the record; a mutant that
counts from the present tree returns a number. **The creator line:** on a
`CREATOR` token a note delivered by another depositor, and its successor by `H_8`, carry it; a kept successor
with its own `ρ′` and the same delivery on a `LINEAGE` token carry none, the controls; a note whose origin
the restored wallet cannot establish carries it; a mutant that warns by "delivered by another" alone warns on
the `LINEAGE` token);
`pool_tax_ragequit_change_warns` (a ragequit of a change whose `changeIndex` a hidden withdraw
published, one case per payout: the warning is returned before anything is signed; a ragequit of a note from a
deposit gives none; a mutant that warns for the public payout only turns the hidden case red);
`pool_tax_defaults` (two payments built with default options to one seller differ in no public field but the
commitments, `nf`, `salt`, `payId`, the ciphertexts and the proof: the test compares the two calls field by field
against that list, and a default that varies another field turns it red); `pool_tax_stepA_same_as_untaxed` (step
A of a taxed and of an untaxed withdraw with the same `w`, recipient and fees are equal in every field but the
commitments and the proof; a mutant whose taxed flow sets one field of step A by a default of its own, the expiry
margin, turns it red).

### 8.3 Decryption oracles ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md))

<a id="PPX-0051"></a>**PPX-0051 — No reader decrypts a ciphertext another party chose and lets it learn
anything.**

| Reader | Ciphertext another party chose | Why no oracle |
|---|---|---|
| Payee, tax account's holder, fee payee on a `PRECOMPILE` token | its credit | rows E1 to E3 and the norms prove it well formed on chain before it is readable; decryption of accepted state cannot fail (CTR-PQZ-0003), so the reader's reaction depends on nothing the sender can craft |
| The same on an opening token | its credit and opening | admitted by a verdict, so the reader never applies its PQZ secret: it decapsulates (IND-CCA), re-derives the group, re-encrypts and compares bytes. A bad opening is a skip mark, a reaction to what the sender already knows. The sender here is anonymous, which changes nothing: the reaction carries no secret |
| The same on a registry-key `OFFCHAIN` token | its credit | admitted by a verdict, and the reader applies its PQZ secret: the exposure [CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037) accepts for that class, toward that token's verifier. For a tax account it is one key under every taxed payment of the token, from payers nobody can name; an issuer that does not accept that takes the opening |
| Payee, tax account's holder | the envelope | never under a PQZ key: an IND-CCA KEM and an AEAD; every failure is "no envelope" with one local handling (PTX-0011) |
| Payee, tax account's holder, auditor on an opening token | `sealedRef` | an AEAD under a key the sender made, opened only after the reader's own check of its seed passed; a failure changes neither the holder check, a skip mark nor a rollover (PTX-0016) |
| Fee payee, a relayer, the node | the fee leg and its opening before inclusion | the node's relay decision reads public words and the proof's validity only ([PPX-0061](#PPX-0061)); the node holds no secret that opens either, and no hook of the node may unseal first (Q24). A fee payee's own wallet can open its leg from the job's bytes; what must not happen is a relay decision that depends on it, and the node's rule and test hold that |
| Auditor | its copies; the link | as the recipient's row of its token class; op 14 is unchanged |
| Payer | its own payment read back | ciphertexts it made itself |
| Buyer's wallet, checking an invoice's signature | none | an invoice holds no ciphertext; a signature check uses public keys only |
| Verifier service, SDK | any | decrypt nothing; return nothing about a decryption to a source |

The seller's visible act after a payment (delivery) follows from `N` and `payNo`, both of which the payer knows.
*Tests:* `ua-rs` `pool_tax_sealedref_failure_keeps_holder_check` and `pool_tax_sealedref_failure_same_rollover`
(PTX-0016's two tests on a pool credit: three states equal but for the reference, one good, one with a flipped
tag, one committed to another `payId`, give equal holder-check outcomes, equal skip lists and the same rollover
intent, the entries rolled and their order. The signed rollover bytes are **not** compared: the blobs differ, so
each state's `entriesHash` differs, and each signature must bind its own state's (CTR-PQZ-0041); the control with
a bad opening differs in the skip list); node **`pool_tax_relay_ignores_opening`**
([PPX-0061](#PPX-0061)); `scaas-pqz-verifier` `pool_tax_no_decrypt` (the service's code path for op 17 takes no
PQZ or KEM secret: two valid requests, one whose openings unseal and one whose openings are well-formed bytes
that do not, get the same answer; a mutant that hands the service a KEM secret and unseals before it answers
gives two answers and turns it red).

### 8.4 Replay and binding

- **Replay:** the record's `consumed`; `validUntilBlock`.
- **Cross-token and cross-chain:** `chainId`, `chainUid` and `token` are header words; `π` is in the domain of
  `H_4`; the openings', the envelope's and the reference's `aad` carry `chainUid` and `token`.
- **Cross-relation:** PPX-0011. A proof of the untaxed step B for the same `cw` is not a taxed payment and the
  reverse; both would consume the same record, once.
- **Cross-party:** every party and term is a statement word; the keys are in the body.
- **The class:** a field of `ctx`'s struct; nothing off chain is bound ([PPX-0031](#PPX-0031)).

### 8.5 Residual risks

- **The untaxed form exists beside the taxed one**, on every record ([PPX-0021](#PPX-0021)). Collusion of buyer
  and seller on a low `N` is not prevented, as with cash (part 1 §7.5).
- **A payer can name a live class the seller did not mean** ([PPX-0031](#PPX-0031)): the class is in the record
  and the seller compares it with its invoice before it delivers; the token does not refuse it.
- **An invoice tied to one customer links the payment to that customer, for the seller** ([§8.1](#81-who-learns-what)).
- **A record can wait.** A denied, unfrozen seller holds both forms until the issuer acts (pool ruling 16); on an
  audited opening token under a 60 M block only the taxed two-leg form fits, so what refuses that form there
  holds the record until an authority acts or the block limit rises; where a disabled feature leaves no
  authority that can act, until the block limit rises. No tax configuration action closes the untaxed form
  ([PPX-0021](#PPX-0021)).
- **Inherited: a revoked verifier holds both forms.** On an `OFFCHAIN` token with a transferable verifier the
  administrator's revocation refuses both step B forms until it transfers a new verifier, and for good where
  no administrator is left. It is the pool's today for every hidden withdraw; the wallet says it before step A
  ([PPX-0021](#PPX-0021), [PPX-0060](#PPX-0060)).
- **A payment is built from the read taken before step A** ([PPX-0013](#PPX-0013)). A remap, a changed term or a
  rotation the scan did not show is noticed at the contract's refusal, after the ciphertexts under the record's keys
  were handed to a relayer or a verifier; an envelope stays readable by the holder of the KEM secret of the
  record read.
- **The auditor that reads a payment is the one in force when step A lands**, which can differ from the one
  confirmed; the wallet compares and asks again before it encrypts to it, and by then `w` is committed and, on
  a link token, the link under the confirmed auditor's key was handed to the relayer ([PPX-0030](#PPX-0030)).
- **The feasible set can be small or one** ([PPX-0050](#PPX-0050)); the wallet warns and does not prevent. Its
  count is a warning count, and unknown after a restore without the kept record.
- **The wallet's read names the seller to the node that serves it** ([PPX-0044](#PPX-0044)): before step A,
  and after it when the kept record cannot serve. A batch over several accounts is the wallet's option.
- **`maxFee` does not bound a hidden fee.** The pool bounds its public fees on kinds 12 and 13
  ([PQP-0002](2026-11-30-pqz-anonymity-contract.md#PQP-0002)); `F` has no upper bound (Q20), so a payer can send
  any part of `w` above `minAmt` and the tax floor to a fee payee. That is no new power: the same payer can send a
  plain hidden withdraw to that UA. The fee payee takes the fee-leg seat ([PPX-0042](#PPX-0042) step 6), and the
  wallet shows it and warns above the quote ([PPX-0030](#PPX-0030)).
- **Anyone can pay an invoice's `payId`**: a third party can pay another customer's order. It moves nothing of
  the seller's; PTX-0015's accepted behaviour.
- **A related key on an `OFFCHAIN` token is excluded at landing by the verifier service alone**
  ([PPX-0012](#PPX-0012)), inside the trust that token class already places in it; before that, by the builder's
  own check ([PPX-0013](#PPX-0013)).
- **On an opening token a payer can seal a good opening to the payee and junk to the tax account**: part 1 §7.5.
  Here the payer cannot be named, so the state's evidence is the auditor's copy, or the public record that a
  payment to that seller carried a tax credit its holder had to skip.
- **An `OFFCHAIN` token trusts its verifier**: a false verdict admits a wrong tax.
- **A6 is unaudited**: the relayer rule (refuse or delay, never redirect) and "an observer cannot finish a record"
  rest on simulation extractability of PQZH's Ligero under the pool transcript, as every pool entry does.
- All of §3 to §9 is `UNAUDITED` until an AI audit round covers the built code at its commit.

## 9. Layers

Each layer has its row here or a PLANNED reason. Build order is the layer order.

### 9.1 L0 core (SPECIFIED)

- **`pqzh`** (`pqz-core/pqzh/ligero/src/pool/`): the relation of §4 beside the built ones, from the pool's own
  builder and gadgets (`enc_short`, `enc_leg`, `digits16`, `conserve`, the sponge), layout L3; the circuit from
  the statement alone. The spike's `tax.rs` is research code and the measured reference; the production relation
  is written from this spec.
- **`pqz-stmt`** (`stmt/src/pool.rs`): op 17, the three names, the tags, the per-set length table (exported, so
  the schedule check reads it), the builder and the bounded canonical decoder of PPX-0014; the block decoder is
  the one part 1 specifies.
- **`pqz-ffi`**: op 17 in the one dispatch (`verify`, native `prove`, wasm32 `prove_with_host_randomness`),
  `max_proof_len` per shape, set and matrix; the group seeds, openings and guard of PPX-0013 (part 1's functions
  over a parent seed; built once, by whichever of the two routes is built first); a fuzz target for op 17.
- **`gen_set.py`**: the two labels and ids per set, their digest rows, the tags, the hint-budget check of
  PPX-0012.
- **The prover's witness check** refuses before proving, by the names of PPX-0046, and checks every field word
  `< q`.
- **Gate.** This is a relation added under `pqzh/ligero/src`, `stmt` and `ffi/src`: new ids (PPX-0011), new
  vectors in every client, and the full pqz gate (`pqz-gate.yml`) once, on the final core tree. Part 1's core
  change is pulled into the same tree so that one gate covers both. A transcript or statement bug fixed in one
  verifier build is checked in all of them (native, wasm32, the plugin's library, `pqz-offchain`).

*Tests:* §4's; `ffi/tests/pool.rs` and `pool_precompile.rs` rows for op 17; the wasm32 run of one proof per shape.

### 9.2 L1 precompile and plugin (SPECIFIED)

- **Precompile:** op 17, framed and pre-checked as ops 8 to 12 and 14
  ([PQP-0050](2026-11-30-pqz-anonymity-verify.md#PQP-0050)): the tag belongs to the op, the id is a tax pool id,
  the length is one of that tag's at the set, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH`.
- **Prices:** one chainspec row per `(17, id, stmtLen)` from the calibration of verify
  ([PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)); the owner schedules the timing run, and no agent
  runs it. `n2304-kmax4096`: run and installed on 2026-12-26 ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration)). `n2048-kmax1024` and
  `n2560-kmax16384`: not measured, §10's ceilings are the information.
- **The schedule check: op 17's rows belong to the one complete pool row set** (ruled, P12). `pqz-stmt` exports
  op 17's lengths in the pool length table of PQP-0052, and "complete" of
  [PQP-0051](2026-11-30-pqz-anonymity-verify.md#PQP-0051) covers them as it covers every other pool row: a
  schedule that mentions a pool row holds every row of the table, op 17's included, else the node refuses to
  start (`PQZ-REFUSE`). There is no tax set of its own, no start-up case for a chain that holds only the earlier
  rows, and no probe at `initialize`. Every chain is test-only and is reset with the release that carries the
  rows.
  - Op 15's input and digest do not change, so `POOL_SELFTEST` does not move.
- **The Nethermind plugin** gains the op and learns the two ids in its start-up id check; one image carries op 16
  and op 17.
- **Without the precompile** ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)): an `OFFCHAIN` token and its
  verifier serve the taxed entry with the same checks, limits and refusals; the kind is never disabled.

*Tests:* `pqz-ffi` `verify_input` rows for op 17 (valid, each decoder negative, each foreign id); the plugin's
op 17 rows equal the library's; `SpecTests.cs` `Pool_schedule_complete_with_op17_starts` (every row of the
table: starts, op 17 priced) and `Pool_schedule_missing_an_op17_row_refused` (the same schedule less one op 17
row: `PQZ-REFUSE`, as the built test for any other missing pool row; a mutant that leaves op 17's lengths out of
the exported table starts it and turns it red); `selftest.json` unchanged.

### 9.3 L2 contract (SPECIFIED)

§7 on kinds 12 and 13: the entry and its statement view; `poolTaxPsid()`; the form rule of PPX-0002 in the pool's
init library; the record's two flags; `terms` in the blob; the
three readers' branch (PPX-0044); the two fee-leg seats and the payee's read of PPX-0042 step 6; the entry's
selector excluded by `_batchable`; the verdict check under the tax pool
id; spend log event 6; the bodies in
a linked external library, a `LinkClosure` release pin. Part 1's configuration (§3.3 there) is built once and
serves both entries; if this route is built first it builds that configuration. Storage: nothing new in the pool
namespace (`poolTaxPsid()` is derived from `hashMatrix`); the layout pins of `test/v2/layout/` name the record's slot once. Suites: every forge directory at the
default set; the per-set run as a PQZ change. If a kind passes its size line the split is a linked library first;
a body-module split beyond the standing rulings is the owner's.

### 9.4 L3 `ua-rs` and the other signers

- **`ua-rs` (SPECIFIED):** in the pool module of the PQZ facade, new named-field commands beside the built ones,
  none of which changes: build the taxed step B on the spend handle (the witness check, `seed_pay`, the groups,
  the openings, the envelope or the reference, the proof through `pqz-ffi`, `ctx`), with the refusals of PPX-0046;
  the build read, taken once before step A and kept with the pending operation, and the registration check of
  PPX-0013 before any encryption; the values to show for the one
  confirmation (PPX-0030) and the feasible-set count (PPX-0050);
  check an invoice's class and optional signature (PTX-0015); read a taxed credit
  (payee, tax account's holder, fee payee) with the holder check and the record; recover the payer's own taxed
  payments from the pages. Nothing is signed for this entry. The SDK's reads go through a list of nodes (ARCH-POS-0015; `ua-rs` has no network code and checks the values): the build read (the assignments, every key,
  its evidence, `paymentKemLatest`) from a named or a default node or by the agreement of at least three, an
  `msig` recipient's payment KEM record by that agreement only (PTX-0043), with PTX-0043's key cache (R27); no
  read is keyed by the payer's own nullifier, blobs or `cw` ([PPX-0044](#PPX-0044)).
- **`clientkeys` (SPECIFIED):** the JS reference for `PqzPoolPayWithTax`'s typed rows, `seed_pay`, the group
  seeds, the blob reader by record, and the generator side of the vectors.
- **`zether-prover`:** not reached.
- **`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` (PLANNED):** bindings over
  `ua-rs`; each gains the commands with its own round and reads the same rows. Reason: they follow `ua-rs`'s
  surface, which this round fixes.

### 9.5 L4 SDK (SPECIFIED)

<a id="PPX-0060"></a>**PPX-0060 — One operation of two transactions, three with the link; the terms, the fit
and the confirmation are settled before step A is sent.**

- **Before step A**, in this order:
  1. the build read of [PPX-0013](#PPX-0013) (the classes, the floors, `minAmt`, the tax account of the seller,
     the auditor, the keys and their evidence), taken once and kept with the pending operation, and the
     registration check;
  2. the class: the one the invoice names, its signature checked where it has one ([PPX-0031](#PPX-0031));
  3. `N`, `T`, `F` and `w`;
  4. **the fit of every transaction of the operation** by PTX-0041 from the connected chain's own limits and the
     measured rows of the form: step A, the link where the token has one, and the taxed step B; **and the fit
     of the untaxed step B**, the record's other way out. The estimate takes everything that moves the cost of
     this payment, not the form alone: each envelope or
     the reference, and on an `OFFCHAIN` token the verdict's size for the verifier's quorum. Both limits are
     read: the per-transaction cap against regular gas, the block limit against regular + state;
  5. the feasible-set count, its roots and candidates kept with the record ([PPX-0050](#PPX-0050));
  6. **the one confirmation** ([PPX-0030](#PPX-0030)).

  When a transaction of the taxed operation does not fit, refuse `TX_EXCEEDS_CHAIN_LIMIT` with the figure and
  the limit it exceeds **with step A unsent**, and name what fits: the same payment with fee mode (a) or (b), or
  without an envelope or reference. When the taxed operation fits and the untaxed step B does not, the
  confirmation says so: "on this chain only the taxed form finishes this payment; if it is refused after step
  A the payment waits, and where the token's authority can no longer lift the refusal, until the chain's
  block limit is raised" ([PPX-0021](#PPX-0021)), with the announced changes of the class and of `minAmt`
  beside it ([PPX-0030](#PPX-0030)). After step A the recipient and `w` are committed, so a fit
  decided later could only choose between the taxed and the untaxed payout. **The inherited hold is said
  too:** on an `OFFCHAIN` token whose verifier is transferable and which has an administrator, the
  confirmation carries "this token's administrator can revoke its verifier; while it is revoked no form of
  the payout lands, and if no administrator is left then, never" ([PPX-0021](#PPX-0021)). It is read from
  the token's own views (`pqzVerifyConfig()`, `admin()`), which name no payment.
- **Then** step A by the pool's built call, unchanged (`recipient` the seller, `feeB` by the fee mode), with its
  link where the token has one, and the taxed step B directly after it (`PoolLinkPending()` until the link landed).
  **Between step A's landing and step B** the builder compares the landed record's auditor epoch
  with the kept read's, and on a difference reads again, shows it and waits, with nothing encrypted or proven
  for the continuation ([PPX-0030](#PPX-0030)). Otherwise, while the record can serve, step B is built from it
  with no read about a party ([PPX-0013](#PPX-0013)).
- **Between the steps**, on a refusal that shows a changed value (PTX-0009, PTX-0015, a key version): the build read again, a new split of `w`, the
  changed values shown and confirmed again, never silently. When no split exists, report `POOL_TAX_SUM` with the ways out of
  [PPX-0021](#PPX-0021). The SDK never sends the untaxed step B on its own: that is the user's choice, shown as
  "pays the seller without tax". **A restored or pruned install** (controller call 2026-12-28, the owner may
  override; BUILT, UNAUDITED, `pqz_pool/owed.rs`): a plain `pqz_anon_withdraw_owed` of a spend whose step-A row this
  wallet does not hold cannot know whether it was begun as a taxed payment, so its review carries
  `warning.origin_unknown`: this wallet has no record of how the payment was begun, and if it was begun as a taxed
  one, this pays the seller without tax.
- **Defaults** as part 1's SDK: no fee leg for a fee of 0; `payId` on with a fresh salt; the envelopes and the
  reference off unless asked; and those of [PPX-0050](#PPX-0050).
- **Reading.** The scan of [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117) takes event 6 and the record, by
  the read set of [PPX-0044](#PPX-0044); an event value it does not know stops the page with a named error
  ([PPX-0062](#PPX-0062)); a seller's order match reads `taxClass` and `payId` of the landed credit.
- **Before step A** the SDK passes the builder's values to show and its warnings up to its caller and sends
  nothing, step A included, without the confirmation ([PPX-0030](#PPX-0030)).
- No gas figure in code: the rows of §9.10.

*Tests:* SDK flow tests against anvil with the verifier fake: **`pool_tax_fit_before_stepA`** (form
`(1, 1, 2, 1)` against two local chains with the same per-transaction cap, set above the form's regular gas, that
differ only in block gas limit: at 60 M it is refused `TX_EXCEEDS_CHAIN_LIMIT` with **no step A sent** and the
prover never called (two counters), the offer naming modes (a) and (b); at a block limit that holds it every
transaction lands; a mutant that checks the fit after step A turns the first case red); `pool_tax_fit_capRead`
(apart from it: the block limit high and the per-transaction cap at `2^24`, under the form's regular gas:
refused, naming the cap); **`pool_tax_fit_link`** (a token with the auditor link: three transactions are
priced, shown and sent in order, step A and its link as one group the node admits, and step B sent before the
link is `PoolLinkPending`; a mutant that holds the link until step A landed has step A sent 0 times; a chain whose limits hold
steps A and B and not the link: refused with step A unsent; a mutant that prices two transactions sends step
A there); **`pool_tax_warns_untaxed_unfit`** (form `(1, 0, 1, 1)` at a 60 M block: the confirmation carries the
"only the taxed form" line and the payment lands after it; on a registry-key token, where both fit: no line; a
mutant that does not compute the untaxed fit shows none; with a retirement of the named class announced, its
`eta` is among the shown values, and with none announced it is absent, the control; a mutant that reads the
words in force only shows none); **`pool_tax_warns_verifier_revocable`** (an `OFFCHAIN` token with a
transferable verifier and an administrator: the confirmation carries the line; with a fixed verifier, with
no administrator, and on a `PRECOMPILE` token: none, the three controls; a mutant that decides by the verify
mode alone shows it on the fixed one);
`pool_tax_fit_envelopeCounts` (a block limit between the cost of the same form without an envelope and with two:
the first is sent, the second refused; a mutant that decides by form alone turns one of the two red);
`pool_tax_resplit_prompt` (a class tightened between the steps: the new split shown, nothing sent before the
answer); `pool_tax_never_untaxed_silently`.

### 9.6 L5 app cores, L6, L7 (PLANNED)

`scaas-app` and the TUI show a taxed pool payment, its class and terms, the one confirmation and its warnings,
and carry the invoice with its class in the QR `pay-request` and the PqChat carrier
(part 1 §6.6). PLANNED with their own
rounds: their screens depend on the SDK operation of §9.5 and on no rule of this spec. `pqvault-core` and
`pqchat-core` are not reached.

### 9.7 Node (SPECIFIED)

<a id="PPX-0061"></a>**PPX-0061 — The node relays a taxed step B on public words only.**

- **Row.** One `call` row for the entry on contract kind `pqz`, its `guard.rs` rule equal to
  [PPX-0040](#PPX-0040)'s relay row in both directions; args built from the named fields of PPX-0041; every decode
  bounded by length and depth. It is an unsigned job of class `poolNoteOut`
  ([PQP-0094](2026-11-30-pqz-anonymity.md#PQP-0094)); never on the mesh. **Admission reads the token:** the
  contract kind `pqz` covers the plain PQZ kinds too, which do not declare the entry, so the job is admitted
  only for a token of kind 12 or 13 whose catalogue version declares it, else refused by name with nothing
  sent. The selector tables hold exactly these rows, each pinned: the entry present for kinds 12 and 13, absent
  for kinds 4 and 5.
- **When it sends.** As an unsigned pool job, only when the job pays this node at or above its quote
  ([PQP-0094](2026-11-30-pqz-anonymity.md#PQP-0094)): in mode (b) `relayer` its lane key and `feeB` to its fee
  recipient at or above its quote, as for the untaxed step B; in mode (a) only for a requester it serves. **In
  modes (c) and (d), by default:** `feePayee` is the operator's hidden-fee UA **and** the public floor
  `feeFloor + ⌊feeRateLo·minAmt/10^6⌋`, scaled by `shieldScale` and compared as PTX-0040 compares it, is at or
  above the quote, PTX-0040's `pub` being here `feeB`, counted only where its `feeRecipient` is the operator's; else `RELAY_FEE_REFUSED`, nothing sent. On this row the floor check is the default and not an
  option, because the job has no signer: with no holder of bit 33 the floors are 0, and anyone with a note could
  otherwise have the lane key pay a step B (about 37 M gas) for a provable fee of 0, anonymously. A token whose
  fee rule cannot price the floor, or names no `hidden_fee_ua` (PTX-0040: no floor counted), is refused the same way. **The operator may accept less:** a per-token setting
  of its fee file, off by default, relays a hidden-fee job whose public floor is under the quote. The node still
  reads public words only and never the opening (below); route (1)'s row, a signed job, keeps PTX-0040's option
  (ruled, P13).
- **Whose verdict.** On an `OFFCHAIN` token a job that arrives without a verdict needs one the node asks for,
  and a `poolNoteOut` verdict request is signed by the lane key **the struct's `relayer` binds**. So such a job
  is admitted only with `relayer` the selected lane's address: `relayer = 0` or another address with no verdict
  held is refused at intake, since the node could not authenticate its request. A job that carries the
  recipient's own verdict (the seller asked the service, [PPX-0063](#PPX-0063)) needs no lane binding and is
  simulated with that verdict. **Whether the node renews a verdict depends on the job's lane binding alone,
  not on who supplied the first verdict.** A renewal is a new `poolNoteOut` request, and the lane key signs
  one only for a struct whose `relayer` is that lane
  ([NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034), renewal by class). A job whose `relayer` is the
  selected lane is so renewed by the node, one that arrived with the seller's verdict included. When the verdict of a job under
  `relayer = 0` or another address expires, its epoch passes or the token's verifier changes, the node sends
  **no request**: the job takes [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)'s outcome for a job whose
  own verdict ran out (`PQZ_VERDICT_EXPIRED`: requeued and waiting, a `~gateway` job `dead`, never while a
  sent transaction of it may still land). The payment is finished by a new post of the same proof with the
  recipient's fresh verdict, or by a job proven again with `relayer` the lane (`relayer` is in `ctx`, so it is
  another proof and another statement), which the node renews itself (C7, [§14](#14-owner-questions)).
- **One claim for both step B entries.** The taxed and the untaxed step B of a record take the pool's built
  `step_b` claim, keyed by the nullifier (the pool claims of [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034)): of two jobs for
  one record on this node only one is broadcast, the other waits and ends when the record is consumed. A payer
  that hands the two forms to two nodes can still have one revert after the other landed: that node bears the
  reverted transaction's gas and is paid nothing, as for any step B raced across nodes; the quote promises no
  refund. The same holds for a job whose opening is junk: the node does not read it.
- **Dependent job.** A taxed step B depends on its step A and, with the link, on the link, as the untaxed one
  does. A job whose parent's record is already canonical is standalone: it is checked at intake, by the node's
  own proof check on an `OFFCHAIN` token where it carries no verdict. **A child submitted with its parent takes
  no proof check, no verdict request and no simulation at intake**
  ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170)): its statement reads the record its parent writes. They
  run at its release, at a pinned block that holds the parent's record at a canonical block.
- **The id is chosen by the entry.** For this entry the node's intake check, its verdict request, every verdict
  renewal it may make (above) and the verdict it attaches take op 17 and the token's `poolTaxPsid()`, read from the token; the path
  that serves the other pool entries with `poolPsid()` is not reused for it.
- **Never an oracle.** The node holds no PQZ or KEM secret of the fee payee; no code path of the relay decision
  takes one, and no operator hook may add one before inclusion. The operator reads its fee in its wallet.
- **Fit:** `TX_EXCEEDS_CHAIN_LIMIT` from its own read of the chain's limits (PTX-0041), for the job as given.
- **Simulation** refuses what the chain would refuse; the refusals of PTX-0009 and PTX-0015 are terminal for the
  job and named in its status; never `dead` while a sent transaction may still land.
- **Operators' note.** One new entry and no changed job shape. A hidden fee is a PQZ credit under a key of the
  token's class and scope; the fee-file key for the hidden-fee UA is part 1's. New in the fee file: the per-token
  setting that accepts a hidden-fee pool job under the quote (default off). A hidden-fee wallet takes this
  round's reader before the operator names its UA as `feePayee` ([PPX-0062](#PPX-0062)).

*Tests:* `scaas-node` `pool_tax_relay` (the row from named fields, simulated);
**`pool_tax_unsigned_floor_zero_refused_by_default`** (a token with no floor set, a job valid in everything, a
valid proof and `feePayee` the operator's UA, the fee file naming a converting rule and that UA as
`hidden_fee_ua` for the token, the under-quote setting off: `RELAY_FEE_REFUSED`,
nothing sent, the lane key's nonce unchanged; the controls: the same job on a token whose public floor covers the
quote is sent, and the first job is sent with the operator's setting on; apart, a fee file that names no
`hidden_fee_ua` refuses the covering job too; a mutant that skips the quote
comparison despite `convert = true` sends the first job and turns it red); `pool_tax_fee_floor_below_quote_refused`
and its control; `pool_tax_fee_payee_not_operator_refused`; **`pool_tax_relay_ignores_opening`** (two jobs, each valid with its own proof, equal in every word the relay
policy reads; the fee payee's opening of the first unseals, that of the second is 1,648 well-formed bytes that do
not, which the proof does not cover and `openingsHash` binds: the two get the same decision, and each is
forwarded with its own bytes unchanged. The fee ciphertext is proven and so cannot be garbage in a job that
simulates); `pool_tax_verdict_id` (on an `OFFCHAIN` token the request, a renewal and the attached verdict carry
`poolTaxPsid()`; a mutant that takes `poolPsid()` gets `PqzVerdictMismatch(2)` in simulation and turns it red); `pool_tax_hex_args_refused`; `pool_tax_exceeds_chain_limit_twoLimits`;
`pool_tax_terms_mismatch_terminal`; `pool_tax_child_waits_for_stepA` (a group of step A and the taxed step B:
at intake the child's proof-check counter and verdict-request counter are 0 and it is `POOL_PARENT_PENDING`; at
release each is 1; a mutant that checks the child at intake fails on the missing record);
**`pool_tax_verdict_needs_bound_lane`** (an `OFFCHAIN` token, no verdict attached: `relayer` 0, and `relayer` a
foreign address: refused at intake, no verdict requested; `relayer` the lane: admitted and the request signed
by that lane; the job with the seller's own verdict and `relayer = 0`: admitted; a mutant that admits the
first sends a request the service refuses); **`pool_tax_seller_verdict_not_renewed`** (an `OFFCHAIN` token, a
queued job with the seller's verdict and `relayer = 0`; the verdict expires while it is queued, and in a second
case the token's verifier is replaced: the lane's verdict-request counter stays 0, the job is
`PQZ_VERDICT_EXPIRED` and nothing is sent; the same proof posted with the seller's fresh verdict is sent and
lands; the control, the payment proven again with `relayer` the lane (another `ctx`, another proof) and
posted **with the seller's verdict for that statement**: at expiry it is renewed by one lane-signed request
and lands, so both branches start from a seller-supplied verdict and differ in the lane binding alone; a
mutant that renews the unbound job with the lane key sends a request the service answers `SUBJECT_MISMATCH`,
and one that renews nothing a seller supplied turns the control red); **`pool_tax_stepB_claim_shared`** (a taxed and an untaxed job for
one nullifier: one is journaled, the other skipped with no attempt counted and ended when the record is
consumed, 0 second broadcasts; a mutant with a claim class of its own for the taxed entry broadcasts both);
`pool_tax_admission_by_kind` (a kind 4 token: refused by name; a kind 12 token of a release without the entry:
refused; the selector rows as stated); e2e on anvil with the verifier fake.

### 9.8 Verifier service (SPECIFIED)

<a id="PPX-0063"></a>**PPX-0063 — One more row of the request map.** [VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003)'s
map gains: entry `mtxPoolPayWithTax`, op byte 17, class `poolNoteOut`, field `requestSig`, subject the struct's
`relayer` or the recipient of `poolStepA(nf)` at the pinned block (the seller), never the note's owner; statement
view `poolPayWithTaxStatement(b, out)`; `proofSystemId` `poolTaxPsid()`. The request holds the struct and the output. The checks of VS-0018 apply as to step B. **The key list of a taxed
pool statement is every key it names:** the payee's, the tax account's and the fee payee's when present, each at
the version the struct names, and `pk_a` when on: the **current** key, at the pinned block, of the auditor UA of
the record's epoch (the epoch names a UA, not a version; a key that auditor rotated inside an unchanged epoch is
the one the statement takes). For each, VS-0018 step 7 in full: the stored
proof bytes hash to the record's and verify as `R_REG`, and the key has one owner (`POP_NOT_STORED`, `POP_HASH`,
`POP_INVALID`, `KEY_OWNED_ELSEWHERE`; zero verdicts). **The service runs its own check for each key whatever
the registry holds:** a scoped key the chain already proved (`proven`) is checked again like any other. A list left at step B's (the recipient and the auditor) would
sign a payment whose tax account or fee payee holds a key related to another party's, which opens `T` or `N` in
the shared group ([PPX-0012](#PPX-0012)). `pqz-offchain`'s `verify_offchain` dispatches
op 17 under the tax pool ids only. The service compares the statement's id word with the token's `poolTaxPsid()`
for this entry and signs that id into the verdict; for every other pool entry it keeps `poolPsid()`. The scoped-key
checks of its other entries are unchanged. The tax account's holder and the fee payee sign no request for the
payment. **A disclosure of a leg of a taxed pool entry** is the built `verifyTransferAmount` request under the
token's ordinary `proofSystemId()`. VS-0003's subject rule for a pool payout (the leg-0 receiver or the auditor)
is widened for an entry whose record has `pool`: the subject is **the owner of the selected leg**, or the
auditor of the entry where it has the copies. The owner is found by the record, never by a length: leg 0 the
`payee` and leg 1 the `taxAccount` in the main blob; leg 2, only with `feeLeg`, the `feePayee`, in the main blob
when `feeShared` and in `other` when not (PTX's lookup, which reads leg 2 from `other` always, is for route
(1)'s blobs). **A leg the entry does not have** (leg 2 without `feeLeg`, leg 3 and above) is answered as part
1 has it for a taxed entry: a role-2 request stops at the subject's read, which finds no party
(`SUBJECT_MISMATCH`, VS-0018 step 4), before any statement view; the entry's auditor, whose subject is
established without the leg, reaches the token's statement view, which reverts
(`STATEMENT_VIEW_REVERTED`, step 6). `UNKNOWN_ENTRY` is the lookup's own refusal and is tested on the lookup
alone. The role fits the kind as built: on a registry-key
token kind 1 with role 2 and kind 2 with role 3; on an opening token kind 0 with role 2 or 3; **role 1 never:**
a pool payout has no sender UA for the service to authenticate, so it signs no kind-0 verdict of a pool entry
on a registry-key token. That is the absence of a subject, not of the proof: the payer can still make a
`SENDER_S` proof ([PPX-0044](#PPX-0044)). *Tests:*
`scaas-pqz-verifier` rows for the entry (valid, for the Cauchy and the Poseidon2 id, each verdict then landing on
its token end to end; the subject not the relayer or the seller: `SUBJECT_MISMATCH`; the entry with a statement
under `poolPsid`, and a request for step B carrying a taxed statement: refused); **`pool_tax_keys_all_checked`**
(one row per key, on a registry-key and on an opening `OFFCHAIN` fixture: the payee's, the tax account's, the fee
payee's and the auditor's key stored with proof bytes that fail `R_REG`: each `POP_INVALID` and no verdict; each
with no proof bytes stored: `POP_NOT_STORED`; the control with four proven keys gets its verdict; a mutant whose
key list is step B's turns the tax account's and the fee payee's rows red; **two more rows:** a tax account's
scoped key the chain proved earlier, with stored proof bytes altered since in the fixture: `POP_HASH`, which a
service that trusts `proven` would sign; and an auditor that rotated its key inside an unchanged epoch: the
verdict is for the statement with the current key and the service checks that version, while a request built
with the key of step A's block is a statement mismatch); **`pool_tax_disclose_owner_by_record`** (through the
HTTP service, for a payment of form `(0, 1, 1)` and one of `(1, 1, 2)`: the payee for leg 0, the tax account's
holder for leg 1 and the fee payee for leg 2 each get their verdict; each asking for another's leg is
`SUBJECT_MISMATCH`; the auditor gets each leg where the entry has copies; leg 2 of a payment without a fee leg
is `SUBJECT_MISMATCH` asked with role 2 by any of the three parties, the statement view called 0 times, and
`STATEMENT_VIEW_REVERTED` asked by the entry's auditor; the lookup alone, given leg 2 of that record,
answers `UNKNOWN_ENTRY`; a role-1 request for a leg of a registry-key pool entry is `SUBJECT_MISMATCH`;
mutants: the pool payout rule left at "leg-0 receiver" refuses the tax account's
holder, and leg 2 looked for in `other` under `feeShared` fails the fee payee); `pool_tax_no_decrypt` (PPX-0051).

### 9.9 Vectors (SPECIFIED)

All generated, then checked; every language reads the same rows.

| File | Holds | Read by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` | part 1's file; a section `pool` with three kinds of row (below): candidate, sum-range and split-search, each `→ accept ❘ the builder's refusal name` | the pool prover, `clientkeys`, every `ua-*` |
| `smartcontracts/vectors/pqz-pool/<set>/stmts.json`, `proofs/`, `negatives.json`, `cheat.json`, `max-proof-len.json` | new rows per generated tag and matrix: statement, witness, proof, each decoder negative, each cheat of PPX-0015; `max_proof_len` per shape | `pqz-vectors --check`, `pqz_kat.py --check`, `pqz-ffi`, the plugin, `scaas-pqz-verifier`, the node, forge |
| `<set>/typed.json` | `PqzPoolPayWithTax`: type string, typehash, `ctx` per form, and the domain-wrapped digest as the refused `ctx` | `clientkeys`, every `ua-*`, the node, the verifier service, forge |
| `<set>/derive.json` | `seed_pay`, and each group seed in a row of its own | `clientkeys`, `ua-rs`, every `ua-*` |
| `<set>/entries.json` | the scripted entry: step A then the taxed step B per form, with the blobs and the record; on an `OFFCHAIN` fixture the verdict under each tax pool id, and the same under `poolPsid` as the refused row | forge, the SDK's tests, the node, `scaas-pqz-verifier` |
| `opening.json`, `tax/envelope.json` | part 1's rows; rows over a pool `seed_grp` and with family 2 | `pqz-ffi`, `clientkeys`, every `ua-*` |

The existing rows of every file do not move. **Three kinds of row** in the section `pool`, because one shape
cannot hold all three questions:

- a **candidate** row gives every witness value, `{N, T, F, w}` and the block words, and asks "is this payment
  valid": the builder checks a candidate line by line and answers with the name of the line it breaks, **before
  any search**;
- a **sum-range** row gives `{N, T, F}` and no `w`, because none is representable: the sum, computed in a wider
  integer, is `≥ 2^64`, `AMOUNT_RANGE`;
- a **split-search** row gives `w` and the block words and no candidate, and asks "is there a split": a split,
  or `POOL_TAX_SUM`.

**Known answers** [derived; `10 %` is `taxRateLo = 100,000`]:

| Row | Kind | Words `(ρ_lo, T_lo, ρ_hi, T_hi)`, floors | `N`, `T`, `F` | `w` | Answer |
|---|---|---|---|---|---|
| T1 10 % | candidate | `(100000, 0, 100000, 0)` | 1,000, 100, — | 1,100 | accept |
| T1 10 %, sum | candidate | the same | 1,000, 100, — | 1,101 | `POOL_TAX_SUM` |
| T1 10 %, tax low | candidate | the same | 1,001, 99, — | 1,100 | `TAX_BELOW_FLOOR` |
| T1 10 %, no split | split-search | the same | — | 1,110 | `POOL_TAX_SUM` |
| T1 10 %, beside the skipped total | split-search | the same | found: 1,009, 100, — | 1,109 | accept |
| T1 10 %, beside it, above | split-search | the same | found: 1,010, 101, — | 1,111 | accept |
| Fee (c) | candidate | T1 10 %, `feeFloor = 7` | 1,000, 100, 7 | 1,107 | accept |
| Fee (c), low | candidate | the same | 1,000, 100, 6 | 1,106 | `FEE_BELOW_FLOOR` |
| No fee leg, floors in force | candidate | T1 10 %, the token's `feeFloor = 7`, the block's words 8 and 9 zero | 1,000, 100, — | 1,100 | accept ([PPX-0014](#PPX-0014)) |
| Fee (d) | candidate | T1 10 %, `feeRateLo = 10000`, `minAmt = 500` | 1,000, 100, 10 | 1,110 | accept; public floor 5 |
| T1 10 %, top | candidate | `(100000, 0, 100000, 0)` | 16,769,767,339,735,956,014, 1,676,976,733,973,595,601, — | `2^64 − 1` | accept |
| T1 10 %, top, with a fee leg | sum-range | the same, `feeFloor = 0` | the same and `F = 1` | — | `AMOUNT_RANGE` |
| T3 floor 5, largest `T` | candidate | `(0, 5, 1000000, 2^64 − 1)` | 1,000, 18,446,744,073,709,550,615, — | `2^64 − 1` | accept |
| T3 floor 5, one more | sum-range | the same | 1,000, 18,446,744,073,709,550,616, — | — | `AMOUNT_RANGE` |
| `minAmt`, candidate | candidate | T1 10 %, `minAmt = 500` | 499, 49, — | 548 | `NET_BELOW_MIN` |
| `minAmt`, the same `w` searched | split-search | the same | — | 548 | `POOL_TAX_SUM` (`N ≥ 500` needs `w ≥ 550`) |

**Every range is cut by the sum.** In the pool a row fixes `w`, so `T = w − N − F` is one value; where the shared
table shows an interval for `T` (the uncapped T2 and T3 rows up to `2^64 − 1`), the pool reads it intersected with
`N + T + F < 2^64`: at `N = 1,000` without a fee leg the largest valid `T` is `2^64 − 1 − 1,000`, the row above.
**Every negative candidate names all its witness values and breaks one line only,** so its answer depends on no
order of the checks: in "tax low" the sum holds and (L) fails; in "fee low" the sum, (L), (U) and (M) hold and (F)
fails; in the `minAmt` candidate `T = 49 = ⌊49.9⌋` satisfies (L) and (U), the sum holds and only (M) fails. In the
two sum-range rows every bound row holds. The generator checks this for each row: a negative candidate that
breaks two lines, a sum-range row that carries a `w`, and a split-search row that carries a candidate each fail
`--check`.

A row of the shared table with `fee ≠ 0` is a row of route (1): the pool reader skips it, and its test asserts
which rows it skipped. *Tests:* each generator's `--check`; each consumer's reader test fails on one changed cell
(a mutant per consumer).

### 9.10 Deploy, catalogue and gas rows (SPECIFIED)

- **Releases.** Kinds 12 and 13 gain the entry and its library; `PqzSet` gains two constants per set, so
  `SET_DIGEST` moves once for every PQZ token of the release (with part 1's ids when both land together). Nothing
  deployed is upgraded: new versions enter the factory's catalogue, and every chain is test-only, so there is no
  migration. The deploy script's change runs the node e2e deploy on anvil before merge; every contract deployed
  is verified on the chain's explorer.
- **Catalogue.** The rows of kinds 12 and 13 state the entry and the tax pool ids per set and matrix.
- **Chain.** The image with op 17 and the chainspec with the complete pool row set, op 17's rows among them, go
  onto a chain together ([§9.2](#92-l1-precompile-and-plugin-specified), P12): the owner's calibration on that
  image gives the rows, and each test chain is reset with them.
- **Readers before the entry.** The `ua-rs` reader of [§9.4](#94-l3-ua-rs-and-the-other-signers) and the SDK scan
  of §9.5 are released before any chain's catalogue offers the entry, and a tax account or a hidden-fee UA is
  named only for a holder whose wallet has them ([PPX-0062](#PPX-0062)).
- **Gas rows.** A forge pin per form `(S, F, G, A)` at the default set and the set-sensitive pins at the others,
  each written old → new in its commit, regular and state apart; `pqz-pool-gas/<set>.json` rows for the entry;
  `sdk_gas.json` rows per chain profile, which PTX-0041's decision reads. All are measurements of §10; none is
  known today.

### 9.11 Beside the PQZ L3 round

<a id="PPX-0062"></a>**PPX-0062 — This spec adds; it changes nothing the L3 round has settled.** The pool's L3
(`ua-rs`, [plan](../plans/2026-12-09-pqz-anonymity-l3.md)) is being built on L0 to L2 as they are.

| What the L3 round relies on | Here |
|---|---|
| `poolPsid`, its label, digest row, 31 tags, statement lengths, every vector row under `pqz-pool/` | unchanged, byte for byte: the taxed relation has its own id, tags and rows (PPX-0011) |
| Step A and the untaxed step B: structs, type strings, `ctx`, entries, views | unchanged (P1) |
| PQP-0090's derivations, `seed_out`, the key tiers of PQP-0126 | unchanged: `seed_pay` is a new label; no tier gains or loses a power |
| The facade's commands, their named fields and their rows | unchanged: the taxed commands are new names in the same module |
| The reading calls and the scan | they gain one branch (event 6, the record); on a token without a taxed payment they read exactly as built |
| `PqzVerifyRequest` rows per class | unchanged; one new row of the same class `poolNoteOut` |

- **What does move, once, for every reader:** `PqzSet` gains constants, so `SET_DIGEST` and what pins it (a
  payment request's `setDigest`, a vector's set row) are regenerated: a value, not an interface. The form rule of
  PPX-0002 changes which form a pool token with the tax feature has; L3 reads `poolWithdrawForm()` and takes
  either.
- **Order.** L0 to L2 of this spec are built beside the L3 round and touch none of its files. The L3 part of this
  spec (§9.4) is built on the L3 round's merged module, after it, so no task of that plan changes.
- **Two requirements on readers built before this round**, each to be kept as a test where the reader lives.
  1. **The spend-log scan fails closed on an unknown event.** The scan is the SDK's (PQP-0117); `ua-rs` L3 is
     handed a blob's location and reads no page. An event value the scan does not know stops the page with a
     named error and is never read as a known event.
  2. **The holder check never turns a credit it cannot parse into a skip.** A skip mark is bit 63 of the slot,
     never cleared (CTR-PQZ-0041): a tax account's wallet that skipped a taxed credit would lose `T` for good. The
     built check has the property, and this spec makes it a requirement of the L3 plan: a slot whose offsets are
     not op 1's, or a blob that is not op 1's exact length with its `n` of 1 or 2, is "not checked" (an input
     error), and only a check that ran and failed is a skip. No taxed blob has an op 1 blob's length at any set
     [derived over every set and form: the nearest pair of lengths is 6,876 B apart; the fee blob's `u` is at
     offset 0, not 16]. So a wallet without this round's reader takes no taxed credit for an op 1 credit.
- **What protects a tax account or a fee payee whose wallet does not know the record: nothing is lost, and it
  waits.** Such a wallet can neither accept nor skip a taxed credit, so its signed rollover stops before it; the
  credit stays pending (a pending slot is never refused for a full queue, CTR-PQZ-0008) until a wallet with the
  reader of §9.4 reads `taxedBlob` and rolls it over. On a token without the opening there is no skip mark and the
  slot's offsets decrypt as they are. **Release order:** the reader first, the entry second
  ([§9.10](#910-deploy-catalogue-and-gas-rows-specified)); operators' note: a tax account's and a hidden-fee
  wallet read `taxedBlob` before any rollover.

*Tests:* `pqz-vectors --check` with every existing pool line byte-identical (PPX-0011); SDK
`pool_scan_unknown_spend_event_refused` (an event value of 7: a named error, nothing parsed; the control page with
events 1 to 6 reads; **and the SDK release that precedes this round, run against a page that holds event 6,
stops with its named error**, checked on that release before any catalogue offers the entry: that tree's pool
scanner is not in this one, so this is a release check and not a claim about built code); `ua-rs` **`pool_tax_unknown_blob_never_skips`** (the L3 round's holder check, without this
round's reader, given the payee's, the tax account's and the fee payee's credit of each opening form: each is
"not checked", none a skip, and the marks it would sign are empty; the control, an op 1 credit with a bad
opening, is a skip. **Each guard has its own case on an op 1 fixture that is valid but for that guard**,
because on a real taxed blob the guards cover each other: with the offset check removed the exact-length check
still refuses the tax account's and the fee payee's credit, and with the length comparison removed an audited
main blob is still refused by its `n` of 3 or 4, so neither mutant turns a taxed case red. **The offset
guard:** a valid op 1 opening credit whose slot offsets alone are moved off `(16, 16 + P(u))` is "not checked";
a mutant without the offset check **accepts** it, since the parser reads the blob at fixed positions and not
at the slot's offsets, and the opening still checks. **The length guard:** a valid op 1 opening credit with
op 1's offsets whose blob has one opening's length of bytes appended, the last byte again its `n`, is "not
checked"; a mutant without the length comparison parses the unchanged prefix and **accepts** it. Each mutant
is told from the original by `Accepted` against the input refusal; neither yields a skip, and the
bad-opening skip above stays the separate control. A blob shorter
than the layout is "not checked" before any slice is taken, its own case. The taxed credits above stay as
the end-to-end controls); a length test over every set and
form that no taxed blob equals an op 1 blob's length.

## 10. Numbers

Every figure in this spec is one of: **[measured]**, by the research spike, proved and verified, sizes and counts
only; **[derived]**, with its working where it stands; or an **[estimate]**. All of this section is for
`n2304-kmax4096`, the auditor on, the Cauchy matrix (P7). **This spec ran no measurement of
time, gas or price**; op 17's prices are the calibration's of 2026-12-26 (below).

**The circuit** (`pqz-core/research/pool-spike/runs/2026-12-22-note-out-tax.txt`, research code, UNAUDITED):

| Shape | Rows [measured] | Constraint weights [measured] | Statement B [measured] | One proof B [measured, verified] | Bound B [derived: the crate's formula at the measured rows] |
|---|---|---|---|---|---|
| Step B today (the baseline, equal to the recorded op 11) | 61 | 7,399 | 55,856 | 202,386 | 206,248 |
| two legs | 63 | 7,549 | 74,928 | 203,784 | 207,688 |
| three legs, one group | 64 | 7,655 | 93,616 | 203,856 | 208,408 |
| three legs, two groups | 121 | 14,571 | 112,048 | 246,152 | 249,448 |

A row is 720 B. The second group's `u = Aᵀr + e1` adds 57 rows, 41,040 B. Counted only, not proved [measured
counts]: without the auditor 63 and 120 rows; with the Poseidon2 matrix 63 and 121. The statement lengths are the
spike's layout, which PPX-0014 adopts.

**The transaction** [derived]: calldata = the padded bound, the packed ciphertexts, op 11's counted ABI of 1,444 B
and 48 words for the taxed fields; regular gas the calldata floor `15,000 + 64·B` (EIP-7976); state gas 1,530 per
stored byte, 183,600 per blob, 97,920 per new slot; an opening token carries its openings and an `mldsa65`
verdict; no envelope, no reference. Both limits must hold: regular `≤` the per-transaction cap
(`2^24` = 16,777,216 on our chains, EIP-7825) and regular + state `≤` the block gas limit (EIP-8037). "60 M" is an
example block limit; the decision is PTX-0041's, from the chain's own limits.

| Form `(S, F, G)` | Calldata B | Stored B | Regular | Against `2^24` | State | Regular + state | Against 60 M |
|---|---|---|---|---|---|---|---|
| Step B today, registry-key | 221,156 | 13,621 | 14,168,984 | 2,608,232 under | 21,514,860 | 35,683,844 | fits |
| Step B today, opening | 227,748 | 30,165 | 14,590,872 | 2,186,344 under | 46,827,180 | 61,418,052 | **1,418,052 over** |
| `(0, 0, 1)` | 224,324 | 13,829 | 14,371,736 | 2,405,480 under | 22,126,860 | 36,498,596 | fits |
| `(0, 1, 1)`, the shared group (P3) | 225,220 | 14,053 | 14,429,080 | 2,348,136 under | 22,665,420 | 37,094,500 | fits |
| `(1, 0, 1)` | 232,548 | 18,773 | 14,898,072 | 1,879,144 under | 29,691,180 | 44,589,252 | fits |
| `(1, 1, 2)`, the fee leg's own group (P4) | 291,012 | 35,550 | 18,639,768 | **1,862,552 over** | 55,838,880 | 74,478,648 | **14,478,648 over** |

- **The stored bytes and state gas of the four taxed rows are this spec's layout**, not the spike's: the 44 B of
  `terms` on every row (67,320 state gas), and on the registry-key rows the tail the spike's fit left out, 57 B
  and 65 B. Against the research note's §6.8 (13,728, 13,944, 18,729 and 35,506 B) that is 101, 109, 44 and 44 B
  and 154,530, 166,770, 67,320 and 67,320 more state gas [derived]. The calldata and regular columns are §6.8's.
- **The untaxed step B on an opening token does not fit 60 M today and the taxed one does**, by 15.4 M: the taxed
  blob has no zero placeholders (PPX-0043). With them two legs would be about 64.9 M (the note's figure). What
  that means for a record's ways out is [PPX-0021](#PPX-0021); the SDK computes both fits before step A
  ([PPX-0060](#PPX-0060)).
- **With the link** a payment is three transactions; the link's own figure is the pool's (op 14) and does not
  move here.
- **Not in the table** [derived]: an envelope adds 1,688 stored bytes, 2,582,640 state gas
  and about 0.11 M regular; the sealed reference 80 B, 122,400 and about 0.006 M; a word of the struct this spec
  has beyond the 48 counted, 2,048 regular each. The forms that fit keep more than 1.8 M under `2^24` and 15 M under 60 M, so none of these decides a fit.
- **The precompile price decides no form's gas** at this set. On a registry-key token the calldata floor stays the
  larger side up to a price of 9,435,284 (two legs) and 9,476,471 (three legs, one group) [derived with the untaxed
  entry's work, 1,110,000]; the calibrated prices ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration)) are at most 6,596,000 and 7,448,000 there with the auditor on, 6,870,000
  and 6,905,000 with it off, and `PqzPoolTaxGas.t.sol` measures each registry-key form at its floor with them. The
  two-group rows (10,188,000 to 11,105,000) are read by no token at this set: only an opening token has the fee leg's
  own group here (`S_AUD` = 3), and it makes no precompile call. The dearest form a registry-key token admits, three
  legs with two envelopes, is 14,650,264 regular, 2,126,952 under `2^24`; the dearest that fits on an opening token, two
  legs with the reference, 14,701,464, 2,075,752 under. At `n2048-kmax1024` (`S_AUD` = 2) a registry-key token with the
  auditor does read a two-group row; its price is not measured.
- **`(1, 1, 2)` exceeds both limits** at this set: the form is specified, the token accepts it, and the SDK and
  the node refuse it by name where the chain's limits do not hold it (P4, PTX-0041). It needs a per-transaction
  cap above 18.7 M and a block above 74.5 M [derived].
- **The other sets**, one line each (P7) [derived in the note from the circuit's counts]: `n2048-kmax1024`: two
  legs 13.2 M / 13.8 M regular, fit; the fee leg's own group, which a registry-key token with the auditor uses
  there (PPX-0012), 16,782,232 regular, 5,016 over `2^24`. `n2560-kmax16384`: two legs 16.2 M / 16.7 M regular
  (50,280 under `2^24` on an opening token), three legs in one group 16.3 M; two groups over both limits. No form
  is refused by set.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

1. (Done at `n2304-kmax4096`, 2026-12-26.) Verify time and the verifier's peak memory of op 17 per shape, set and matrix, and from them the price rows
   (the owner's calibration, [PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)); each price against the
   ceilings above.
2. Prover time and peak memory per shape, native and wasm32: the second group nearly doubles the rows.
3. The full transaction of each form on each key class with forge enforcing EIP-7825: regular against the cap and
   regular + state against the block limit, side by side, with no envelope, one and two, and with the reference; the untaxed step B of the same token beside each, and the forms without
   the auditor; the minimum block gas limit per form that results.
4. Proofs, not only counts, for the forms without the auditor and with the Poseidon2 matrix; the tests at
   `n2560-kmax16384`, which the spike's run stopped; the bound per shape at the other two sets.
5. The verdict path on `OFFCHAIN` tokens per verifier quorum (the table takes a single `mldsa65` verdict).
6. Runtime and init size of kinds 12 and 13 with the entry and its library, against the size gate.
7. Op 17's verify with the circuit cache against the rebuilt circuit, per shape (PPX-0015): time and peak memory
   of each, which decides whether the cache is built.
8. For the review of PPX-0012: the estimator record of the 96-hint instance. It is met only by an adversary that
   already holds every amount of the group (PPX-0012), so it decides no confidentiality claim of this route.

*Test of this section:* `PqzPoolTaxGas.t.sol` `test_twoLimits_perForm` logs regular and state apart and asserts
each against its own limit (a form over either is a red row with its figure, never a skipped one); its summary in
`runs/` sets each measured figure beside this section's.

## 11. Tests and gates

Every rule above names its tests. Round-level rules: a negative test runs beside a positive control and changes
one thing; each new refusal and each row has a mutant through `scripts/mutant_guard.py`; the per-task suites run
at the default set and the full CI run (`ci-full`) once at the round's end; the pqz gate runs once on the final
core tree and is recorded in `runs/`; pins move only with old → new figures. A review of the built code follows
[docs/review.md](../../review.md), with a cryptography area for §4 and PPX-0012 and an adversarial area for §5,
§6 and §8.

**Defect classes the reviews of part 1 and of this spec found, and where this route holds each.** Part 1's fixes
are merged (its rulings to R28, PTX-0043); where a mechanism is shared this route names part 1's rule and
does not restate it.

| Class | Held by |
|---|---|
| The auditor at landing, resolved from the blob record alone after a replacement, for a reader that starts from a pending slot | PTX-0034's `taxedBlob.auditorUA`, the epoch the step-A record's ([PPX-0044](#PPX-0044)) |
| KEM keys: equal keys across groups; a key authenticated or read by majority before sealing | PTX-0043 and PTX-0016 on a pool build ([PPX-0013](#PPX-0013)) |
| The seed guard on every build, one that seals nothing included; the salt's source | the encryption is the guarded call; the prover's source ([PPX-0013](#PPX-0013)) |
| The mapped tax account and the hidden-fee recipient take the fee-leg seat at a fee of 0 too | [PPX-0042](#PPX-0042) step 6 |
| Related keys, which a comparison of bytes passes | a verified `R_REG` proof for four keys, per token class ([PPX-0012](#PPX-0012), [PPX-0063](#PPX-0063)) |
| One path proves op 17; every bound value shown; no party's signature in the call | [PPX-0030](#PPX-0030), [PPX-0031](#PPX-0031) |
| The `OFFCHAIN` verdict argument, and the taxed proof id in the token, the node and the verifier service | [PPX-0041](#PPX-0041), [PPX-0042](#PPX-0042) step 8, [PPX-0061](#PPX-0061), [PPX-0063](#PPX-0063) |
| The words a later reader needs after a class or floor changed | `terms` in the main blob; no pool proof is logged or re-verified ([PPX-0043](#PPX-0043)) |
| Known-answer ranges cut by the sum; negatives that reach the refusal they name; a negative per leg, copy and group | [§9.9](#99-vectors-specified); [PPX-0015](#PPX-0015); the tests of [PPX-0001](#PPX-0001), [PPX-0021](#PPX-0021), [PPX-0030](#PPX-0030), [PPX-0031](#PPX-0031), [PPX-0051](#PPX-0051), [PPX-0061](#PPX-0061) |
| A fee blob cannot be read through `entryPtr` | read by its address, as every pending slot's pointer (PTX-0035, [PPX-0045](#PPX-0045)) |
| A seller kind that cannot hold a PQZ key | landing tests use PQZ holders ([PPX-0031](#PPX-0031)) |
| Amounts pinned by public bounds | [§8.1](#81-who-learns-what) |
| The fit decided by form alone | [PPX-0060](#PPX-0060) |
| A read keyed by the payer's own nullifier, blob or `cw` | the read set of [PPX-0044](#PPX-0044) |
| Op 17's price rows | rows of the one complete pool set (P12, [§9.2](#92-l1-precompile-and-plugin-specified)) |
| A reader that does not know the record | never a skip; the reader released before the entry ([PPX-0062](#PPX-0062)) |
| A cached verifier that ignores a public word which scales a form | the combination equals the rebuilt circuit's ([PPX-0015](#PPX-0015)) |
| An assignment (the tax account, the auditor) taken from an unverified node, with genuine keys | PTX-0043's build read with this route's assignments, and the registration check before encryption ([PPX-0013](#PPX-0013)) |
| A way out promised without its conditions; a feature switch that closes one | the table and the fits of [PPX-0021](#PPX-0021); the entry does not read feature 23 ([PPX-0042](#PPX-0042) step 1) |
| A payee the untaxed form refuses, paid by the taxed one; a redirected fee to it | one call for both forms ([PPX-0042](#PPX-0042) step 6) |
| A disclosure kind or subject that does not exist for the token class or the leg | [PPX-0044](#PPX-0044), [PPX-0063](#PPX-0063) |
| "Every admitted deposit" as the anonymity set | the feasible set and the wallet's warning ([PPX-0050](#PPX-0050)) |
| A confirmation asked after the irreversible step | one confirmation before step A ([PPX-0030](#PPX-0030), [PPX-0060](#PPX-0060)) |
| A key or KEM record fetched only for one's own payment | for a landed payment, on the scan's page-driven schedule ([PPX-0044](#PPX-0044)); for a payment in progress, read once before step A and kept, a direct read after it being a stated limit ([PPX-0013](#PPX-0013)) |
| `payNo` promised from state where no carrier was sent | [PPX-0013](#PPX-0013) |
| An unsigned job relayed for a provable fee of 0 | the node's default ([PPX-0061](#PPX-0061)) |
| A hold that a final disable makes permanent, written as a wait; a setter called refused that is not | the wait and the final hold told apart ([PPX-0021](#PPX-0021)) |
| A guarantee wider than what the spec adds; a hold of both forms the pool already has | the tax adds no hold to the untaxed form; the inherited holds named, the revoked verifier said before step A ([PPX-0021](#PPX-0021), [PPX-0060](#PPX-0060)) |
| A count the wallet cannot compute from state, or cannot compute again | the smaller set where the pages do not tell; the snapshot kept with the pending operation; unknown after a restore without it ([PPX-0050](#PPX-0050)) |
| A rebuild input that only a read keyed by one's own payment gives; a bundle taken for evidence | the read kept from before step A, a direct read keyed by the parties when it cannot serve ([PPX-0013](#PPX-0013)); the bundle compared with the read ([PPX-0044](#PPX-0044)) |
| A confirmation that must carry a value which may not exist yet | the two ciphertext hashes derived after it, inside the checked builder ([PPX-0030](#PPX-0030)) |
| A rule keyed on who acted where the mechanism is keyed on a binding | renewal by the job's lane binding ([PPX-0061](#PPX-0061)) |
| A mutant's predicted outcome that the code does not give | `Accepted` against the input refusal ([PPX-0062](#PPX-0062)) |
| A value confirmed before step A and fixed only when it lands | the continuation compares and asks again ([PPX-0030](#PPX-0030)) |
| A renewal the node cannot authenticate | no request; NODE-JOB-0022's outcome ([PPX-0061](#PPX-0061)) |
| Two guards that cover each other under one mutant each | a fixture valid but for one guard ([PPX-0062](#PPX-0062), [PPX-0015](#PPX-0015)) |

## 12. Register entries

New, SPECIFIED, normative here until built:

- [CTR-PQZ-0057](../../decisions/CTR-PQZ-0057.md): the taxed payment from the PQZ pool, `R_NOTE_OUT_TAX`.

Amended, each by a Change in its entry (the text is there, not repeated here):

| Entry | Change |
|---|---|
| [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) | a taxed step B beside the untaxed one, under its own pool id; a pool token with the tax feature is two-step |
| [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md) | the pool route is specified; the blob record gains two flags; in the pool the fee leg shares the payment group on registry-key tokens |

Rules of the pool's specs this spec adds to: one Change note at
[PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028) names them all (PQP-0003 the form, PQP-0009 spend log
event 6, PQP-0027 a taxed payout blob, PQP-0124 the relay row, PQP-0092 the key schedule), and one at
[VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003) the map row and the disclosure subject. PQP-0052's pool length
table gains op 17's rows ([§9.2](#92-l1-precompile-and-plugin-specified), P12) with the build of L1. The node's rows are written in `docs/node/` with the build, as the pool's are.

## 13. Deviations

From the research note, the spike and part 1; **where an input conflicts with the built code, the code decides**
and the row says so.

| # | Input | Here | Why |
|---|---|---|---|
| D1 | Note §6.7: step A records "a commitment `cw` to the amount, the recipient and the public fee" | `cw` commits to `w` alone; the recipient and `feeB` are record fields | **the code** (`cw = H_4(w_lo, w_hi, ρ_w)`, the step-A record) |
| D2 | Note §6.1 and §6.2: kinds 12 and 13 "must use `CHAIN_DERIVED`, so they are two-step already" | they take any association mode and can be merged-form; a token with the tax feature is made two-step ([PPX-0002](#PPX-0002)) | **the code** (PQP-0003's form rule, the pool's init library) and the contract spec's ruling 9 as changed |
| D3 | Note §6.8's fit: the registry-key blob without any tail (13,728 / 13,944 B), and no term words in any blob | the built tail on every key class, and `terms` (44 B) in every main blob (13,829 / 14,053 B; 18,773 B on an opening token) | the key versions are read from the blob's end by every reader; the terms a payment landed under must be readable after a class or floor changed ([PPX-0043](#PPX-0043)). 154,530 / 166,770 / 67,320 more state gas [derived] |
| D4 | The ruling names the opening token's placeholders | the sender objects are left out on both key classes | one layout rule; on a registry-key token it is the zero `P(v_f)`, 92 B |
| D5 | PQP-0064: step B's salt is fixed at step A | the taxed step B has its own fresh salt | a rebuilt attempt may split `w` differently; one `(r, e2)` on two amounts shows their digit difference ([PPX-0013](#PPX-0013)) |
| D6 | PTX-0001: `payee` is "the call, signed"; PTX-0002's (R) holds the public `fee` | `payee` from the step-A record; no fee word; (R) is the equation `N + T + F = w` | a step B names no recipient and no pool statement but step 1's has a fee word (PQP-0061); `feeB` is counted in step A |
| D7 | P3 as ruled: the fee leg shares the payment group on registry-key tokens | it does wherever the set's hint bound holds three audited legs; at `n2048-kmax1024` with the auditor it is its own group | `S_AUD = 2` there: a shared group would be 96 hints against the set's 64 (P7; the controller's call C1) |
| D8 | PTX-0015 on route (1): the class is under the buyer's signature | the class is a field of the struct `ctx` hashes | there is no buyer signature; the proof's context binds it (P10) |
| D9 | PTX-0004: a fee leg beside the route's public fee word | a fee leg requires `feeB = 0` | in the pool the public fee is the relayer's own (`feeB`), so both at once are two fee modes; the note's Q21 adds no public flat fee beside the hidden one |
| D10 | PTX-0034: the record is "a two-bit part and six flags"; its blob has the own-debit layout | eight flags (`pool`, `feeShared` added); the pool blob has no sender object and three readers branch on the record | `rOf` assumes the sender objects ([PPX-0044](#PPX-0044)) |
| D11 | PQP-0040: integers of a pool statement are `be8` words | the rule block is twelve 32-byte words | one layout row for both routes; it is the layout measured |
| D12 | PTX-0022: with `S = 0` the groups follow op 7's seed rule and the guard covers the envelopes only | `seed_grp` on both key classes, and every payment goes through the guard | the pool has no op 7 seed rule to follow, and a registry-key payment without an envelope would otherwise have no guard against a reused salt |
| D13 | The pool's fee rules read a fee recipient only for a non-zero public fee and redirect a refused one; R22: on route (1) the payee is not read | the tax account and the hidden-fee payee take the fee-leg seat at every payment, a decision against either refusing it; **the payee is read as the untaxed step B reads it** | R22 for the seats: a credit proven under the fee payee's key cannot be redirected, and its public fee is 0; PTX-0008 promises that a frozen tax account refuses its sellers' payments. P11 for the payee: else a denied seller is paid through the taxed form ([PPX-0042](#PPX-0042) step 6) |
| D14 | Note §6.4: the relayer in (d) learns `N ≤ 10^6·F/p_min` | `N < 10^6·(F + 1)/p_min` | the floor form of the fee row (part 1 D1) |
| D15 | PTX-0040: the hidden-fee floor check is the operator's option (R10) | on the pool's unsigned row it is the node's default, with the operator's setting to accept less | an unsigned job with a floor of 0 would have the lane key pay for nothing ([PPX-0061](#PPX-0061)) |
| D16 | PTX-0014: with feature 23 disabled the taxed entry is refused `FeatureNotSet(23)` | this route's entry does not read feature 23; it needs a live class | the note is already spent, and on an audited opening token under a 60 M block the taxed two-leg form is the only one that fits ([PPX-0021](#PPX-0021); O8) |
| D17 | PTX-0016: the sender reads the reference once the blob's `ownTag` verifies; an exported view key only through an opening | the payer and the full view key read it after their re-encryption equals the stored bytes | a pool blob's `ownTag` is zero and the payer holds no opening ([PPX-0013](#PPX-0013)) |
| D18 | PQP-0092: a destination is never looked up during a build; its keys come from the payout-key bundle | before step A the build read asks for `taxAccountOf(seller)`, that account's keys and the seller's own current key record with its evidence; the bundle is compared with it and never taken alone | PTX-0043 takes the assignment from a verified read, and the one confirmation shows the tax account before step A; stated in [PPX-0050](#PPX-0050) (O9) |
| D19 | PTX-0043 as merged here: the assignments, the current versions and the evidence are read at every build | read once before step A and kept with the pending operation; the link, step B and every rebuild are built from that record; a new read, direct, only when a value changed or the record is lost | owner 2026-12-22; part 1 takes the same rule as R31 in PTX-0043, which this spec cites and does not restate ([PPX-0013](#PPX-0013)) |
| D20 | The closing round's schedule for a pending record (the tax account, keys, evidence and payment KEM records of every pending step-A record, and the hidden-fee key of every configured relay, at every incremental read) | removed; the scan's schedule covers landed payments only | owner 2026-12-22: the serving node can link the client to the seller of a payment in progress, a stated limit as C4 ([PPX-0044](#PPX-0044)) |

## 14. Owner questions

O1 and O3 to O7 are ruled (owner 2026-12-22). C1 to C5 are the controller's calls, which the owner may
override: C2 to C5 settle O7's open point and O8 to O10 as the fix round applied them (controller's call
2026-12-22). C6 and C7 are calls of the closing round's fixer, and C8 and C9 of the second closing round's,
on the same footing. O13 is ruled (owner 2026-12-22).

- **O1. Ruled** (P8): a pool token with feature 23 is always two-step ([PPX-0002](#PPX-0002)).
- **O3. Ruled** (P9): the taxed step B stays open under `PAUSE` ([PPX-0040](#PPX-0040)).
- **O4. Ruled, final** (P10; owner 2026-12-22, replacing every earlier answer on it): the contract never sees
  or checks a seller's request. The payer names a live class, bound by `ctx`; the invoice is off chain, its
  seller's signature an option only the buyer's wallet checks; no require-request switch, no standing request,
  no per-seller class set; bit 34 holds the tax account only. The rule is PTX-0015's
  ([PPX-0031](#PPX-0031)).
- **`minAmt`. Ruled** (R25): one value per token, set by `setConfMinAmt` under bit 23 `TAX`, a decrease at once
  and a raise after the notice period; neither a creation field nor a word of a class. The rule is PTX-0005's
  and is not restated here. This route reads it as a term word of the struct, the block and the blob's `terms`,
  and treats a raise between the steps as a class change ([PPX-0021](#PPX-0021)).
- **Part 1's rulings that this route takes unchanged:** bit 34 `TAX_ACCOUNT` for the per-seller mapping (R21); the
  fee-leg seat for the tax account and the hidden-fee payee at every payment (R22; the payee is P11 here); the
  build read, an opening KEM key from a node the reader trusts or
  by majority, an `msig` payment KEM record by majority (R24); the builder's registration check and the wallet's public-key cache (R27). R28 (`proofStore`
  value 2 `NONE_FEE`) is route (1)'s and reaches nothing here ([PPX-0001](#PPX-0001)).
- **C1. The controller's call (was O2): `n2048-kmax1024` with the auditor, the hidden fee leg has its own group on
  a registry-key token too** ([PPX-0012](#PPX-0012)). Sharing would be 96 hints where that set's accepted bound is
  64. By the note's derived figure the form is 5,016 gas over `2^24` there; no form is removed for a chain's limit
  and fit is judged at `n2304-kmax4096` only (P4, P7), so it stays specified and is refused at send time under
  that cap. Raising that set's hint bound would be a parameter ruling, the owner's.
- **O5. Ruled** (P12): op 17's rows belong to the one complete pool row set; no tax set, no start-up case or
  release order for a chain with only the earlier rows, no probe at `initialize`
  ([§9.2](#92-l1-precompile-and-plugin-specified)).
- **O6. Ruled** (P13), as applied: an unsigned hidden-fee job whose guaranteed fee is under the quote is refused
  by default; the operator can accept ([PPX-0061](#PPX-0061)).
- **O7. Ruled** (P11): the taxed step B reads the payee as the untaxed step B does
  ([PPX-0042](#PPX-0042) step 6). **C2, the controller's call:** a frozen payee is paid and a denied one
  refused, as in the untaxed step B. The ruling's words are "refuses a denied or frozen
  one". The built untaxed step B refuses a denied or not eligible payee that is not frozen, and **pays a frozen
  one**, `FREEZE` holding the credit (pool ruling 16, CTR-AS-0005, `_regReceives(payee, true)`). *Applied:* the
  same call as the untaxed step B, so a frozen payee receives in both forms and the two cannot differ. *The
  other way:* the taxed form refuses a frozen payee too; the two forms then differ for a frozen seller, who is
  paid by the untaxed one.
- **O8 (C3, the controller's call, applied): a disable of feature 23 does not close the pool's taxed step B**
  ([PPX-0042](#PPX-0042) step 1, D16). The entry needs a live class and does not read the feature; bit 23's
  setters stay refused, a seller's entry (bit 34) and the floors (bit 33) stay settable, and what was announced
  before the disable matures (C6), so the terms are those in force at the disable but for those changes.
  Reason: the note is spent at step A, and on an
  audited opening token at `n2304-kmax4096` under a 60 M block the taxed two-leg form is the only step B that
  fits, so the switch would close the last way out that the chain holds. Cost: on a pool token a disable ends
  route (1)'s taxed payments and not the pool's; an admin that wants both ended retires the classes first, and
  then the taxed form of records already made is closed for good: they are finished untaxed, or wait for a
  block limit that holds the untaxed form, as [PPX-0021](#PPX-0021) says. *The other way:* `FeatureNotSet(23)` as on
  route (1), with the block of the disable and of each step A kept in state so that only earlier records stay
  open (two new state words), or with the wait accepted.
- **O9 (C4, the controller's call: the limit is stated). Before step A the wallet's build read names the seller to the node that serves it**
  ([PPX-0044](#PPX-0044), D18). *Applied:* the read is made, under PTX-0043, because the assignment must come
  from a verified read and the confirmation shows the tax account before the irreversible step. *The other
  way:* no seller-keyed read before step A, the tax account first read and shown between the steps; the payer
  then commits `w` to the seller before it has seen the tax account or whether the taxed form will be refused.
- **O10 (C5, the controller's call, applied): the wallet's threshold for the "small feasible set" warning is 10**, the caller's to
  set; a set of one always needs its own confirmation ([PPX-0050](#PPX-0050)).
- **O11 (C6, the closing round's call, applied): a class change, a retirement or a raise of `minAmt` announced
  before a disable of feature 23 matures at its `eta` after it, and can no longer be cancelled**
  ([PPX-0021](#PPX-0021)). Part 1 says this for the floors under feature 33 and does not say it for feature 23
  (PTX-0014's row; PTX-0005's "the value in force stays"), because route (1)'s entry is closed by the disable;
  here the entry stays open and reads the terms. Reason: a term in force is a function of the stored words
  and the time, which needs no state of the disable. Cost: a retirement announced for the last class and then
  left by a disable closes the taxed form for good at its `eta`; the untaxed form remains. *The other way:* the
  disable keeps the terms in force at it; that needs the time of the disable in state and a comparison in
  every read of a term. **Part 1 is to state the rule it takes for feature 23**; until then this entry is the
  reference for this route.
- **O12 (C7, the closing round's call, applied): the node does not renew a verdict the recipient supplied for
  a job whose `relayer` is not its lane** ([PPX-0061](#PPX-0061)): no request, NODE-JOB-0022's outcome for a
  job whose own verdict ran out, and a new post with a fresh verdict. The condition is the lane binding, not
  who supplied the first verdict: a job bound to the lane is renewed, the seller's verdict included. *The other way:* PQP-0130's second post,
  today a step 2's, widened to this row so that the waiting row itself takes the fresh verdict: a change of the
  node's door rule.
- **O13. Ruled** (owner 2026-12-22, three rulings; [PPX-0013](#PPX-0013), [PPX-0044](#PPX-0044)): **(1)** to
  build, continue or rebuild a payment in progress the wallet reads the seller, the tax account, the auditor,
  the fee payee, their keys, registration evidence and `msig` state directly. No uniform schedule hides those
  reads; the serving node can link the client to that seller, a stated limit as C4. The uniform, page-driven
  reads stay for the scan and the recovery of history. **(2)** The wallet reads everything it needs about the
  payment once, before step A, and keeps it with the pending operation in the sealed store, the roots and the
  candidate snapshot of the warning included. Step B is built from that record, and continuing a payment asks
  a node nothing about the seller. A new read is taken only when the record cannot serve (the contract or the
  landed step A shows a changed value, or the record is lost), and the person confirms what changed. **(3)**
  A read may ask about several accounts in one batch, an option of the wallet with no rule on how many or
  which; and nothing is built until every item is there: a partial answer refuses by name. It removes the
  closing round's schedule for a pending record and its relay list (D20). The general rule is part 1's
  (PTX-0043, R31).
- **O14 (C8, the second closing round's call, applied): the guarantee is limited to what the tax adds, and
  the inherited hold of a revoked verifier is said before step A** ([PPX-0021](#PPX-0021),
  [PPX-0060](#PPX-0060)). On an `OFFCHAIN` token with a transferable verifier the administrator's revocation
  holds both step B forms, for good where no administrator is left; that is the pool's today. *Applied:* a
  line in the one confirmation when the token is `OFFCHAIN`, its verifier transferable and an administrator
  exists. *The other way:* no line, as the untaxed hidden withdraw has none today; or the same line in the
  pool's own SDK flow, a change of the pool's spec.
- **O15 (C9, the second closing round's call, applied): after a restore without the kept record the feasible
  count is unknown, and a count of one reached only by taking away foreign ragequits is worded "may show"**
  ([PPX-0050](#PPX-0050)); each asks its own confirmation. *The other way:* refuse the taxed rebuild after a
  restore and leave the untaxed step B; or count from the present tree, which overstates the set.
