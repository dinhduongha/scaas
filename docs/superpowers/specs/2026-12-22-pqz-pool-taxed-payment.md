# PQZ taxed confidential payment, part 2: from the PQZ anonymous pool, `R_NOTE_OUT_TAX`

**Status:** SPECIFIED; nothing is built. Sizes and counts at `n2304-kmax4096` are measured by a research spike
(§10); no time, no gas and no price is measured. Not reviewed. Every relation, derivation and format here is
**UNAUDITED** design. Date 2026-12-22. PQZ only: the Zether pool's taxed payment is its own later spec and is never
lumped with this one (PQZ ≠ Zether).

**Goal.** A buyer pays a seller out of a note of the PQZ anonymous pool and pays the tax in the same payout. The
seller reads the net, the tax account's holder reads the tax, a relayer may be paid a hidden fee, and nobody learns
which deposit or which UA paid. A buyer who underpays the tax has no valid proof.

**Source.** [Part 1](2026-12-22-pqz-taxed-payment.md) (the shared rules `PTX-*` and its ruling table R1 to R19);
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

- **Consumes:** part 1's rule block and configuration (PTX-0001 to PTX-0016, PTX-0041), unchanged but where
  [PPX-0001](#PPX-0001) says; the pool's step A and its records
  ([PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028), [PQP-0009](2026-11-30-pqz-anonymity-contract.md#PQP-0009));
  the pool hash and gadgets ([PQP-0011](2026-11-30-pqz-anonymity-core.md#PQP-0011)); the sealed opening
  ([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)).
- **Offers:** the relation `R_NOTE_OUT_TAX` with its ids, op and tags (§4); one token entry, its typed struct, the
  widened blob record and its reads (§7); vectors (§9.9).
- **Rule ids:** `PPX-NNNN`, defined once at their anchor here; the register entry is in §12. A shared rule is named
  by its `PTX` id and never repeated.

## 1. Rulings specified here (owner 2026-12-22)

Part 1's table R1 to R19 holds for this route. The rulings below are the pool's own.

| # | Decided content | Note § |
|---|---|---|
| P1 | The taxed payment from the pool is a new relation `R_NOTE_OUT_TAX` beside `R_NOTE_OUT`: the taxed step B. It has its own circuit and its own proof id beside `poolPsid`. Step A and the untaxed step B are unchanged | §6.2, Q16 |
| P2 | Offered: tax modes T1, T2, T3; fee modes (a) none, (b) public, (c) hidden `F ≥ F_min`, (d) hidden `≥ p_min`; several tax classes, the class from the seller's signed request | Q19, Q27, part 1 R11 |
| P3 | On a registry-key token the hidden fee leg **shares the payment group**. The token refuses two parties of a group with the same account or the same public key (payee, tax account, fee payee, auditor). The hint margin at `n2304-kmax4096` (96 hints, dual − offset β about 453 against 450, a heuristic) is named for the cryptography review | Q25, second answer |
| P4 | On a sealed-opening token the fee leg keeps its own group. That form exceeds today's limits and is specified all the same. No form is removed for a chain's limit: the contract accepts it, and the SDK and the node refuse by name at send time (PTX-0041) | Q26 |
| P5 | `payNo` is `bytes32`: the envelope under the payment KEM record of family `pqz-pool` on a registry-key token; `sealedRef` for the payment group on an opening token, where the tax account's holder and the auditor may always read it | part 1 R13, R18 |
| P6 | The buyer stays hidden from the seller, the tax account and the relayer | §6.4 |
| P7 | Sizes and fits are judged at `n2304-kmax4096` only; soundness bounds hold at every set the pool supports | part 1 R12 |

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
| PTX-0005 to PTX-0009, PTX-0014, configuration and features | unchanged: the same state, setters, bits and refusals serve both entries of a token |
| PTX-0015, the seller's request | the struct, its purpose tag and every check unchanged but one: the word `buyer` is compared with the payer tag of the step-A record, never with a UA ([PPX-0031](#PPX-0031)) |
| PTX-0010, PTX-0011, `payId` and the envelope | unchanged; the family is `pqz-pool` (2); `seedPay` is the payment seed of [PPX-0013](#PPX-0013) |
| PTX-0016, the sealed reference | unchanged in key, plaintext, bytes and reading order, over the pool's `seed_grp(1)`; `auditorUA` is the auditor of the step-A record's epoch ([PPX-0013](#PPX-0013)) |
| PTX-0012, refusals | the builder names carry over but `BALANCE_BELOW_TOTAL` (no balance); builder names are added ([PPX-0046](#PPX-0046)) |
| PTX-0013, known answers | the rows with `fee = 0` are read unchanged with `w = N + T + F`; a section `pool` is added ([§9.9](#99-vectors-specified)) |
| PTX-0022, groups, seeds, openings, the seal guard | the group seed, the openings with their leg index and the guard carry over; which leg is in which group is [PPX-0012](#PPX-0012) |
| PTX-0034, blobs and the record `taxedBlob` | the record gains two flags and the auditor's epoch, the pool blob holds no sender object and keeps the terms it landed under ([PPX-0043](#PPX-0043), [PPX-0044](#PPX-0044)) |
| PTX-0041, the fit at send time | unchanged, decided before **step A** is sent ([PPX-0060](#PPX-0060)) |
| PTX-0020 to PTX-0023, PTX-0030 to PTX-0033, PTX-0035, PTX-0040 | route (1)'s own (`R_TX_TAX`, PQZL, `mtxConfidentialPayWithTax`); not used here |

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
always two-step; the built rule says otherwise, and this is the change that makes the note's premise true (O1).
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
  six tags below. No hash is written by hand. The token shows its id by the view `poolTaxPsid()`: the id of its
  `hashMatrix`, fixed at `initialize` beside `poolPsid`. At a set without a pool both constants are zero.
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

*Tests:* `pqz-stmt` `pool_tax_id_serves_only_tax` (each of ops 8 to 12 and 14 under a tax pool id and op 17 under
each pool id, each PQZL id and the PQZH value id: refused as `ProofSystemId`; the control is op 17 under its own
id); `pool_tax_tags` (the six preimages and hashes; at `n2048-kmax1024` five); `pqz-vectors --check` and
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
  bound wins (P7, O2).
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
  itself. `n2560-kmax16384`: 96 hints of a budget of 128. `n2048-kmax1024` without the auditor: 48 of 64.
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
without; a tag over the budget fails the generator, which is why the `n2048-kmax1024` tag is absent).

<a id="PPX-0013"></a>**PPX-0013 — Seeds, openings, the guard and the reference.**

- **The payment seed.** `seed_pay = HKDF(fvkSeed, "SCAAS-PQZ-POOL-TAX-OUT-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖` for
  each leg in leg order `(UA_j ‖ keccak256(pk_j) ‖ be64(kv_j)) ‖ keccak256(pk_a) ‖ be64(kv_a))`, the labelled
  HKDF of [PQP-0090](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090) and the shape of
  [PQP-0064](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)'s `seed_out` widened to the legs (`pk_a` empty and `kv_a`
  0 without the auditor copy). Its label is used nowhere else, so a taxed and an untaxed attempt on one step-A
  record never share a seed.
- **`salt` is the taxed step B's own, fresh per build** (`bytes16`, OS randomness, a field of the typed struct,
  [PPX-0041](#PPX-0041)), not step A's. The untaxed step B may reuse step A's salt because every attempt encrypts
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
- **KEM keys are authenticated before anything is sealed to them, and compared across groups.** An opening KEM key
  and an envelope's payment KEM key are in no statement: the token checks that a version exists, not which bytes
  the payer sealed to. So a key handed over by an RPC node is checked by the builder itself, before the seal,
  against the registry's signed record for the intended UA: the scoped record of CTR-UA-0043 for an opening key,
  ZAP-0054's payment KEM record of family 2 and the named version for an envelope key; UA, family, version and key
  bytes must all match and the record's signature must verify locally, else `KEM_KEY_UNVERIFIED` with nothing
  sealed. The read follows ARCH-POS-0015's clause for a read that feeds a secret. **Equal KEM keys:** inside the
  payment group they are harmless (both readers hold the seed; the leg index keeps their `kek` apart). Across
  groups they are not: a fee payee whose opening KEM key equals the payee's, the tax account's or the auditor's
  can read the payment group with the one secret. The builder compares the fee payee's key with each of those and
  refuses `EQUAL_KEM_KEYS`. **What stays an assumption:** "the fee payee cannot read `seed_grp(1)`" and "only the
  group's readers read `payNo`" hold for parties that keep their KEM secrets to themselves; two parties that share
  a secret or collude read what either reads, whatever the bytes of their keys. These two names are the builder
  names of this class on both routes once part 1's fix of the same finding lands; they are defined here until
  then.
- **The payer reads its own payment back from state** with its full view branch: the blob's `salt`, the parties
  and the key versions of the tail give `seed_pay`, so `r_g` and each `e2`, so `Δ·d = v − pkᵀr − e2` for every
  leg: `N`, `T`, `F`, and the reference. So does the holder of an exported full view key
  ([PQP-0126](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126)); it cannot prove a step B (`ρ_w` is on the spend
  branch).

*Tests:* `derive.json` rows for `seed_pay` and both group seeds (read by `clientkeys` and every `ua-*`);
`ffi/tests/pool_tax_groups.rs` `payment_seed_does_not_open_fee` and the reverse, each beside its passing control,
with the mutant that derives the fee group from `seed_grp(1)`; **`rebuild_other_split_fresh_randomness`** (two
builds of one step-A record with the same parties and two splits of `w`: `u_pay` differs, and `v_N − v_N′` is not
`Δ·(d − d′)` plus small noise; a mutant that takes step A's salt turns it red); `taxed_and_untaxed_seeds_apart`; `ua-rs` **`pool_tax_kem_key_substituted_refused`** (a node of the list answers
the seller's genuine payment KEM version with another key; and the tax account's opening key with another:
`KEM_KEY_UNVERIFIED`, nothing sealed, nothing proven; the control with the registry's bytes builds; a mutant that
checks the version only turns both red) and `pool_tax_equal_kem_keys` (the fee payee's opening KEM key equal to
the payee's, to the tax account's and to the auditor's, one case each: `EQUAL_KEM_KEYS`; the payee's equal to the
tax account's builds, with two different `kek`);
`ffi/tests/pool_tax_guard.rs` `guard_registryKey_noEnvelope_stillGuarded` (form `(0, 0, 1, 0)` with `payId = 0`,
which seals nothing: the same seed with another amount is `SeedReused` with no ciphertext returned; an identical
rebuild passes twice, the control; the same seed with one envelope added is `SeedReused`; a mutant that calls the
guard only where something is sealed turns the first case red), and PTX-0022's table-driven guard
cases with `nf` and `salt` as fields; `ua-rs` `pool_tax_recover_from_state` (a wallet restored from the mnemonic
and state alone returns `N`, `T`, `F` and `payNo` of a payment of each form; a full view handle returns the same
and refuses to prove, `AnonTierRefused`).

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
| words 3 to 9, the terms | the class's words, `minAmt` and the floors in force; the call's values must equal them (PTX-0009) |
| word 2 `feePayee`, word 10 `payId` | the call, bound by `ctx` |
| word 11 `envHash` | computed by the token from the envelopes or `sealedRef` of the call (PTX-0011, PTX-0016) |
| `pk_payee`, `pk_tax`, `pk_fee` | the registry: each party's current key at the token's scope, at the version the call names |
| `pk_a` | the current key of the auditor of the record's epoch, as step B |
| every `u`, `v` | the call's packed fields, expanded as [PQP-0027](2026-11-30-pqz-anonymity-contract.md#PQP-0027)'s wire form |
| `ctx` | `hashStruct(PqzPoolPayWithTax)` ([PPX-0041](#PPX-0041)) |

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
`test_statementView_equalsBuilder` (the token's view equals `pqz-stmt`'s bytes for each form).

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
more than the legs' sum, another amount in the tax leg, in its auditor copy and in the fee leg, the last group's
`u` under another `r`, an end carry set to 1, a digit above index 15 non-zero, `c = m`. Each beside the accepted
proof of the same statement family. Mutants through `scripts/mutant_guard.py`, one per constant and range (`10^6`,
`κ`, the end-carry constraints, the range widths, the window of each copy, row S's carry range): each must turn its
negative red. The cheat rows are in the vectors (`cheat.json`, as the pool's `cheat_noteout_cw`).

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
| Terms the payer likes better | the term words are the token's, compared with state before any proof work (PTX-0009); the class is the seller's ([PPX-0031](#PPX-0031)) |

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
- **A relayer** that holds a taxed step B can refuse or delay it. It cannot change a word, the class, the request,
  an opening, an envelope or a payee: all are in the statement or in `ctx`, and it has no witness for another
  statement. It cannot send the untaxed form in its place, for the same reason. A delay past `validUntilBlock`
  costs the payer a new proof. A resubmission of the same bytes by anyone lands the same payment once.
- **The token's authorities** can change the ground between the steps, as on route (1): a class's words, a
  retirement, the tax account, a floor, a key rotation, the receiver checks. Each is a named refusal with nothing
  consumed (PTX-0009, [PPX-0042](#PPX-0042)); the record has no deadline. The payer then builds the taxed step B
  again against the state in force, with a new split of the same `w`.
- **A new split may not exist.** `w` is fixed. Under T1 the payable totals are `N + ⌊ρ·N/10^6⌋`, which skip
  values (at 10 % no `N` gives 1,109: `N = 1,008` gives 1,108 and `N = 1,009` gives 1,110), and a changed rate
  moves the skipped values; a raised fixed floor (T3's `T_min`, `F_min`) can exceed what `w`
  leaves. The builder then refuses `POOL_TAX_SUM` and names the ways out that exist: a hidden fee leg that takes
  the remainder (`F` has no upper bound) where the payment is relayed that way; another live class the seller
  signs; or the untaxed step B, which always fits `w`. No value is stuck: the untaxed step B needs only the
  recipient's key and its receiver check.
- **The seller's request can run out between the steps** (`TaxRequestExpired`, a retired class): the payer asks
  for a new one. A `single` request is marked used only when a taxed step B lands.
- **With the auditor link** ([PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036)) the taxed step B waits
  for the link as the untaxed one does (`PoolLinkPending()`).

*Tests:* `PqzPoolTax.t.sol`, each beside its passing control with the state hash unchanged:
`test_between_classTightened_oldProofRefused_newSplitLands` (class T1 8 % raised to 10 % after its notice: the
proof made for 8 % is `TaxTermsMismatch`; a new split of the same `w` lands), `test_between_accountChanged`,
`test_between_requestExpired`, `test_between_keyRotated` (`StaleKeyVersion`, then lands at the new version),
`test_between_linkPending`, **`test_relayer_cannotSwap`**, built so that each case reaches the proof: for each of
`feePayee`, `payId`, `requestHash`, an opening, an envelope, `feeRecipient`, `salt` and `validUntilBlock`, two
payments that are each valid against the state and differ in that one input; the proof of the first with the
arguments of the second is `ProofRejected` on `PRECOMPILE` and the verdict's statement mismatch on `OFFCHAIN`, and
each with its own proof lands in a fresh state (the control). A changed `taxAccount`, tax word or `taxClass` alone
never reaches the proof: it is `TaxAccountMismatch`, `TaxTermsMismatch` or `TaxClassMismatch` at step 4, and those
are PTX-0009's and PTX-0015's tests. `test_observer_cannotFinish` (a taxed and an untaxed step
B built from a wrong opening: rejected); `ua-rs` `pool_tax_no_split_refused` (`w = 1,109` at T1 10 %:
`POOL_TAX_SUM`, the three ways out named; the control `w = 1,110` builds).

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
  | chain, token, registry, the op | the statement header; op 17, the tag and the id in the transcript |
  | `fromUA`, `sendCounter` (replay) | none; the record of `nf` is consumed once, and `nf` is in `ctx` |
  | the twelve block words | statement words; the ones the call passes are also fields of `ctx`'s struct |
  | `taxClass`, `requestHash` | fields of `ctx`'s struct: a relayer can neither strip the request nor swap the class |
  | `bodyHash`, `proofHash` | the transcript absorbs the whole statement; the proof is the authorization itself |
  | the openings (`memoHash` there) | `openingsHash`, a field of `ctx`'s struct |
  | `validUntilBlock`, the relayer | fields of `ctx`'s struct, with `feeRecipient`, `salt` and the three key versions |

- **Typed data.** `ctx = hashStruct(PqzPoolPayWithTax)` in the token's EIP-712 domain
  ([PPX-0041](#PPX-0041)), computed by the token from the named arguments and put in the statement, as every pool
  entry does. Nobody signs it. The only signature in the call is the seller's, on its request.
- **No signing route signs these structs.** `ua-rs` signs `PqzPoolPayWithTax` under no purpose: its digest is a
  statement word and a signature over it would authorize nothing, so a route that offered one could only mislead.
  The seller's `PqzTaxRequest` is signed by the one checked command that builds the struct from named fields and
  shows them (the class, `payId`, the `buyer` word as a UA or a payer tag, the expiry, `single`). The purpose
  `scaas.ua.purpose.tax-request.v1` is **not** in the list a caller may name: the generic digest route
  (`sign_digest`, a caller's digest under a purpose), the typed-data route and the `msig` member route each
  refuse that purpose and both type hashes (`PolicyRefused`). This is part 1's rule for `PqzTaxAuth` and the
  request, held there by the fix of the same finding; the pool adds the struct nobody signs.
- **What the wallet shows** before it proves, from the same values it puts in the struct: the seller, the tax
  account, the class with its mode and bounds, `N`, `T`, `F`, the fee mode, `payId`, and what the payment makes
  public ([PPX-0050](#PPX-0050)); on an opening token with a `payNo`, that the tax account's holder and the auditor
  will read it. A shown term that differs from the struct is refused by the signing policy as for every typed
  struct (`PolicyRefused`), though no signature follows.

*Tests:* `test_PqzPoolPayWithTaxTypehashIsPinned`; `typed.json` rows (type string, typehash, `ctx`) reproduced by
`clientkeys`, `ua-rs` and forge; `PqzPoolTax.t.sol` `test_ctx_eachFieldBound` (per field of the struct two state-valid calls that differ in
that field alone, the proof of one under the other: `ProofRejected`; a mutant that drops the field from the type
string turns its case red; the fields the token compares with state first are named with the refusal they reach
instead); `ua-rs` `pool_tax_view_handle_refused` (a full view
and an incoming view handle asked to build: `AnonTierRefused`; the spend handle builds),
`pool_tax_shown_term_differs_refused`, and **`pool_tax_no_generic_signing`** (the digest of `PqzPoolPayWithTax`
and of a `PqzTaxRequest`, and the purpose `tax-request`, through the generic digest route, the typed-data route
and the `msig` member route, one case each: refused, no signature returned; the control is the checked request
command, which signs).

<a id="PPX-0031"></a>**PPX-0031 — The seller's request in the pool: a named buyer is a payer tag, never a UA.**
`PqzTaxRequest`, its type string, its purpose tag and its checks are PTX-0015's, unchanged; `seller` is compared
with the record's `recipient`. One word reads differently, because there is no `fromUA` to compare `buyer` with:

- **The payer tag.** `payerTag = keccak256("SCAAS-PQZ-POOL-TAX-PAYER-V1" ‖ chainUid ‖ token(20) ‖ be32(cw.w0) ‖
  be32(cw.w1))` with `cw.w0`, `cw.w1` the two 32-byte words of the record's `cw`
  ([PQP-0008](2026-11-30-pqz-anonymity-contract.md#PQP-0008)). A non-zero `buyer` must equal the payer tag of the
  record the call names, else `TaxRequestMismatch()`.
- **What "buyer" means here.** Not an account: whoever can open that `cw`. Only the payer can (PPX-0030), so a
  request bound to a tag can be used by that one withdraw and by nobody who merely sees the request or the tag.
  The tag reveals nothing step A does not publish: `cw` is a hiding commitment that goes on chain at step A, fresh
  for every withdraw (`ρ_w` takes the salt).
- **`single`** needs `payId ≠ 0` and `buyer ≠ 0` as in PTX-0015, so in the pool a `single` request names a payer
  tag. PTX-0015's reason holds unchanged: without it anyone who sees `payId` could land a dust payment under the
  request first. With the tag only the opener of that `cw` can spend the request's digest.
- **Order of work.** The wallet fixes the note, the salt and `w`, computes `nf`, `ρ_w` and `cw` (all before step A
  is sent), and gives the seller the tag with its order; the seller signs; the wallet sends step A, then the taxed
  step B. A standing request (`buyer = 0`, not `single`) needs no round trip.
- **A request that names a UA never leaves the payer's wallet on this route.** Sent in a taxed step B it would
  publish that UA beside the nullifier, and the token would refuse it anyway (a UA is no payer tag). The builder
  refuses `TAX_REQUEST_NAMES_BUYER` before anything is proven, relayed or given to a verifier, when a request's
  `buyer` is neither 0 nor the tag of the step A it is building for.
- **One request word, two routes.** A standing request serves both routes: it names no payer, and it only ever
  pays the seller. A request with a UA in `buyer` lands on route (1) only; one with a tag on the pool route only.
  The seller signs the word it is given and need not tell the two apart.
- **What the seller learns from a tag:** which step A belongs to the customer it gave the request to, at the
  moment step A lands; the taxed step B would show it the same through the request. If the payer abandons the
  purchase before step A, the tag never appears.

*Tests:* `derive.json` rows for the payer tag; `PqzPoolTax.t.sol`, each one change from its passing control, state
hash unchanged: `test_request_payerTag_lands`, `test_request_otherRecordsTag_refused` (two step-A records to one
seller; the request bound to the first is `TaxRequestMismatch` on the second),
`test_request_uaAsBuyer_refused` (`buyer` = a registered UA), `test_request_standing_lands`,
`test_request_single_withoutTag_refused`, `test_request_single_secondUseRefused`,
**`test_request_single_dustFrontRun_impossible`** (a third party with its own step A to the same seller and the
same `payId` presents the buyer's `single` request: `TaxRequestMismatch`, the digest unused; the buyer's payment
then lands), `test_request_strippedByRelayer` and `test_request_swappedByRelayer` (the request removed or replaced with the
struct unchanged: `TaxRequestMismatch` at step 4, since `requestHash` no longer matches; with `requestHash`
changed to fit, `ProofRejected`: two cases each, so both the check and the binding are reached);
PTX-0015's other request tests run against this entry too. `ua-rs` `pool_tax_request_names_buyer_refused` (a
request with a UA: nothing proven, nothing returned; the control with the tag builds). **Sellers in the landing
tests are PQZ holders:** a payee must hold a PQZ key of the token's class, which a standalone EOA or an ERC-1271
contract cannot (CTR-UA-0016), so the request-signature fixtures of those two kinds are digest fixtures only, and
`test_request_sellerWithoutPqzKey_refused` shows the refusal they meet as payees (`AccountNotRegistered` at step
A). Mutants: the tag comparison
removed turns the second red; the builder's check removed turns the last red.

## 7. The token entry (SPECIFIED; EVM)

### 7.1 One entry

<a id="PPX-0040"></a>**PPX-0040 — One operation, one declared entry, relayable.** Kinds 12 and 13 declare
`mtxPoolPayWithTax` in their ABI ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); its body in a linked external
library first). It is relayed as the untaxed step B is
([PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)): a direct call by anyone, with `relayer ≠ 0` only from
that address, at a fee of 0 too (fee mode (a)). It is **not** on `mtxSelectors()` or `_uaAllowed`, so no envelope
signer is published beside an anonymous spend, and it is refused in `mtxBatch` / `uaBatch` (`MtxNotBatchable`).
Its `selector_audit/` class is `PERMISSIONLESS(a proof of the recorded obligation; ctx binds every payee)`. It
stays open under `PAUSE` (bit 7), as both step B entries do: the note is already spent, and a pause that closed
only the taxed form would leave the untaxed one as the way out (O3). *Tests:* `PqzPoolTax.t.sol`
`test_direct_anyone`, `test_relayerBound` (`PoolNotRelayer()`), `test_feeModeA_lands`, `test_batch_refused`,
`test_openUnderPause`; `selector_audit/` and the node's allow-list equality tests in both directions.

<a id="PPX-0041"></a>**PPX-0041 — Named, typed parameters; nothing packed.** The arguments are the typed struct
`PqzPoolPayWithTax`, the output object `PqzPoolTaxOutput`, the seller's request `PqzTaxRequest` with its `UASig`
(both empty when the token has one live class and no request is given), `bytes proof`, and
`PqzSignedVerdict pqzVerdict` last (empty on `PRECOMPILE`).

`PqzPoolPayWithTax`, hashed by EIP-712 in the token's domain; its type string is generated and its typehash
pinned. A block word has the type `PqzTaxAuth` gives it (PTX-0032), so one word has one type in both structs:

| Group | Fields, in this order |
|---|---|
| Pool | `bytes32 chainUid`, `address token`, `PqzPoolDigest nullifier`, `bytes16 salt` |
| Parties | `taxAccount`, `feePayee` (0 without a fee leg), `uint64 payeeKeyVersion`, `uint64 taxKeyVersion`, `uint64 feeKeyVersion` (0 without a fee leg) |
| Class | `uint8 taxClass`, `bytes32 requestHash` (the request's struct hash, 0 without one) |
| Terms the payer proved against | `taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor` |
| Reference | `payId` |
| Bound objects | `bytes32 openingsHash` |
| Relay | `address relayer`, `bytes32 feeRecipient` (of the public `feeB`), `uint64 validUntilBlock` |

`PqzPoolTaxOutput`, in no typehash (the statement binds the ciphertexts and `envHash`, `ctx` binds
`openingsHash`); every ciphertext field in the wire form of PQP-0027, each component in its own named field:

| Group | Fields |
|---|---|
| Payment group | `uPay`, `vNet`, `vTax`; with the auditor `vNetAuditor`, `vTaxAuditor` |
| Fee leg | `vFee`, with the auditor `vFeeAuditor`; `uFee` only when the fee leg is its own group |
| Openings (opening token only) | one `PqzOpening` each: `openingPayee`, `openingTax`, `openingAuditor`, `openingFee`, `openingFeeAuditor`; `openingsHash = keccak256(abi.encode(`the five in this order`))`, 0 on a token without the opening |
| Reference | on a registry-key token `envPayee` with `envPayeeKemVersion` and `envTax` with `envTaxKemVersion` (each empty or complete); on an opening token `sealedRef` (empty or 80 B) |

The payee is not an argument: it is the record's `recipient`. A field its form does not use is empty or 0, else
`BadPayload`; an opening or `openingsHash` on the wrong token class is `PoolFieldForMode()`, as step B. Node JSON
carries the same names in snake case (`tax_class`, `tax_request` with its own named fields and signature,
`sealed_ref`, never `pay_ref`); a hex or packed form is `HEX_ARGS_REFUSED`. *Tests:* `PqzPoolTax.t.sol`
`test_unusedField_refused` (one case per optional field and form); `test_openingsHash_bound`;
`test_packed_noUnusedBit` covers the new fields; the node's `guard.rs` rule.

### 7.2 Checks, in order

<a id="PPX-0042"></a>**PPX-0042.** Cheap first; every refusal moves nothing and leaves the record unconsumed.

1. The pool's common checks ([contract §6](2026-11-30-pqz-anonymity-contract.md#6-entry-points-built-on-branch-pqz-pool-l2-unaudited-the-runs-on-a-chain-with-the-precompile-specified):
   `PoolDisabled()`, `PoolTokenMismatch()`, `ChainUidMismatch`, `PoolExpired()`, `PoolNotCanonical()`); feature 23
   (`FeatureNotSet(23)`); a live class exists (`ConfTaxNotConfigured()`).
2. The record: known and unconsumed (`PoolStepAUnknown()`, `PoolStepAConsumed()`); with the link, landed
   (`PoolLinkPending()`); `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer()`).
3. The fee mode: with `feePayee ≠ 0` the record's `feeB` is 0, else `PoolFieldForMode()` (a payment is one fee
   mode, PTX-0004); the pool's fee rules on `feeB` with `feeRecipient`, as step B (`PoolFeeTooHigh()`,
   `PoolFeeRecipient()`, the destination checks).
4. The class, the account and the terms against state, with `payee` the record's `recipient` (PTX-0009); the
   seller's request, every check but its signature (PTX-0015 with [PPX-0031](#PPX-0031)); `requestHash` equals the
   request's struct hash, or both are empty (`TaxRequestMismatch()`).
5. **Parties and keys.** `payee`, `taxAccount` and a non-zero `feePayee` pairwise distinct (`DuplicateRecipient`;
   `payee = taxAccount` is `TaxRecipientIsPayee`); none a reserved id
   ([PQP-0005](2026-11-30-pqz-anonymity-contract.md#PQP-0005)); each a registered PQZ holder of the token's class
   whose current key version at the token's scope is the one the struct names (`AccountNotRegistered`,
   `PqzhHolderKind`, `StaleKeyVersion`); with the auditor copy none is the auditor of the record's epoch
   (`AuditorAsParty`; the payee's was decided at step A, the other two are new here) and that auditor's key is
   usable. **The keys the statement names** (the payee's, the tax account's, the fee payee's, `pk_a`) are pairwise
   distinct by their bytes, else `KeyReused(ua)` naming the UA of the later key in that order: `R_TXM`'s rule
   (`_distinct`, the code hash of each key pointer), applied to every pair whatever the group, on every key class.
   This is P3's condition; PTX-0033 step 3 gives the reason and what the registry does and does not cover. There
   is no sender key and no `SelfTransfer`.
6. **The regulated checks, each stated and none inherited from a hook that does not run.** The pool's `_poolMove`
   carries no hook and a confidential transfer's hooks do not look at shielded recipients, so the entry calls each
   check itself, before any effect:
   - **the payee:** `_regReceiver` (the lists, then eligibility), as the payout's recipient takes it at step B: a
     denied, unfrozen payee reverts `PoolRecipientRefused(ua)`; a frozen one receives (CTR-AS-0005, ruling 16);
   - **the tax account:** not frozen (`Frozen(ua)`), then the lists and eligibility (`PoolRecipientRefused(ua)`).
     This is what makes PTX-0008's "an account frozen later refuses every payment to its sellers" true on this
     entry: the tax account was valid when it was set, and nothing else would look at it again;
   - **the fee payee:** the fee-recipient checks of the pool (`_regFeeTo`: its freeze check
     `FeeRecipientFrozen`, then the lists, then eligibility). A decision against it **reverts the payment**; the
     redirect of a refused public fee recipient (`PoolFeeRedirected`) applies to `feeB` only, because a credit
     proven under the fee payee's key cannot be paid to another. The payer builds again with another relayer or
     without a fee leg.

   An outcome of the compliance registry that is no decision (unavailable, gas-starved) reverts with it, as in
   the pool's fee rules.
7. Shapes: every field of its form present and of its stored length (`BadPayload`); coefficients `< q`
   (`PoolNotCanonical()`); no `u` all zero (`ZeroU`); the openings and `openingsHash`; the reference (PTX-0011,
   PTX-0016: `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`, `PayEnvelopeLength`).
8. The statement, built by the token ([PPX-0014](#PPX-0014)); the seller's signature when a request is given
   (`AuthRejected`); then the proof: on a `PRECOMPILE` token `PQZ(17, statement ‖ proof)`, on an `OFFCHAIN` token
   the verdict `pqzVerdict`, the entry's last argument. **The id of a taxed verdict is `poolTaxPsid()` in every
   place that names one:** the token's verdict check for this entry passes the tax pool id, not the `poolPsid` the
   pool's shared check passes today, so field 2 of a verdict under `poolPsid` is `PqzVerdictMismatch(2)`
   ([PQP-0061](2026-11-30-pqz-anonymity-contract.md#PQP-0061)); the node and the verifier service choose the id
   by the entry ([PPX-0061](#PPX-0061), [PPX-0063](#PPX-0063)). No verifier fee: no pool entry but step 1 carries
   one.

The entry has no gas, block or set condition (PTX-0041). The view `poolPayWithTaxStatement(b, out)` returns the
exact statement bytes for a prover, the node and the verifier service; it repeats no authorization or state check.
*Tests:* `PqzPoolTax.t.sol` one negative per check with the state hash unchanged and the record unconsumed, each
beside the passing control; `test_equalParties_refused` (the payee as tax account and as fee payee, the tax
account as fee payee, the epoch's auditor as each: one case each); **`test_keyReused_eachPair`** on an `OFFCHAIN`
token, where two UAs can store one key: with pairwise distinct UAs, one case per pair of (payee, tax account, fee
payee, auditor) holding equal key bytes, each `KeyReused` with the later UA; the control with four distinct keys
lands; for the shared group and for two groups. Mutant: `_distinct` left out turns every case red.
`test_feeLeg_withFeeB_refused` and its control; **`test_regulated_eachPartyEachCheck`**: for the tax account
(frozen after it was mapped; denied; not allowed under `ALLOWLIST`; not eligible) and for the fee payee (frozen;
denied; not allowed; not eligible), one case each on a payment valid in everything else, each reverting by its
name with the record unconsumed and no `PoolFeeRedirected`, beside the control that lands; a frozen payee
receives (the stated behaviour). Mutants: the tax account's freeze check removed, and the fee payee's checks
removed, each turn their cases red (the payment would land). `test_verdict_idBound` (on an `OFFCHAIN` token, for
each matrix: a verdict whose field 2 is the token's `poolTaxPsid()` lands; the same verdict bytes signed with
`poolPsid` in field 2, and one with the token's PQZL id, are `PqzVerdictMismatch(2)`; a mutant that passes
`poolPsid` to the check turns the positive red); `test_noGasCondition_inEntry` (the entry's code holds no
length, gas or set branch; the form `(1, 1, 2, 1)` lands under a block limit that holds it).

### 7.3 Effects and storage

<a id="PPX-0043"></a>**PPX-0043 — Every ciphertext, opening, envelope and sealed reference stays in contract
state.**

- **Credits:** one pending slot per leg, in leg order, each one unit of its recipient's `K_MAX`, never refused for
  a full queue (CTR-PQZ-0008), each with `Credited(recipient, index, entryRef)`;
  `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token, nf))`, the pool payout's, and
  `entryAuditorEpoch[entryRef]` the record's epoch. Rollover is the existing one; on an opening token the
  holder-signed one with skip marks (CTR-PQZ-0041).
- **Pool records:** the step-A record `consumed`; the nullifier record's `outBlob` the main blob and its
  `auditorEpoch`; a spend log entry with **event 6, "taxed step B landed"** (PQP-0009 has 1 to 5), so a reader of
  the ordered pages knows before it fetches a blob which layout it holds; `totalShielded −= feeB` and `feeB` to
  `feeRecipient` out of `SHIELD_POOL`, as step B. `N`, `T` and `F` stay shielded. In the ledger of PQP-0009 the
  record's `w` moves from "waiting for step B" to "paid out", as one amount.
- **A `single` request's digest** is marked used (PTX-0015).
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
  PQZH proof is about 204 KB) and this one adds no log, so `ctx` and the relay fields under it are not kept. The
  object sits where part 1's fix of the same finding puts it on route (1), if that fix chooses another home than
  the blob: one home for both routes.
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

- **The record.** `taxedBlob(address blob)` is PTX-0034's, one word per blob, with two more flags and one more field: **`pool`** (the
  blob is a taxed pool payout: it holds no sender object) and **`feeShared`** (the fee leg is in the main blob).
  Its other fields as there: `part` (1 the main blob, 2 the fee blob), `opening`, `auditorOn`, `feeLeg`,
  `envelope0`, `envelope1`, `sealedRef`, `taxClass`, `other`. It also holds **`auditorEpoch`** (`uint32`), on both
  blobs: the epoch of the auditor the copies and the auditor's openings are encrypted to, which is the step-A
  record's. The word is an address, a `uint8`, a `uint32`, a two-bit part and eight flags (210 bits).
- **The auditor at landing is resolved from the record alone.** A reader that starts from a pending slot has a
  blob address and no `entryRef`, and the built `auditorUAOf` takes an `entryRef`. The blob's tail gives the
  auditor's key version, which does not name the auditor: a replaced auditor and its successor can both be at
  version 0. So the record carries the epoch, and the view `auditorUAAt(uint32 epoch)` returns that epoch's
  auditor UA by `auditorUAOf`'s own rule (the current `auditorUA` for the current epoch, else the history's).
  The payee, the tax account's holder and the fee payee need it for the holder check of an audited credit (the
  auditor's key enters the group's `Enc` stream and its opening) and for `sealedRef`'s context
  ([PPX-0013](#PPX-0013)). `entryAuditorEpoch[entryRef]` is written too, as today. With the offsets of PPX-0043 the record places every object; no reader infers anything from a
  blob's length.
- **Why a reader cannot go on as before.** The built `rOf` takes the number of key versions from the last byte
  and subtracts the tail, `P(v_f)`, the openings and, on an opening token, `P(u_f)`. On a taxed pool blob that
  subtracts 92 B, or 13,340 B, that are not there: it would return a short `R` and hash the wrong bytes.
- **The three built paths over `entryPtr[entryRef]`** (`transferCiphertextHash`, `transferEntry`, disclosure)
  **read the record before `rOf`.** With `pool` set, `R` is the blob's first `Z` bytes, `Z` from the record's
  flags; `transferCiphertextHash = keccak256(R)` and `transferEntry` is `R` or `keccak256(R)` with an empty memo.
  A blob with `part = 0` goes to `rOf` unchanged, so an untaxed payout and every other op blob read as today.
- **Disclosure** (CTR-PQZ-0014's relations and refusals unchanged) addresses a leg by its index and finds it by
  the record and the offsets: legs 0 and 1 in the main blob, leg 2 in the main blob when `feeShared`, else in
  `other`. The auditor copy's window is the leg's index in its group ([PPX-0012](#PPX-0012)). The kinds are the
  ones a pool payout has today, the receiver's and the auditor's; there is no sender kind.
- **The fee blob is never given to `rOf`:** no `entryPtr` names it.
- **Readers off chain.** A reader that follows the spend log meets event 6 and takes the taxed layout; a reader
  that reaches a blob any other way (a pending slot, `poolNullifier(nf).outBlob`) reads `taxedBlob` before it
  parses. A pending slot's `(blob, uOff, vOff)` is correct unchanged for decrypting a credit; what needs the
  record is everything else: the opening (the payee's is the first, the tax account's the second), the parties,
  `payId`, the reference, the tail.

  | Reader | Path, all in state |
  |---|---|
  | Payer (recovery from its seed) | its spend log pages → event 6 → `poolSpends`' nullifier record → `outBlob` → `taxedBlob` → `other` |
  | Payee, tax account's holder | its pending slot → the main blob → `taxedBlob` → `taxClass`, its `v`, its opening, `payId`, the envelope of its role or `sealedRef` |
  | Fee payee | its pending slot → the main blob (`feeShared`) or the fee blob (`part = 2`, then `other` for the parties and `payId`) |
  | Auditor, and a disclosure of any leg | `entryRef` → `entryPtr` → the main blob → `taxedBlob` → its copies and opening, `sealedRef`; `other` for the fee group |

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
case red); `test_disclosure_taxedPoolEntry_byRecord` (each
leg, windows 0, 1, 2 in the shared group and 0, 1, 0 with two groups, on a payment with one envelope and one with
none; a mutant that takes the window as `j mod S_AUD` passes the shared group and turns the two-group case red at
`S_AUD = 3`); `ua-rs` **`pool_tax_reader_checks_record`** (a tax account's wallet on an opening token: with the
record it takes the second opening and accepts the credit; the control reader of an untaxed payout is unchanged; a
mutant that parses a taxed blob in op 1's layout takes the payee's opening, fails the holder check and turns the
test red); `test_reads_recoverWithoutEvents` (after one payment of each form and with no log read, each reader of
the table reaches its objects by views alone).

### 7.4 Events, reads and refusals

<a id="PPX-0045"></a>**PPX-0045.** Events carry no amount but the public `feeB`: one `Credited` per leg as today,
and `PoolPaidWithTax(nf, payee, taxAccount, feePayee, feeB, payId, taxClass, requestHash, blob, feeBlob)`. **No
reader needs an event.** Reads, all from state: `poolTaxPsid()`; the statement view; `taxedBlob`; `auditorUAAt(epoch)`; **`taxedBlobBytes(address
blob)`**, which returns the stored bytes of a blob whose record has `part ≠ 0` (the built `pqzEntryBlob(entryRef)`
resolves `entryPtr` only, and no `entryPtr` names a fee blob; a fee payee has a blob address and no `entryRef`); part 1's class,
account, floor and `minAmt` views and whether a `single` request was used; the pool's views unchanged
([PQP-0042](2026-11-30-pqz-anonymity-contract.md#PQP-0042)), `poolStepA(nf)` giving the `cw` a payer tag is made
from. A seller checks a landed payment by its own pending slot: the blob's record gives `part ≠ 0` and `taxClass`,
the blob gives `payId` and the tax account. *Tests:* `test_events_noAmount`; `test_feeBlob_readByAddress` (from the main blob's `other` and from the fee
payee's slot, by the documented reads alone; `part = 0` is refused); `test_seller_checksTaxed` (a seller's
reader tells a taxed credit in class 2 from an untaxed payout of the same `w`, from state alone).

<a id="PPX-0046"></a>**PPX-0046 — Named refusals.** PTX-0012's table holds, with these rows changed or added. A
witness outside the rule has no valid proof: on chain that is `ProofRejected` or the verdict's refusal, never a
named tax error.

| Where | Name | When |
|---|---|---|
| Builder | `POOL_TAX_SUM` | `N + T + F ≠ w` for the step-A record's `w`, or no split of `w` meets the terms in force ([PPX-0021](#PPX-0021)). It takes the place of `BALANCE_BELOW_TOTAL` |
| Builder | `AMOUNT_RANGE` | `N`, `T` or `F` `≥ 2^64`, or `N + T + F ≥ 2^64` (no public fee is in the pool's sum) |
| Builder | `TAX_REQUEST_NAMES_BUYER` | a request whose `buyer` is neither 0 nor the payer tag of the step A being built ([PPX-0031](#PPX-0031)) |
| Builder | `POOL_TAX_FEE_MODE` | a fee leg asked for on a step A with `feeB ≠ 0`, or `feeB ≠ 0` asked for with a fee leg |
| Builder | `EQUAL_KEYS` | two of the four keys (payee, tax account, fee payee, auditor) have equal bytes |
| Builder | `KEM_KEY_UNVERIFIED` | an opening or envelope KEM key that does not match the registry's signed record for its UA, family and version ([PPX-0013](#PPX-0013)) |
| Builder | `EQUAL_KEM_KEYS` | on an opening token the fee payee's opening KEM key equals the payee's, the tax account's or the auditor's ([PPX-0013](#PPX-0013)) |
| Token | the pool's: `PoolStepAUnknown`, `PoolStepAConsumed`, `PoolLinkPending`, `PoolNotRelayer`, `PoolFeeTooHigh`, `PoolFeeRecipient`, `PoolFieldForMode`, `PoolRecipientRefused`, `PoolNotCanonical`, `PoolExpired` | [PPX-0042](#PPX-0042) |
| Token | part 1's: the class, account, terms, request, feature and envelope names; `DuplicateRecipient`, `TaxRecipientIsPayee`, `AuditorAsParty`, `KeyReused(ua)`, `StaleKeyVersion`; the regulated names `Frozen(ua)`, `FeeRecipientFrozen`, `NotAllowed`, `Denied`, `NotEligible` | PTX-0009, PTX-0015, PTX-0014, PTX-0011, [PPX-0042](#PPX-0042) |
| SDK, node | `TX_EXCEEDS_CHAIN_LIMIT` | PTX-0041, [PPX-0060](#PPX-0060) |

No token error is new. *Tests:* each builder name has a row of `rule.json`'s section `pool` or, for
`TAX_REQUEST_NAMES_BUYER`, `POOL_TAX_FEE_MODE`, `EQUAL_KEYS`, `KEM_KEY_UNVERIFIED` and `EQUAL_KEM_KEYS`, a builder
test beside its control (`ua-rs`
`pool_tax_equal_keys`: one case per pair of the four keys); each token name has its negative in
`PqzPoolTax.t.sol`.

## 8. Privacy (SPECIFIED)

### 8.1 Who learns what

Public for every taxed pool payment, whatever the modes: at step A what any two-step withdraw shows (`nf`, the
root, the change leaf, the seller as recipient, `cw`, `fee`, `feeB`, the relayer, the time); at step B that it is
a taxed payment, the tax account, the class and its words, `minAmt`, the request or its absence, whether `payId`,
envelopes or `sealedRef` are present, the fee mode, the key versions, the relayer, and the time between the steps.
Hidden from everyone but the payer: the paying UA, the deposit, the note's value and the change.

| Party | Learns | Does not learn |
|---|---|---|
| Public | the above; `N ≥ minAmt`; in T1 the rate | the buyer, the deposit, `N`, `T`, `F`, `w`; whether ten payments to a seller come from ten buyers or one |
| Seller | `N`; `payNo` when given on chain; which request was used, so which order when it gave one request per order; on an opening token also `T` | the buyer's UA and deposit; `F` |
| Tax account's holder | `T`, the seller, the class. `N`: in T1 within `10^6/ρ` units, in T2 within the bounds, in T3 only `N ≥ minAmt`; on an opening token exactly, with `payNo` when given (P5). On a registry-key token `payNo` only with the second envelope | the buyer and the deposit, unless it holds the auditor-link key; `F` |
| Fee payee | `F` after inclusion; in (d) `minAmt ≤ N < 10^6·(F + 1)/p_min`; in (c) nothing about `N` | the buyer, `T`, `payNo` on every token class |
| Relayer without a hidden fee | the public data; in (b) `feeB`, in public | every amount; the buyer on chain |
| Auditor (when on) | `N`, `T`, `F`; on an opening token `payNo` when given; with the link, which deposit | without the link, the deposit |
| Verifier of an `OFFCHAIN` token | every verdict request, landed or not, and who asked ([VS-0062](2026-11-30-pqz-verifier-service.md#VS-0062)) | every amount; `payNo`; the buyer |

By fee mode the relayer learns: (a) nothing and earns nothing; (b) `feeB`, public at step A; (c) `F`; (d) `F` and
the range for `N` (accepted, Q14).

**Amounts are hidden only as far as the public bounds leave room.** `N ≥ minAmt`, the class's floor, the fee
floor, `w ≤` the note's value and the token's `maxShielded` are public, and so is a public deposit's
denomination. Where they leave one value, the amounts are public: a token with `maxShielded = 1,100`,
`minAmt = 1,000` and T1 at 10 % admits only `N = 1,000`, `T = 100`. The creation tooling warns when `minAmt` and
the floors leave a narrow interval under `maxShielded` or under a denomination; the wallet shows the interval the
public words leave before it sends.

**P6, and where it ends.** The buyer's UA and deposit are hidden from the seller, the tax account and the relayer
by the pool. Three things lie outside the chain's hiding and are stated, not solved: the seller knows whom it gave
a per-order request or a `payNo` to; a token that names the state as auditor gives it every deposit amount with
its depositor and every payout amount, so unique amounts link for it
([overview §13](2026-11-30-pqz-anonymity.md#13-privacy-what-each-step-reveals-specified)), and with the link key
it names the deposit outright; and a payer that relays its own step B from an address tied to its UA publishes
itself ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)).

### 8.2 What splits the anonymity set

<a id="PPX-0050"></a>**PPX-0050 — No public word of a taxed payment narrows the deposits it may come from; each
sorts payments into classes; one input would name the buyer and is refused at the wallet.** The anonymity set of a
taxed pool payment is the pool's: every admitted deposit of the token. Each row is a public property; payments
that agree on all of them look alike.

| Property | Classes | Narrows the deposits? | Rule for the wallet |
|---|---|---|---|
| Taxed or not | two, visible at step B only; step A is the same for both ([PPX-0002](#PPX-0002)) | no | — |
| The seller, the tax account | per seller; the account follows from the seller | no | — |
| The tax class | per class: buyers in class 1 and in class 2 are told apart (accepted, part 1 R11) | no | never picks a class (PTX-0015) |
| The tax mode's words, `minAmt`, the floors | the token's, one value per class or token | no | cannot mark a payment through them |
| The fee mode | (a), (b) with its `feeB`, (c), (d); (a), (c) and (d) show `feeB = 0` at step A and part at step B | no | one fee schedule per token ([PQP-0118](2026-11-30-pqz-anonymity-sdk.md#PQP-0118)); a rare mode is a small class |
| The request | none (one live class) / standing / bound to a payer tag / `single`; with or without `payId`; its expiry. A per-order request is unique: it sorts the payment to its order, for the seller and for whoever sees the request | no | asks for a standing request where the seller posts one |
| **A UA in the request's `buyer`** | it would name the buyer beside the nullifier | **it ends the anonymity of that payment** | never sent: `TAX_REQUEST_NAMES_BUYER` ([PPX-0031](#PPX-0031)) |
| `payId` present | two | no | on by default, a fresh salt each time (a reused `payId` links the payments that carry it, ARCH-POS-0017) |
| An envelope to the payee; a second to the tax account; `sealedRef` | present or absent, each | no. On chain `payNo` reaches the seller, and on an opening token the tax account's holder and the auditor: whoever maps `payNo` to a customer then knows the buyer off chain | off unless asked; before it sends a `payNo` on an opening token the wallet says who will read it |
| The key class, the auditor, the link | the token's | no | — |
| Timing, the root, `fee`, the time between the steps | fingerprints, as for every hidden withdraw | in practice: a deposit just before a purchase, or a public denomination next to a known price | deposit early and keep notes; the newest root; step B directly after step A |

The classes multiply: a payment with a rare combination (fee mode (d), a second envelope, a `single` request) is
in a small class of payments. That sorts purchases; it does not tell which deposit paid. *Tests:* `ua-rs`
`pool_tax_request_names_buyer_refused` (PPX-0031); SDK `pool_tax_defaults` (two payments built with default
options to one seller differ in no public field but the commitments, `nf`, `salt`, `payId`, the ciphertexts and
the proof: the test compares the two calls field by field against that list, and a default that varies another
field turns it red); `pool_tax_stepA_same_as_untaxed` (step A of a taxed and of an untaxed withdraw with the same
`w`, recipient and fees are equal in every field but the commitments and the proof).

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
| Fee payee, a relayer, the node | the fee leg and its opening before inclusion | the relay decision reads public words and the proof's validity only ([PPX-0061](#PPX-0061)); the node holds no secret that opens either, and no hook may unseal first (Q24) |
| Auditor | its copies; the link | as the recipient's row of its token class; op 14 is unchanged |
| Payer | its own payment read back | ciphertexts it made itself |
| Seller, signing a request | none | a request holds no ciphertext; signing depends on the order |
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
that do not, get the same answer).

### 8.4 Replay and binding

- **Replay:** the record's `consumed`; `validUntilBlock`; the `single` request's digest.
- **Cross-token and cross-chain:** `chainId`, `chainUid` and `token` are header words; `π` is in the domain of
  `H_4`; the openings', the envelope's and the reference's `aad` carry `chainUid` and `token`.
- **Cross-relation:** PPX-0011. A proof of the untaxed step B for the same `cw` is not a taxed payment and the
  reverse; both would consume the same record, once.
- **Cross-party:** every party and term is a statement word; the keys are in the body.
- **The seller's request:** PTX-0015's binding; a tag binds it to one step A.

### 8.5 Residual risks

- **The untaxed form exists beside the taxed one**, on every record ([PPX-0021](#PPX-0021)). Collusion of buyer
  and seller on a low `N` is not prevented, as with cash (part 1 §7.5).
- **`maxFee` does not bound a hidden fee.** The pool bounds its public fees on kinds 12 and 13
  ([PQP-0002](2026-11-30-pqz-anonymity-contract.md#PQP-0002)); `F` has no upper bound (Q20), so a payer can send
  any part of `w` above `minAmt` and the tax floor to a fee payee. That is no new power: the same payer can send a
  plain hidden withdraw to that UA. The fee payee passes the fee-recipient checks ([PPX-0042](#PPX-0042) step 6).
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
  runs it. Until it is installed the rows do not exist and §10's ceilings are the information.
- **The schedule check** covers the new rows without a new rule: "complete" is every row of `pqz-stmt`'s exported
  length table, which now holds op 17's. A chain whose schedule lacks them answers op 15 `…00`, and a
  `PRECOMPILE` pool token does not initialize there. Op 15's input and digest do not change, so
  `POOL_SELFTEST` does not move.
- **The Nethermind plugin** gains the op and learns the two ids in its start-up id check; one image carries op 16
  and op 17.
- **Without the precompile** ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)): an `OFFCHAIN` token and its
  verifier serve the taxed entry with the same checks, limits and refusals; the kind is never disabled.

*Tests:* `pqz-ffi` `verify_input` rows for op 17 (valid, each decoder negative, each foreign id); the plugin's
op 17 rows equal the library's; a schedule without the op 17 rows is not complete (a negative beside the complete
one); `selftest.json` unchanged.

### 9.3 L2 contract (SPECIFIED)

§7 on kinds 12 and 13: the entry and its statement view; `poolTaxPsid()`; the form rule of PPX-0002 in the pool's
init library; the record's two flags and epoch, `auditorUAAt` and `taxedBlobBytes`; `terms` in the blob; the
three readers' branch (PPX-0044); the regulated checks of PPX-0042 step 6; the verdict check under the tax pool
id; spend log event 6; the bodies in
a linked external library, a `LinkClosure` release pin. Part 1's configuration (§3.3 there) is built once and
serves both entries; if this route is built first it builds that configuration. Storage: nothing new in the pool
namespace; the layout pins of `test/v2/layout/` name the record's slot once. Suites: every forge directory at the
default set; the per-set run as a PQZ change. If a kind passes its size line the split is a linked library first;
a body-module split beyond the standing rulings is the owner's.

### 9.4 L3 `ua-rs` and the other signers

- **`ua-rs` (SPECIFIED):** in the pool module of the PQZ facade, new named-field commands beside the built ones,
  none of which changes: build the taxed step B on the spend handle (the witness check, `seed_pay`, the groups,
  the openings, the envelope or the reference, the proof through `pqz-ffi`, `ctx`), with the refusals of PPX-0046;
  compute a payer tag; check a seller's request against the token's classes and the tag; read a taxed credit
  (payee, tax account's holder, fee payee) with the holder check and the record; recover the payer's own taxed
  payments from state. Signing a seller's `PqzTaxRequest` is part 1's command, unchanged: the `buyer` word is
  whatever the seller was given. Reads go through a list of nodes (ARCH-POS-0015); a read that feeds an unseal or
  a decryption follows that rule's majority clause.
- **`clientkeys` (SPECIFIED):** the JS reference for `PqzPoolPayWithTax`'s typed rows, `seed_pay`, the group
  seeds, the payer tag, the blob reader by record, and the generator side of the vectors.
- **`zether-prover`:** not reached.
- **`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` (PLANNED):** bindings over
  `ua-rs`; each gains the commands with its own round and reads the same rows. Reason: they follow `ua-rs`'s
  surface, which this round fixes.

### 9.5 L4 SDK (SPECIFIED)

<a id="PPX-0060"></a>**PPX-0060 — One operation of two transactions; the fit and the terms are decided before
step A is sent.**

- **Before step A**, in this order: read the classes, the tax account, the floors and `minAmt`; take the seller's
  request when the token has two or more live classes (with a payer tag when the seller binds it); compute `N`,
  `T`, `F` and `w`; **decide the fit of both transactions** by PTX-0041 from the connected chain's own limits and
  the measured rows of the form. The estimate takes everything that moves the cost of this payment, not the form
  alone: the request's presence, its seller's signature kind and its `single` mark, each envelope or the
  reference, and on an `OFFCHAIN` token the verdict's size for the verifier's quorum. When the taxed step B does not fit, refuse `TX_EXCEEDS_CHAIN_LIMIT` with the two
  figures and the two limits **with step A unsent**, and name what fits: the same payment with fee mode (a) or
  (b), or without an envelope or reference. After step A the recipient and `w` are committed, so a fit decided
  later could only choose between the taxed and the untaxed payout.
- **Then** step A by the pool's built call, unchanged (`recipient` the seller, `feeB` by the fee mode), and the
  taxed step B directly after it.
- **Between the steps**, on a refusal of PTX-0009 or PTX-0015: re-read, compute a new split of `w`, show the new
  `N`, `T`, `F` and ask again, never silently. When no split exists or the seller gives no new request, report
  `POOL_TAX_SUM` or the request's refusal with the ways out of [PPX-0021](#PPX-0021). The SDK never sends the
  untaxed step B on its own: that is the user's choice, shown as "pays the seller without tax".
- **Defaults** as part 1's SDK: no fee leg for a fee of 0; `payId` on with a fresh salt; the envelopes and the
  reference off unless asked; and those of [PPX-0050](#PPX-0050).
- **Reading.** The scan of [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117) takes event 6 and the record; a
  seller's order match reads `taxClass` and `payId` of the landed credit.
- No gas figure in code: the rows of §9.10.

*Tests:* SDK flow tests against anvil with the verifier fake: **`pool_tax_fit_before_stepA`** (form
`(1, 1, 2, 1)` against two local chains that differ only in block gas limit: at 60 M it is refused
`TX_EXCEEDS_CHAIN_LIMIT` with **no step A sent** and the prover never called (two counters), the offer naming
modes (a) and (b); at a limit that holds it both transactions land; a mutant that checks the fit after step A
turns the first case red); `pool_tax_fit_capRead` (the per-transaction cap lowered under the form's regular gas);
`pool_tax_fit_requestCounts` (a cap between the cost of the same form with an ECDSA seller's request and with an
`mldsa65` seller's `single` request: the first is sent, the second refused; a mutant that decides by form alone
turns one of the two red);
`pool_tax_resplit_prompt` (a class tightened between the steps: the new split shown, nothing sent before the
answer); `pool_tax_never_untaxed_silently`.

### 9.6 L5 app cores, L6, L7 (PLANNED)

`scaas-app` and the TUI show a taxed pool payment, its class and terms, and carry the payer tag to the seller and
the seller's request back in the QR `pay-request` and the PqChat carrier (part 1 §6.6). PLANNED with their own
rounds: their screens depend on the SDK operation of §9.5 and on no rule of this spec. `pqvault-core` and
`pqchat-core` are not reached.

### 9.7 Node (SPECIFIED)

<a id="PPX-0061"></a>**PPX-0061 — The node relays a taxed step B on public words only.**

- **Row.** One `call` row for the entry on contract kind `pqz`, its `guard.rs` rule equal to
  [PPX-0040](#PPX-0040)'s relay row in both directions; args built from the named fields of PPX-0041; every decode
  bounded by length and depth. It is an unsigned job of class `poolNoteOut`
  ([PQP-0094](2026-11-30-pqz-anonymity.md#PQP-0094)); never on the mesh.
- **When it sends.** As an unsigned pool job, only when the job pays this node: in mode (b) `relayer` its lane
  key and `feeB` to its fee recipient at or above its quote, as for the untaxed step B; in modes (c) and (d)
  `feePayee` the operator's hidden-fee UA, and, where the operator sets a policy, the public floor
  `feeFloor + ⌊feeRateLo·minAmt/10^6⌋` scaled by `shieldScale` against its quote, exactly as PTX-0040 states it
  (`RELAY_FEE_REFUSED`); in mode (a) only for a requester it serves.
- **Dependent job.** A taxed step B depends on its step A and, with the link, on the link, as the untaxed one
  does; the node accepts it with its parent and runs its simulation and its verdict fetch at a block that holds
  the parent's record. On an `OFFCHAIN` token it arrives without a verdict and is checked at intake by the node's
  own proof check ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170)).
- **The id is chosen by the entry.** For this entry the node's intake check, its verdict request, every verdict
  renewal and the verdict it attaches take op 17 and the token's `poolTaxPsid()`, read from the token; the path
  that serves the other pool entries with `poolPsid()` is not reused for it.
- **Never an oracle.** The node holds no PQZ or KEM secret of the fee payee; no code path of the relay decision
  takes one, and no operator hook may add one before inclusion. The operator reads its fee in its wallet.
- **Fit:** `TX_EXCEEDS_CHAIN_LIMIT` from its own read of the chain's limits (PTX-0041), for the job as given.
- **Simulation** refuses what the chain would refuse; the refusals of PTX-0009 and PTX-0015 are terminal for the
  job and named in its status; never `dead` while a sent transaction may still land.
- **Operators' note.** One new entry and no changed job shape. A hidden fee is a PQZ credit under a key of the
  token's class and scope; the fee-file key for the hidden-fee UA is part 1's.

*Tests:* `scaas-node` `pool_tax_relay` (the row from named fields, simulated); `pool_tax_fee_floor_below_quote_refused`
and its control; `pool_tax_fee_payee_not_operator_refused`; **`pool_tax_relay_ignores_opening`** (two jobs, each valid with its own proof, equal in every word the relay
policy reads; the fee payee's opening of the first unseals, that of the second is 1,648 well-formed bytes that do
not, which the proof does not cover and `openingsHash` binds: the two get the same decision, and each is
forwarded with its own bytes unchanged. The fee ciphertext is proven and so cannot be garbage in a job that
simulates); `pool_tax_verdict_id` (on an `OFFCHAIN` token the request, a renewal and the attached verdict carry
`poolTaxPsid()`; a mutant that takes `poolPsid()` gets `PqzVerdictMismatch(2)` in simulation and turns it red); `pool_tax_hex_args_refused`; `pool_tax_exceeds_chain_limit_twoLimits`;
`pool_tax_terms_mismatch_terminal`; `pool_tax_child_waits_for_stepA`; e2e on anvil with the verifier fake.

### 9.8 Verifier service (SPECIFIED)

<a id="PPX-0063"></a>**PPX-0063 — One more row of the request map.** [VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003)'s
map gains: entry `mtxPoolPayWithTax`, op byte 17, class `poolNoteOut`, field `requestSig`, subject the struct's
`relayer` or the recipient of `poolStepA(nf)` at the pinned block (the seller), never the note's owner; statement
view `poolPayWithTaxStatement(b, out)`; `proofSystemId` `poolTaxPsid()`. The checks of VS-0018 apply as to step B,
with the key check on each of the three parties and the auditor. `pqz-offchain`'s `verify_offchain` dispatches
op 17 under the tax pool ids only. The service compares the statement's id word with the token's `poolTaxPsid()`
for this entry and signs that id into the verdict; for every other pool entry it keeps `poolPsid()`. The scoped-key
checks of its other entries are unchanged. The tax account's holder and the fee payee sign no request. *Tests:*
`scaas-pqz-verifier` rows for the entry (valid, for the Cauchy and the Poseidon2 id, each verdict then landing on
its token end to end; the subject not the relayer or the seller: `SUBJECT_MISMATCH`; the entry with a statement
under `poolPsid`, and a request for step B carrying a taxed statement: refused); `pool_tax_no_decrypt` (PPX-0051).

### 9.9 Vectors (SPECIFIED)

All generated, then checked; every language reads the same rows.

| File | Holds | Read by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` | part 1's file; a section `pool`: rows `{N, T, F, w, block words} → accept ❘ the builder's refusal name` | the pool prover, `clientkeys`, every `ua-*` |
| `smartcontracts/vectors/pqz-pool/<set>/stmts.json`, `proofs/`, `negatives.json`, `cheat.json`, `max-proof-len.json` | new rows per generated tag and matrix: statement, witness, proof, each decoder negative, each cheat of PPX-0015; `max_proof_len` per shape | `pqz-vectors --check`, `pqz_kat.py --check`, `pqz-ffi`, the plugin, `scaas-pqz-verifier`, the node, forge |
| `<set>/typed.json` | `PqzPoolPayWithTax`: type string, typehash, `ctx` per form | `clientkeys`, every `ua-*`, the node, the verifier service, forge |
| `<set>/derive.json` | `seed_pay`, the group seeds, the payer tag | `clientkeys`, `ua-rs`, every `ua-*` |
| `<set>/entries.json` | the scripted entry: step A then the taxed step B per form, with the blobs and the record; on an `OFFCHAIN` fixture the verdict under each tax pool id, and the same under `poolPsid` as the refused row | forge, the SDK's tests, the node, `scaas-pqz-verifier` |
| `opening.json`, `tax/envelope.json` | part 1's rows; rows over a pool `seed_grp` and with family 2 | `pqz-ffi`, `clientkeys`, every `ua-*` |

The existing rows of every file do not move. **Known answers** of the section `pool` [derived; `10 %` is
`taxRateLo = 100,000`]:

| Row | Words `(ρ_lo, T_lo, ρ_hi, T_hi)`, floors | `N`, `T`, `F` | `w` | Answer |
|---|---|---|---|---|
| T1 10 % | `(100000, 0, 100000, 0)` | 1,000, 100, — | 1,100 | accept |
| T1 10 %, sum | the same | 1,000, 100, — | 1,101 | `POOL_TAX_SUM` |
| T1 10 %, tax low | the same | 1,001, 99, — | 1,100 | `TAX_BELOW_FLOOR` |
| T1 10 %, no split | the same | none exists | 1,109 | `POOL_TAX_SUM` |
| Fee (c) | T1 10 %, `feeFloor = 7` | 1,000, 100, 7 | 1,107 | accept |
| Fee (c), low | the same | 1,000, 100, 6 | 1,106 | `FEE_BELOW_FLOOR` |
| Fee (d) | T1 10 %, `feeRateLo = 10000`, `minAmt = 500` | 1,000, 100, 10 | 1,110 | accept; public floor 5 |
| T1 10 %, top | `(100000, 0, 100000, 0)` | 16,769,767,339,735,956,014, 1,676,976,733,973,595,601, — | `2^64 − 1` | accept |
| T1 10 %, top, with a fee leg | the same, `feeFloor = 0` | the same and `F = 1` | none `< 2^64` | `AMOUNT_RANGE` |
| T3 floor 5, largest `T` | `(0, 5, 1000000, 2^64 − 1)` | 1,000, 18,446,744,073,709,550,615, — | `2^64 − 1` | accept |
| T3 floor 5, one more | the same | 1,000, 18,446,744,073,709,550,616, — | none `< 2^64` | `AMOUNT_RANGE` |
| `minAmt` | T1 10 %, `minAmt = 500` | 499, 49, — | 548 | `NET_BELOW_MIN` |

**Every range is cut by the sum.** In the pool a row fixes `w`, so `T = w − N − F` is one value; where the shared
table shows an interval for `T` (the uncapped T2 and T3 rows up to `2^64 − 1`), the pool reads it intersected with
`N + T + F < 2^64`: at `N = 1,000` without a fee leg the largest valid `T` is `2^64 − 1 − 1,000`, the row above.
**Every negative row names all its witness values and breaks one line only:** in "tax low" the sum holds and (L)
fails; in "fee low" the sum, (L), (U) and (M) hold and (F) fails; in the `minAmt` row `T = 49 = ⌊49.9⌋` satisfies
(L) and (U) and only (M) fails; in the two `AMOUNT_RANGE` rows every bound row holds. The generator checks this
for each row (a negative that breaks two lines fails `--check`).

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
- **Chain.** The precompile image and the plugin carry op 17; a chainspec with the pool rows gains op 17's rows
  before a release that offers the entry on a `PRECOMPILE` token ([§9.2](#92-l1-precompile-and-plugin-specified)).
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
| PQP-0090's derivations, `seed_out`, the key tiers of PQP-0126 | unchanged: `seed_pay` and the payer tag are new labels; no tier gains or loses a power |
| The facade's commands, their named fields and their rows | unchanged: the taxed commands are new names in the same module |
| The reading calls and the scan | they gain one branch (event 6, the record); on a token without a taxed payment they read exactly as built |
| `PqzVerifyRequest` rows per class | unchanged; one new row of the same class `poolNoteOut` |

- **What does move, once, for every reader:** `PqzSet` gains constants, so `SET_DIGEST` and what pins it (a
  payment request's `setDigest`, a vector's set row) are regenerated: a value, not an interface. The form rule of
  PPX-0002 changes which form a pool token with the tax feature has; L3 reads `poolWithdrawForm()` and takes
  either.
- **Order.** L0 to L2 of this spec are built beside the L3 round and touch none of its files. The L3 part of this
  spec (§9.4) is built on the L3 round's merged module, after it, so no task of that plan changes.
- **One requirement on the L3 reader, to check in the plan:** an event value of the spend log it does not know
  stops the page with a named error and is never read as a known event. An L3 reader built before this round then
  fails closed on a token with taxed payments instead of parsing a taxed blob in op 1's layout.

*Tests:* `pqz-vectors --check` with every existing pool line byte-identical (PPX-0011); `ua-rs`
`pool_reader_unknown_spend_event_refused` (an event value of 7: a named error, nothing parsed; the control page
with events 1 to 6 reads).

## 10. Numbers

Every figure in this spec is one of: **[measured]**, by the research spike, proved and verified, sizes and counts
only; **[derived]**, with its working where it stands; or an **[estimate]**. All of this section is for
`n2304-kmax4096`, the auditor on, the Cauchy matrix (P7). **No time, no gas and no price was measured, and this
spec ran no measurement.**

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
verdict; no envelope, no reference, no request. Both limits must hold: regular `≤` the per-transaction cap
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
  blob has no zero placeholders (PPX-0043). With them two legs would be about 64.9 M (the note's figure).
- **Not in the table** [derived, but for the request]: an envelope adds 1,688 stored bytes, 2,582,640 state gas
  and about 0.11 M regular; the sealed reference 80 B, 122,400 and about 0.006 M; a word of the struct this spec
  has beyond the 48 counted, 2,048 regular each; the seller's request from about 0.03 M regular for an ECDSA
  seller to about 0.35 M for an `mldsa65` seller and 97,920 state for a `single` request's mark [estimate, part
  1's]. The forms that fit keep more than 1.8 M under `2^24` and 15 M under 60 M, so none of these decides a fit.
- **The precompile price is unknown** until a calibration. On a registry-key token the calldata floor stays the
  larger side up to a price of 9,435,284 (two legs) and 9,476,471 (three legs, one group), against 5,900,000 for
  today's op 11 row [derived with today's entry work, 1,110,000; the taxed entry's own work is not measured].
- **`(1, 1, 2)` exceeds both limits** at this set: the form is specified, the token accepts it, and the SDK and
  the node refuse it by name where the chain's limits do not hold it (P4, PTX-0041). It needs a per-transaction
  cap above 18.7 M and a block above 74.5 M [derived].
- **The other sets**, one line each (P7) [derived in the note from the circuit's counts]: `n2048-kmax1024`: two
  legs 13.2 M / 13.8 M regular, fit; the fee leg's own group, which a registry-key token with the auditor uses
  there (PPX-0012), 16,782,232 regular, 5,016 over `2^24`. `n2560-kmax16384`: two legs 16.2 M / 16.7 M regular
  (50,280 under `2^24` on an opening token), three legs in one group 16.3 M; two groups over both limits. No form
  is refused by set.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

1. Verify time and the verifier's peak memory of op 17 per shape, set and matrix, and from them the price rows
   (the owner's calibration, [PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)); each price against the
   ceilings above.
2. Prover time and peak memory per shape, native and wasm32: the second group nearly doubles the rows.
3. The full transaction of each form on each key class with forge enforcing EIP-7825: regular against the cap and
   regular + state against the block limit, side by side, with no envelope, one and two, with the reference, and
   with a request of each seller kind; the minimum block gas limit per form that results.
4. Proofs, not only counts, for the forms without the auditor and with the Poseidon2 matrix; the tests at
   `n2560-kmax16384`, which the spike's run stopped; the bound per shape at the other two sets.
5. The verdict path on `OFFCHAIN` tokens per verifier quorum (the table takes a single `mldsa65` verdict).
6. Runtime and init size of kinds 12 and 13 with the entry and its library, against the size gate.
7. For the review of PPX-0012: the estimator record of the 96-hint instance, re-read for a key that recurs across
   payers.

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

**Defect classes the review of part 1 reported, and where this spec holds each.** The reports are not verified
yet (ARCH-POS-0037) and part 1 is fixed apart; this route states each in its own terms so that it does not wait
for that fix.

| Class | Held by |
|---|---|
| The auditor at landing, resolved from the blob record alone after a replacement, for a reader that starts from a pending slot | `auditorEpoch` in the record of both blobs and `auditorUAAt` ([PPX-0044](#PPX-0044)) |
| KEM keys: equal keys across groups; a key from an RPC node checked against the signed registry record before sealing | `EQUAL_KEM_KEYS`, `KEM_KEY_UNVERIFIED`, and the custody assumption stated ([PPX-0013](#PPX-0013)) |
| The seed guard on every build, one that seals nothing included | the encryption is the guarded call ([PPX-0013](#PPX-0013)) |
| The mapped tax account and the hidden-fee recipient pass the freeze, list and eligibility checks explicitly | [PPX-0042](#PPX-0042) step 6 |
| No generic digest or typed route signs the taxed structs or the seller's request | [PPX-0030](#PPX-0030) |
| The `OFFCHAIN` verdict argument, and the taxed proof id in the token, the node and the verifier service | [PPX-0041](#PPX-0041), [PPX-0042](#PPX-0042) step 8, [PPX-0061](#PPX-0061), [PPX-0063](#PPX-0063) |
| The words a later reader needs after a class or floor changed | `terms` in the main blob; no pool proof is logged or re-verified ([PPX-0043](#PPX-0043)) |
| Known-answer ranges cut by the sum; negatives that reach the refusal they name | [§9.9](#99-vectors-specified); the tests of [PPX-0001](#PPX-0001), [PPX-0021](#PPX-0021), [PPX-0030](#PPX-0030), [PPX-0031](#PPX-0031), [PPX-0051](#PPX-0051), [PPX-0061](#PPX-0061) |
| A fee blob cannot be read through `entryPtr` | `taxedBlobBytes` ([PPX-0045](#PPX-0045)) |
| A seller kind that cannot hold a PQZ key | landing tests use PQZ holders ([PPX-0031](#PPX-0031)) |
| Amounts pinned by public bounds | [§8.1](#81-who-learns-what) |
| The fit decided by form alone | [PPX-0060](#PPX-0060) |

## 12. Register entries

New, SPECIFIED, normative here until built:

- [CTR-PQZ-0057](../../decisions/CTR-PQZ-0057.md): the taxed payment from the PQZ pool, `R_NOTE_OUT_TAX`.

Amended, each by a Change in its entry (the text is there, not repeated here):

| Entry | Change |
|---|---|
| [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) | a taxed step B beside the untaxed one, under its own pool id; a pool token with the tax feature is two-step |
| [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md) | the pool route is specified; the blob record gains two flags and the auditor's epoch; in the pool the fee leg shares the payment group on registry-key tokens |
| [CTR-AS-0032](../../decisions/CTR-AS-0032.md) | on the pool route the request's `buyer` word is a payer tag |

Rules of the pool's specs this spec adds to, each by a Change note at the rule:
[PQP-0003](2026-11-30-pqz-anonymity-contract.md#PQP-0003) (the form), PQP-0009 (spend log event 6), PQP-0027 (a
taxed payout blob), PQP-0124 (the relay row), and [VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003) (the map
row). The node's rows are written in `docs/node/` with the build, as the pool's are.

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
| D7 | P3 as ruled: the fee leg shares the payment group on registry-key tokens | it does wherever the set's hint bound holds three audited legs; at `n2048-kmax1024` with the auditor it is its own group | `S_AUD = 2` there: a shared group would be 96 hints against the set's 64 (P7; O2) |
| D8 | PTX-0015: a non-zero `buyer` equals `fromUA` | in the pool it equals the payer tag of the step-A record | there is no `fromUA`; a UA would name the buyer (O4) |
| D9 | PTX-0004: a fee leg beside the route's public fee word | a fee leg requires `feeB = 0` | in the pool the public fee is the relayer's own (`feeB`), so both at once are two fee modes; the note's Q21 adds no public flat fee beside the hidden one |
| D10 | PTX-0034: the record is "a two-bit part and six flags"; its blob has the own-debit layout | eight flags and the auditor's epoch; the pool blob has no sender object and three readers branch on the record | `rOf` assumes the sender objects ([PPX-0044](#PPX-0044)) |
| D11 | PQP-0040: integers of a pool statement are `be8` words | the rule block is twelve 32-byte words | one layout row for both routes; it is the layout measured |
| D12 | PTX-0022: with `S = 0` the groups follow op 7's seed rule and the guard covers the envelopes only | `seed_grp` on both key classes, and every payment goes through the guard | the pool has no op 7 seed rule to follow, and a registry-key payment without an envelope would otherwise have no guard against a reused salt |
| D13 | The pool's fee rules redirect a refused fee recipient's fee to the payout's recipient; a payout's recipient takes no freeze check | the hidden fee payee takes the fee-recipient checks and a decision against it refuses the payment; the tax account takes a freeze check besides the lists and eligibility | a credit proven under the fee payee's key cannot be redirected; PTX-0008 promises that a frozen tax account refuses its sellers' payments, and no hook of the pool would otherwise look ([PPX-0042](#PPX-0042) step 6) |
| D14 | Note §6.4: the relayer in (d) learns `N ≤ 10^6·F/p_min` | `N < 10^6·(F + 1)/p_min` | the floor form of the fee row (part 1 D1) |
| D15 | PTX-0034's record: `other`, the flags and `taxClass`; the blob read by `entryRef` | the record also holds `auditorEpoch`, with the views `auditorUAAt(epoch)` and `taxedBlobBytes(blob)` | a reader that starts from a pending slot has no `entryRef`: it could neither name a replaced auditor nor fetch a fee blob ([PPX-0044](#PPX-0044), [PPX-0045](#PPX-0045)) |

## 14. Owner questions

Each has the proposal applied in the text above; an answer that differs changes the rule named.

- **O1. A pool token with the tax feature is two-step** ([PPX-0002](#PPX-0002)). The note's premise was that kinds
  12 and 13 are always two-step; the built rule lets a registry-key `PRECOMPILE` token with `ALL` and no link
  merge, and on it step A is refused. *Applied:* feature 23 at creation makes the form two-step. *The other way:*
  admit step A on a merged-form token as well; then every step A there is known to be a purchase in waiting, and
  the token has two forms of hidden withdraw.
- **O2. `n2048-kmax1024` with the auditor: the hidden fee leg has its own group on a registry-key token too**
  ([PPX-0012](#PPX-0012)). Sharing would be 96 hints where the set's accepted bound is 64. *Applied:* its own
  group, the shape opening tokens use; by the note's derived figure it is 5,016 gas over `2^24` there, so it is
  refused at send time under that cap. *The other way:* raise that set's hint bound, which is a parameter ruling
  with the estimator's numbers.
- **O3. The taxed step B stays open under `PAUSE`**, as both step B entries do ([PPX-0040](#PPX-0040)).
  *Applied.* *The other way:* closed under `PAUSE`, which leaves the untaxed step B as the only payout while the
  pause lasts.
- **O4. A named buyer in the pool is a payer tag made from `cw`** ([PPX-0031](#PPX-0031)). *Applied.* *The other
  way:* no named buyer from the pool, and so no `single` request there; a seller could then bind a request only
  by `payId` and expiry.
