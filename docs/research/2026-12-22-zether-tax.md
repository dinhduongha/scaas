> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The taxed confidential payment on Zether

Date: 2026-12-22. Status: design research, `UNAUDITED`; nothing here is built. It feeds a later spec and changes no
code.

## 1. Question

The owner rules (2026-12-22) that the taxed confidential payment is built for Zether too, not only for PQZ. The rule
set was decided on the PQZ side and is recorded in
[`2026-12-22-pqz-scalar-tax.md`](2026-12-22-pqz-scalar-tax.md) (its §8, "Ready for spec"). This note maps each rule
onto Zether: how it is proven in Zether's algebra, what must be added, what it costs, and where Zether differs.
Zether and PQZ stay two designs with two proof systems; what they share is the rule set and its public words.

**Result in short.**

- Every rule carries over. Zether needs no new cryptographic assumption and no new commitment: the tax and fee
  bounds are range proofs on linear combinations of the Pedersen commitments a Zether transfer already carries.
- Fixed floors are free in Zether. `N ≥ minAmt`, `T ≥ T_min` and `F ≥ F_min` are the leg's existing 64-bit range
  proof, taken on the commitment shifted by the public floor. Percentage bounds cost one more Bulletproof each.
- A hidden fee leg is an ordinary third leg. Zether has no sealed opening and no group of legs under one seed, so
  the grouping by trust of the PQZ note has no counterpart, and all four fee modes work on both routes.
- From the pool, the taxed hidden withdraw can reuse the hidden withdraw's PLONK circuit unchanged: the circuit
  keeps committing the total that leaves the note; the split into net, tax and fee, and their bounds, are proven
  beside it with Σ links and Bulletproofs. No new circuit and no new reference string (a proposal, to be measured).
- Cost is gas, not bytes: about 1.5 M gas per 64-bit range proof and about 2.6 M per 128-bit one [estimates]. The
  dearest combination from the balance is about 15 M regular gas and fits under `2^24` narrowly; the dearest from
  the pool, about 17 M, is not shown to fit [estimates].

## 2. Zether as built: the facts used

All from [`docs/contracts/zether.md`](../contracts/zether.md) unless another file is named. Rule ids are its anchors.

| Fact | Value | Where |
|---|---|---|
| Encryption | exponential ElGamal on BLS12-381 G1 (EIP-2537): a leg is `C = [v]G + [s]Y`, `D = [s]G` | §6, §8.1 |
| Homomorphism | additive in the exponent; a public scalar times a ciphertext is a scalar multiplication | §6 |
| Range proofs | Bulletproofs, one single-value proof per leg amount and one for the remaining balance `b'`, all `n = 64`; no aggregation; the prover's `NMAX = 64` | §9, CTR-ZTH-0037; `clients/zether-prover/src/bulletproofs.rs` |
| Commitments of the range proofs | `V_vj = [v_j]G + [γ_vj]Hb`, tied to the leg by a shared response (E7) | §8.1, §11 |
| Amount width | proven `< 2^64`; every real balance `≤ maxDecryptableShielded ≤ 2^54` (`MAX_TOTAL_SHIELDED`), the bound that keeps a balance readable by BSGS | §2, CTR-ZTH-0018, CTR-ZTH-0026, §18 |
| Group order | `r ≈ 2^255`; the only sum of proven values is `b' + Σv_j + fee < (M + 2)·2^64 ≪ r` | CTR-ZTH-0018, CTR-ZTH-0037 |
| Multi-recipient transfer | `mtxConfidentialTransfer`: `1 ≤ M ≤ 16` legs under one shared `s`, each auditor copy under its own `t_j`; recipients pairwise distinct, registered; the sender public; optional decoy legs | CTR-ZTH-0037 |
| Authorization | the proof alone authorizes a transfer | §11 "Token" |
| Proof-system ids | `keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3")` and `…/v3/multi`; the `opTag` carries the operation and the storage mode | §2, §7, §11 |
| Proof size, multi | `(6 + 5M)P + (4 + 3M)·32 + (M + 1)(16P + 160)`, `P = 128` B: 8,992 B at `M = 2`, 11,936 B at `M = 3` [computed from the formula] | §11 |
| Fees | the inner fee is a public constant per token (`confidentialFee`), paid in public units from `SHIELD_POOL` to the beneficiary UA; a percentage fee is refused on confidential operations | CTR-ZTH-0005, CTR-ZTH-0007 |
| Auditor | `auditorMode` `NONE`, `FULL` or `OPTIONAL`, fixed at creation; under `OPTIONAL` the sender may leave the auditor out of a transfer, all legs or none | CTR-ZTH-0049, CTR-ZTH-0042 |
| `entryRef` | a hash of the token, `fromUA` and `sendCounter`; not a `PayMeta` commitment | §12 |
| Gas, measured (Osaka, execution, before the one-MSM verifier) | Compact, auditor on: 3,673,079 at `M = 1`, 5,437,135 at `M = 2`, so about 1.76 M per added leg; `verifyTransfer` 2,962,817 against `verifyBurn` 1,457,771, so about 1.5 M per `n = 64` range proof | §19 |
| Transaction cap | `2^24 = 16,777,216` regular gas (EIP-7825); the prover refuses a build over the cap less 1 % (16,609,444); state gas comes on top (EIP-8037) | §19 |
| Tax today | `mtxPayWithTax` on the regulated kinds 8–13, public balances only; "no confidential site has a tax leg" (O8); bit 23 `TAX` is valid on kinds 8–13 only | `asset-suite.md` CTR-AS-0018, CTR-AS-0019; CTR-GOV-0021 |
| Zether kinds | plain 2 and 3, regulated 10 and 11; the pool property on 2, 3, 10, 11 | `asset-suite.md` §2; §23 |

The pool (`zetherPool`, §23; the specs `docs/superpowers/specs/2026-11-30-zether-anonymity*.md`, rules ZAP-…):

| Fact | Value | Where |
|---|---|---|
| Deposit | hidden: a Zether transfer to the sink `H_pool` with a commit-and-prove PLONK proof and a Σ link; public deposits optional | overview §1 rulings 2, 3 |
| Withdraw proof | PLONK / KZG over BLS12-381 on the EIP-4844 transcript; the largest domain is `2^14` | overview §1 ruling 4; core spec ZAP-0041 |
| Hidden-amount withdraw | `mtxPoolWithdrawHidden`: `w` is a committed value of the circuit (`cCpW`), ranged in the circuit; a Σ link ties `cCpW` to an ElGamal credit `(cW, dW)` for the recipient and its auditor copy; no UA signature, the proof of the spend secret is the authority | ZAP-0061 to ZAP-0065 |
| Circuit room | the 16 withdraw circuits have 8,578 to 15,518 gates; the largest is 866 under `2^14`; crossing `2^14` needs a new ceremony or another PLONK variant [measured, `smartcontracts/vectors/zether-pool/gates.json`] | core spec §4 |
| Relayer fee | a public `fee` paid from the note to the relayer, bound by the context word | ZAP-0019, ZAP-0063 |
| Gas, measured | `mtxPoolWithdrawHidden`: 3.74 M to 4.46 M regular, 1.76 M to 7.44 M state, 5.64 M to 11.91 M together | `smartcontracts/evm/test/vectors/sdk_gas/ZetherToken.json` |
| Auditor link | deposit ↔ withdraw, encrypted to the auditor key and proven; a creation option, off by default | overview §1 ruling 7 |
| Payment KEM record | `UAPaymentKemRecord` in the registry, per `(ua, family)`, scheme 1 (ML-KEM-1024 with X25519, a 1,601 B key), versions and rotation; families `zether-pool` and `pqz-pool`; any registered UA may publish one, a Zether UA included | contract spec ZAP-0054 |
| Delivery records | kept in contract state, wrapped to the recipient's payment KEM key | overview §1 ruling 8 |

## 3. The algebra

A taxed payment has the legs net `N` to the seller and tax `T` to the tax account, and optionally a hidden fee `F` to
the relayer. In a Zether transfer each leg amount `v_j` already has a Pedersen commitment `V_vj = [v_j]G + [γ_vj]Hb`
whose value is tied to the leg's ciphertext by the shared response `z_vj` (E3 and E7). Everything below is built on
those commitments; the verifier forms the combinations itself, and the prover knows their blinding.

**A fixed floor is a shift.** For a public floor `L`, the verifier takes `V − [L]G`, a commitment to `v − L` with
the same blinding, and checks the leg's 64-bit range proof on it in place of `V`. Then `v − L ∈ [0, 2^64)`: the
floor holds, and `v < 2^64 + L`. The sum bound of CTR-ZTH-0018 keeps its margin: `b' + Σv_j + fee` stays below
`(M + 2)·2^64 + ΣL ≪ r`, with every floor checked `< 2^64` where it is configured. Cost: none. No proof, point or
scalar is added; one scalar multiplication of `G` joins the verifier's MSM.

**A percentage bound is one more range proof.** With public rates in ppm, the PQZ note's general rows in the floor
form are

```
Y = 10^6·T + 10^6 − 1 − ρ_lo·N − 10^6·T_lo ≥ 0        T ≥ ⌊ρ_lo·N / 10^6⌋ + T_lo
Z = ρ_hi·N + 10^6·T_hi − 10^6·T ≥ 0                    T ≤ ⌊(ρ_hi·N + 10^6·T_hi) / 10^6⌋
```

and the verifier builds their commitments from `V_N` and `V_T`:

```
V_Y = [10^6]V_T − [ρ_lo]V_N + [10^6 − 1 − 10^6·T_lo]G        blinding 10^6·γ_T − ρ_lo·γ_N
V_Z = [ρ_hi]V_N − [10^6]V_T + [10^6·T_hi]G                    blinding ρ_hi·γ_N − 10^6·γ_T
```

A Bulletproof on `V_Y` (and on `V_Z`) proves the bound. No Σ equation is added: the link from the ciphertexts to
`V_N` and `V_T` is E3 and E7 as built.

**Bit lengths.** With `N, T < 2^65` (a shifted leg) and rates `≤ 10^6 < 2^20`, `|Y|` and `|Z|` are below `2^87` as
integers. A range proof shows the committed value, a residue mod `r`, to lie in `[0, 2^n)`; two integers below
`2^128` in absolute value that agree mod `r ≈ 2^255` are equal. So the bound holds over the integers for any
`n ≤ 128`. What `n` must be:

| Case | Honest size of the difference | Width needed |
|---|---|---|
| The exact mode T1 (`ρ_lo = ρ_hi`, `T_lo = T_hi = 0`): `Y + Z = 10^6 − 1` | below `10^6 < 2^20` | `n = 64` as built is enough; `n = 32` would be cheaper |
| T2, and the fee's percentage floor: `T` or `F` may sit far above the floor | up to about `10^6·2^54 ≈ 2^74` with real balances `≤ 2^54` | above 64: `n = 128` |

`n = 128` is new for Zether: 256 generators instead of 128, one more inner-product round, the prover's `NMAX` and
the verifier's constants. `zether.md` (CTR-ZTH-0018) gives about 1.06 M gas for moving one proof from 64 to 128 bits,
so about 2.6 M per 128-bit proof against about 1.5 M per 64-bit one [estimate from the built figures; not measured
on the one-MSM verifier].

**Each leg keeps its own range proof.** `Y ≥ 0` does not make `T` a small integer: `10^6·T ≡ k (mod r)` has a
solution `T` for every `k`, a huge field element when `10^6` does not divide `k`. `T ∈ [0, 2^64)` (shifted or not)
stays proven, as for every leg today.

**The decryption bound is untouched.** The seller, the tax account and the relayer receive ordinary credits; each
balance stays `≤ totalShielded ≤ 2^54`, so BSGS reads it. The differences `Y` and `Z` are never encrypted or
decrypted; only their range is proven.

## 4. Route (1): from the confidential balance

**The relation.** Called `Z_TX_TAX` here (a name for this note and the spec; Zether names its proofs by
`proofSystemId` and `opTag`). It is the multi-recipient relation of CTR-ZTH-0037 with:

- a fixed leg layout, no decoys (PQZ ruling, carried): leg 0 the seller, leg 1 the tax account, and leg 2 the
  relayer when a hidden fee is paid; `M = 2` or `3`;
- public statement words written by the contract: `ρ_lo`, `T_lo`, `ρ_hi`, `T_hi` (the tax mode's words), `minAmt`,
  the fee words `p_min`, `F_min`, and `payId` (§5.6);
- the checks of §3: shifts by `minAmt`, `T_lo` (when `ρ_lo = 0`) and `F_min`; range proofs on `V_Y` and `V_Z` where
  the tax mode asks for them; one on the fee's percentage floor in fee mode (d).

Witness, Σ commitments and equations E1 to E8 are those of the multi-recipient transfer. The proof grows by whole
Bulletproofs only.

**Ids.** The statement layout changes (new words), so this is a new `proofSystemId` and a new `opTag`, as every
transcript change is. Proposal for the spec: an id string beside `…/v3/multi` for the taxed transfer, and
`opTag`s that carry the storage mode as the multi format's do. One id serves every tax and fee mode: the statement
words fix which range proofs the proof holds, as `M` fixes the layout today. Vectors in every client.

**Entries.** One entry per storage mode, as the multi transfer has (`mtxConfidentialTransfer`, `…Compact`); the name
is the spec's. Explicit typed parameters, relayable as every `mtx*` write.

**The checks the token adds before the verifier.** Leg 0's key is the seller's; leg 1's key is `keyOf` of the tax
account the token gives for the seller (§5.3), read from the registry and never from calldata; the tax words are the
token's configuration in force; `M` and the fee leg match the fee mode. A mismatch is a named refusal.

**Cost and fit** [estimates; base figures measured on Osaka before the one-MSM verifier, CTR-ZTH-0053, so the real
figures may be lower; nothing here is measured for the taxed form]. Compact entry, auditor on, BLS12-381.

| Form | Range proofs added | Proof bytes | Execution gas |
|---|---|---|---|
| Plain transfer, `M = 2` (measured) | — | 8,992 | 5,437,135 |
| Tax T3 (fixed floor), fee (a) or (b) | none | 8,992 | about 5.4 M |
| Tax T1 (exact), fee (a) or (b) | two of `n = 64` | 13,408 | about 8.4 M |
| Tax T2, lower bound only | one of `n = 128` | 11,456 | about 8.0 M |
| Tax T2 with `ρ_max` | two of `n = 128` | 13,920 | about 10.6 M |
| Fee (c), hidden above `F_min` | none; one more leg | + 2,944 | + about 1.76 M |
| Fee (d), hidden above `p_min` | one of `n = 128`; one more leg | + 5,408 | + about 4.4 M |
| Dearest: T2 with `ρ_max`, fee (d) | three of `n = 128`, `M = 3` | 19,328 | about 15 M |

Bytes: a 64-bit proof is `16P + 160 = 2,208` B, a 128-bit one `18P + 160 = 2,464` B, a leg adds
`5P + 96 + 2,208 = 2,944` B. The dearest form is under the prover's cap of 16,609,444 by about 1.6 M, before the
relayed envelope and the calldata floor are counted: it fits narrowly, and only a measurement settles it. State gas
(a first credit per recipient, the stored record) comes on top and decides the block limit needed, as for every
transfer.

**Levers, if the measurement asks for them.** T1 at `n = 32` (cheaper if the 32-bit generators are a prefix of the built list, to be checked);
one aggregated proof for `Y` and `Z` (it saves bytes, and little gas: the verifier's MSM keeps almost every point);
the general rows for every mode at `n = 128` are simpler and dearer (T1 about 10.6 M instead of 8.4 M). The choice
changes cost only, never the rule, and is the spec's.

## 5. The rules, one by one

### 5.1 Tax modes

| Mode | PQZ ruling | In Zether | Extra cost |
|---|---|---|---|
| T1 exact, `T = ⌊ρ·N / 10^6⌋`, `ρ` public, on the net | carried | `ρ_lo = ρ_hi = ρ`; `Y` and `Z` each in `[0, 2^64)`, and `Y + Z = 10^6 − 1` | two 64-bit proofs |
| T2 hidden within `ρ_min` and an optional `ρ_max`, floor form | carried | `Y` at `n = 128`; `Z` at `n = 128` when `ρ_max` is set | one or two 128-bit proofs |
| T3 hidden above a fixed `T_min` | carried | the tax leg's range proof on `V_T − [T_min]G` | none |

The mode is the token's, under bit 23 `TAX` with the rate's notice rule (carried). A buyer who sends less than the
floor has no valid proof, in every mode. The four public words `ρ_lo`, `T_lo`, `ρ_hi`, `T_hi` are the same as in
the PQZ design, so one configuration and one known-answer table (`N, T, ρ_lo, T_lo, ρ_hi, T_hi → accept or the
named refusal`) serve both; the proofs differ.

As on the PQZ side, T2 and T3 enforce a floor only: the tax account reads `T` and not `N`, so it cannot tell which
rate was applied above the floor.

### 5.2 Fee modes and the fee-floor bit

| Mode | PQZ ruling | In Zether |
|---|---|---|
| (a) none | carried | a zero beneficiary pays no fee, as today |
| (b) public fixed | carried | today's inner fee `confidentialFee`, public in the statement, paid in public units from `SHIELD_POOL` to the beneficiary UA (CTR-ZTH-0005). It is the token's constant, not a value the payer names |
| (c) hidden above `F_min` | carried | a third leg to the relayer; its range proof on `V_F − [F_min]G`; no extra proof |
| (d) hidden above `p_min` | carried, an opt-in | the third leg, and one 128-bit proof of `10^6·F − p_min·N ≥ 0` |

- **The relayer must hold a Zether account for (c) and (d).** A hidden fee is a confidential credit, so its
  recipient is a registered Zether UA, distinct from the sender and the other legs (CTR-ZTH-0037's rules). The
  public fee of (b) pays any UA. This is inherent, not a choice.
- **The relayer's decision uses public words only** (ARCH-POS-0013): `F_min` in (c), `⌈p_min·minAmt / 10^6⌉` in (d).
  It reads its credit after inclusion; in (d) it then learns `minAmt ≤ N ≤ 10^6·F / p_min` (accepted on the PQZ
  side, carried).
- **No `p_max`, no fee leg at a fee of 0, the node's quote check optional**: carried.
- **The fee-floor bit**: one governance bit changes `F_min` and `p_min`, the same bit as on PQZ tokens (proposed
  there: bit 33 `FEE_FLOOR`; ruled since, owner 2026-12-22, as bit 33 `RELAY_FEE_MIN`,
  [CTR-GOV-0035](../decisions/CTR-GOV-0035.md)), a raise after the notice period and a decrease at once. `confidentialFee` of mode (b)
  stays as built.
- **CTR-ZTH-0007 needs a Change.** It says a percentage fee on a hidden amount reveals it and refuses `PERCENT` on
  confidential operations. That holds for a public percentage fee and stays. A hidden fee leg with a public floor
  reveals nothing to the public; the spec records modes (c) and (d) as the exception and states the relayer's range
  in (d).

### 5.3 The tax account: default, mapping, refusal

Carried as ruled: one default tax account per token and a mapping seller UA → tax account set by the holder of bit
21 `MODERATE`; tokens share nothing. Two Zether points:

- **The tax account is a Zether account.** Its credit is confidential, so the default and every mapped account must
  be a UA registered with a Zether key, checked when it is set. Today's `taxRecipient` of the public tax is a
  SIGNING UA (CTR-AS-0019); the confidential tax account is a separate configuration word on a Zether token.
- **A changed mapping refuses a payment in flight, and the buyer proves again.** The tax account's key is in the
  statement, so a proof made against the old account does not verify. In Zether the proof is the authorization
  (there is no separate UA signature on route (1)), so "signs again" of the PQZ ruling reads "proves again". The
  same holds for a changed rate or floor.

### 5.4 `minAmt`

Carried: optional, on the net `N`, fixed at token creation. In Zether it is the seller leg's range proof on
`V_N − [minAmt]G`, at no cost (§3).

### 5.5 Tracing a buyer

On route (1) the buyer's UA is public, as on every Zether transfer. On route (2) it is hidden, and tracing on order
is the pool's auditor link (overview §1 ruling 7), a creation option, off by default: carried, per token.

What the auditor reads is Zether's own rule (CTR-ZTH-0049): under `FULL` the auditor key opens every leg of every
transfer, so it reads `N`, `T` and `F`. If the state holds the auditor key, T2's and T3's "the state does not learn
`N`" does not hold on that token. Under `OPTIONAL` the sender may leave the auditor out (CTR-ZTH-0042); the tax is
enforced by the proof either way. The built rule stands (owner 2026-12-22, question Z1).

### 5.6 `payId` and the envelope

Carried as ruled: an optional `payId`, the salted commitment of the payment metadata, as a public statement word;
an optional envelope to the seller under a KEM key of the seller's UA, stored in contract state; an optional second
envelope to the tax account, off by default; no clear `payNo` on a confidential payment.

- A Zether transfer's `entryRef` is a hash of the token, `fromUA` and `sendCounter`, as on PQZ, so `payId` is its
  own statement word here too; the proof covers it, and a relayer can neither swap nor strip it.
- **ARCH-POS-0013 names Zether.** ElGamal is IND-CPA and malleable. The amount legs are safe for the same reason as
  on PQZ: the Σ proof shows each ciphertext well-formed before its recipient reads it. The envelope is not proven,
  so it is never an ElGamal ciphertext under the Zether key (which could carry only a small exponent anyway); it
  goes under the KEM key.
- **The KEM key: what exists.** The registry specifies the payment KEM record of ZAP-0054, per `(ua, family)`,
  ML-KEM-1024 with X25519, with versions, rotation, a seed path and views, families `zether-pool` and `pqz-pool`,
  open to a Zether UA.
- **Ruled (owner 2026-12-22): the envelope reuses the pool's payment KEM key.** It is sealed to the seller's
  existing `UAPaymentKemRecord` of family `zether-pool` (ZAP-0054); a PQZ token uses `pqz-pool` (the PQZ note's §4.7, the same rules). No new family,
  no new record type, no new registration. History, all of 2026-12-22: the owner first ruled "a new key attribute",
  then that it be a new family of the record (named `pay` in an earlier text of this note), and revised
  it the same day to reuse the pool family's key.
- **Domain separation.** The envelope's AEAD key is derived from the KEM shared secret under its own label, for
  example `scaas/pay-envelope/v1`, distinct from every label of the pool's deliveries and notes, with `payId`, the
  token and the seller's UA bound in. One KEM key, two purposes, never the same derived key, as HPKE separates uses
  by `info`. The envelope names the key version it was sealed to.
- **Accepted by the owner: one key, two exposures.** Whoever holds the KEM secret reads both the pool deliveries
  and the envelopes. That includes the holder of an exported view key of a tier that carries the KEM secret
  (ZAP-0087, the view-key tiers); the wallet's notice before the export says so. A compromise of that one key exposes
  the pool notes it opens and the `payNo` of every envelope sealed to it.
- **The seller needs a published payment KEM version** of that family to be sent an envelope, the condition of a
  pool payment by UA; without one the entry refuses the envelope by name.
- **The spec to amend is ZAP-0054's** (and `contracts/accounts.md`, where the rule moves when built): the
  envelope as a second use of the record, and its label. The UA-6 key-attribute design is not touched.
- **Storage.** The Zether pool keeps delivery records in state by SSTORE2; the envelope is stored the same way, on
  both routes.

### 5.7 O8's condition

Carried: "no confidential site has a tax leg" (CTR-AS-0018) is replaced on the condition that a hidden payment pays
its tax hidden. The replacement text proposed in the PQZ note names PQZ's two relations; the spec's text must name
Zether's two as well. `mtxPayWithTax` stays on public balances.

**Kinds.** Bit 23 `TAX` is valid on the regulated kinds only (CTR-GOV-0021): for Zether, kinds 10 and 11. The plain
Zether kinds 2 and 3 have no tax configuration and so no taxed payment, though they may have the pool.

## 6. Route (2): through the Zether pool

The buyer deposits into the pool earlier (a hidden deposit, or a public one where the token offers it) and later
pays the seller by a taxed hidden withdraw: the note's value leaves as credits to the seller and the tax account,
and optionally to the relayer, with the buyer hidden among the admitted deposits.

**Proposal: the circuit stays as it is.** The hidden withdraw's circuit commits `w`, the amount leaving the note to
the credit, ranges it, and proves `change = v − w − fee` (ZAP-0064). For the taxed form `w` becomes the total
`N + T` (`+ F` with a hidden fee). The circuit, its gates, its keys and its key digests do not change. Beside it:

- **A Σ link for several credits.** Today's link (ZAP-0065) proves that `cCpW` commits the value of one credit
  `(cW, dW)`. The taxed link proves knowledge of `N`, `T` (and `F`) with a credit to each recipient under its key,
  the auditor copies each under its own randomness (as CTR-ZTH-0037 requires), Pedersen commitments `V_N`, `V_T`
  (`V_F`), and `cCpW` committing their sum: the response for `w` is the sum of the legs' responses, as E4 sums the
  legs of a transfer.
- **Range proofs.** The circuit ranges only the total, so each credit needs its own 64-bit proof (shifted by its
  floor), then the tax and fee bounds of §3 on `V_N`, `V_T`, `V_F`.
- **Domain separation.** A new context type for the entry (so `ctx`, a public input of the PLONK proof, differs
  from the plain hidden withdraw's and a proof cannot be replayed across the two entries) and a new transcript label
  for the Σ link and the range proofs. Whether the entry also takes its own pool key digest is the spec's.

Called `Z_POOL_OUT_TAX` here. The alternative, proving the split and the bounds inside the circuit, adds a
committed column per value and range gates for differences of up to 87 bits to a circuit with 866 gates of room
under `2^14`; crossing it needs a new ceremony or another PLONK variant. Not proposed.

**What `wMemo` gives.** A holder of the spent note's nullifier secret unmasks `w`, now the total that left the note,
not the split (ZAP-0064).

**The relayer fee in the pool.** Modes (a) and (b) are the pool's own: a zero fee, or the public `fee` paid from the
note and bound by the context word. Modes (c) and (d) add a hidden credit to the relayer beside it. Unlike the PQZ
pool on sealed-opening tokens, nothing restricts them here: there is no opening and no second group.

**Cost and fit** [estimates; base measured]. `mtxPoolWithdrawHidden` today: 3.74 M to 4.46 M regular gas.

| Form | Added beyond today's hidden withdraw | Regular gas |
|---|---|---|
| Hidden withdraw today (measured) | — | 3.74 M to 4.46 M |
| Tax T3, fee (a) or (b) | a second credit and its link; two 64-bit proofs | about 7.7 M |
| Tax T1 | and two 64-bit proofs | about 10.7 M |
| Tax T2 with `ρ_max` | and two 128-bit proofs | about 12.9 M |
| Fee (c) | a third credit, one 64-bit proof | + about 1.6 M |
| Fee (d) | a third credit, one 64-bit and one 128-bit proof | + about 4.2 M |
| Dearest: T2 with `ρ_max`, fee (d) | | about 17 M |

The added Σ link is taken at about 0.2 M, a guess. Every form but the last is under `2^24` with room; the last is
over it and is not shown to fit. By the PQZ ruling on its pool (offer what is measured to fit, the rest after the
measurement), the spec lists the dearest combination as not offered until measured. State gas grows with each further credit (a
first credit's new slots, a stored record per credit); today's entry spends 1.76 M to 7.44 M of state gas in all.

## 7. Who learns what, and the anonymity set

| | Route (1) | Route (2) |
|---|---|---|
| The public | the buyer's UA, the seller, the tax account, the tax and fee words, `minAmt`, whether a hidden fee leg and a `payId` or an envelope are present, time; no amount | the same without the buyer; the root in use |
| The seller | `N`, the buyer's UA; `payNo` if it was sent | `N`; the buyer only from its own order |
| The state (tax account) | `T`; from it `N` almost exactly in T1, a range in T2, nothing in T3; the buyer's UA | `T` and the same about `N`; the buyer only with the auditor link on |
| The relayer | the public data; in (c) its `F` after inclusion; in (d) also a range for `N` | the same without the buyer |
| The auditor key, where the token has one | every leg's amount under `FULL`; under `OPTIONAL` unless left out | the credits' amounts by the copies, as today's hidden withdraw |

**The ring.** Zether here has no sender anonymity: ring size 2, the sender public (§2). Its only cover on route (1)
is the optional decoy recipients of the multi-recipient transfer, and the taxed payment has none (carried), so the
seller and the tax account are public as recipients.

**The pool.** The set of a taxed withdraw is every admitted deposit of the token not yet ragequit (overview §12).
The public words split nothing when they are the token's. As on the PQZ side, what sorts purchases is public
presence: a hidden fee leg or none, `payId` or none, an envelope or none; and the form itself, a taxed withdraw
being visibly a purchase. Timing links a deposit and a quick purchase, as in every pool.

## 8. What differs from PQZ, and why

| Point | PQZ | Zether | Why |
|---|---|---|---|
| How a bound is proven | rows over base-16 digits inside the lattice or Ligero relation; cost is witness bits | a Bulletproof on a commitment the verifier derives; cost is gas per proof | additive ElGamal with Pedersen commitments gives the linear combination for nothing; the range of the result is the whole cost |
| Fixed floors (`minAmt`, `T_min`, `F_min`) | a 16-digit difference each, about 79 witness bits | free: a shift of an existing proof | the same reason |
| One general pair of bound rows | chosen: about 1,050 bits always | possible, and dearer than mode-specific checks; the words are the same | a 128-bit proof costs about 1 M gas more than a 64-bit one |
| The scalar multiple `ρ·Enc(N)` | costs `ρ` units of the noise budget; of no use | exact and free, but the product is under the seller's key | no noise in ElGamal; the key problem is the same, so the payer still proves the split |
| Legs and their randomness | groups of legs under one seed; sealed opening; the fee leg its own group | one shared `s`; a recipient opens only its own leg; no opening | a leg is decrypted with the recipient's secret key alone |
| Hidden fee in the pool | modes (a), (b) only on opening tokens until measured | all four modes; only the dearest combination waits for a measurement | no second group to pay for |
| The pool relation | a new Ligero relation and its own pool id | the circuit unchanged; a new Σ link and Bulletproofs beside it | the hidden withdraw already ends in an ElGamal credit tied to the circuit by a Σ link |
| Authority on route (1) | the buyer's UA signature and the proof | the proof alone | Zether's rule |
| Decryption-oracle concern | 288 crafted queries recover the key; the reason for the sealed opening | no key recovery of that kind is known; ARCH-POS-0013 binds Zether all the same, and ElGamal is malleable | the rule is written for both; the envelope goes under a KEM key in both |
| Amounts | 64 bits in 16 digits | proven below `2^64`, real balances `≤ 2^54` so that BSGS reads them | the discrete-log decryption |
| Proof bytes | 46 to 64 KB (PQZL), about 210 KB (pool step) | about 9 to 19 KB | classical curves |

## 9. Questions for the owner

Every rule of the PQZ note's §8 carries over without a new decision, with the readings stated above ("proves
again" for "signs again"; the tax account and a hidden-fee relayer hold Zether accounts; the dearest pool
combination waits for a measurement, as the PQZ pool's hidden fee does). One point was Zether's own, and is answered:

- **Z1. On a token with `auditorMode = OPTIONAL`, may a taxed payment leave the auditor out?** As built the sender
  chooses, per transfer (CTR-ZTH-0042). The tax is enforced by the proof in either case; what an opt-out removes is
  the auditor's view of `N`. *Answered (owner 2026-12-22): as proposed. The built rule stands: on an `OPTIONAL`
  token the payer chooses whether the auditor copies are present, on the taxed payment too.*

## 10. Ready for spec

**The design.**

- Route (1): `Z_TX_TAX`, the multi-recipient transfer with a fixed layout (seller, tax account, optional relayer),
  the public words of the rule set, shifted range proofs for the fixed floors and added Bulletproofs for the
  percentage bounds; its own `proofSystemId` and `opTag`; one entry per storage mode.
- Route (2): `Z_POOL_OUT_TAX`, the hidden withdraw's circuit unchanged with `w` the total, a Σ link for two or
  three credits, the same range proofs; its own entry, context type and transcript label.
- Tax modes T1 to T3, fee modes (a) to (d), `minAmt`, the tax-account mapping, the fee-floor bit, `payId` and the
  envelopes, tracing by the auditor link: as ruled for PQZ, on the Zether kinds 10 and 11.
- Both routes before the freeze, route (1) first (carried).

**To measure first.** On the one-MSM verifier: a 64-bit and a 128-bit range proof alone; `Z_TX_TAX` at `M = 2` and
`M = 3` in each tax and fee mode, regular and state gas apart; `Z_POOL_OUT_TAX` the same, the dearest combination
against `2^24`; prover time on a phone and in WASM for the 128-bit proof. Timing and gas runs are asked for before
they start. Every figure for the taxed forms in this note is an estimate.

**Specs and decisions to amend.**

- `docs/contracts/zether.md`: the taxed transfer beside §11; the Bulletproof width (`n = 128`, generators,
  `NMAX`); CTR-ZTH-0007 (the hidden fee modes); CTR-ZTH-0005 (the fee leg beside the inner fee); §19's rows.
- The Zether pool specs (`docs/superpowers/specs/2026-11-30-zether-anonymity*.md`): the taxed hidden withdraw
  beside ZAP-0061 to ZAP-0065, its row in the relay table (ZAP-0084), its gas rows.
- CTR-AS-0018 (O8), ARCH-POS-0017, the fee-floor bit, the tax modes and the tax-account mapping: one text for both
  designs, naming Zether's relations beside PQZ's.
- ZAP-0054 (the payment KEM record): the envelope as a second use of the `zether-pool` family's key, and its
  derivation label (owner 2026-12-22).
- Vectors: the shared known-answer table of the rule set; Zether's own proof vectors in `zether-prover` and every
  client.

**Left to the spec.** The names of the relations, entries, ids and labels (those here are placeholders); mode-specific
checks or the general rows at `n = 128`; T1 at `n = 32`; aggregation; whether the taxed pool entry takes its own
key digest; the envelope's format, shared with the PQZ design.

## 11. References

- [`2026-12-22-pqz-scalar-tax.md`](2026-12-22-pqz-scalar-tax.md): the rule set and the owner's rulings.
- `docs/contracts/zether.md`: §2 (parameters, CTR-ZTH-0018, CTR-ZTH-0026), §7 (statement), §8 (Σ protocol), §9
  (Bulletproofs, CTR-ZTH-0053), §11 (CTR-ZTH-0037, CTR-ZTH-0038), §12.1 (CTR-ZTH-0005, CTR-ZTH-0007), §14
  (CTR-ZTH-0042, CTR-ZTH-0049), §18 (the decryption bound), §19 (gas), §23 (the pool).
- `docs/superpowers/specs/2026-11-30-zether-anonymity.md` (rulings, privacy, flows), `…-core.md` (ZAP-0041,
  ZAP-0064, ZAP-0065, gate counts), `…-contract.md` (ZAP-0048, ZAP-0054, ZAP-0061 to ZAP-0063, ZAP-0084).
- `docs/research/03-zether-crypto.md` (the decryption bound, aggregation), `docs/research/2026-11-28-zether-anonymity.md`
  (the pool's design research).
- `clients/zether-prover/src/bulletproofs.rs`, `zether.rs` (the prover as built).
- `docs/contracts/asset-suite.md` (CTR-AS-0018, CTR-AS-0019), `docs/decisions/CTR-GOV-0021.md`,
  `docs/decisions/ARCH-POS-0013.md`, `ARCH-POS-0017.md`, `ARCH-POS-0031.md`.
- `smartcontracts/evm/test/vectors/sdk_gas/ZetherToken.json`, `smartcontracts/vectors/zether-pool/gates.json`
  (measured rows).
