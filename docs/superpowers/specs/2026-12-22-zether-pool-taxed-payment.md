# Zether taxed confidential payment, part 2: `Z_POOL_OUT_TAX`, from the anonymity pool

**Status:** SPECIFIED; nothing is built and nothing is measured. Every relation, derivation and format here is
**UNAUDITED** design. Date 2026-12-22. Zether only (Zether ≠ PQZ): the PQZ pool route `R_NOTE_OUT_TAX` is a
follow-up of the PQZ spec and shares nothing with this one but the rule set.

**Goal.** A buyer who holds a note of a token's `zetherPool` pays a seller and the tax in one transaction, hidden
among the pool's admitted deposits: the note's value leaves as confidential credits to the seller, to the tax
account and optionally to a relayer. The state learns the tax, the seller the net, outsiders no amount and no
buyer, and a buyer who underpays has no valid proof. Built before the freeze, after part 1.

**Source.** [research/2026-12-22-zether-tax.md](../../research/2026-12-22-zether-tax.md) §6 and §7, a fixed input;
[part 1](2026-12-22-zether-taxed-payment.md) (rules `ZTX-…`), and through it the shared rules of the
[PQZ spec](2026-12-22-pqz-taxed-payment.md) (rules `PTX-…`); the pool as specified and built
([overview](2026-11-30-zether-anonymity.md), [core](2026-11-30-zether-anonymity-core.md),
[contract](2026-11-30-zether-anonymity-contract.md), rules `ZAP-…`; `clients/zether-prover/pool/`). **Design as
settled (owner 2026-12-22):** the hidden withdraw's PLONK circuit stays unchanged; a Σ link and Bulletproofs beside
it carry the tax rows; no form is removed for a gas or block limit. **After the review of this spec (owner
2026-12-22):** the seller's request is the balance route's, with no single-use mark and no `buyer` word (Z-R6 of
part 1); the legs share one `s`, with equal accounts and equal keys refused ([ZPX-0007](#ZPX-0007)); one stored
form.

- **Consumes:** the hidden-amount withdraw ([ZAP-0064](2026-11-30-zether-anonymity-core.md#ZAP-0064), its Σ link
  [ZAP-0065](2026-11-30-zether-anonymity-core.md#ZAP-0065), the commitment
  [ZAP-0038](2026-11-30-zether-anonymity-core.md#ZAP-0038), the opening proof
  [ZAP-0067](2026-11-30-zether-anonymity-core.md#ZAP-0067); the entry
  [ZAP-0061](2026-11-30-zether-anonymity-contract.md#ZAP-0061) to ZAP-0063); part 1's shared-rule readings
  ([ZTX-0001](2026-12-22-zether-taxed-payment.md#ZTX-0001) to ZTX-0004), its range rules
  ([ZTX-0013](2026-12-22-zether-taxed-payment.md#ZTX-0013), ZTX-0015) and its verifier units (ZTX-0025).
- **Offers:** the relation `Z_POOL_OUT_TAX` (§3); one pool entry, its structs, records and reads (§4); vectors.
- **Rule ids:** `ZPX-NNNN`, defined once at their anchor here; the register entries are in §9.

## 1. Scope

**In (SPECIFIED):** the taxed hidden withdraw on kinds 10 and 11 created with the pool property, in both
`ragequitMode`s and with or without association, on BLS12-381; every layer it reaches (§5).

**Not here:** deposits, the public withdraw, the plain hidden withdraw, the ragequit, the tree, nullifiers, the
circuits and their keys: all unchanged. A taxed withdraw with a public amount does not exist: a hidden payment pays
its tax hidden (CTR-AS-0018's Change). Kinds 2 and 3 have the pool and no tax configuration, so no taxed entry.

## 2. What is taken, and what differs from part 1

<a id="ZPX-0001"></a>**ZPX-0001 — The rule set, its configuration and its range rules are part 1's; the debit
side is the pool's.**

| Taken unchanged | From |
|---|---|
| The twelve block words, the rule (L), (U), (M), (F), tax modes, fee modes, `minAmt`, classes, floors, the tax account, the refusal names, the known answers | PTX-0001 to PTX-0015 as [ZTX-0001](2026-12-22-zether-taxed-payment.md#ZTX-0001) reads them; the configuration of [ZTX-0002](2026-12-22-zether-taxed-payment.md#ZTX-0002), the same state for both routes |
| The seller's request `ZetherTaxRequest`, its signer and its checked signing | [ZTX-0003](2026-12-22-zether-taxed-payment.md#ZTX-0003): one request for both routes ([ZPX-0008](#ZPX-0008)) |
| The credit seats of the tax account and the fee payee; the KEM record checked before sealing | [ZTX-0022](2026-12-22-zether-taxed-payment.md#ZTX-0022) step 1, [ZTX-0004](2026-12-22-zether-taxed-payment.md#ZTX-0004) (PTX-0033, PTX-0043) |
| The envelope | PTX-0011 with family `zether-pool`; its seed: [ZPX-0009](#ZPX-0009) |
| Which range proofs a block asks for, on which commitment, at which width; why each bound holds over the integers | [ZTX-0013](2026-12-22-zether-taxed-payment.md#ZTX-0013) rows 1 to 3 and 5 to 7, [ZTX-0015](2026-12-22-zether-taxed-payment.md#ZTX-0015) points 1, 2, 4, 5, with the word ranges of ZTX-0011's decoder checked by this route's verifier ([ZPX-0005](#ZPX-0005)) |
| The fit at send time | [ZTX-0030](2026-12-22-zether-taxed-payment.md#ZTX-0030), with [ZPX-0014](#ZPX-0014) |
| The note, its nullifier, the change note, `wMemo`, the root and association checks, the auditor link, the public relayer fee, the circuit and its key | the pool's rules, unchanged ([ZPX-0002](#ZPX-0002)) |

| Point | Part 1 (the balance) | Here (the pool) |
|---|---|---|
| The payer | public (`fromUA`) | hidden among the admitted deposits |
| What limits the total | E4, E5 and the range proof of `b′` | the circuit: `change = v − w − fee` with `w` committed |
| What ties the legs to the debit | `C_deb` under the shared `s` | the Σ link: `cCpW` commits `N + T + F` |
| Authority | the proof of the account key | the proof of the note's spend secret; no signature (ZAP-0062) |
| Public fee, mode (b) | the token's constant `confidentialFee` | the pool's `fee` word, named by the payer, paid from the note to `relayer` |
| The receivers' keys | in the call, hashed to the UA | read from the registry by `keyOf`, as the pool reads a recipient's (ZAP-0062) |
| Relay | direct, or through the envelope | a direct call by anyone, as every pool entry (ZAP-0084) |
| How a receiver finds its payment | the credit index of its own UA | the pool's ordered pages of spends ([ZPX-0012](#ZPX-0012)); a receiver runs both walks |

## 3. `Z_POOL_OUT_TAX` (SPECIFIED)

### 3.1 The circuit side, unchanged

<a id="ZPX-0002"></a>**ZPX-0002 — The hidden withdraw's circuit, public inputs, commitment, keys and key digests
are used as they are; `w` is the total that leaves the note to the credits.** The statement is
[ZAP-0064](2026-11-30-zether-anonymity-core.md#ZAP-0064)'s: public `root, nf, changeLeaf, wMemo, fee, ctx, poolId`
(then `aspRoot` with association), committed `w` in `cCpW` (and `label` in `link.cCp` with the auditor link). The
circuit still shows `w ∈ [0, 2^64)`, `change = v − w − fee` over the integers and `wMemo = w + hash2(WMEMO, nsec,
changeLeaf)`. Here

```text
w = N + T + F            (F = 0 without a hidden fee leg)
```

and the circuit neither knows nor needs the split. Consequences, each unchanged from the plain hidden withdraw:
the nullifier is the note's and is spent once (`NullifierSpent`); a change note is inserted, a zero one too; the
16 circuits (ragequit mode, association, the auditor link, depth) and their verifying keys serve both entries; no
gate, key, key digest or reference string moves, and the gate room of the circuits is not touched. **What tells
the two entries apart is `ctx`** ([ZPX-0003](#ZPX-0003)): the same proof bytes verify under one entry's context
word only.

*Tests:* `zether-pool` `tax_uses_hidden_circuit` (the constraint system, the verifying key and `POOL_KEY_DIGESTS`
of a taxed withdraw's proof equal the hidden withdraw's, byte for byte, for each of the 16 circuits);
`PoolWithdrawTax.t.sol` `test_plainProof_refusedByTaxEntry` and `test_taxProof_refusedByPlainEntry` (a valid proof
of one entry with the other entry's arguments built around the same note: `BadProof`; each beside its passing
control); `test_nullifier_spentOnce_acrossEntries` (a note spent by either entry is `NullifierSpent` in both).

### 3.2 The context word

<a id="ZPX-0003"></a>**ZPX-0003 — `ctx` is the digest of everything public; the PLONK proof takes it as a public
input.** `ctx = uint256(statementDigest) mod r`, the EIP-712 digest under the token's domain of

```text
ZetherPoolPayWithTaxCtx(ZetherPoolPayWithTax p, bytes32 creditHash, bytes32 memoHash, bytes32 deliveryHash,
                        bytes32 auditorLinkHash)
```

computed by the contract, never taken from calldata, with `p` the entry's struct ([ZPX-0010](#ZPX-0010)): the
withdraw's own words (`chainUid`, `root`, `aspRoot`, `nullifier`, `changeLeaf`, `wMemo`, `relayer`, `fee`,
`validUntilBlock`), the twelve block words of PTX-0001 and `taxClass`. No hash of the seller's request is a
member ([ZPX-0008](#ZPX-0008)). `creditHash` is the hash of
every point of the credit ([ZPX-0004](#ZPX-0004)); `memoHash` of the split memo ([ZPX-0009](#ZPX-0009));
`deliveryHash` and `auditorLinkHash` as ZAP-0061. The type string differs from `ZetherPoolWithdrawHiddenCtx`, so
the two entries never share a context word. The PLONK proof, the Σ link's commitments and responses, the range
proofs and the opening proof are outside `ctx` and are bound to it: the proof by its public input, the link and
the range proofs by their transcript, the opening proof by its own. **The auditor link, when the entry carries
one, is made for this entry:** the Σ of ZAP-0040 and its opening proof (role 3) take this digest where the plain
hidden withdraw gives them ZAP-0061's, so a link made for a plain withdraw of the same note is refused here.

**What is bound, and by what:**

| Bound | By |
|---|---|
| chain, token, pool | the EIP-712 domain, `chainUid`, `poolId` (a public input) |
| the note spent, the change, the root, the association root | public inputs `nf`, `changeLeaf`, `root`, `aspRoot`, and `ctx` |
| payee, tax account, fee payee | block words 0 to 2 in `ctx`; their keys in the link's transcript |
| the class, the rate words, `minAmt`, the fee words | `taxClass`, block words 3 to 9 in `ctx` |
| `payId`, the envelopes | block words 10, 11 in `ctx` |
| what a seller's request may say | `taxClass`, `payee`, `payId`, `chainUid` and the token in `ctx`: every field of a request but its expiry |
| the public fee and its relayer; expiry | `fee` (a public input too), `relayer`, `validUntilBlock` in `ctx` |
| every ciphertext, every Pedersen commitment, `cCpW` | `creditHash` in `ctx`; the points in the link's transcript |
| the split memo, the delivery, the auditor link | their hashes in `ctx` |

*Tests:* `PoolWithdrawTax.t.sol` `test_eachCtxFieldBound` (one case per row: the field changed after proving is
`BadProof`, or `BadTaxSigma` where only the link sees it; state hash unchanged; beside the passing control);
`test_PoolPayWithTaxCtxTypehashIsPinned`; `test_auditorLink_fromPlainDigest_refused` (a valid auditor link and
its opening proof made under `ZetherPoolWithdrawHiddenCtx`'s digest for the same note and label: `BadAuditorLink`;
the control made under this digest lands; a mutant entry that hands the link the plain digest turns it red);
`typed_ops.json` rows of the digest reproduced by `zether-prover`,
`clientkeys` and forge.

### 3.3 The credit and its Σ link

<a id="ZPX-0004"></a>**ZPX-0004 — The link proves that `cCpW` commits the sum of the legs, and that each leg is an
encryption and a Pedersen commitment of one value.** Legs as part 1: 0 the payee (`N`), 1 the tax account (`T`),
2 the fee payee (`F`) only with a hidden fee; `M = 2 + F`; `v_0 = N`, `v_1 = T`, `v_2 = F`. The credit:

```text
dW      = s·G                                   one s for the legs (ZPX-0007)
c_j     = v_j·G + s·Y_j                         the leg's credit
cA_j    = v_j·G + t_j·Y_a     dA_j = t_j·G      the auditor copy, its own t_j per leg (both O when left out)
V_j     = v_j·G + γ_j·Hb                        the commitment the range proofs stand on (zether.md's G, Hb)
cCpW    = w·B_1^w + r_0·B_2 + r_1·B_3           the proof's commitment (ZAP-0038), as the plain hidden withdraw's
```

Knowledge of `(v_j, s, t_j, γ_j, r_0, r_1)`. Prover, with fresh nonces `k_s`, `k_j`, `k_tj`, `k_γj`, `k_0`, `k_1`:
`a1 = k_s·G`; per leg `a2_j = k_j·G + k_s·Y_j`, `a3_j = k_tj·G`, `a4_j = k_j·G + k_tj·Y_a`, `a6_j = k_j·G +
k_γj·Hb`; `a5 = (Σ k_j)·B_1^w + k_0·B_2 + k_1·B_3`. Responses `zS`, `zV_j`, `zT_j`, `zG_j`, `zR0`, `zR1`. Verifier:

```text
L1     zS·G                       == a1   + e·dW
L2_j   zV_j·G + zS·Y_j            == a2_j + e·c_j
L3_j   zT_j·G                     == a3_j + e·dA_j        (auditor copies present)
L4_j   zV_j·G + zT_j·Y_a          == a4_j + e·cA_j        (auditor copies present)
L5     (Σ zV_j)·B_1^w + zR0·B_2 + zR1·B_3 == a5 + e·cCpW
L6_j   zV_j·G + zG_j·Hb           == a6_j + e·V_j
```

- **The sum response is the binding.** L5 uses `Σ zV_j`, the same responses as L2_j, L4_j and L6_j: the value
  `cCpW` commits is `Σ v_j mod r`, as E4 sums the legs of a transfer. With the legs ranged (ZPX-0005) the sum is
  below `3·2^65 < r`, and the circuit has `w < 2^64`, so `w = N + T + F` over the integers
  ([ZPX-0006](#ZPX-0006)).
- **Auditor copies:** all present or all absent by the token's `auditorMode`, as ZAP-0062 (7) and Z-R2 of part 1:
  `FULL` all, `NONE` none, `OPTIONAL` the payer's choice. Absent: every `cA_j = dA_j = a3_j = a4_j = O`, `zT_j =
  0`, L3 and L4 skipped. Present: every `dA_j ≠ O` and no two legs share `cA` or `dA`.
- **Transcript:** zether.md §5's, initialised with `"SCAAS-ZETHER-POOL-TAXCREDIT-V1"`, absorbing first `chainUid`,
  `chainid`, the token, the statement digest of ZPX-0003, `G`, `Hb`, each leg's key `Y_j` and UA, `Y_a` (or `O`),
  `keyEpoch`, `B_1^w`, `B_2`, `B_3`, `dW`, per leg `c_j`, `cA_j`, `dA_j`, `V_j`, then `cCpW`, then every `a`;
  `e = challenge`; then the range proofs of ZPX-0005 on the same transcript. The label is used nowhere else: a
  plain credit's link (`…-CREDIT-V1`) and a taxed one never share a challenge.
- **The opening proof of `cCpW`** is ZAP-0067's, unchanged, role byte 2, made after the PLONK proof; its
  transcript takes this entry's statement digest, so it cannot be copied from a plain withdraw.
- **Randomness:** `s`, every `t_j`, `γ_j` and every nonce of the link are fresh draws per proof, never derived
  from the note and never taken from the caller (ZAP-0068). The range proofs run through `zether-prover`'s
  Bulletproofs, whose `Nonces` take a `secrets` input beside the fresh randomness: here it is every `v_j`, every
  `γ_j`, `s` and the statement digest of ZPX-0003, so a random source that repeats gives a Bulletproof the same
  blinds only for the same witness and statement. Nobody needs to rebuild a draw: each receiver opens its credit
  with its own key, the auditor with `x_a`, and the payer recovers its split from the memo (ZPX-0009), whose mask
  does not repeat even when `s` does.
- **Bytes** [derived]: the credit `(2 + 4M)·P`: 1,280 B or 1,792 B; the link `(2 + 4M)·P + (3 + 3M)·32` and the
  224 B opening proof: 1,792 B or 2,400 B.

*Tests:* `zether-pool` `tax_link_roundtrip` (each form `(F, A)`); **`tax_link_sum_binding`**: an honest-prover
fixture with a valid PLONK proof for `w`, a valid opening proof, and legs that sum to `w′ ≠ w` (`w + 1`, `w − 1`,
and `N` swapped for `N + 1` with `T` unchanged): `BadTaxSigma`; the control with the true split lands; a verifier
mutant that checks L5 with `zV_0` alone, or drops L5, accepts the fixture, which is the negative's positive
control. `tax_link_each_equation` (each of L1 to L6 removed must turn a test red, through
`scripts/mutant_guard.py`); `PoolWithdrawTax.t.sol` `test_auditorCopies_allOrNone`, `test_auditorCopiesDistinct`;
the transcript rows of `tax_pool_transcript.json` in Rust and forge; `test_openingPok_fromPlainWithdraw_refused`;
`zether-pool` `tax_draws_recorded` (ZAP-0068's draw-record test with the roles `s`, `t_j`, `γ_j`, the link's
nonces and every range proof's draws: one value twice, within a proof or across two proofs of one note, fails; a
prover mutant that reuses `γ_0` as `γ_1` is killed, and so is one that hands the Bulletproofs an empty `secrets`,
by the case of two proofs under the repeating test seed with two splits).

### 3.4 Range proofs

<a id="ZPX-0005"></a>**ZPX-0005 — The legs' and the bounds' range proofs are part 1's list without the balance
proof.** From the block words by [ZTX-0013](2026-12-22-zether-taxed-payment.md#ZTX-0013)'s predicates, on the
`V_j` of ZPX-0004, in this order: row 1 (`V_0 − [minAmt]G`, 64 bits), row 2 (`V_1`, shifted by `T_lo` when
`ρ_lo = 0`), row 3 with a fee leg (`V_2`, shifted by `F_lo` when `p_lo = 0`), then rows 5, 6, 7 where the words ask
for them, at 64 bits in the exact case and 128 otherwise. Row 4 (`b′`) has no counterpart: the circuit ranges the
change. **Each credit needs its own 64-bit proof here**, because the circuit ranges only the total: a hidden
withdraw today carries none. The proofs run on the link's transcript, after `e`, with the built per-proof labels;
the commitments of rows 5 to 7 are formed by the verifier from `V_0`, `V_1`, `V_2` and are not absorbed again.
Bytes [derived]: `M·2,208 + 2,208·n64 + 2,464·n128`.

**The verifier checks the word ranges itself**, before it forms any scalar, as part 1's decoder does (ZTX-0011):
rates `≤ 10^6`; `taxFloor`, `taxCap`, `minAmt`, `feeFloor` `< 2^64`; `feeRateLo = feeFloor = 0` without a fee
leg. The integer argument of ZPX-0006 uses these ranges and does not rest on the entry having compared the words
with state.

**One merged check.** The link's equations and every range equation are folded into one MSM under a weight from a
fork of the transcript that absorbs the whole link and every range proof, by the rules of CTR-ZTH-0053 (every
untrusted point in the MSM, a zero scalar too; shared slots added mod `r`), in the inner-product verifier of
[ZTX-0025](2026-12-22-zether-taxed-payment.md#ZTX-0025). The PLONK proof and the opening proof keep their own
checks, as today.

*Tests:* `zether-pool` `tax_pool_range_list` (against part 1's `tax_ranges.json`: one list for both routes,
without row 4); the negatives of ZTX-0013 re-run on this verifier (`test_widthBound`, `test_boundProofDropped`,
`test_shiftApplied`, **`test_legProofDropped`**: a leg's 64-bit proof left out is refused by length, and a mutant
verifier that does not ask for it accepts a leg of `r − 5` beside a leg of `w + 5`, the wraparound row of
ZPX-0006, **under the words that leave that leg to its own proof alone:** the tax leg at `r − 5` under T3 words
(no row 5 or 6); `N` at `r − 5` under T2 without a cap (row 6 absent, and row 5 only grows); `F` at `r − 5` under
fee (c) (no row 7). Under other words another row still refuses the wrapped leg and the control would look dead:
T1 or T2 for the tax leg (row 5), T1 for `N` (row 6)); `ZetherPoolTaxVerifier.t.sol`
`test_blockWordOutOfRange_refused` (the verifier called directly: a rate of `10^6 + 1`, a floor of `2^64`, a
non-zero fee word without a fee leg: false, each beside the passing control; a mutant verifier without the
checks returns true for the first with a test-hook proof); `ZetherPoolTaxMsm.t.sol`: the removal and shared-slot tests of CTR-ZTH-0053 for this form.

### 3.5 Soundness and binding

<a id="ZPX-0006"></a>**ZPX-0006 — The value that leaves the note is exactly `N + T + F`, each leg holds its
bound, and no part of it can go elsewhere.**

1. **Legs.** From L2_j, L6_j and the range proofs, as ZTX-0015 points 1 and 2: each `v_j` is one value in its
   ciphertext and in `V_j`, and `0 ≤ N, T, F < 2^65` as integers.
2. **The sum.** L5 with the opening proof gives `cCpW` an opening `(w, r_0, r_1)` with `w ≡ N + T + F (mod r)`;
   the bases `B_1^w`, `B_2`, `B_3` have no known relation (ZAP-0038), so this is the `w` of the PLONK column. The
   circuit gives `w ∈ [0, 2^64)`; the right side is below `3·2^65`; both are far below `r > 2^254`, so
   `w = N + T + F` over the integers. **Without the legs' own range proofs this fails:** `N = w + 5` and
   `T = r − 5` sum to `w` mod `r`; rows 1 to 3 are what exclude it.
3. **No overspend.** The circuit has `change = v − w − fee ≥ 0` over the integers for the note's value `v`: a
   split above `v − fee` has no witness. What was once a Zether amount is `≤ 2^54`, so every credit is readable.
4. **The rule.** ZTX-0015 points 4 and 5, unchanged, on words whose ranges this verifier checked (ZPX-0005): the
   bound values are below `2^86` in magnitude, a ranged value below `2^128`, so (L), (U), (F) hold over the
   integers and an underpaid tax has no proof.
5. **The recipients.** The contract takes `taxAccountOf(payee)` from its state and each key from the registry by
   `keyOf`; the UAs are in `ctx`, the keys in the link's transcript; L2_j shows each credit is under its leg's
   key; the contract credits exactly `(c_j, dW)` to that leg's `pending`.
6. **One proof, one payment.** `ctx` is a public input: the PLONK proof is valid for one context only, and the
   context names the nullifier, which is spent once. A relayer or an observer can submit the transaction as it is
   or not at all.
7. **What the argument rests on beside part 1's:** the commit-and-prove construction's conditions of ZAP-0038 and
   the opening proof of ZAP-0067, as the plain hidden withdraw does; nothing new is asked of them, because the
   committed value is still one scalar `w` on row `j_w`.

*Tests:* the fixtures of ZPX-0004 and ZPX-0005; `zether-pool` `tax_negative_rows` (each refusing row of
`rule.json` through the honest prover's refusal and through a test-hook prover whose proof every verifier
rejects, as part 1); `tax_overspend` (`N + T + F + fee = v + 1`: no witness; the control at `v` lands with a zero
change); `PoolWithdrawTax.t.sol` `test_taxToAccount` (the tax account's holder decrypts `T` from its credit; with
the payee's mapping changed between proof and landing: `TaxAccountMismatch`).

### 3.6 Shared randomness

<a id="ZPX-0007"></a>**ZPX-0007 — One `s` serves the two or three credits; equal accounts are refused, and equal
accounts are the only way to equal keys.**

- **What is shared:** `c_0`, `c_1`, `c_2` under one `dW`. Two of them under one key differ by `[Δ]G` in public
  (`c_0 − c_1 = [N − T]G`), a discrete log of at most 54 bits. Nothing else shares randomness: the auditor copies
  have their own `t_j`, the note side has no ElGamal ciphertext, and the public fee is no ciphertext.
- **Refused:** `payee = taxAccount` (`TaxRecipientIsPayee`), `feePayee` equal to either (`DuplicateRecipient`),
  by the contract before any verify; the link's verifier refuses two equal keys among `Y_0`, `Y_1`, `Y_2` by
  their bytes, so the refusal does not rest on the entry alone. A Zether account is the hash of its key and has no
  rotation, so distinct accounts hold distinct keys
  ([ZTX-0016](2026-12-22-zether-taxed-payment.md#ZTX-0016), with its points on related keys and on what a
  party's own secret opens). The auditor key is no leg's key (`AuditorKeyAsParty`).
- **Also refused:** `dW = O` and `cCpW = O` (`BadCredit`, as today); a leg's UA that is a pool, the sink or the
  token (no registered Zether account is one).
- **The relayer of the public fee** is an address or UA paid in public units, under ZAP-0020's rules; it may be
  the same party as the hidden fee's payee. Nothing is shared between the two payments.
- **Why not a fresh `s` per leg.** It would remove the hazard and cost one stored point per leg (about 0.2 M
  state gas each). Ruled (owner 2026-12-22): the transfer's rule is kept, one `s`, with equal accounts and equal
  keys refused, each checked where it can be: accounts by the entry, keys by the verifier.

*Tests:* `PoolWithdrawTax.t.sol` `test_equalParties_refused` (the three pairs, by name, state hash unchanged);
`ZetherPoolTaxVerifier.t.sol` `test_equalKeys_eachPair` (the verifier called directly with two equal keys and a
test-hook link: false for each of the three pairs; a mutant without the comparison accepts, and the test then
reads `N − T` from `c_0 − c_1`); `test_auditorKeyAsParty`; `test_dWZero_refused`.

## 4. The entry (SPECIFIED; EVM)

<a id="ZPX-0008"></a>**ZPX-0008 — The seller's request on the pool route is the balance route's.** One struct,
one signer, one set of checks (PTX-0015 as [ZTX-0003](2026-12-22-zether-taxed-payment.md#ZTX-0003) reads it;
owner 2026-12-22, Z-R6):

- **The same request serves both routes.** `ZetherTaxRequest` has six fields and names no buyer, so nothing in it
  needs a `fromUA`, which this route does not have. A request a seller signed serves a payment from a balance and
  a payment from a note alike; `seller` is compared with `p.payee`. It writes no state and is never used up.
- "Required with two or more live classes", the class comparison, a non-zero `payId` against the block word, the
  expiry and the signature: unchanged, with the same refusals.
- **What binds the payer to it:** `taxClass`, `payee`, `payId`, `chainUid` and the token are in `ctx`, which is
  every field of a request but its expiry; `ctx` holds no hash of the request, and `request` and `requestSig` are
  parameters outside it. Whoever submits the transaction can therefore strip the request or swap it only as
  ZTX-0003 lists: the same payment lands in the same class, or a named refusal answers; a changed `taxClass` is
  `BadProof`.
- **A request is a tag the seller chose** ([§6.2](#62-the-anonymity-set)).

*Tests:* `PoolWithdrawTax.t.sol` **`test_request_oneForBothRoutes`** (one signed standing request of a seller: a
balance payment and a pool payment both land in its class; a second pool payment with it lands too, and the
regulated namespace's slots but the payments' own are unchanged), `test_request_required_twoClasses`,
**`test_request_relayerCannotChangeClass`** (two live classes with equal words, the payer proved class 2: the
request stripped: `TaxRequestRequired`; the seller's request for class 1 put in: `TaxClassMismatch(1, 2)`; the
seller's standing request for class 2 put in: lands in class 2 with the same credits as the control; `p.taxClass`
set to 1 with the request for class 1: `BadProof`; state hash unchanged on every refusal; a mutant `ctx` without
`taxClass` lands the last case), and PTX-0015's class, expiry, token, chain, `payId` and signature negatives.

<a id="ZPX-0009"></a>**ZPX-0009 — The envelope takes its secret from the spend key and the split memo from the
note; both are keyed to the credit they travel with, so no key and info ever seal two plaintexts.**

- **`recordHash`** `= keccak256(record)`, `record` the stored credit record of [ZPX-0012](#ZPX-0012) (per leg
  `Y_j ‖ c_j ‖ dW ‖ cA_j ‖ dA_j`). It is state, so whoever recovers reads it from the pool's pages. It fixes the
  split: two equal records have equal `dW`, so equal `s` (`G` has prime order), so equal `c_j − [s]Y_j = [v_j]G`,
  so equal `N`, `T`, `F`, each being below `2^64`.
- **Envelope:** PTX-0011, family 1, both roles, 1,680 B each, `envHash` a block word; the KEM record is checked
  before sealing and the latest version is used
  ([ZTX-0004](2026-12-22-zether-taxed-payment.md#ZTX-0004), PTX-0043). Its coins take
  `seedPay = HKDF-SHA256(ikm = be32(ask), info = "SCAAS-ZETHER-POOL-PAYENV-V1" ‖ chainUid ‖ token(20) ‖ nullifier
  ‖ changeLeaf ‖ recordHash ‖ be8(kemVersionPayee) ‖ be8(kemVersionTax), L = 32)`, with `ask` the spend secret of
  the spent note's key chain (ZAP-0028), which every withdraw proves in both `ragequitMode`s.
- **Why `ask` and not `nsec`.** Under `CREATOR` `nsec` is the note's `ρ`, which the label's depositor along its
  line and a holder of the note's delivery also have (ZAP-0064). With it they would rebuild PTX-0011's coins (the
  ML-KEM randomness and the X25519 ephemeral secret), hence the shared secret, and read a `payNo` that was sealed
  to the seller. `ask` comes from the spender's `poolSeed` and is in no view key and no delivery, so the
  envelope's readers are its recipient and the payer, in both modes. A view-key holder sees that an envelope is
  present and does not open it.
- **The split memo** (new; the pool has no sender memo because a plain withdraw has one amount, which `wMemo`
  carries): `splitMemo = (be8(N) ‖ be8(T) ‖ be8(F)) XOR HKDF-SHA256(ikm = nsec, info =
  "SCAAS-ZETHER-POOL-TAXMEMO-V1" ‖ chainUid ‖ token(20) ‖ nullifier ‖ changeLeaf ‖ recordHash, L = 24)`, 24 B,
  kept in state and hashed into `ctx`, so a relayer can neither alter nor drop it. It is not proven: it is the
  payer's own record. A reader accepts it only when `N + T + F` equals the `w` that the proven `wMemo` unmasks,
  and shows it as the payer's statement of the split, not as a proven one.
- **One mask, one plaintext.** `wMemo`'s mask follows the attempt through `changeLeaf` alone, and two attempts
  with an equal change have equal masks (ZAP-0064 says so; for `wMemo` the difference is then the public fee
  difference). For the split that would be a two-time pad. An attempt that does not land is public: a reverted or
  only broadcast transaction, `TaxTermsMismatch` after a class change, a new quote for the hidden fee. A second
  proof from the same note with the same `w` and `fee` and another split would publish
  `(N₁ ‖ T₁ ‖ F₁) XOR (N₂ ‖ T₂ ‖ F₂)`, which with two T1 rates and `N + T = w` leaves a few dozen candidates for
  `N`. With `recordHash` in the info, two builds share a mask only when they share a record, and then they share
  the split: the second memo is the first, byte for byte, and tells nothing new. This holds on a retry, on a
  rebuild after any refusal, and under a random source that repeats: an equal `s` with another split gives other
  `c_j`, another record and another mask. `seedPay` follows the same rule: equal coins need an equal seed, role,
  `payId` and KEM key (PTX-0011), so an equal record, equal versions and an equal recipient, and then the
  plaintext, the `aad` and the envelope are equal too.
- **Who reads what.** The split: whoever holds the spent note's `nsec`, the readers of `w` in ZAP-0064 (the
  owner, a full view key; under `CREATOR` also who holds that note's `ρ`); owner question P2. The envelope: its
  recipient, and the payer by `ask`. The two labels are used nowhere else; neither output is an input of the
  circuit's `hash2`, and `ask` enters the circuit only as `hash2(AK, ask, 0)`, with which HKDF-SHA256 under this
  label shares nothing.
- **Recovery from state.** The payer finds its spend in the pool's pages, reads the credit record and the tax
  record there (ZPX-0012), hashes the record, unmasks the memo with `nsec` and rebuilds `seedPay` with `ask`:
  its seed and state, nothing else.
- No Zether key and no note secret is applied to anything a third party chose: the envelope's reader uses its KEM
  key (PTX-0011); the memo's reader unmasks its own note's record.

*Tests:* `envelope.json` rows with family 1 and the pool seed; `zether-pool` `tax_split_memo_roundtrip`,
`tax_split_memo_checked_against_wmemo` (a memo whose three values do not sum to `w` is shown as "no split"; a
mutant that skips the comparison turns it red), **`tax_mask_per_record`** (one note, two attempts with an equal
change, `w` and `fee`: (a) two splits: two masks, and the XOR of the two memos differs from the XOR of the two
plaintexts; (b) one split under two fresh `s`: two masks; (c) two splits under the test seed that repeats `s`:
two masks; (d) one split and one `s`: one memo, byte for byte. A mutant whose info ends at `changeLeaf` gives one
mask in (a) and (c), and the test then reads `N₁ XOR N₂` from the two memos, which shows what the rule protects.
The same four cases for `seedPay`, and a fifth: one record with two values of `kemVersionPayee`: two seeds),
`tax_seeds_per_attempt` (two attempts with two changes: two seeds and two masks), `tax_memo_label_apart` (the
mask differs from `seedPay` and from the `wMemo` mask), **`tax_envelope_seed_not_from_nsec`** (a `CREATOR` note:
a reader that holds `ρ`, the label and every public word and not `ask` derives another seed, and its coins do not
open the envelope; the control with `ask` re-opens it; a mutant with `ikm = nsec` lets that reader read `payNo`
and turns it red), `tax_recover_from_pages` (the payer's split and envelope from its seed and one page's records
alone); `PoolWithdrawTax.t.sol` `test_splitMemo_alteredByRelayer` (`BadProof`), `test_envelope_*` as PTX-0011;
`ua-rs` `zpool_tax_envelope_kem_record_checked` (part 1's `ztax_envelope_kem_record_checked` on this route, with
the recipient's key read by `keyOf` and compared with its UA before the record is checked).

<a id="ZPX-0010"></a>**ZPX-0010 — One declared entry, direct, unsigned, with named typed parameters.** Kinds 10
and 11 with the pool declare

```solidity
function mtxPoolPayWithTax(
    ZetherPoolPayWithTax calldata p,
    ZetherPoolTaxCredit calldata credit,     // dW, cCpW, and per leg {c, cA, dA, v}: net, tax, relayFee
    ZetherPoolTaxSigma calldata sigma,       // a1, a5, per leg {a2, a3, a4, a6, zV, zT, zG}, zS, zR0, zR1, the opening proof
    bytes calldata rangeProofs,              // ZPX-0005, in its order
    ZetherTaxRequest calldata request, IUARegistry.UASig calldata requestSig,
    bytes calldata envelopePayee, bytes calldata envelopeTax,
    bytes calldata splitMemo,                // 24 B
    ZetherPoolDelivery calldata delivery, ZetherPoolAuditorLink calldata link,   // as mtxPoolWithdrawHidden
    bytes calldata proof
) external;
```

`ZetherPoolPayWithTax`: `chainUid`, `root`, `aspRoot`, `nullifier`, `changeLeaf`, `wMemo`, `relayer`, `fee`,
`validUntilBlock` (the hidden withdraw's words without `recipient`); `payee`, `taxAccount`, `feePayee`;
`taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor`; `payId`; `kemVersionPayee`,
`kemVersionTax`; `taxClass`. `envHash` is computed by the contract, and no hash of the request is a member:
nothing the contract hashes is taken from calldata as a hash. Every point is a named `G1`
member; `relayFee` and its `sigma` part are all `O` and 0 without a fee leg; a field its form does not use is
empty, 0 or `O`, else `BadPayload`. The exact member order is the generated type string's, pinned by its
typehash test.

- **Relay** ([ZAP-0084](2026-11-30-zether-anonymity-contract.md#ZAP-0084), one more row): sent by anyone; not on
  `mtxSelectors()` or `_uaAllowed`; not batchable; `selector_audit/` class `PERMISSIONLESS(unsigned; the proof of
  the spend secret is the authority)`; the relayer's pay is `fee` to `relayer`, and with fee modes (c) and (d)
  the hidden credit to `feePayee`. A payer with no public balance and no gas pays this way, at a public fee of 0
  too.
- No `PayMeta`, string or body parameter: a clear `payNo` cannot be given (PTX-0010).

*Tests:* `PoolViews.t.sol` `test_noPoolSelectorOnAllowLists` with this entry; `selector_audit` row;
`PoolWithdrawTax.t.sol` `test_unusedField_refused` (one case per optional field), `test_sentByAnyone`,
`test_ZetherPoolPayWithTaxTypehashIsPinned`.

<a id="ZPX-0011"></a>**ZPX-0011 — Checks, in order.** Cheap first; every refusal moves nothing. The names of the
pool are ZAP-0062's, those of the tax PTX-0012's.

1. The pool's common checks and `PAUSE` (ZAP-0062 (1)); feature 23 (`FeatureNotSet(23)`); a live class
   (`ConfTaxNotConfigured`); `block.number ≤ validUntilBlock`.
2. The class and the terms against state; `taxAccount = taxAccountOf(payee)` (`TaxAccountMismatch`); the fee
   words with a fee leg (`FeeFloorMismatch`), 0 without one; the request, every check but its signature
   (ZPX-0008).
3. Parties: `payee`, `taxAccount` and a non-zero `feePayee` registered Zether UAs (`AccountNotRegistered`),
   pairwise distinct (ZPX-0007), their keys read by `keyOf`; the relayer rules of ZAP-0020 (2)
   (`FeeWithoutRelayer`, `PoolPayee`).
4. `nullifier`, `changeLeaf`, `wMemo` `< r` (`NotAField`); `changeLeaf`, `root`, `aspRoot` as ZAP-0020;
   `nullifiers[nullifier] == 0` (`NullifierSpent`); `delivery` and `link` as ZAP-0020 (6).
5. The auditor copies by `auditorMode` (`PoolAuditorCopy`, `AuditorKeyAsParty`); `dW ≠ O`, `cCpW ≠ O`
   (`BadCredit`); `splitMemo` 24 B and the envelopes (`BadPayload`, `PayEnvelopeLength`,
   `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`).
6. Regulated hooks: the relayer's as ZAP-0020 (7) and `_regFeeTo`. **The credits, per party, one rule with
   part 1** ([ZTX-0022](2026-12-22-zether-taxed-payment.md#ZTX-0022) step 1, PTX-0033): the tax account and a
   non-zero `feePayee` take the fee-leg seat (`FeeRecipientFrozen(ua)`, `NotAllowed(ua)` / `Denied(ua)`,
   `NotEligible(ua, 0)`); both are public names of this entry, which has no decoy, so a refusal names nobody
   hidden. The payee takes a shielded credit and is not read, as a hidden withdraw's recipient (CTR-GOV-0017,
   ZAP-0047). The PQZ spec's owner question O8 decides all three routes.
7. `ctx`; the seller's signature on the request (`AuthRejected`); the PLONK proof under the token's
   hidden-withdraw key (`BadProof`, `PrecompileMissing`); the auditor link's Σ under this entry's digest
   (`BadAuditorLink`, ZPX-0003); the taxed link with the range proofs (`BadTaxSigma`); the opening proofs
   (`BadOpeningPok`).

The entry has no gas, block or width condition on any form (ZPX-0014). *Tests:* `PoolWithdrawTax.t.sol` one
negative per check with the state hash unchanged, each beside the passing control; **`test_creditSeats`** (part
1's test on this entry: the tax account and a hidden-fee payee each frozen, denied, off the allow list and not
eligible after they were set: refused by name before any verify, the nullifier unspent; a payee in each state:
lands; mutants: a seat removed lands its four cases, a seat added for the payee turns the payee cases red);
`test_auditorOptional_bothChoicesLand`; `test_paused_refused`.

<a id="ZPX-0012"></a>**ZPX-0012 — Effects and storage: note handling as the hidden withdraw; every ciphertext,
envelope and memo in state; every reader from state.**

- **The note side, ZAP-0063 unchanged:** `nullifiers[nullifier] = (4, changeIndex, 0, fee)` (kind 4, a taxed
  hidden withdraw; the plain one is 3), `withdrawMemos[nullifier] = wMemo`, `spends` appended, `changeLeaf`
  inserted, the delivery record, the auditor link record, `fee·shieldScale` from `SHIELD_POOL` to `relayer` and
  `totalShielded −= fee`. The credits move no units (ZAP-0014): `N`, `T`, `F` stay shielded.
- **Credits:** per leg `pending_j += (c_j, dW)`, `pendingSeq_j + 1`.
- **The credit record** `poolCredits[nullifier] = (record, keyEpoch)` as ZAP-0013, the record now one `R_w` per
  leg in leg order (`Y_j ‖ c_j ‖ dW ‖ cA_j ‖ dA_j`, 640 B each: 1,280 B or 1,920 B), by SSTORE2 on every token
  (one stored form, as part 1's ZTX-0020). `V_j`, the link and the range proofs are proof material and stay in
  calldata.
- **The tax record** (new; the pool's store, appended): `poolTaxed(nullifier)` returns the named fields
  `taxClass` (1 to 16), `feeLeg`, `auditorOn`, `envelopePayee`, `envelopeTax` (present or not), `payee`,
  `taxAccount`, `feePayee`, `payId`, `splitMemo` and the address of the envelope data
  (`[env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖ be8(kemVersion_1)]`, SSTORE2, told apart by the flags, never by
  length). The parties are stored because the pool has no sender memo that names them. The record holds the
  class and not the words the class had, with part 1's reader rule
  ([ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023)).
- **Pages.** `poolSpends(from, n)` (ZAP-0066) returns for a kind 4 spend its record, `wMemo`, the credit record
  with its `keyEpoch` and the tax record; `poolCredit(nf)` returns the longer record. No index keyed by a
  receiver's UA is written: a reader of the pool walks the ordered pages, which name nobody (ZAP-0056).
  **`poolTaxed(nf)`, as `poolNullifier(nf)` and `poolCredit(nf)`, serves values already public in a job (a
  relayer's check) and never a wallet's recovery** (ZAP-0066): a read keyed by a wallet's own nullifier tells the
  node which taxed purchases, each with a public seller, are that client's (ZAP-0099), which is the buyer this
  route hides.

| Reader | Path, all in state |
|---|---|
| Payer (recovery from its seed) | `poolSpends` pages from its last position → the spends whose `nf` is the nullifier of one of its notes, **compared locally** (kind 4) → the page's `wMemo` → `w`; the page's tax record → the parties, class, `payId`, `splitMemo`; the page's credit record → `recordHash` → `N`, `T`, `F` (ZPX-0009); the envelope with `seedPay`; the change note as today. No view keyed by a nullifier, a label or a note is called |
| Payee | `poolSpends` pages from its last position → kind 4 spends whose `payee` is its UA → leg 0 of the credit record → `N`; `payId`, `taxClass`; the envelope of role 0 |
| Tax account's holder | the same by `taxAccount` → leg 1 → `T`, the seller; the envelope of role 1 |
| Fee payee | the same by `feePayee` → leg 2 → `F` |
| Auditor | `poolSpends` → the copies with their `keyEpoch`; with the auditor link, the deposit's label as today |

A receiver on a token with the pool runs this walk beside part 1's walk of its own `pendingSeq`: a credit from
the pool has no entry in `taxedCreditAt` (ZTX-0023).

- **Events:** `PoolPaidWithTax(nullifier, payee, taxAccount, feePayee, relayer, fee, changeIndex, payId,
  taxClass)`, no amount but the public fee; every field is in state and no reader needs it.

*Tests:* `PoolWithdrawTax.t.sol` `test_noteSide_asHiddenWithdraw` (the nullifier record but its kind, `spends`,
the change leaf, the root ring and `totalShielded` after a taxed withdraw equal those after a plain hidden
withdraw of the same note with `w = N + T + F`), `test_credits_eachLeg`, `test_creditRecord_perLeg`,
`test_taxRecord_fields`, **`test_reads_recoverWithoutEvents`** (after a payment of form `(1, 1)` with both
envelopes and one of form `(0, 0)`, with no log read, each of the five readers reaches its objects by the
ordered pages and reads keyed by its own UA alone, the payer among them; the same reads again after the class is
changed and after it is retired give the same objects and class ids; mutants: the tax record unwritten, the
parties unwritten, `splitMemo` unwritten, the page answering without the tax record: each turns its reader red),
`test_envelopes_toldByFlags`; `ua-rs` **`zpool_tax_recovery_pages_only`** (a recording reader: the payer's
recovery and each receiver's walk call the ordered pages and views keyed by the reader's own UA, and never
`poolNullifier`, `poolTaxed`, `poolCredit` or `poolAuditorLink`; the recovered split, parties and envelope equal
the ones sent; a mutant recovery that asks `poolTaxed(nf)` turns it red); `PoolInvariant.t.sol` with taxed withdraws in the sequence
(`balanceOf(SHIELD_POOL) == totalShielded·shieldScale`; no nullifier spent twice); the layout pins name the
appended mapping.

<a id="ZPX-0013"></a>**ZPX-0013 — Placement.** New code in new units; nothing built grows but the forwarder and
the pages' view.

| Unit | Holds | Size |
|---|---|---|
| `ZetherPoolTaxLib`, a linked external library beside `ZetherPoolSpendLib` (22,551 B today [measured]) | the entry's body: checks, `ctx`, effects, the tax record | [estimate] 12 to 18 KB; to measure |
| `ZetherPoolTaxVerifier`, stateless | the taxed link, the range list, the fold; calls part 1's inner-product verifier and generator stores | [estimate] 8 to 14 KB; to measure |
| The pool's PLONK verifier, verifying keys, `PoseidonBls`, `ZetherPoolLib`, `ZetherPoolSpendLib` | unchanged | 0 |
| The token's pool module | one declared forwarder; the two views' longer answers | [estimate] + 1 KB; to measure |

The size gate's baseline moves with its reason; a library split is checked for DELEGATECALL storage, `this`,
`msg.sender`, return data and the `LinkClosure` pins; no `fallback()` routing; a body-module split beyond the
standing rulings is the owner's.

## 5. Layers

- **L0 `clients/zether-prover/pool` (SPECIFIED):** the taxed link (prove and reference verify), the range proofs
  through `zether-prover`'s Bulletproofs at both widths (the two crates exchange bytes only, as today), the
  witness check of PTX-0002 with the builder refusals before any proof work, `ctx`, the split memo and the
  envelope seed with `recordHash` (ZPX-0009), the Bulletproofs' `secrets` (ZPX-0004). The circuit crates, the setup and the keys are not touched; `gates.json` does not move, and a test says
  so. Fresh randomness per proof by ZAP-0068. Native and wasm32.
- **L1 (SPECIFIED):** EIP-2537 only, as the pool and part 1; no new precompile.
- **L2 contract (SPECIFIED):** §4, on kinds 10 and 11 with the pool. Suites: every forge directory at the
  default set, the set-sensitive tests and modules at the others; no pqz gate.
- **L3 `ua-rs` (SPECIFIED):** `wallet/pool` gains the taxed withdraw beside `hidden.rs`: note selection as today,
  the build, the recovery path of ZPX-0012 for a payer (the ordered pages only), and the receivers' page walk;
  it never picks a class; it signs nothing for the payer (the entry is unsigned) and signs a seller's request as
  part 1, by the checked call only; it checks a KEM record before it seals to it. `clientkeys`:
  the `ctx` digest, the rule evaluation, the envelope. The other `ua-*` bindings: PLANNED with their rounds.
- **L4 SDK (SPECIFIED):** one call: note in, payee and amounts in; it reads the terms and takes the seller's
  request, the same one a balance payment takes (ZPX-0008), shows `N`, `T`, `F`, the public fee, the class and
  what the payment makes public (§6.2), warns before it pays a `payId` its own record holds as paid, decides the
  fit (ZPX-0014), and submits through a relayer or directly. Its reads before a payment are those §6.2 lists,
  none keyed by a note, a label or a nullifier. A receiver's call walks the pages. No gas figure in code.
- **L5 to L7 (PLANNED):** screens with their own rounds; they depend on the SDK call only.
- **Node (SPECIFIED):** [ZPX-0015](#ZPX-0015).
- **Vectors (SPECIFIED):** `smartcontracts/vectors/zether-pool/tax_proofs.json` (per form `(F, A)`, per row of
  ZTX-0013's mode table and for one circuit of each ragequit mode: arguments, `ctx`, credit, link, range proofs,
  PLONK proof, the stored records), `tax_negative.json` (per check, per link equation, per equal-key pair and the
  wraparound row, each beside its positive), `tax_pool_transcript.json`; rows of `typed/typed_ops.json` for the
  context type; `tax/rule.json`, `tax/envelope.json` and part 1's `tax_ranges.json` read unchanged. Read by
  `zether-pool`, `zether-prover`, `clientkeys`, `ua-rs`, the node, forge.
- **Operations (SPECIFIED):** new releases of kinds 10 and 11 with the pool (the catalogue row names the entry);
  the pool's keys and digests are the deployed ones; every contract deployed is verified on the explorer; the
  deploy change runs the node e2e deploy on anvil; gas rows per form in `sdk_gas`, regular and state apart.

<a id="ZPX-0014"></a>**ZPX-0014 — The fit is decided at send time; the contract accepts every form.**
[ZTX-0030](2026-12-22-zether-taxed-payment.md#ZTX-0030) for this entry: the contract and the verifiers have no
gas, block or width condition; the SDK decides before any proof is made, from the measured regular and state gas
of **the payment, not of its form alone**, on the connected chain's profile against that chain's per-transaction
cap and block gas limit, both read. What it takes, each known before the proof: the form (tax mode, fee mode,
auditor copies) and its envelopes; the seller's request (none or one); which of the 16 circuits the token uses
(ragequit mode, association, depth) and whether the auditor link is carried; the delivery; for each credited
account whether this is its first credit; a public fee of 0 or not. Two payments of one form can so fall on both
sides of a limit. It refuses `TX_EXCEEDS_CHAIN_LIMIT` with the figures and the limits and names the forms that fit; the node
refuses by the same name from its own read. By today's estimate the dearest form (T2 within bounds with fee (d))
is over a cap of `2^24`: it is specified, built and tested like every other form, lands on a chain whose cap
holds it, and is refused at send time, by name, where the cap does not.

*Tests:* SDK `zpool_tax_fit_capRead` and `zpool_tax_fit_blockRead` (the dearest form against two local chains
that differ in one limit: refused with the prover never called, and built and landed),
**`zpool_tax_fit_paymentAtTheBoundary`** (a cap set between the regular gas of one form with and without the
auditor link, and with and without a request; a block gas limit set between a payment to receivers credited
before and the same payment to new receivers: in each pair the first is built and lands, the second is refused
before any proof; a mutant that decides on the form alone builds the second, which the chain refuses); node
`zpool_tax_exceeds_chain_limit`; `PoolWithdrawTax.t.sol` `test_noGasCondition_inEntry` (the dearest form lands
under a cap and a block limit that hold it). Mutants as ZTX-0030's.

<a id="ZPX-0015"></a>**ZPX-0015 — The node relays on public words only.** One row for the entry on contract kind
`zether` beside the pool's rows (ZAP-0057), equal to ZAP-0084's table in both directions; args from the named
fields of ZPX-0010, every decode bounded by length and depth; a direct send from a lane key, never the mesh.
The relay decision reads the public `fee` as for a hidden withdraw and, with a fee leg, the public floor of
PTX-0040 times `shieldScale`; it holds no Zether, KEM or note secret and decrypts nothing
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); the operator reads a hidden fee in its wallet after
inclusion. Simulation refuses what the chain would; a tax refusal is terminal for the job; never `dead` while a
sent transaction may still land. **Operators' note:** one new entry; a hidden fee needs the operator's Zether
account; `max_gas_per_tx` must hold the forms it relays (§7). *Tests:* `scaas-node` `zpool_tax_relay`,
`zpool_tax_fee_floor_below_quote_refused` and its control, **`zpool_tax_relay_ignores_fee_leg`** (two valid jobs
equal in every public word, whose hidden `F` differs, one at the floor and one far above: the same relay
decision, and each job's own bytes forwarded unchanged; its control is the quote test, where a public word
differs and the decision does), `zpool_tax_hex_args_refused`; e2e
on anvil with real proofs.

## 6. Privacy

### 6.1 Who learns what

| Party | Learns | Does not learn |
|---|---|---|
| Public | that a taxed purchase was made from the pool; `payee`, `taxAccount`, the class and its words, `minAmt`; the root and association root used; the public `fee` and `relayer`; whether a hidden fee leg, `payId`, each envelope and the auditor copies are present; the request; time | the buyer; `N`, `T`, `F`, `w`; the note's value and the change |
| Payee | `N`; `payNo` with its envelope; the buyer only from its own order | the buyer otherwise; `T` beyond what a T1 class implies; `F` |
| Tax account's holder | `T`, the seller, the class; `N` as far as the mode gives it (T1 almost exactly, T2 a range, T3 nothing) | the buyer, unless the token has the auditor link and the state holds the auditor key; `N` exactly; `F` |
| Fee payee | `F` after inclusion; in (d) a range for `N` | `N` in (c), `T`, the buyer |
| Relayer of the public fee | the public row | every hidden value |
| Auditor, when the copies are present | `N`, `T`, `F`; with the auditor link, the deposit the note descends from | `payNo` |
| Holder of the spent note's `nsec` (ZAP-0064's readers: a full view key; under `CREATOR` also who holds that note's `ρ`) | `w`, and the split from the memo | `payNo`: the envelope's coins come from the spend secret `ask`, which only the spender holds (ZPX-0009) |

Every "does not learn" is read inside what the public words leave open (part 1's §7.1, PTX's §7.1): `minAmt`,
the class's bounds, the fee floors and the token's ceiling bound `N`, `T` and `F` for everybody, and where they
leave one value that value is public.

### 6.2 The anonymity set

**The set** of a taxed withdraw is the pool's: every admitted deposit of the token not yet ragequit, at the root
used (the overview's §12), cut down by the association root where the token uses one. The taxed entry removes no
deposit from it: the tax words are the token's and say nothing about the note.

**What the public words sort is payments, not notes.** An observer sorts the token's pool exits into: plain
withdraws and taxed ones (a taxed withdraw is visibly a purchase from a named seller); by seller; by class; with
or without a hidden fee leg; with or without `payId`; by each envelope; on an `OPTIONAL` token by the auditor
choice; by the public `fee` value. None of these names a deposit. They matter over time: a buyer whose payments
keep one rare combination (always both envelopes, always the auditor left out, always one relayer) can have them
grouped, and a group that is linked once by timing or by the seller is linked together. The SDK's defaults are
the common choices, and it says so when a choice is rare for the token.

**Modes and classes.** The mode of a class is public and equal for every payer of that class, so it splits
nothing further than the class does. T1 lets the state compute `N` from `T`, T2 a range: knowledge about a
payment, not about its payer.

**The request is a tag the seller chose.** A posted standing request is the same bytes for every buyer and tells
nothing. A request made for one customer (a `payId`, or only a different expiry) is recognised by the seller
when it is used, and by anyone the seller shows it to: the seller then knows which customer paid, which is what
an order match is. It learns no more: not the note, the deposit or the buyer's other payments. A buyer who does
not want even that pays with the seller's posted request and hands the reference over off chain. `payId` itself
is a commitment under a fresh salt; a repeated `payId` links instalments (PTX-0010).

**Reads before the payment.** To build the payment a client needs values keyed by the seller:
`taxAccountOf(payee)`, the keys of the payee, the tax account and the fee payee, and with an envelope the
recipient's payment KEM record. They are public data keyed by the payee, which a payer may read (the pool SDK's
rule, owner 2026-12-02: a lookup proves no payment, and a wallet may read many UAs' receiving data, cache it and
spread its reads over its node list). **The residual:** a node that serves such a read and soon after sees a
taxed exit to that seller can guess that its client made it. It learns no note and no deposit; it learns a
buyer's network address, which is what the route hides from the chain and not from the node a client talks to.
The SDK's handling is that rule's and adds nothing: it takes the request from the seller's carrier, caches the
seller-keyed values it has read, spreads its reads over its node list, and makes no read keyed by a note, a label
or a nullifier, before the payment or after it (ZPX-0012). A wrong or stale value fails closed: `TaxAccountMismatch`, `BadTaxSigma` for a wrong key,
`PAY_ENVELOPE_KEY_UNVERIFIED`.

**Timing and amounts.** A deposit followed quickly by a purchase is linked by time, as in every pool. No amount
is public, so nothing links a deposit's size to a purchase; the public `fee` is the payer's word and a round
value is advised.

**The auditor link**, where the token has it, ties each withdraw to its deposit for the auditor key's holder
alone; it is unchanged and is the only tracing on order (the research note's §5.5).

*Tests:* SDK `zpool_tax_read_trace` (a counting RPC list: the trace of a taxed pool payment and of the payer's
later recovery holds the token's class, floor and account views, `keyOf` of the three receivers, `paymentKemAt`
of each envelope's recipient, the pool's roots and ordered pages, and no call keyed by a note, a label or a
nullifier; a second payment to the same seller repeats no seller-keyed read the cache still holds; a mutant that
asks `poolNullifier(nf)` before sending turns it red).

### 6.3 Decryption oracles ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md))

| Holder | Ciphertext another party chose | Why no oracle |
|---|---|---|
| Payee, tax account's holder, fee payee | its credit | L1, L2_j and the leg's range proof show it well formed under its key with a value below `2^54`, on chain before it is credited; read from state only; the amount is one the payer knows |
| The same | the envelope | never under a Zether key; the KEM and AEAD of PTX-0011; every failure is "no envelope" |
| Auditor | its copies; the auditor link | L3_j, L4_j and ZAP-0040, verified on chain |
| Payer, a view-key holder | the split memo, `wMemo` | its own note's records; the memo is checked against the proven `w` and never acted on toward the chain |
| Relayer, node | the fee leg | public words only (ZPX-0015) |

## 7. Numbers

Nothing here is measured and no measurement was run. **[measured]** figures are of the built code;
**[derived]** from the layouts above; the rest **[estimate]**.

**Basis.** `mtxPoolWithdrawHidden` today: 3.74 M to 4.46 M regular gas and 1.76 M to 7.44 M state by form and
circuit [measured, `smartcontracts/evm/test/vectors/sdk_gas/ZetherToken.json`]; the upper figures are used. A
64-bit range proof about 1.5 M and a 128-bit one about 2.6 M (part 1's §8, from figures before the one-MSM
verifier); a further credit with its share of the link about 0.1 M regular, the link's growth taken at 0.2 M in
all (a guess, the research note's).

**Regular gas per form**, M gas [estimate], auditor copies present, against a cap of `2^24` = 16.78 M on our
chains (EIP-7825):

| Tax mode | Fee (a) or (b): two credits | Fee (c): three credits | Fee (d): three credits, one 128-bit proof |
|---|---|---|---|
| T3 above `T_min` (two leg proofs) | 7.7 | 9.3 | 11.9 |
| T2 without `ρ_max` (and one 128-bit) | 10.3 | 11.9 | 14.5 |
| T1 exact (and two 64-bit) | 10.7 | 12.3 | 14.9 |
| T2 within bounds (and two 128-bit) | 12.9 | 14.5 | **17.1: over the cap by estimate** |

The seller's request adds about 0.1 to 0.2 M and writes no state; the two credit seats of ZPX-0011 step 6 add
two cold reads each, and one bounded registry call each with KYC on, below 0.05 M together. Eleven forms are
under the cap with at least 1.9 M of room; the
twelfth is not shown to fit, and T1 or T2-without-cap with fee (d) are close enough that the measurement decides.
No form is removed (ZPX-0014).

**State gas, and regular plus state** [estimate]: today's 7.44 M at most, plus per further credit its 640 stored
bytes and a first credit's slots (about 1.2 M), the tax record (about 0.4 M with the parties and the memo), and
2.6 M per envelope: about 9.0 M with two credits, 10.2 M with three, up to 15.4 M with both envelopes. The
dearest transaction is about 17.1 + 15.4 = 32.5 M, inside a 60 M block; as in part 1 the binding limit is the
regular-gas cap.

**Bytes** [derived]: credit 1,280 B or 1,792 B; link with the opening proof 1,792 B or 2,400 B; range proofs
4,416 B (T3, two credits) to 14,016 B (the dearest: three leg proofs and three 128-bit ones); the PLONK proof as
today.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

1. Part 1's item 1 (a 64-bit and a 128-bit proof alone on the one-MSM verifier): both routes rest on it.
2. The taxed link alone at `M = 2` and `M = 3`, auditor copies present and absent.
3. Each of the twelve forms, for the cheapest and the dearest of the 16 circuits, with no, one and two
   envelopes, with and without a request, to new and to already credited receivers: regular gas against the cap
   and regular + state against the block limit, side by side; the three forms with fee (d) first.
4. Prover time and memory for the dearest form, native, wasm32 and on a phone: the PLONK proof as today plus up
   to six Bulletproofs.
5. Runtime and init size of the two new units and the grown module against the size gate.
6. If item 3 leaves a form over the cap: the levers of part 1 (T1 at 32 bits; one aggregated proof for `Y` and
   `Z`) and one aggregated proof for the legs, each with its numbers, for the owner; none is taken here.

*Test of this section:* `PoolWithdrawTaxGas.t.sol` `test_twoLimits_perForm` logs regular and state apart and
asserts each against its own limit; a form over either is a red row with its figure, never a skipped one; its
summary in `runs/` sets each measured figure beside this section's estimate.

## 8. Tests and gates

Every rule names its tests. A negative runs beside a positive control and changes one thing; each link equation,
each refusal and each predicate has a mutant through `scripts/mutant_guard.py`; forged-proof fixtures follow the
pool's own (`forged.rs`); the per-task suites run at the default set and the full matrix once at the round's end
on CI; pins move only with old → new figures. The circuits' own gates and digests must stay byte-identical
through the round.

## 9. Register entries

New, SPECIFIED, normative here until built:

- [CTR-ZTH-0055](../../decisions/CTR-ZTH-0055.md): the taxed confidential payment from the Zether pool,
  `Z_POOL_OUT_TAX`.

Amended:

| Entry | Change |
|---|---|
| [CTR-ZTH-0054](../../decisions/CTR-ZTH-0054.md), [CTR-AS-0018](../../decisions/CTR-AS-0018.md) | the pool route's spec and entry are named |
| [ZAP-0063](2026-11-30-zether-anonymity-contract.md#ZAP-0063), ZAP-0066, ZAP-0084 (the pool's contract spec) | a Change there: the taxed entry beside the hidden withdraw, spend kind 4, the longer credit record and pages, its relay row |

[CTR-GOV-0017](../../decisions/CTR-GOV-0017.md) gets its Change (two named credits read at a taxed payment) with
the owner's answer to the PQZ spec's O8, not before.

## 10. Deviations from the research note, and owner questions

| # | Note §6 | Here | Why |
|---|---|---|---|
| D1 | "a Σ link for several credits" with the credits each under its key | one `s` for the legs, its own `t_j` per auditor copy, equal accounts and equal keys refused | the transfer's rule; a fresh `s` per leg costs a stored point per leg. Ruled (owner 2026-12-22) |
| D2 | the sender's recovery of the split not stated | a 24 B split memo under the note's secret, keyed to the stored credit record, hashed into `ctx`, checked against `wMemo` | `wMemo` gives the total only; recovery from state alone; one mask never seals two splits |
| D3 | the parties "public as recipients" | stored in the tax record | the pool has no memo that names them, and no reader may need an event |
| D4 | "whether the entry also takes its own pool key digest is the spec's" | no: the same keys and digests; the context type separates the entries | the circuit is unchanged; a second digest would be a second set of keys for nothing |
| D5 | the request and the buyer not discussed for the pool | the same request as the balance route; it names no buyer on either | owner 2026-12-22: no single-use mark and no `buyer` word (R20 of the PQZ spec) |
| D6 | "the dearest combination as not offered until measured" | offered: accepted by the contract, refused by name at send time where it does not fit | owner 2026-12-22: no form is removed for a limit |
| D7 | the receivers' keys | read by `keyOf`, as the pool's built entry reads its recipient's; part 1 takes them from the call, as the transfer does | each route follows its built code; the guarantee is the same |

**Ruled (owner 2026-12-22, after the review), no longer questions:** the request is the balance route's, with
no single-use mark and no `buyer` word (was P1); the legs share one `s`, equal accounts and equal keys refused
(was P3).

**Owner questions**, each with its proposal applied; none blocks the plan:

- **P2. The split memo is readable by every holder of the note's `nsec`**, under `CREATOR` also by whoever holds
  that note's `ρ` (ZPX-0009). *Applied:* yes, the same readers as `w` today. The envelope is not: its coins come
  from the spend secret.
- **The credit seats** (ZPX-0011 step 6) and **the words of an earlier payment** (ZPX-0012): part 1's O1 and O2,
  one answer for both routes.
