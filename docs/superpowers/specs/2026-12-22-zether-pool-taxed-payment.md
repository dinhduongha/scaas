# Zether taxed confidential payment, part 2: `Z_POOL_OUT_TAX`, from the anonymity pool

**Status:** SPECIFIED as a text: each section keeps its tag until the code's writers bring it to the code. Code for it
is in the tree, with tests: `clients/zether-prover/pool` (the taxed link and range proofs),
`smartcontracts/evm/src/zether/pool` (`ZetherPoolTaxLib`, `ZetherPoolTaxVerifier`; `PoolWithdrawTax.t.sol` and
`PoolWithdrawTaxGas.t.sol`), `clients/ua-rs` (the builder and the reader) and `clients/scaas-sdk` (`pool_tax.rs`). The
figures of §7 are estimates, not that code's measured rows. Every relation, derivation and format here, and that code,
is **UNAUDITED**. Date 2026-12-22. Zether only (Zether ≠ PQZ): the PQZ pool route `R_NOTE_OUT_TAX` is a follow-up of
the PQZ spec and shares nothing with this one but the rule set.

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
2026-12-22):** the contract never sees a seller's request, and the payer names a live class (Z-R17 of part 1);
the legs share one `s`, with equal accounts and equal keys refused ([ZPX-0007](#ZPX-0007)); one stored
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
| The class of a payment: the payer's word, a live class, bound by the proof; no request on chain; the invoice off chain | [ZTX-0003](2026-12-22-zether-taxed-payment.md#ZTX-0003) ([ZPX-0008](#ZPX-0008)) |
| The credit seats of the tax account and the fee payee; the KEM record checked before sealing, and which version is sealed to | [ZTX-0022](2026-12-22-zether-taxed-payment.md#ZTX-0022) step 1, [ZTX-0004](2026-12-22-zether-taxed-payment.md#ZTX-0004) (PTX-0033, PTX-0043) |
| How the tax account, the auditor key, the receivers' keys and the KEM versions are read before anything is encrypted | [ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005), with [ZPX-0004](#ZPX-0004)'s check of every leg's key |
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
| How a receiver finds its payment | the credit index of its own UA | the pool's ordered pages of spends ([ZPX-0012](#ZPX-0012)); a receiver runs both walks. **Changed (owner 2026-12-27, SPECIFIED):** the credit index of its own UA here too, one walk ([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007)) |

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
**eight hidden-withdraw circuits**, ids 8 to 15 (`8 + 4·ragequitMode + 2·association + auditorLink`; the depth is
fixed at 32), and their verifying keys serve both entries; ids 0 to 7 have a public amount and no committed `w`,
and this entry never selects one; no gate, key, key digest or reference string moves, and the gate room of the
circuits is not touched. **What tells
the two entries apart is `ctx`** ([ZPX-0003](#ZPX-0003)): the same proof bytes verify under one entry's context
word only.

*Tests:* `zether-pool` `tax_uses_hidden_circuit` (the constraint system, the verifying key and `POOL_KEY_DIGESTS`
of a taxed withdraw's proof equal the hidden withdraw's, byte for byte, for each of the eight circuits, ids 8 to
15); `PoolWithdrawTax.t.sol` `test_taxEntry_selectsHiddenIdOnly` (a proof made under the token's public-amount
circuit, the id less 8, is `BadProof`; a mutant entry that selects the id without the hidden bit turns it red);
`PoolWithdrawTax.t.sol` `test_plainProof_refusedByTaxEntry` and `test_taxProof_refusedByPlainEntry` (a valid proof
of one entry with the other entry's arguments built around the same note: `BadProof`; each beside its passing
control); `test_nullifier_spentOnce_acrossEntries` (a note spent by either entry is `NullifierSpent` in both).

### 3.2 The context word

<a id="ZPX-0003"></a>**ZPX-0003 — `ctx` is the digest of everything public; the PLONK proof takes it as a public
input.** `ctx = uint256(statementDigest) mod r`, the EIP-712 digest under the token's domain of

```text
ZetherPoolPayWithTaxCtx(ZetherPoolPayWithTax p, bytes32 envHash, bytes32 creditHash, bytes32 memoHash,
                        bytes32 deliveryHash, bytes32 auditorLinkHash)
```

computed by the contract, never taken from calldata, with `p` the entry's struct ([ZPX-0010](#ZPX-0010)): the
withdraw's own words (`chainUid`, `root`, `aspRoot`, `nullifier`, `changeLeaf`, `wMemo`, `relayer`, `fee`,
`validUntilBlock`), block words 0 to 10 of PTX-0001, the two KEM versions and `taxClass`. **`envHash`, block
word 11, is a member of the context and not of `p`:** the contract computes it from the two envelopes and their
versions (PTX-0011) and takes no hash from calldata; with it the context holds all twelve words. `creditHash = keccak256(abi.encode(credit))` over
`ZetherPoolTaxCredit` as declared, every point of it (`dW`, `cCpW`, and per leg `c`, `cA`, `dA`, `v`), as
ZAP-0061 hashes the plain credit; `memoHash = keccak256(splitMemo)` ([ZPX-0009](#ZPX-0009)); `deliveryHash` and
`auditorLinkHash` as ZAP-0061. The whole recursive type string, with every member's width, is generated and
pinned. The type string differs from `ZetherPoolWithdrawHiddenCtx`, so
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
| `payId`, the envelopes | `payId` in `p`; `envHash`, a member of `ctx`, over both envelopes and their versions |
| the public fee and its relayer; expiry | `fee` (a public input too), `relayer`, `validUntilBlock` in `ctx` |
| every ciphertext, every Pedersen commitment, `cCpW` | `creditHash` in `ctx`; the points in the link's transcript |
| the split memo, the delivery, the auditor link | their hashes in `ctx` |

*Tests:* `PoolWithdrawTax.t.sol` `test_eachCtxFieldBound` (one case per row: the field changed after proving is
`BadProof`, or `BadTaxSigma` where only the link sees it; state hash unchanged; beside the passing control);
`test_PoolPayWithTaxCtxTypehashIsPinned`; `test_auditorLink_fromPlainDigest_refused` (a valid auditor link and
its opening proof made under `ZetherPoolWithdrawHiddenCtx`'s digest for the same note and label: `BadAuditorLink`;
the control made under this digest lands; a mutant entry that hands the link the plain digest turns it red);
`typed_ops.json` rows of the digest reproduced by `zether-prover`, `clientkeys` and forge, **one with both
envelopes and one with none** (a literal EIP-712 encoder of the pinned type string reproduces both);
`test_envelope_changedAfterProving` (one byte of an envelope, and a KEM version, changed after proving:
`BadProof`; a mutant context without `envHash` lands the first).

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

Knowledge of `(v_j, s, t_j, γ_j, r_0, r_1)`. Prover, with fresh nonces `k_s`, per leg `k_vj`, `k_tj`, `k_γj`, and
`k_r0`, `k_r1` for the two blinders of `cCpW` (a name per nonce: no index means two things):
`a1 = k_s·G`; per leg `a2_j = k_vj·G + k_s·Y_j`, `a3_j = k_tj·G`, `a4_j = k_vj·G + k_tj·Y_a`, `a6_j = k_vj·G +
k_γj·Hb`; `a5 = (Σ k_vj)·B_1^w + k_r0·B_2 + k_r1·B_3`. Responses `zS`, `zV_j`, `zT_j`, `zG_j`, `zR0`, `zR1`. Verifier:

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
  0`, L3 and L4 skipped. Present: every `dA_j ≠ O` and no two legs share `cA` or `dA`. **The identity is refused in every point the link
  needs**, each alone, by the verifier and by the prover's reference check alike
  ([ZAP-0036](2026-11-30-zether-anonymity-core.md#ZAP-0036)'s row, the `O` named here apart): `cCpW`, `dW`, `a1`,
  `a5` and each leg's `Y_j`, `c_j`, `V_j`, `a2_j`, `a6_j`; with the copies also each `a3_j`, `a4_j`, `cA_j`,
  `dA_j` (review row C2-1).
- **Transcript**, one row in the form of ZAP-0070's table (its byte names; init string
  `"SCAAS-ZETHER-POOL-TAXCREDIT-V1"`; each absorb is `label`: encoding, in exactly this order): `chainUid`:
  bytes32; `chainid`: u256be; `token`: addr20; `stmt`: the unreduced digest of ZPX-0003; `G`, `Hb`: G1; `M`: u8;
  per leg in leg order `Y<j>`: G1, `ua<j>`: bytes32; `Y_a` (or `O`): G1; `keyEpoch`: u64be; `B1` (row `j_w`),
  `B2`, `B3`, `dW`: G1; per leg in leg order `c<j>`, `cA<j>`, `dA<j>`, `V<j>`: G1; `cCpW`: G1; then the
  commitments in this sequence, which is the transcript's own and not the member order of `ZetherPoolTaxSigma`
  (the struct lists `a5` second, ZPX-0010): `a1`; per leg in leg order `a2<j>`, `a3<j>`, `a4<j>`,
  `a6<j>`; **`a5` last**: G1 each. A label repeated per leg carries the leg's index (`c0`, `c1`, `c2`).
  `e = challenge("e")`, refused at 0. Then the range proofs of ZPX-0005 on the same transcript, in their order,
  each with the built per-proof labels. The init string is used nowhere else: a plain credit's link
  (`…-CREDIT-V1`) and a taxed one never share a challenge.
- **Before anything is encrypted** ([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)): the builder holds
  the tax account, the auditor key and the three keys from one read under that rule, and checks
  `toUA(Y_j) = ua_j` for **every** active leg, with an envelope or without, as the built prover checks a hidden
  withdraw's one recipient (`recipient_ok`). A mismatch is `RECIPIENT_KEY_MISMATCH`: no draw, no credit, no
  proof. A credit made to another key is readable by that key's holder before `BadTaxSigma` answers on chain,
  and the refusal takes nothing back. The reference verifier makes the same comparison.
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
and `N` swapped for `N + 1` with `T` unchanged): `BadTaxSigma`; the control with the true split lands. **Two
mutants, each with a positive control of its own:** the verifier with **L5 dropped** accepts each of these
fixtures; the verifier that checks **L5 with `zV_0` alone** does not accept them in general, so its control is
another fixture, made with the test hook so that `a5`, `zR0` and `zR1` answer `cCpW` for leg 0 alone (`w = N`,
the other legs any value): that mutant accepts it, and the true verifier refuses it at L5 and at no other
equation. `tax_link_each_equation` (each of L1 to L6 removed must turn a test red, through
`scripts/mutant_guard.py`); `PoolWithdrawTax.t.sol` `test_auditorCopies_allOrNone`, `test_auditorCopiesDistinct`;
the transcript rows of `tax_pool_transcript.json` in Rust and forge: the state after each absorb, `e` and the
fold weight, for `M = 2` and `M = 3` and both auditor choices (an implementation that absorbs `a5` before the
per-leg commitments fails its first row, and one that absorbs the responses in the struct's member order, `zS`
after the legs, has the right `e` and fails the fold-weight row); `test_openingPok_fromPlainWithdraw_refused`; `zether-pool`
`tax_recipient_key_each_leg` (each of the three legs, with no envelope: the key of another registered account in
the leg's place is `RECIPIENT_KEY_MISMATCH` with no credit and no proof bytes out; the control builds; a mutant
that checks only an envelope's recipient builds a credit the other key reads and turns the three red);
**`tax_draws_recorded`, under fresh randomness** (ZAP-0068's draw-record test with the roles `s`, `t_j`, `γ_j`,
the link's nonces and every range proof's draws: one value twice, within a proof or across two proofs of one
note, fails; a prover mutant that reuses `γ_0` as `γ_1` is killed); and, **apart from it, `tax_repeated_source`**
(the test seed that repeats every draw, where a repeat is the fixture and the draw record is not consulted: two
proofs of one note with two splits have different Bulletproof blinds, because `secrets` differ; a prover mutant
that hands the Bulletproofs an empty `secrets` repeats them and is killed).

### 3.4 Range proofs

<a id="ZPX-0005"></a>**ZPX-0005 — The legs' and the bounds' range proofs are part 1's list without the balance
proof.** From the block words by [ZTX-0013](2026-12-22-zether-taxed-payment.md#ZTX-0013)'s predicates, on the
`V_j` of ZPX-0004, in this order: row 1 (`V_0 − [minAmt]G`, 64 bits), row 2 (`V_1`, shifted by `T_lo` when
`ρ_lo = 0`), row 3 with a fee leg (`V_2`, shifted by `F_lo` when `p_lo = 0`), then rows 5 and 6 where the words
ask for them, at 64 bits in the exact case and 128 otherwise, then row 7 with a fee leg and `p_lo ≠ 0`, **at 128
bits always**: `exact` speaks of the tax words only (T1 at 10 % with fee (d) at 1 %, `N = 1,000`, `T = 100`,
`F = 2^45` is a valid payment whose `X` needs 65 bits). Row 4 (`b′`) has no counterpart: the circuit ranges the
change. **Each credit needs its own 64-bit proof here**, because the circuit ranges only the total: a hidden
withdraw today carries none. The proofs run on the link's transcript, after `e`, with the built per-proof labels;
the commitments of rows 5 to 7 are formed by the verifier from `V_0`, `V_1`, `V_2` and are not absorbed again.
Bytes [derived]: `M·2,208 + 2,208·n64 + 2,464·n128`.

**The verifier checks the word ranges itself**, before it forms any scalar, as part 1's decoder does (ZTX-0011):
rates `≤ 10^6`; `taxFloor`, `taxCap`, `minAmt`, `feeFloor` `< 2^64`; `feeRateLo = feeFloor = 0` without a fee
leg. The integer argument of ZPX-0006 uses these ranges and does not rest on the entry having compared the words
with state.

**One merged check.** The link's equations and every range equation are folded into one MSM under a weight from a
fork of the transcript after `e` that absorbs the link's responses in this sequence, again the transcript's
own and not the struct's member order, which has `zS` after the legs (`zS`; per leg `zV_j`, `zT_j`,
`zG_j`; `zR0`, `zR1`), and then every range proof in the order of `rangeProofs` (ZPX-0005's list), forked as
CTR-ZTH-0053 forks it. Where a sequence written here and a struct's member order differ, the sequence written
here is the transcript. Equations in this
order: L1; per leg L2_j, L3_j, L4_j, L6_j; L5; then BP-1 and BP-2 of each range proof in wire order. The rules of
CTR-ZTH-0053 hold (every untrusted point in the MSM, a zero scalar too; shared slots added mod `r`), in the
inner-product verifier of
[ZTX-0025](2026-12-22-zether-taxed-payment.md#ZTX-0025). Its scalar rule holds too: the verifier refuses every
response of the link (`zS`, each `zV_j`, `zT_j`, `zG_j`, `zR0`, `zR1`) and every scalar of a range proof that is
not below `r`. The PLONK proof and the opening proof keep their own
checks, as today.

*Tests:* `zether-pool` `tax_pool_range_list` (against part 1's `tax_ranges.json`: one list for both routes,
without row 4; **the exact tax with fee (d) row** has rows 5 and 6 at 64 bits and row 7 at 128, proves and
verifies with `F = 2^45`, and a mutant that gives row 7 the tax rows' width has no proof for it); the negatives of ZTX-0013 re-run on this verifier (`test_widthBound`, `test_boundProofDropped`,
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

<a id="ZPX-0006"></a>**ZPX-0006 — The value that reaches the confidential credits is exactly `N + T + F` (the note
loses the public `fee` beside it), each leg holds its bound, and no part of it can go elsewhere.**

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
   key; the contract credits exactly `(c_j, dW)` to that leg's `pending`. That is the chain's side; the wallet's
   side, before it encrypts, is ZPX-0004's key check and ZTX-0005's read.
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

<a id="ZPX-0008"></a>**ZPX-0008 — The class is the payer's word, bound by `ctx`; the contract sees no seller's
request.** Part 1's [ZTX-0003](2026-12-22-zether-taxed-payment.md#ZTX-0003) on this route (owner 2026-12-22,
Z-R17; PTX-0015):

- The payer names a live class in `p.taxClass`, a member of `ctx`. The entry checks that it is live and that the
  terms are its words in force (PTX-0009's names), and the link with the range proofs shows that the tax meets
  it. Whoever submits the transaction cannot change it: a changed `taxClass` is `BadProof`.
- No request struct, signature, parameter, job field, setting or per-seller class exists; the entry has no
  signature of anyone.
- The invoice is off chain and states the tax as a rate or as an amount, never a class id: the QR `pay-request`
  with `tax_rate_ppm` or `tax_amount`, which the wallet maps to a live class (part 1's ZTX-0003; PTX-0015,
  [CLI-QR-0002](../../decisions/CLI-QR-0002.md)); the seller's signature on it is an option that only the
  buyer's wallet checks. The seller reads `taxClass` in the tax record and compares it with the amount and
  `payNo` before it delivers.

*Tests:* `PoolWithdrawTax.t.sol` `test_class_payerNamed` and **`test_class_boundByCtx`** (part 1's tests on this
entry: with one live class and with three, a payment lands in the class it names; an unknown and a retired class
are refused by name with the nullifier unspent; two live classes with equal words, the payer proved class 2 and
`p.taxClass` is set to 1: `BadProof`; a mutant `ctx` without `taxClass` lands it), `test_noRequestSurface` (the
entry's ABI and the node's row hold no request type, parameter or field).

<a id="ZPX-0009"></a>**ZPX-0009 — The envelope takes its secret from the spend key and the split memo from the
note; both are keyed to the credit they travel with, so no key and info ever seal two plaintexts.**

- **`recordHash`** `= keccak256(record)`, `record` the stored credit record of [ZPX-0012](#ZPX-0012) (per leg
  `Y_j ‖ c_j ‖ dW ‖ cA_j ‖ dA_j`). It is state, so whoever recovers reads it from the pool's pages. It fixes the
  split: two equal records have equal `dW`, so equal `s` (`G` has prime order), so equal `c_j − [s]Y_j = [v_j]G`,
  so equal `N`, `T`, `F`, each being below `2^64`.
- **Envelope:** PTX-0011, family 1, both roles, 1,680 B each, `envHash` a block word; the KEM record is checked
  before sealing and the version is the last published, read in the build read of ZTX-0005
  ([ZTX-0004](2026-12-22-zether-taxed-payment.md#ZTX-0004), PTX-0043). Its coins take
  `seedPay = HKDF-SHA256(ikm = be32(ask), info = "SCAAS-ZETHER-POOL-PAYENV-V1" ‖ chainUid ‖ token(20) ‖ nullifier
  ‖ changeLeaf ‖ recordHash ‖ be8(kemVersionPayee) ‖ be8(kemVersionTax), L = 32)`, with `ask` the spend secret of
  the spent note's key chain (ZAP-0028), which every withdraw proves in both `ragequitMode`s.
- **Why `ask` and not `nsec`.** Under `CREATOR` `nsec` is the note's `ρ`, which the label's depositor along its
  line and a holder of the note's delivery also have (ZAP-0064). With it they would rebuild PTX-0011's coins (the
  ML-KEM randomness and the X25519 ephemeral secret), hence the shared secret, and read a `payNo` that was sealed
  to the seller. `ask` comes from the spender's `poolSeed` and is in no view key and no delivery, so the
  envelope's readers are its recipient and the payer, in both modes. A holder of the **payer's** view key sees
  that an envelope is present and does not open it. A holder of the **recipient's** exported incoming key of
  that KEM version does open it (PTX-0011's "one key, two exposures"), on whatever token the envelope was sealed
  (ZTX-0004's limit on a version dedicated to one token).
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
  plaintext, the `aad` and the envelope are equal too. **What this protects is the memo and the envelope, not
  the credits:** two credits to one account under a repeated `s` publish the difference of their amounts
  whatever the memo does (part 1's ZTX-0016, "across payments"); only the fresh draw of ZPX-0004 prevents that.
- **Who reads what.** The split: whoever holds the spent note's `nsec`, the readers of `w` in ZAP-0064 (the
  owner, a full view key; under `CREATOR` also who holds that note's `ρ`); ruled (owner 2026-12-22). The envelope: its
  recipient, and the payer by `ask`. The two labels are used nowhere else; neither output is an input of the
  circuit's `hash2`, and `ask` enters the circuit only as `hash2(AK, ask, 0)`, with which HKDF-SHA256 under this
  label shares nothing.
- **Recovery from state, and its complete read set.** For a spend of its own the payer needs: the spend record
  and `wMemo` (the spend page); **the change's leaf word**, which both derivations and `w` take and which the
  spend record names only by `changeIndex`: from the leaf pages (`poolLeaves`), where the same transaction wrote
  it, in the same read (the pool SDK's "a read's own pages are whole"); the credit record and the tax record
  (the taxed page, ZPX-0012); and, to re-open an envelope, its bytes (the taxed page) and the recipient's KEM
  key at the recorded version, because PTX-0011's coins take `keccak256(kemPk)`: `paymentKemAt(recipient, 1,
  version)`, read for every envelope-bearing entry of the read whatever the wallet has cached (ZPX-0012). With these it hashes the record, unmasks the memo with `nsec` and rebuilds
  `seedPay` with `ask`: its seed and state, nothing else. **No read of this set is chosen by a match**
  (ZPX-0012's read rule). **The envelope re-opens when the key state holds at the recorded version is the key
  it was sealed to**, which on one history of the chain is always. The one case where it is not is part 1's
  [ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005): a retry that sealed to the key of its kept record
  after a reorganisation replaced that record at the same version. A wallet restored from the seed then
  recovers the split, the parties, the class and `payId` as always and reports the reference as unavailable:
  PTX-0043's accepted limit. The
  wallet that still holds the kept record re-opens it, and the recipient opens it only with the replaced key's
  secret (else it matches by `payId` against its own invoice).
- No Zether key and no note secret is applied to anything a third party chose: the envelope's reader uses its KEM
  key (PTX-0011); the memo's reader unmasks its own note's record.

*Tests:* `envelope.json` rows with family 1 and the pool seed; `zether-pool` `tax_split_memo_roundtrip`,
`tax_split_memo_checked_against_wmemo` (a memo whose three values do not sum to `w` is shown as "no split"; a
mutant that skips the comparison turns it red), **`tax_mask_per_record`** (one note, two attempts with an equal
change, `w` and `fee`: (a) two splits: two masks, and the XOR of the two memos differs from the XOR of the two
plaintexts; (b) one split under two fresh `s`: two masks; (c) two splits under the test seed that repeats `s`:
two masks; (d) one complete record twice (one split, one `s` and, with the auditor copies, the same `t_j`): one
memo, byte for byte; (e) one split and one `s` with the copies under other `t_j`: another record, so another
mask, and both memos open to the one split. A mutant whose info ends at `changeLeaf` gives one mask in (a) and
(c), and the test then reads `N₁ XOR N₂` from the two memos, which shows what the rule protects. The same cases
for `seedPay`, and two more: one record with two values of `kemVersionPayee`, and with two of `kemVersionTax`:
two seeds each),
`tax_seeds_per_attempt` (two attempts with two changes: two seeds and two masks), `tax_memo_label_apart` (the
mask differs from `seedPay` and from the `wMemo` mask), **`tax_envelope_seed_not_from_nsec`** (a `CREATOR` note:
a reader that holds `ρ`, the label and every public word and not `ask` derives another seed, and its coins do not
open the envelope; the control with `ask` re-opens it; a mutant with `ikm = nsec` lets that reader read `payNo`
and turns it red), `tax_recover_from_pages` (the payer's split and envelope from its seed, an empty cache and the
read set above; the spend and its change leaf on two different leaf pages; a zero change; a missing leaf word:
the line waits as the built walker does and nothing is guessed; after the payee published a newer KEM version,
the recorded version is used and the envelope re-opens; **the reorganisation case, part 1's
`ztax_envelope_reorg_replaced_key` on this route:** the envelope was sealed to key `A` at version 7 by a retry
that read nothing, and the pages' reader serves `B` at version 7: the recovery returns the split, the parties,
the class and `payId`, and the reference as unavailable, with no `payNo`, while the wallet that holds the
kept record re-opens it; the control with `A` still in state re-opens from the seed; a mutant recovery that
reports a `payNo` without the open succeeding turns it red), **`tax_seed_custody`** (a group UA with two
participants: the spending participant's `ask` rebuilds `seedPay`, the depositing participant's seed does not; a
full view key, with `ak` and `nk` and no `ask`, unmasks the split and does not rebuild `seedPay`; mutants that
take the depositing participant's branch, that leave `kemVersionTax` out of the info, and that read the latest
KEM version at recovery each turn a case red); `PoolWithdrawTax.t.sol` `test_splitMemo_alteredByRelayer` (`BadProof`), `test_envelope_*` as PTX-0011;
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
    bytes calldata envelopePayee, bytes calldata envelopeTax,
    bytes calldata splitMemo,                // 24 B
    ZetherPoolDelivery calldata delivery, ZetherPoolAuditorLink calldata link,   // as mtxPoolWithdrawHidden
    bytes calldata proof
) external;
```

`ZetherPoolPayWithTax`: `chainUid`, `root`, `aspRoot`, `nullifier`, `changeLeaf`, `wMemo`, `relayer`, `fee`,
`validUntilBlock` (the hidden withdraw's words without `recipient`); `payee`, `taxAccount`, `feePayee`;
`taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor`; `payId`; `kemVersionPayee`,
`kemVersionTax`; `taxClass`. `envHash` is computed by the contract and is a member of the context, not of this
struct (ZPX-0003): nothing the contract hashes is taken from calldata as
a hash. The types of the terms, the class, `payId` and the versions are part 1's
([ZTX-0021](2026-12-22-zether-taxed-payment.md#ZTX-0021)). Every point is a named `G1`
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
2. The class (live) and the terms against state;
   `taxAccount = taxAccountOf(payee)` (`TaxAccountMismatch`); the fee
   words with a fee leg (`FeeFloorMismatch`), 0 without one.
3. Parties: `payee`, `taxAccount` and a non-zero `feePayee` registered Zether UAs (`AccountNotRegistered`),
   pairwise distinct (ZPX-0007), their keys read by `keyOf`; the relayer rules of ZAP-0020 (2)
   (`FeeWithoutRelayer`, `PoolPayee`).
4. `nullifier`, `changeLeaf`, `wMemo` `< r` (`NotAField`); `changeLeaf`, `root`, `aspRoot` as ZAP-0020;
   `nullifiers[nullifier] == 0` (`NullifierSpent`); `delivery` and `link` as ZAP-0020 (6).
5. The auditor copies by `auditorMode` (`PoolAuditorCopy`); on a token with an auditor key no leg's key is that
   key, with the copies or without them (`AuditorKeyAsParty`, part 1's ZTX-0022 step 3; the pool names no
   auditor, [ABS-0009](2026-12-24-auditor-by-sender.md#ABS-0009), so the key is the shared auditor's); `dW ≠ O`, `cCpW ≠ O`
   (`BadCredit`); `splitMemo` 24 B and the envelopes (`BadPayload`, `PayEnvelopeLength`,
   `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`).
6. Regulated hooks: the relayer's as ZAP-0020 (7) and `_regFeeTo`. **The credits, per party, one rule with
   part 1** ([ZTX-0022](2026-12-22-zether-taxed-payment.md#ZTX-0022) step 1, PTX-0033): the tax account and a
   non-zero `feePayee` take the fee-leg seat (`FeeRecipientFrozen(ua)`, `Denied(ua)`, `NotEligible(ua, 0)`; the
   kinds carry no allow list); both are public names of this entry, which has no decoy, so a refusal names
   nobody hidden. The payee takes a shielded credit and is not read, as a hidden withdraw's recipient
   (CTR-GOV-0017, ZAP-0047). Ruled for the three routes (owner 2026-12-22: R22 of the PQZ spec, Z-R12 of part 1).
7. `ctx`; the PLONK proof under the token's
   hidden-withdraw key (`BadProof`, `PrecompileMissing`); the auditor link's Σ under this entry's digest
   (`BadAuditorLink`, ZPX-0003); the taxed link with the range proofs (`BadTaxSigma`); the opening proofs
   (`BadOpeningPok`). Every credit and link point is read as part 1 reads its points (ZTX-0022 step 6): the
   canonical 128 B encoding, on the curve and in the subgroup, each through the MSM, a zero-weight one too,
   else `BadPoint`.

The entry has no gas, block or width condition on any form (ZPX-0014). *Tests:* `PoolWithdrawTax.t.sol` one
negative per check with the state hash unchanged, each beside the passing control; **`test_creditSeats`** (part
1's test on this entry: the tax account and a hidden-fee payee each frozen, denied and not eligible after they
were set: refused by name before any verify, the nullifier unspent; a payee in each state: lands; mutants: a
seat removed lands its three cases, a seat added for the payee turns the payee cases red);
`test_auditorKeyAsParty_withoutCopies` (part 1's, on this entry);
`test_auditorOptional_bothChoicesLand`; `test_paused_refused`.

<a id="ZPX-0012"></a>**ZPX-0012 — Effects and storage: note handling as the hidden withdraw; every ciphertext,
envelope and memo in state; every reader from state.**

- **The note side, ZAP-0063 unchanged:** `nullifiers[nullifier] = (4, changeIndex, 0, fee)` (kind 4, a taxed
  hidden withdraw; the plain one is 3), `withdrawMemos[nullifier] = wMemo`, `spends` appended, `changeLeaf`
  inserted, the delivery record, the auditor link record, `fee·shieldScale` from `SHIELD_POOL` to `relayer` and
  `totalShielded −= fee`. The credits move no units (ZAP-0014): `N`, `T`, `F` stay shielded.
- **Credits:** per leg `pending_j += (c_j, dW)`, `pendingSeq_j + 1`.
- **The credit record** is one `R_w` per leg in leg order (`Y_j ‖ c_j ‖ dW ‖ cA_j ‖ dA_j`, 640 B each: 1,280 B
  or 1,920 B), by SSTORE2 on every token (one stored form, as part 1's ZTX-0020), with its `keyEpoch`. **It has a
  store entry of its own, `poolTaxCredits[nullifier]`, appended to the pool's store, and is not written under
  `poolCredits`:** the built `poolCredit` decodes one five-point `R_w` from that entry, and given a longer record
  it would return leg 0 as if it were the withdraw's one credit. `V_j`, the link and the range proofs are proof
  material and stay in calldata. The credit record and the tax record below are written once, at the landing
  that spends the nullifier, and no other entry writes either.
- **The tax record** (new; the pool's store, appended), its named fields as the taxed page returns them:
  `taxClass` (1 to 16), `feeLeg`, `auditorOn`, `envelopePayee`, `envelopeTax` (present or not), `payee`,
  `taxAccount`, `feePayee`, `payId`, `splitMemo` and the address of the envelope data
  (`[env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖ be8(kemVersion_1)]`, SSTORE2, told apart by the flags, never by
  length). The parties are stored because the pool has no sender memo that names them. The record holds the
  class and not the words the class had, with part 1's reader rule
  ([ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023)).
- **Pages: the built views keep their types and their answers' shape; the taxed records have a page of their
  own.** `ZetherPoolLib` is not edited. (1) For a kind 4 spend `poolSpends(from, n)` (ZAP-0066) returns, in the
  built struct, the nullifier, its record with kind 4 and `wMemo`, an all-zero `credit` and the auditor link
  record; `poolCredit(nf)` returns all zero for it. (2) **`poolTaxedSpends(from, n)`**, a new declared view whose
  body is in `ZetherPoolTaxLib`, over the same ordered positions and under the same page bound: for a kind 4
  position the credit record (its bytes, `keyEpoch` and that epoch's auditor key), the tax record and the
  envelope data; for any other position an empty element. (3) `poolTaxed(nf)` returns that element for one
  nullifier. No index keyed by a receiver's UA is written: a reader of the pool walks the ordered pages, which
  name nobody (ZAP-0056). **`poolTaxed(nf)`, as `poolNullifier(nf)` and `poolCredit(nf)`, serves values already
  public in a job (a relayer's check) and never a wallet's recovery** (ZAP-0066): a read keyed by a wallet's own
  nullifier tells the node which taxed purchases, each with a public seller, are that client's (ZAP-0099), which
  is the buyer this route hides.
  **Changed (owner 2026-12-27; BUILT with the payment-from-state round, UNAUDITED ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md))):** each credited leg writes the receiver's credit index with
  the nullifier, so a receiver finds a pool payment from its own credits and "no index keyed by a receiver's UA" no
  longer holds ([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007),
  [ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)). The word shows nothing this record does not: the record names
  the three receivers under the nullifier. A receiver's read by a nullifier found in its own UA's index shows a node
  only that the reader follows that UA; the buyer's wallet still reads pages only, as above.
- **The read rule of a scan** is the pool SDK's "what a scan may read", unchanged and applied to the new page: a
  wallet reads `poolTaxedSpends` for the same positions and in the same call as `poolSpends` and `poolLeaves`,
  whatever it holds. **What a reader fetches beyond the pages is a function of the pages' public content,
  never of a match and never of what the wallet holds.** A wallet that re-opens envelopes calls
  `paymentKemAt(recipient, 1, version)` for **every** kind 4 entry of the read that carries an envelope, once per
  envelope (the recipient and the version are in the page), or for none. **A read's calls go out side by side,
  so their order is not fixed and nothing may rest on it** (review row C3-3): what is fixed is the set, one
  call per envelope by recipient and version, a recipient asked again for each, and the order in which they
  are issued never depends on which entries are the wallet's own, on what it holds or on what it could open. It
  fetches nothing on account of the entries whose nullifier is its own, **and it skips no call because the record
  is in its cache**. A payer holds its seller's record from the build and a wallet restored from the seed holds
  none: a skipped call would mark exactly that client's purchases. The cache (part 1's
  [ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)) saves the check of a record and never this read, and
  a cached key re-opens an envelope only after the returned `kemPkHash` and bytes equal the entry's. **The
  calls are sent whole before any check a cache can save:** every `paymentKemAt` call of the read is issued,
  and answered or failed, before the wallet verifies a record's signature, looks into its cache or opens an
  envelope. No request waits on a verification, so the time of a request is the same for a
  wallet with a warm cache and for one with none (the pool SDK's rule covers "the time it sends them",
  ZAP-0078). These calls
  are keyed by a recipient the page names, not by the reader, and they are the only reads of a recovery beside
  the ordered pages and the views keyed by the reader's own UA. The envelope bytes come in the page.
- **Below a checkpoint** the kept spend entry stays the built three words (`nf`, its record, `wMemo`). They
  still tell a wallet that a note it finds later (a waiting line, an imported opening, a delivery key that
  became usable) was spent, by kind 4, with its total `w`, and its change is followed as today. The taxed detail
  of such a spend (the split, the parties, the reference) is not kept and **is not read for that note**: it
  comes with the next reread from position 0 that one of the SDK's public causes makes, or with a whole replay
  from position 0 that the user asks for by name, which is the read of a fresh wallet and tells a node nothing
  more. Until then the spend is shown as a taxed payment whose details are not recovered. Keeping the taxed page
  below the checkpoint was weighed and not taken: 1.5 to 5.5 KB a taxed spend, for every reader of the pool
  (decided as applied, P6).
- **Every built reader gets a kind-4 branch, and none treats kind 4 as kind 3.** The line walker (`ua-rs`
  `wallet/pool/recover.rs`) follows a kind 4 spend as a kind 3 one on the note side: `w` from `wMemo` with the
  change's leaf word, the change `v − w − fee`. A credit of a taxed spend is read per leg from the taxed page: a
  reader's credit is the leg whose `Y_j` is its key, and its amount that leg's value under its Zether key. **The
  built fallback is not extended:** without the Zether key a kind-3 credit takes the spend's `w` from the
  reader's own line, and a taxed spend's `w` is the sum of the legs, so a leg read without its key is `unknown`
  and never `w` (a payer that pays itself a leg would otherwise be shown the whole split as one credit).
  `unknown`, `unverified` and `above bound` keep their meaning, per leg. **The split a payer's recovery shows is
  the payer's word, not a checked amount** (review row R4-13): `N`, `T` and `F` come from the split memo the
  payer wrote (ZPX-0009) and the chain proves their sum `w` alone, so they are `unverified` whatever is known
  of the note, and `unknown` when they do not sum to `w`; a leg's checked amount is what its receiver opens
  under its own key. The auditor reader (`zether-prover`
  `state.rs`) returns one copy per leg with its `keyEpoch`. **An older wallet** refuses kind 4 on a line it
  follows (`Error::Argument` today), which would leave a partial balance: a token whose catalogue row names the
  taxed entry is opened only by a release that lists it. The SDK compares the token's release with its own
  supported list before any scan and stops with `POOL_RELEASE_UNSUPPORTED`, the checkpoint untouched and no
  balance shown.
- **When a taxed payment has landed** (the pool SDK's "when an operation ends", ZAP-0077, with a row for kind 4).
  **Landed** when the nullifier is in the `poolSpends` pages with kind 4 and that attempt's `fee`,
  `leaves[changeIndex]` is the change leaf it proved, `withdrawMemos[nf]` its `wMemo`, and the taxed page holds
  its credit record byte for byte, its `splitMemo`, `payee`, `taxAccount`, `feePayee`, `taxClass`, `payId` and
  its envelopes (and, with an in-pool change, the delivery record it sealed). A credit record is one build's, so
  a taxed attempt is named alone; two attempts that differ in `relayer` only leave one record and are both
  named, as for kind 1. **Consumed** when the nullifier is there with another kind, or with any of these values
  of none of its attempts (another device's payment, a ragequit ahead of it). All from the ordered pages at a
  final block, none keyed by the note.

| Reader | Path, all in state |
|---|---|
| Payer (recovery from its seed) | `poolSpends`, `poolLeaves` and `poolTaxedSpends` pages from its last position → the spends whose `nf` is the nullifier of one of its notes, **compared locally** (kind 4) → the spend page's `wMemo` and the leaf page's change leaf → `w`; the taxed page's tax record → the parties, class, `payId`, `splitMemo`; its credit record → `recordHash` → `N`, `T`, `F` (ZPX-0009); its envelope with `seedPay` and the recipient's KEM key at the recorded version; the change note as today. No view keyed by a nullifier, a label or a note is called |
| Payee | `poolTaxedSpends` pages from its last position → the entries whose `payee` is its UA → leg 0 of the credit record → `N`; `payId`, `taxClass`; the envelope of role 0 |
| Tax account's holder | the same by `taxAccount` → leg 1 → `T`, the seller; the envelope of role 1 |
| Fee payee | the same by `feePayee` → leg 2 → `F` |
| Auditor | `poolTaxedSpends` → each leg's copy with its `keyEpoch`; `poolSpends` → with the auditor link, the deposit's label as today |

A receiver on a token with the pool runs this walk beside part 1's walk of its own `pendingSeq`: a credit from
the pool has no entry in `taxedCreditAt` (ZTX-0023).

- **A source of the landing for every word a setter can change** (part 1's ZTX-0023, PTX-0034): the terms in
  `ctx` are the named members of `p` in the transaction's calldata, since state keeps the class id only; the tax
  account and the fee payee are in the tax record; the auditor key is the one of the credit record's `keyEpoch`;
  `envHash` is recomputed from the stored envelopes; the public `fee` is in the nullifier record. A rebuild of
  `ctx` reads none of them from the value in force now (`test_pastCtx_rebuilt_afterEverySetter`: part 1's test
  on this entry, the rebuilt digest equal to the public input under which the proof bytes of that
  transaction's calldata verify. The pool stores no proof, as for every withdraw, and `ctx` holds no account, so
  nothing a rebuild reads moves with a later spend: the case is run again after a second taxed withdraw of the
  change, and a rebuild that reads a term in force now turns it red).
- **Events:** `PoolPaidWithTax(nullifier, payee, taxAccount, feePayee, relayer, fee, changeIndex, payId,
  taxClass)`, no amount but the public fee; no reader needs it. Every field is in state but `relayer`: the
  nullifier record holds none, as for a plain withdraw (the pool SDK's "attempts the record cannot tell apart"),
  and this spec adds no word for it; who was paid the public fee shows in that account's public balance.

*Tests:* `PoolWithdrawTax.t.sol` `test_noteSide_asHiddenWithdraw` (the nullifier record but its kind, `spends`,
the change leaf, the root ring and `totalShielded` after a taxed withdraw equal those after a plain hidden
withdraw of the same note with `w = N + T + F`), `test_credits_eachLeg`, `test_creditRecord_perLeg`,
`test_taxRecord_fields`, **`test_reads_recoverWithoutEvents`** (after a payment of form `(1, 1)` with both
envelopes and one of form `(0, 0)`, with no log read, each of the five readers reaches its objects by the
ordered pages, reads keyed by its own UA and, for the envelopes, `paymentKemAt` of the recipients the page
names, the payer among them; the same reads again after the class is
changed and after it is retired give the same objects and class ids; mutants: the tax record unwritten, the
parties unwritten, `splitMemo` unwritten, the page answering without the tax record: each turns its reader red),
`test_envelopes_toldByFlags`; `ua-rs` **`zpool_tax_recovery_pages_only`** (a recording reader: the payer's
recovery and each receiver's walk call the ordered pages, views keyed by the reader's own UA and
`paymentKemAt` of the recipients the page names (every envelope-bearing entry, or none), and never
`poolNullifier`, `poolTaxed`, `poolCredit` or `poolAuditorLink`; the recovered split, parties and envelope equal
the ones sent; a mutant recovery that asks `poolTaxed(nf)` turns it red); `PoolViews.t.sol`
**`test_mixedPage_kinds1to4`** (a page holding kinds 1, 2, 3 and 4, both leg counts and both auditor choices:
`poolSpends` answers every position in the built struct, kind 4 with an all-zero `credit`; `poolCredit` of the
kind 4 nullifier is all zero; `poolTaxedSpends` answers the kind 4 positions and is empty elsewhere; the built
`poolSpends` answer for the kinds 1 to 3 positions is byte-identical to the one before this entry existed; a
mutant that writes the taxed record under `poolCredits` makes `poolSpends` return leg 0 as a credit and turns it
red); `ua-rs` **`zpool_tax_recover_mixed_history`** (kinds 1 to 4 on one line; a payer whose own account is the
payee: with the Zether key the credit is `N`, without it `unknown`, never `w`; a mutant that extends the kind-3
fallback reports `N + T` and turns it red; the auditor reader returns `M` copies), `zpool_tax_old_release_refused`
(a reader whose supported list lacks the release: `POOL_RELEASE_UNSUPPORTED` before any page is read, the
checkpoint unchanged, no balance), **`zpool_tax_recovery_trace_equal`** (a recording node; **run with empty caches, and again with
unequal warm ones**: the wallet that built the payment and holds its seller's KEM record, a wallet restored from
the same seed that holds none, and one that holds the records of other sellers. The requests of a recovery,
compared as a sorted list, are the same for all three, and the same for a wallet that owns a taxed spend with an envelope, for
one that owns none, and for one whose envelope fails to open; `paymentKemAt` is asked for every
envelope-bearing entry of the page, or for none. **The page of the test holds an entry with both
envelopes and two entries to one recipient at one version:** the asserted list is the calls by recipient and version, sorted, one
per envelope, the repeated recipient asked twice.
**With a test hook that delays every signature verification** by longer than the whole read: in the ordered log
of requests and verifications every request precedes the first verification, for the cold wallet as for the warm
one. Mutants, each turning it red: one that fetches
the KEM record for its own spend only; one that skips the call for a record it has cached, which passes the run
with empty caches and fails the warm one; one that verifies each uncached record before it sends the next call,
whose order of calls is right and whose log is not; one that asks a repeated recipient once), **`zpool_tax_late_note_below_checkpoint`** (a delivery key made usable after the checkpoint
passed a taxed spend: no read is made for the note, the spend is shown without its details, and the trace equals
that of a wallet with no such note; after the named replay the split, the parties and the reference equal a
fresh recovery's and the trace equals a fresh wallet's; a mutant that rereads the spend's page turns the trace
red); SDK **`zpool_tax_landed_predicate`** (a first attempt that lands after its timeout is landed and named;
another device's taxed spend of the same note to another seller with the same `w`, `fee` and change value is
consumed; a ragequit ahead of it is consumed; a mutant predicate that compares the nullifier, the fee and the
change alone calls the second one landed); `PoolInvariant.t.sol` with taxed withdraws in the sequence
(`balanceOf(SHIELD_POOL) == totalShielded·shieldScale`; no nullifier spent twice); the layout pins name the
two appended mappings (the tax record and `poolTaxCredits`).

<a id="ZPX-0013"></a>**ZPX-0013 — Placement.** New code in new units; nothing built grows but the token's
forwarders, and no built view changes its type.

| Unit | Holds | Size |
|---|---|---|
| `ZetherPoolTaxLib`, a linked external library beside `ZetherPoolSpendLib` (22,551 B today [measured]) | the entry's body: checks, `ctx`, effects, the tax record and `poolTaxCredits`; the views `poolTaxedSpends` and `poolTaxed` | [estimate] 12 to 18 KB; to measure |
| `ZetherPoolTaxVerifier`, stateless, the release's dependency at position 6 (part 1's [ZTX-0025](2026-12-22-zether-taxed-payment.md#ZTX-0025)) | the taxed link, the range list, the fold; calls part 1's inner-product verifier and generator stores | [estimate] 8 to 14 KB; to measure |
| The pool's PLONK verifier, verifying keys, `PoseidonBls`, `ZetherPoolLib`, `ZetherPoolSpendLib` | unchanged | 0 |
| The token's pool module | three declared forwarders: the entry and the two new views | [estimate] + 1 KB; to measure |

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
- **L3 `ua-rs` (SPECIFIED):** `wallet/pool` gains the taxed withdraw beside `withdraw.rs` (the hidden withdraw is its `Hidden` payout; `hidden.rs` is the hidden deposit): note selection as today,
  the build, the recovery path of ZPX-0012 for a payer (the ordered pages only), and the receivers' page walk;
  it maps the invoice's rate or tax amount to a live class, or takes the class its caller names, and never picks among several (PTX-0015's `TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE`, `TAX_NO_MATCHING_CLASS`; part 1's `ztax_invoice_class_match` runs on this builder too); it signs nothing for the payer (the entry is unsigned) and checks an invoice's signature, when it has one, in the wallet only; it reads the tax account, the auditor key, the keys and the KEM versions
  under ZTX-0005 before any draw, checks every leg's key against its UA (ZPX-0004) and a KEM record before it
  seals to it; its readers have the kind-4 branches of ZPX-0012. `clientkeys`:
  the `ctx` digest, the rule evaluation, the envelope. The other `ua-*` bindings: PLANNED with their rounds.
- **L4 SDK (SPECIFIED; the two calls and `zpool_tax_confirmation_gate` are built at `0cafbfc68`,
  `clients/scaas-sdk/src/confidential/pool_tax.rs`, UNAUDITED):** two calls make one payment, as from a balance
  ([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)). `zether_anon_tax_review` takes the note, the payee and
  the amounts or the invoice; it reads, proves nothing, and returns what the payment will do, what changed since
  the last review, and a word. `zether_anon_tax_pay` takes the same request and that word and builds only what
  was shown: with another word, or when a new read is due, it is `TaxReadUnconfirmed` and nothing is proven. A
  retry is the same two calls under the same payment id and joins the attempts that may still land. The built
  payment is sent by `submit` to its gateway, or from the user's own account by the linked submit on the
  confirmation that names it. One made for the own account,
  with no relayer, no public fee and no hidden fee leg, is ZAP-0059's rule
  ["The own account"](2026-11-30-zether-anonymity-sdk.md#own-account) (BUILT). **It is a withdraw of the pool SDK
  and takes
  that SDK's rules whole** (ZAP-0052, ZAP-0059, ZAP-0075): submission through a relayer by default, a direct
  send only as the user's named choice, the newest root, the expiry rule, and the confirmation gate before any
  proof, which is the review's word.
  It reads the terms under ZTX-0005 and takes the live class the seller's invoice maps to, or the one the caller
  names (ZPX-0008). **Before anything is proven the review shows, and the user approves by its word:** `N`, `T`,
  `F`, the public fee and its
  relayer; the class, its mode and bounds; the seller and the tax account it resolved; the change: its amount
  and, under `CREATOR` or with an in-pool delivery, who receives it; whether the auditor copies and the auditor
  link are carried and what each gives the auditor (§6.1); each envelope's recipient and version; whether the
  invoice was signed and its signature verified; for a direct send, that the sending account is
  publicly linked to this purchase from this seller; what §6.2 says the payment makes public, with its warning
  when few deposits can have funded it. **A change of any of these on a rebuild** (a new fee quote, a changed
  class or account, another root that moves the change) **has another word and is approved
  again**; the rebuild takes the seller's
  side from the pending record and reads it again only under part 1's refresh rule
  ([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005): the one list of refusals, this route's verifier
  refusal on a replaced auditor key among them; §6.2), the deposit warning is computed again from the kept
  deposit data whenever a public term of `D_min` moved (§6.2), and the checked comparison of the
  change is repeated. It warns before it pays a `payId` its own record holds as paid on either route, decides
  the fit (ZPX-0014) and submits. Its reads before a payment are those §6.2 lists, none keyed by a note, a label
  or a nullifier. Its `prepare` and its review quote make the same requests whether or not the note covers the
  payment ([OPL-0007](2026-12-08-confidential-op-lifecycle.md#OPL-0007)). A receiver's call walks the pages. No gas figure in code. *Tests:* SDK
  `zpool_tax_confirmation_gate` (a cancel at the gate: zero proofs and zero sends; a new quote that changes `F`
  and with it the change: a second approval is asked for; a direct send without the named choice: refused; a
  `CREATOR` note: the change's recipient and amount are in what was shown; a mutant that proves before the gate
  turns the first red).
- **L5 to L7 (PLANNED):** screens with their own rounds; they depend on the two SDK calls only.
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
auditor copies) and its envelopes; the circuit the token uses
(which of the eight hidden circuits: ragequit mode, association, the auditor link); the delivery; for each
credited account the occupancy of the slots its credit writes, as part 1's ZTX-0030 reads it (never credited, a
`pending` that holds points, or just rolled over, where the points were deleted and `pendingSeq` stayed); a
public fee of 0 or not. Two payments of one form can so fall on both
sides of a limit. It refuses `TX_EXCEEDS_CHAIN_LIMIT` with the figures and the limits and names the forms that fit; the node
refuses by the same name from its own read. **At a retry the occupancy is the kept record's** and is not read
again (a fee payee with none recorded: the dearest row, ZTX-0030);
it can move with no refusal (a rollover, a credit), so the node's own read is the guard and its refusal
of a payment that fits by the record is a changed value of the refresh rule (ZTX-0030's last bullet, on this
entry). By today's estimate the dearest form (T2 within bounds with fee (d))
is over a cap of `2^24`: it is specified, built and tested like every other form, lands on a chain whose cap
holds it, and is refused at send time, by name, where the cap does not.

*Tests:* SDK `zpool_tax_fit_capRead` and `zpool_tax_fit_blockRead` (the dearest form against two local chains
that differ in one limit: refused with the prover never called, and built and landed),
**`zpool_tax_fit_paymentAtTheBoundary`** (a cap set between the regular gas of one form with and without the
auditor link; a block gas limit set between a payment to receivers credited
before and the same payment to new receivers, and one set between a payment to a receiver whose `pending` is
occupied and the same payment right after that receiver's rollover: in each pair the first is built and lands,
the second is refused before any proof; a mutant that decides on the form alone builds the second, which the
chain refuses, and so does one that prices a credit by `pendingSeq ≠ 0`), `zpool_tax_fit_retry_after_rollover`
(part 1's `ztax_fit_retry_after_rollover` on this entry, the tax account rolled over between two attempts: the
retry reads nothing, the node refuses with zero sends, one new read, then the refusal before any further proof;
its control, its added fee payee and its mutants as there); node
`zpool_tax_exceeds_chain_limit`; `PoolWithdrawTax.t.sol` `test_noGasCondition_inEntry` (the dearest form lands
under a cap and a block limit that hold it). Mutants as ZTX-0030's.

<a id="ZPX-0015"></a>**ZPX-0015 — The node relays on public words only.** One row for the entry on contract kind
`zether` beside the pool's rows (ZAP-0057), equal to ZAP-0084's table in both directions; args from the named
fields of ZPX-0010, every decode bounded
by length and depth; a direct send from a lane key, never the mesh. The node holds no Zether, KEM or note secret
and decrypts nothing ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); the operator reads a hidden fee in its
wallet after inclusion.

- **Admission: one rule over both fee parts, counting only what is payable to this node.** For this entry it
  takes the place of "the public `fee` at the quote" (ZAP-0057, NODE-JOB-0030). It is PTX-0040's one sum,
  converted once, with this route's two parts and names: its `pub` is the entry's own `fee` word to `relayer`
  alone; where PTX-0040 refuses a fee leg to another UA, here that part counts 0, as the floor does on
  every route under a rule that names no `hidden_fee_ua` (PTX-0040). In token base units:

  ```text
  paid      = (fee × shieldScale   if `relayer` is this node's fee recipient, else 0)
            + (floorBase           if `feePayee` is this node's `hidden_fee_ua` for the entry, else 0)
  floorBase = (feeFloor + ⌊feeRateLo·minAmt / 10^6⌋) × shieldScale      (the words in force, PTX-0040)
  ```

  **The units, named once.** `fee`, `feeFloor` and `minAmt` are shielded units, the entry's words. `paid` and
  `floorBase` are **token base units**: one multiplication by `shieldScale` for each part, as written above, and
  none elsewhere. A fixed minimum of the fee file (`min_amount`, `amount`) is in token base units. A gas quote is
  in **native base units**, and `rate` is native base units per token base unit (NODE-JOB-0037). The job is
  taken by the state of the entry's fee rule as NODE-JOB-0037 resolves it, with **one conversion, made once, on
  the sum**:

  | The entry's rule | The job is taken when |
  |---|---|
  | no charge (`"0"`), or no policy | always, with neither part |
  | a fixed minimum `m` | `paid ≥ m` |
  | converted | `⌊paid × rate⌋ ≥ quote`, the built conversion and its rounding |

  Else `POOL_FEE_BELOW_QUOTE` with zero sends. `paid` is never compared with a native quote without `rate`, and
  the two parts are never converted or rounded apart. **The ends of a converted rule:** a quote of 0 is met by
  every job, `paid = 0` included. A `rate` of 0, which the fee file accepts, converts every `paid` to 0 (the
  built check is `paid × units ≥ quote × per`): with a positive quote no payment is enough, every job is
  `POOL_FEE_BELOW_QUOTE`, and no minimum is announced for the entry. *Worked example at a scale other than 1:* `shieldScale =
  100`, `rate = "5/10"` (half a native base unit per token base unit), a gas quote of 75 native base units.
  `fee = 1` and no leg: `paid = 100`, `⌊100 × 5/10⌋ = 50 < 75`, refused, although 100 is above 75. `fee = 2`:
  `paid = 200`, `100 ≥ 75`, taken. `fee = 1` with a fee leg to this node's UA, `feeFloor = 1` and
  `⌊feeRateLo·minAmt / 10^6⌋ = 0`: `floorBase = 100`, `paid = 200`, taken. The admission threshold is
  `⌈75 × 10 / 5⌉ = 150` token base units; `paid` moves in steps of `shieldScale`, so the least `paid` that
  passes here is 200. *And a case that only one conversion on the sum passes:* `shieldScale = 100`,
  `rate = "5/1000"`, a quote of 1; `fee = 1` with a fee leg to this node's UA whose `floorBase` is 100:
  `paid = 200`, `⌊200 × 5/1000⌋ = 1 ≥ 1`, taken, while each part converted alone is `⌊100 × 5/1000⌋ = 0` and
  0 + 0 would refuse it. A part payable to another address
  or UA counts 0: a hidden fee to a UA the node does not name, or on a node that names none, adds nothing, and
  the job is priced on its public fee alone. An entry that resolves to no charge (`"0"`), or an operator
  without a policy, is relayed with neither part: free relay stays. The hidden `F` is never read; `floorBase` is
  the least the leg can hold. **A node that names a hidden-fee UA and no `fee_recipient`** takes this entry on
  the hidden part alone: ZAP-0093's refusal of a charged pool entry on a chain whose `fee_recipient` is unset
  applies to this entry only when the node names no hidden-fee UA either. The public part then counts 0, and the
  job carries `relayer = 0` with `fee = 0` (`FeeWithoutRelayer` otherwise). **The announce** (ZAP-0089) gains for this entry `fee_min.pay_with_tax`, the
  admission threshold, a decimal string in **token base units** (`"0"` where no
  fee is charged; the fixed minimum; for a converted entry at a rate `units/per`, `⌈quote × per / units⌉`, a
  value that moves, `"0"` at a quote of 0, and **no key at all** when `units = 0` and the quote is positive, as
  ZAP-0089 announces no minimum for an entry it cannot take; the wallet picks `fee`, in shielded units, so that
  `fee × shieldScale` plus the floor part that counts reaches it), and `hidden_fee_ua`, the value the entry
  resolves to or 32 zero bytes when it names none (then only the public part counts): a wallet binds `relayer`,
  `fee` and `feePayee` from it before it proves.
- **The fee file's key `hidden_fee_ua`** (new; the one definition for the three taxed routes: PTX-0040's "the
  operator's hidden-fee UA" and part 1's ZTX-0031 read this key). *Where:* a token's table, `default` or a
  function's entry of the fee file, beside `rate` and `min_amount` (NODE-JOB-0037), whose list of fee settings
  gains it; today's loader refuses the key as it refuses any unknown one. *Encoding:* a string of `0x` and 64
  hex digits, the UA; it is a public account id and no secret. *Unset:* the node names no hidden-fee UA for
  that entry. *Inheritance:* as every fee setting: a function's entry without it takes its token's value, and
  the entry is resolved by NODE-JOB-0037's order (the function under the token, the token, the function under
  `default`, `default`). *At load:* any other shape, and 32 zero bytes, are `RELAY_FEE_CONFIG` with the
  table's name. The UA is not looked up at load (an EVM chain's tokens are not a static list): a UA that is
  not a registered Zether account makes every job that names it fail its simulation (`AccountNotRegistered`),
  so it earns nothing and takes nothing wrongly. *Read by:* the admission above, for the function
  `mtxPoolPayWithTax` under the job's token, and the announce's `hidden_fee_ua`, both from the one resolved
  value.
- **Gateway and identity.** NODE-GW-0003's list of unsigned Zether entries and ZAP-0090's table gain
  `mtxPoolPayWithTax`: door A takes it as a `call` job in `~gateway`; its `intent_id` is the EIP-712 digest of
  `ZetherPoolPayWithTaxCtx`, all 32 bytes before the reduction, computed by the node from the named fields (a
  client value that differs is `400 BAD_PAYLOAD`). **The door's fee-0 rule reads the counted payment, not the
  public `fee`:** for this entry the effective fee of NODE-GW-0001 is `paid`. A job taken on its hidden part
  carries `fee = 0` and is no fee-0 job; one with `paid = 0` (an entry priced `"0"`, or parts payable
  elsewhere) stays under the fee-0 rule as ZAP-0089 has it for every unsigned job: a `private` chain takes it,
  a `public` one only under a sponsor policy. It claims its nullifier as a withdraw does, one live job of a
  nullifier across the four entries of class `first_spend` (NODE-JOB-0030): the two withdraws, this entry and
  the ragequit; it is settled by the same consumption read, draws on
  `pool_work_per_minute`, and takes its next origin generation by NODE-JOB-0022 as the withdraws do. Until the
  node's pool round builds that door, the gateway answers `POOL_INTAKE_NOT_BUILT` for it as for every unsigned
  pool entry.
- **Bounds and refusals.** The job's block bound is `p.validUntilBlock`, in `ctx`; nothing outside `ctx` can end
  the bytes earlier, since the contract takes no request. The job keeps both bounds of every pool job
  (NODE-JOB-0030): this block bound, and its own time bound `valid_until`, which ends a job that was never sent as
  "expired before submit". **A tax refusal seen in a simulation does not end the job
  by itself** (this replaces "a tax refusal is terminal" for the pool entry): NODE-JOB-0031's rule holds.
  `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch` and a seat's refusal can be lifted by a later
  block or removed by a reorganisation, so the job waits under `POOL_INPUT_STALE: <input>` and resumes if the
  input returns; it ends `dead` with `POOL_REPROVE` only on evidence at a **final** block that its bytes can
  never land: its block bound passed, or its class retired (an id is never reused). **A written nullifier is
  not on that list.** The settlement's order is NODE-JOB-0030's, unchanged: the job's own operation that
  succeeded is `mined`, and that comes first. Otherwise the row's consumption read, `poolNullifier(nf)` as for
  the withdraws, decides: a job whose nullifier was written by another operation (another relayer's copy,
  another device's spend, a ragequit) ends `consumed` (NODE-JOB-0031), never `dead` and never `POOL_REPROVE`. Whose spend it was
  is the wallet's landed predicate (ZPX-0012), not the node's.
  A journaled job ends only at its settlement. Never `dead` while
  a sent transaction may still land.
- **Operators' note:** one new entry; a hidden fee needs the operator's Zether account, named in the fee file
  by the new key `hidden_fee_ua`, or it counts nothing; two announce fields; `max_gas_per_tx` must hold the forms it relays (§7).

*Tests:* `scaas-node` `zpool_tax_relay`, **`zpool_tax_admission`** (a public fee at the quote and no leg: taken;
a public fee of 0 and a floor at the quote with `feePayee` ours: taken; each part below the quote and their sum
at it: taken; the same floor with `feePayee` another UA: `POOL_FEE_BELOW_QUOTE`; on a node that names no
hidden-fee UA the floor counts 0; `relayer` another address: the public part counts 0; a fee of 0 and no leg on
an entry priced `"0"`: taken; zero sends on every refusal; mutants that count a floor payable elsewhere, and
that ask the public fee alone to meet the quote, each turn one case red; **the worked example, at `shieldScale =
100` under a converted rule with `rate = "5/10"` and a quote of 75:** `fee = 1` refused, `fee = 2` taken,
`fee = 1` with a floor of 1 payable to this node taken, and `fee_min.pay_with_tax` announced as `"150"`; under a
fixed minimum of 150 token base units the same three answers; a node with a hidden-fee UA and no `fee_recipient`:
a job with `relayer = 0`, `fee = 0` and a floor that meets the rule is taken, and on a node that names neither
it is `POOL_FEE_BELOW_QUOTE`; mutants, each turning one of these red: one that compares `paid` with the quote
without `rate` takes `fee = 1`; one that leaves `shieldScale` out of the public part refuses `fee = 2`; one that
leaves it out of `floorBase` refuses the third; one that applies ZAP-0093's refusal whenever `fee_recipient` is
unset refuses the hidden-only job; **the single-conversion case, `shieldScale = 100`, `rate = "5/1000"`, a quote
of 1:** `fee = 1` with a `floorBase` of 100 payable to this node is taken, each part alone is refused, and a
mutant that converts each part apart and adds the results refuses the first; in the first example `"150"` is
asserted as the announced threshold and no `paid` below 200 passes; **the ends:** a converted rule at a
quote of 0 takes a job with `fee = 0` and no leg and announces `"0"`; `rate = "0"` with a quote of 1 refuses a
job of any `paid`, `POOL_FEE_BELOW_QUOTE` with zero sends, and the announce has no `fee_min.pay_with_tax` key; a
mutant that announces `⌈quote / rate⌉` by a division fails at the zero rate, and one that takes every job at a
zero rate turns the refusal red), **`zpool_tax_hidden_fee_ua_config`** (load, announce and admission in one run: a
fee file with `hidden_fee_ua` in the token's table loads; the announce carries that value; a job with that
`feePayee` and a sufficient floor is taken, and one with another UA counts 0; a function entry for
`mtxPoolPayWithTax` with another value overrides the token's in the announce and in the admission, and a
function entry without the key inherits it; no key anywhere: 32 zero bytes announced and the floor counts 0;
a value of 63 hex digits, one without `0x`, and 32 zero bytes: each `RELAY_FEE_CONFIG` at load, the node not
started. The control of the load case is today's loader, which refuses the key; mutants: an admission that
reads the token's value past a function's override, and an announce read from another source than the
admission's, each turn one case red), `zpool_tax_gateway_op` (`POST /v1/op`:
taken, with the context digest as `intent_id`; a second post under that id answers the stored row; a plain
hidden withdraw of the same nullifier while it is live, and a ragequit of it: each refused by the claim, and
each taken once the taxed job is terminal; a taxed job whose `valid_until` passes before any send: "expired
before submit"; a client id that differs: `BAD_PAYLOAD`; **on a `public` chain with no sponsor policy:** a job
with `fee = 0` and a hidden part that meets the rule is taken; one with `paid = 0` on an entry priced `"0"` is
refused by NODE-GW-0001's fee-0 rule and taken once a sponsor policy matches; on a `private` chain both are
taken; a mutant door that reads the public `fee` refuses the first), **`zpool_tax_refusal_not_terminal`** (a `TaxAccountMismatch` seen at a head that a
reorganisation then removes: the job waited `POOL_INPUT_STALE` and lands; one that is final and stands: the job
waits until its bound and ends `POOL_REPROVE`; a class retired at a final block: `POOL_REPROVE` at once; **the nullifier written while the job
waits, once by a ragequit and once by another relayer's copy of the same bytes: `consumed` both times, never
`dead` and never `POOL_REPROVE`; and the control beside them, the lane's own transaction lands and writes the
nullifier: `mined`**; mutants: one that ends the job on the first simulated mismatch kills the first
case, one that ends a job `dead` on a written nullifier turns the two consumption cases red, and one that
settles by the consumption read before it asks for its own receipt ends the control `consumed`),
`zpool_tax_fee_floor_below_quote_refused` and its control, **`zpool_tax_relay_ignores_fee_leg`** (two valid jobs
equal in every public word, whose hidden `F` differs, one at the floor and one far above: the same relay
decision, and each job's own bytes forwarded unchanged; its control is the quote test, where a public word
differs and the decision does), `zpool_tax_hex_args_refused`; e2e
on anvil with real proofs.

## 6. Privacy

### 6.1 Who learns what

| Party | Learns | Does not learn |
|---|---|---|
| Public | that a taxed purchase was made from the pool; `payee`, `taxAccount`, the class and its words, `minAmt`; the root and association root used; the public `fee` and `relayer`; `feePayee`, the hidden fee's payee (zero without a fee leg); whether `payId`, each envelope and the auditor copies are present, and each present envelope's KEM version (`kemVersionPayee`, `kemVersionTax`); whether a delivery of the change is carried; time | the buyer; `N`, `T`, `F`, `w`; the note's value and the change |
| Payee | `N`; `payNo` with its envelope; the buyer only from its own order | the buyer otherwise; `T` beyond what a T1 class implies; `F` |
| Tax account's holder | `T`, the seller, the class; `N` as far as the mode gives it (T1 at a positive rate the integers `N` that give this `T`, at most `⌈10^6/ρ⌉` of them and one value wherever the interval holds one, always at 100 %, where `T = N`; at a rate of 0 nothing from the rate; T2 a range; T3 only `minAmt ≤ N ≤` the token's ceiling less `T`, its own `T` lowering the ceiling on `N`) | the buyer, unless the token has the auditor link and the state holds the auditor key; `N` exactly, except in T1 where the interval holds one value; `F` |
| Fee payee | `F` after inclusion; in (d) a range for `N` | `N` in (c), `T`, the buyer |
| Relayer of the public fee | the public row | every hidden value |
| Auditor, when the copies are present | `N`, `T`, `F` | `payNo`; the buyer, unless the token has the auditor link |
| Auditor, on a token with `auditorLink` | the deposit the note descends from, at every taxed withdraw, **with the copies or without them**: on an `OPTIONAL` token leaving the copies out removes the amounts and never the link | the amounts of a payment that left the copies out, beyond what that deposit's value bounds |
| Holder of the spent note's `nsec` (ZAP-0064's readers: a full view key; under `CREATOR` also the label's depositor along its line and whoever holds that note's `ρ` or its incoming key) | `w`, and the split from the memo, with the seller, the tax account and the class of the page; under `CREATOR` for every purchase down the line, as far as it holds each note's `ρ` | `payNo`: the envelope's coins come from the spend secret `ask`, which only the spender holds (ZPX-0009) |
| Holder of a recipient's exported incoming key of the envelope's KEM version (PTX-0011) | `payNo` of every envelope sealed to that version, on any token (ZTX-0004) | every amount |
| RPC node a wallet reads through; a relayer or gateway a wallet posts to | the node: the seller-keyed reads and their time (§6.2), and page reads that are the same for every wallet. The relayer or gateway: the client's network address and the whole job, landed or not, and the same nullifier at each retry | the note, the deposit, every amount |

Every "does not learn" is read inside what the public words leave open (part 1's §7.1, PTX's §7.1): `minAmt`,
the class's bounds, the fee floors and the token's ceiling bound `N`, `T` and `F` for everybody, and where they
leave one value that value is public.

### 6.2 The anonymity set

**Two sets.** The **circuit's** set of a taxed withdraw is the pool's: every admitted deposit of the token not
yet ragequit, at the root used (the overview's §12), cut down by the association root where the token uses one.
The proof says membership in it and no more. The **effective** set, what an observer is left with, is smaller,
and this entry's public words cut it. A taxed payment debits its note by at least

```text
D_min = minAmt + (⌊ρ_lo·minAmt / 10^6⌋ + T_lo) + (with a fee leg: feeFloor + ⌊feeRateLo·minAmt / 10^6⌋) + fee
```

every term public. A note never holds more than its deposit did (one note in, one change out; nothing merges),
and a deposit made in public has a public value: **a deposit whose public value is below `D_min` cannot have
funded the payment, and an observer removes it.** Example: two admitted deposits of 100 and 200 and no other,
`minAmt = 100`, a T1 class of 10 %, no fee: `D_min = 110`, and the payer is the 200 deposit, with certainty. The
control: two deposits of 200 leave two. **What remains possible:** the deposits of public value `≥ D_min`, less
whatever an observer knows was already spent from them, and every deposit made hidden
(`mtxPoolDepositHidden`), which has no public value. Denominations make this sharp: on a token whose deposits
come in a few sizes, `minAmt` and the floors pick the sizes that can pay. **Afterwards:** a ragequit is public
and names its deposit; a ragequit of the change of a taxed payment ties that payment's `changeIndex`, and so the
payment, to the deposit, with the value that was left.

**The wallet's warning: it shows an upper bound and acts on the smaller set.** Before it proves, the SDK
computes `D_min` and counts from the `poolDeposits` and `poolSpends` pages it already holds (no read keyed by
its note). **`K_max`, the number it shows,** is the admitted deposits whose public value is at least `D_min`
plus every hidden deposit. It is an upper bound, and the wallet's text says so: "at most `K_max` deposits can
have funded this payment; the real number may be smaller", never "at least". What the wallet cannot see only
lowers it: the value of a hidden deposit, which may be below `D_min`; what was already spent from a deposit;
and which deposits were ragequit, because the deposit record has `excluded` and no ragequit word, and a
ragequit's record in the spend pages holds its amount and names no deposit (the label is in the event, and no
reader takes events). **`K_min`, the number it decides on,** takes the smaller set wherever the wallet cannot
know: its own deposit, plus the other admitted deposits of public value at least `D_min`, less one for every
ragequit in the spend pages, and never below 1; no other hidden deposit is counted. At `K_min = 1`, and below a
number the wallet sets, it says so and waits for the user. It never refuses.

**What the public words sort is payments, not notes.** An observer sorts the token's pool exits into: plain
withdraws and taxed ones (a taxed withdraw is visibly a purchase from a named seller); by seller; by class; with
or without a hidden fee leg; with or without `payId`; by each envelope; on an `OPTIONAL` token by the auditor
choice; by the public `fee` value. None of these names a deposit. They matter over time: a buyer whose payments
keep one rare combination (always both envelopes, always the auditor left out, always one relayer) can have them
grouped, and a group that is linked once by timing or by the seller is linked together. The SDK's defaults are
the common choices, and it says so when a choice is rare for the token.

**Modes and classes.** The mode of a class is public and equal for every payer of that class, so it splits
nothing further than the class does. T1 at a positive rate lets the state compute the interval of `N` from `T` (part 1's §7.1: one value wherever it holds one, always at 100 %; nothing at a rate of 0), T2 a range, T3 a ceiling on `N`
that its own `T` lowers: knowledge about a payment, not about its payer.

**Who paid is not on chain.** A seller attributes a payment by the proven `payId`, the `payNo` it opens, the
amount and the class of the record; nothing on chain names the customer.
**Links across routes and attempts:** a `payId` used once from a balance, where
`fromUA` is public, and once from the pool ties the anonymous payment to that account, so the wallet's
repeated-`payId` warning covers both routes; an attempt that did not land has shown its job and nullifier to the
relayer it went to, and a retry through another relayer shows the same nullifier there; a gateway that receives a
job sees the client's network address whether the job lands or not.

**The invoice is off chain and leaves no tag.** No request reaches the chain, so nothing of an invoice but the
class, `payId` and the envelopes it led to is public. The seller knows which order was paid when the reference
matches, which is what an order match is; it learns no more: not the note, the deposit or the buyer's other
payments. `payId` itself
is a commitment under a fresh salt; a repeated `payId` links instalments (PTX-0010).

**Reads before the payment: once, direct, and kept** (owner 2026-12-22; part 1's
[ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)). The wallet reads everything about the payment once,
before the first build, directly: no uniform schedule hides this read and nothing is fetched to disguise it. It
keeps the answer with the pending operation in its sealed store; what the record and the payment's rows
guarantee is [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010). **What the record contains is part 1's one
list** (ZTX-0005: the seller, the tax account, the auditor, each fee payee the read covered with its key, the
keys and versions, each KEM record with the state it was checked against, the class's words, the floors, the
occupancy of each credited account), and this route adds one item, **the deposit data behind the warning**:
the page positions the count ran to, and from the `poolDeposits` and `poolSpends` pages up to them, for each
admitted deposit its public value or the mark that it is hidden, the wallet's own deposit, and the number of
ragequits. It holds the data and not the three numbers. A retry or a rebuild (a new quote, another relayer,
another root) uses that record and asks a node nothing about the seller. **The warning is computed again, from
the kept data and with no read, at every rebuild that moves a public term of `D_min`** (the public `fee`, a fee
leg added or dropped, the class, a floor or `minAmt` after a refresh): `D_min`, `K_max` and `K_min` are those of
the payment about to be proven, and a count that fell below the wallet's number, or to 1, waits for the user
as at the
first build. When it reads again is part 1's refresh rule, one for both routes (ZTX-0005; on this route the
verifier's refusal on a replaced auditor key is `BadAuditorLink` or `BadTaxSigma`), the person confirming what
changed. **What the reused record cannot notice:** a recipient's newer KEM version, so whoever could open the
seller's KEM key at the time of the read can open the envelope; a KEM record replaced by a reorganisation
(an accepted limit, owner 2026-12-22: ZPX-0009 says what then re-opens); and deposits or ragequits after the kept positions, so the warning counts
the deposits of the first build, under the terms of the present one. The uniform, page-driven reads are for the scan and the recovery of
history (ZPX-0012), where a node would otherwise see all of a client's purchases. To build the payment a client needs values keyed by the seller:
`taxAccountOf(payee)`, the keys of the payee, the tax account and the fee payee, and with an envelope the
recipient's payment KEM record. They are public data keyed by the payee, which a payer may read (the pool SDK's
rule, owner 2026-12-02: a lookup proves no payment, and a wallet may read many UAs' receiving data, cache it and
spread its reads over its node list). **The residual:** a node that serves such a read and soon after sees a
taxed exit to that seller can guess that its client made it. It learns no note and no deposit; it learns a
buyer's network address, which is what the route hides from the chain and not from the node a client talks to.
A rebuild from the record adds nothing to it. **What a client can do about this limit:** ask about several
accounts in one batch, the wallet's option for the first read and for a repeated one (PTX-0043, part 1's
ZTX-0005; nothing is built until every item is there), so that the read does not name the one seller; spread
the reads over several nodes; or use a node of their own or one they trust.
The SDK takes the invoice from the seller's carrier and makes no read keyed by a note, a label or a nullifier,
before the payment or after it (ZPX-0012). **It caches only the bytes of a key and the result of their check** (a KEM
version's record, a registered key: PTX-0043's cache rule, R27, for Zether's keys), which narrows that rule's "cache it and spread its reads" for what selects a reader. A cached record is used only after the build's
`paymentKemAt` returned the same hash and bytes (ZTX-0005: a read made for the fresh hash, since a
reorganisation can replace a record at an unchanged version number, and not to hide anything). The assignment, the auditor key, the latest version and the terms are read anew for each payment
under [ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005), one answer at one block, and never taken from a
cache, the seller's carrier or a relayer. A wrong value is refused on chain (`TaxAccountMismatch`, `BadTaxSigma`
for a wrong key), but only **after** the ciphertext left the wallet: that is why these reads take ZTX-0005's
rule before any encryption, and what is left is the residual that rule states.

**Timing and amounts.** A deposit followed quickly by a purchase is linked by time, as in every pool. No amount
of the payment is public; its public floor `D_min` still removes the deposits too small to have funded it
(above). The public `fee` is the payer's word and a round value is advised.

**The auditor link**, where the token has it, ties each withdraw to its deposit for the auditor key's holder
alone; it is unchanged, is carried with the amount copies or without them, and is the only tracing on order (the
research note's §5.5).

*Tests:* SDK `zpool_tax_read_trace` (a counting RPC list: the trace of a taxed pool payment and of the payer's
later recovery holds the token's class, floor and account views, `keyOf` of the three receivers, `paymentKemAt`
of each envelope's recipient, the pool's roots and ordered pages, and no call keyed by a note, a label or a
nullifier; a second payment to the same seller repeats the assignment, the auditor key, the latest-version
reads **and `paymentKemAt`**, for the fresh hash, and does not
verify the unchanged record's signature again; the seller's KEM version replaced between the two
payments: the second seals to the new one; **the record replaced at the same version number** (the node serves
another record signed by that seller, as after a reorganisation): the second payment seals to the returned key
after its full check and never to the cached one, and a mutant that skips `paymentKemAt` on a cache hit seals to
the replaced key and turns it red; a mutant that asks `poolNullifier(nf)` before sending turns it red,
and so does one that reuses the cached assignment); **`zpool_tax_effective_set_warning`** (the wallet's threshold
set to 2. The example above: "at most 1" is shown and the call waits, before any proof; the control with two
deposits of 200 shows "at most 2", `K_min = 2`, and does not wait; **a hidden deposit of 50 beside the payer's
public deposit of 200:** "at most 2" and `K_min = 1`, the call waits; **two public deposits of 200 of which the
other was ragequit:** "at most 2" and `K_min = 1`, the call waits; the text shown holds "at most" and never "at
least" in every case. Mutants, each turning its case red: one that counts every admitted deposit shows 2 in the
first case; one that counts a hidden deposit into `K_min` does not wait in the third; one that ignores the
ragequits does not wait in the fourth); **`zpool_tax_pending_record_reused`** (part 1's `ztax_pending_record_reused` on this route, with a recording
node: after the first build a retry through another relayer and a rebuild on a newer root make zero requests
keyed by the seller, the tax account, the auditor or a KEM record, and with unchanged terms show the warning's
counts of the first build although a deposit was added since; **a rebuild whose terms moved, with the wallet's
threshold at 2:** admitted public deposits of 110 and 200, `minAmt = 100`, a T1 class of 10 % and a public fee
of 0, so `D_min = 110`, "at most 2", `K_min = 2` and no wait; the new quote sets the public `fee` to 1, so
`D_min = 111`: the rebuild makes zero requests, shows "at most 1" and waits before any proof; the control, a
new quote that leaves `fee` at 0, shows "at most 2" and does not wait; `TaxAccountMismatch` in the simulation
the relayer reports: one new direct read, the change shown and confirmed before the proof; **the auditor key
replaced: the verifier's refusal (`BadTaxSigma`, and on a token with the auditor link `BadAuditorLink`) of a
proof the reference verifier accepts: one new read and the confirmation before the next proof**; the record
deleted: read again; mutants, each turning a case red: one that reads at every rebuild; one that counts pages
newer than the kept positions at a rebuild; one that keeps the first build's three numbers, which does not wait
at `fee = 1`; one that retries after the verifier's refusal from the old record);
`zpool_tax_cross_route_payId_warning` (a `payId` paid from the balance, then asked from the
pool: warned before the proof; the control with a fresh `payId` is not).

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

No request is checked on chain (Z-R17 of part 1), so none adds gas; the two credit seats of ZPX-0011 step 6 add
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
3. Each of the twelve forms, for the cheapest and the dearest of the eight hidden circuits, with no, one and two
   envelopes, to new receivers, to receivers with an occupied `pending` and to
   receivers just rolled over: regular gas against the cap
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
| [ZAP-0063](2026-11-30-zether-anonymity-contract.md#ZAP-0063), ZAP-0066, ZAP-0084 (the pool's contract spec) | a Change there: the taxed entry beside the hidden withdraw, spend kind 4, the taxed credit record in its own store entry, the new page view beside the unchanged ones, its relay row |
| [CTR-TOK-0029](../../decisions/CTR-TOK-0029.md) | position 6 of a taxed release's dependencies (part 1's ZTX-0025) |

Rules of the pool's node and SDK specs that this entry extends, each amended in its own spec when its round takes
the row, with this spec the text until then: ZAP-0057, ZAP-0089 and ZAP-0090 with NODE-GW-0003 and NODE-JOB-0030
(ZPX-0015); ZAP-0077 and ZAP-0078 (ZPX-0012). [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md)'s Change holds the
credit seats (R22 of the PQZ spec).

## 10. Deviations from the research note, and owner questions

| # | Note §6 | Here | Why |
|---|---|---|---|
| D1 | "a Σ link for several credits" with the credits each under its key | one `s` for the legs, its own `t_j` per auditor copy, equal accounts and equal keys refused | the transfer's rule; a fresh `s` per leg costs a stored point per leg. Ruled (owner 2026-12-22) |
| D2 | the sender's recovery of the split not stated | a 24 B split memo under the note's secret, keyed to the stored credit record, hashed into `ctx`, checked against `wMemo` | `wMemo` gives the total only; recovery from state alone; one mask never seals two splits |
| D3 | the parties "public as recipients" | stored in the tax record | the pool has no memo that names them, and no reader may need an event |
| D4 | "whether the entry also takes its own pool key digest is the spec's" | no: the same keys and digests; the context type separates the entries | the circuit is unchanged; a second digest would be a second set of keys for nothing |
| D5 | the class and the buyer not discussed for the pool | the payer names a live class, in `ctx`; no request and no buyer word on chain | owner 2026-12-22: the contract never sees a seller's request (Z-R17 of part 1) |
| D6 | "the dearest combination as not offered until measured" | offered: accepted by the contract, refused by name at send time where it does not fit | owner 2026-12-22: no form is removed for a limit |
| D7 | the receivers' keys | read by `keyOf`, as the pool's built entry reads its recipient's; part 1 takes them from the call, as the transfer does | each route follows its built code; the guarantee is the same |

**Ruled (owner 2026-12-22), no longer questions:** **the wallet reads everything about a payment once, directly, before the
first build, and keeps it with the pending operation in the sealed store; a retry or a rebuild uses that record
and reads again only after a change the contract or the landed state shows, or when the record is lost, the
person confirming**; no schedule hides the first read, the node that serves it can link the client to that
seller, and the uniform page-driven reads stay for the scan and the recovery of history (§6.2, ZPX-0012); the contract never sees a seller's request: the payer names a
live class and the invoice is off chain (Z-R17 of part 1; it replaces what P1 ruled); the legs share one `s`, equal accounts and equal keys refused (was P3); **the split
memo is readable by every holder of the note's `nsec`**, under `CREATOR` also by whoever holds that note's `ρ`,
the same readers as `w`, and the envelope is not (was P2); the credit seats (R22 of the PQZ spec) and the words of
an earlier payment, which are not kept in state after the class changed (Z-R12 and Z-R13 of part 1; Z-R13 reversed
by the owner on 2026-12-27: the pool's tax record names the versions,
[PFS-0011](2026-12-27-payment-from-state.md#PFS-0011), SPECIFIED); the
mapping's bit 34, `minAmt` under bit 23 and the two member routes of `ua-rs` (Z-R10, Z-R11, Z-R14 of part 1); no
form removed for a chain's gas limit.

**Decided as applied** (controller's call 2026-12-22; owner: no, the owner may override), from the Codex review of
2026-12-22; no question is open:

- **P4. One admission rule for the relayer** (ZPX-0015): `paid` is the public fee when it is payable to the node
  plus the public floor of the hidden fee when that is, against one quote; two announce fields. *Applied.* In
  the closing check (Z6): the sum is in token base units and is converted once, by the fee file's `rate`, with a
  worked example at `shieldScale = 100`.
- **P5. The taxed records have a page and a store entry of their own** (ZPX-0012), so that the built pool
  library, its views and their readers do not change. *Applied.* Not taken: longer answers from the built views,
  which every built reader would misread.
- **P6. The detail of a taxed spend below a wallet's checkpoint is not kept** (ZPX-0012): it returns with a
  replay from position 0, which the user can ask for. *Applied.* Not taken: keeping 1.5 to 5.5 KB a taxed spend
  in every reader's store, or a read made for the one note, which names it to the node.
- **P7. The wallet warns and never refuses** when few deposits can have funded a payment (§6.2), always at a
  count of 1 and below a number the wallet sets. *Applied.* In the closing check (Z6): the count it shows is an
  upper bound and is worded "at most"; the count it waits on assumes the smaller set wherever it cannot know (a
  hidden deposit's value, a ragequit's deposit).
- **P8. A node that names a hidden-fee UA and no fee recipient relays this entry on the hidden part alone**
  (ZPX-0015); ZAP-0093's refusal stands for a node that names neither. *Proposal, applied in the closing check*
  (controller's call 2026-12-22; owner: no, the owner may override). Not taken: refusing the entry there, which
  would contradict "a public fee of 0 and a floor at the quote: taken".
- **P9. The fee file's key for the operator's hidden-fee UA is `hidden_fee_ua`** (ZPX-0015), on a token's,
  `default`'s or a function's table, a `0x` string of 64 hex digits, inherited as every fee setting, refused at
  load when malformed or zero; the announce's field of the same name reads the same resolved value. *Proposal,
  applied in the second closing check* (run Z7; controller's call 2026-12-22; owner: no, the owner may
  override). One key serves the three taxed routes; PTX-0040 names the UA and no key. Not taken: a key in
  `node.toml`, which holds no fee policy.
- **P10. The door's fee-0 rule reads `paid`, not the public `fee`, for this entry** (ZPX-0015): a job taken on
  its hidden part is not refused as free traffic on a `public` chain. *Proposal, applied* (run Z7). Not taken:
  a sponsor policy for every hidden-only payment, which would make the hidden part count for nothing there.
- **P11. A converted rule with a rate of 0 and a positive quote takes no job and announces no minimum; a quote
  of 0 takes every job** (ZPX-0015). *Applied* (run Z7): it is what the built check answers.
- **P7, amended in the second closing check (run Z7):** the kept record holds the deposit data, and the warning
  is computed again from it, with no read, whenever a public term of `D_min` moves (§6.2).
- Part 1's O9 and O11 (a retry through a relayer whose hidden-fee UA is not in the record; the fit at a retry)
  and the owner's ruling on a KEM record replaced by a reorganisation (the reference unavailable to a wallet
  restored from its seed, an accepted limit) answer for this route too.
- Part 1's O3 (the dependency cap) and O4 (a KEM version dedicated to one token is not honoured by a taxed
  envelope) answer for this route too.
