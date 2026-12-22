# PQZ taxed confidential payment, part 1: the shared rule block and `R_TX_TAX`

**Status:** SPECIFIED; nothing is built and nothing is measured. Revised 2026-12-22 after its first review (rulings
verified before the fixes, ARCH-POS-0037): PTX-0014 is new; PTX-0002, -0005, -0008, -0012, -0013, -0022, -0033 to
-0035, -0040, §6, §8 and O3 changed. Every relation, derivation and format here is
**UNAUDITED** design. Date 2026-12-22. PQZ only: the Zether counterpart is its own later spec and is never lumped with
this one (PQZ ≠ Zether).

**Goal.** A buyer pays a seller from its confidential PQZ balance and pays the tax in the same transaction. The tax
account's holder ("the state") learns the tax, buyer and seller know the payment, outsiders learn no amount, and a
buyer who underpays has no valid proof. Built before the freeze.

**Source.** [research/2026-12-22-pqz-scalar-tax.md](../../research/2026-12-22-pqz-scalar-tax.md) (the design, its §8
with every owner answer of 2026-12-22, and "Ready for spec"). Its decisions are settled and are specified here, not
reopened; where this spec differs, [§11](#11-deviations-from-the-research-note) says so and why. The rules that the
Zether design shares ([research/2026-12-22-zether-tax.md](../../research/2026-12-22-zether-tax.md) §5) are the block of
§3, written so that they carry over unchanged.

**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6
CLI and bindings → L7 clients; the node a side service.

- **Consumes:** PQZ as built ([pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md): `R_TXM`
  CTR-PQZ-0026, the split form CTR-PQZ-0038, the sealed opening CTR-PQZ-0040, the signed rollover CTR-PQZ-0041, the
  memo CTR-PQZ-0023, the fees CTR-PQZ-0025 and CTR-PQZ-0036); the regulated kinds and their tax
  ([asset-suite.md §2.12](../../contracts/asset-suite.md#tax), [pay-meta-tax](2026-11-05-pay-meta-tax.md)); the
  payment KEM record ([ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054)); the GovernanceRouter
  ([CTR-GOV-0028](../../decisions/CTR-GOV-0028.md)).
- **Offers:** the rule block (§3) to every taxed-payment route; the relation `R_TX_TAX` and its ids (§4); one token
  entry, its typed struct, events and reads (§5); vectors (§6.8).
- **Rule ids:** `PTX-NNNN`, defined once at their anchor here; the register entries are in §10.

## 1. Rulings specified here (owner 2026-12-22)

One line each; the reasoning is in the research note's section named.

| # | Decided content | Note § |
|---|---|---|
| R1 | A confidential payment carries its tax as a tax ciphertext proven in its own relation: `R_TX_TAX` from a confidential balance, `R_NOTE_OUT_TAX` from the pool, each with its own proof id. No confidential site has a public tax leg | §4.1, Q6, Q7, Q16 |
| R2 | Legs: net `N` to the seller, tax `T` to the tax account, the rate on the net (the buyer pays `N + T`). No decoys, no merchant flag, no maximum, no per-period bound, no declaration on ciphertexts | Q5, Q8, Q12, Q13, Q18, Q4 |
| R3 | Tax modes, per token under bit 23 `TAX` with the rate's notice rule: T1 exact, T2 hidden within `ρ_min` and an optional `ρ_max`, T3 hidden above `T_min`; floor rounding everywhere; one general pair of bound rows over four public words | §4.6, Q27–Q31 |
| R4 | Fee modes: (a) none, (b) public fixed (today's model), (c) hidden above `F_min`, (d) hidden above `p_min`; no `p_max`; no fee leg and no ciphertext of 0 without a fee; the fee leg is its own randomness group on every key class | §5.6, §5.7, Q19–Q22, Q25 |
| R5 | `F_min` and `p_min` are token configuration changed under one new governance bit; a raise after the notice period, a decrease at once | Q23 |
| R6 | `minAmt`: optional, on `N`, fixed at token creation, immutable | §5.2, Q10, Q11 |
| R7 | Tax account: one default per token and a mapping seller → account set by the holder of bit 21 `MODERATE`; tokens share nothing; a payment signed against a changed account is refused and signed again | §4.4, Q1 |
| R8 | Offered on sealed-opening tokens from the start: the seller's and the tax account's legs share one group, the relayer's hidden-fee leg is its own group; a relayer does not check its opening before relaying | §4.5, Q9, Q24 |
| R9 | Payment reference: an optional commitment `payId`; an optional envelope to the seller under its payment KEM record of family `pqz-pool`, with its own derivation label, kept in contract state; an optional second envelope to the tax account, off by default; a clear `payNo` cannot be given | §4.7, Q32–Q36 |
| R10 | A relayer's fee-quote check is its own option and reads public words only | Q21 |

## 2. Scope

**In (SPECIFIED):** the shared rule block (§3); the route from the confidential balance, `R_TX_TAX`, PQZL (§4, §5);
every layer the change reaches (§6).

**Follow-ups, named and not specified here:**

- **The pool route `R_NOTE_OUT_TAX`** (PQZH, its own pool id beside `poolPsid`). It waits for the Ligero size
  measurement of the research note's §6.7. It takes §3 unchanged: the words, their order, the rule, the configuration,
  the envelope and the known answers ([PTX-0001](#PTX-0001)).
- **Zether** (`Z_TX_TAX` and the Zether pool): its own spec. It takes §3 unchanged, with family `zether-pool` in
  [PTX-0011](#PTX-0011).
- **PQZH has no form of `R_TX_TAX`** (PLANNED: none). PQZH on value tokens is a backup not offered on chain, and the
  split relation is PQZL only (CTR-PQZ-0038); the taxed entry runs PQZL on every token.
- Other families (Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos): PLANNED, each with its family's PQZ round; none
  has PQZ value tokens built today.

## 3. The shared rule block (SPECIFIED)

### 3.1 Words

<a id="PTX-0001"></a>**PTX-0001 — One block of twelve named public words, in one order, for every taxed-payment
route.** Each route places the block in its statement by that statement's own word rule (PQZL: 32-byte big-endian words,
§4.3; a later route in its own encoding). Names, order and meaning never differ between routes.

| # | Word | Meaning | Range | Written by |
|---|---|---|---|---|
| 0 | `payee` | the seller's UA | a UA id | the call, signed |
| 1 | `taxAccount` | the tax account for `payee` ([PTX-0008](#PTX-0008)) | a UA id | the token's state |
| 2 | `feePayee` | the relayer's UA of the hidden fee leg; 0 = no fee leg | a UA id or 0 | the call, signed |
| 3 | `taxRateLo` | `ρ_lo`, ppm | `≤ 10^6` | the token's state |
| 4 | `taxFloor` | `T_lo`, shielded units | `< 2^64` | the token's state |
| 5 | `taxRateHi` | `ρ_hi`, ppm | `≤ 10^6` | the token's state |
| 6 | `taxCap` | `T_hi`, shielded units | `< 2^64` | the token's state |
| 7 | `minAmt` | floor on `N`, shielded units | `< 2^64` | the token's creation config |
| 8 | `feeRateLo` | `p_min`, ppm; 0 when `feePayee = 0` | `≤ 10^6` | the token's state |
| 9 | `feeFloor` | `F_min`, shielded units; 0 when `feePayee = 0` | `< 2^64` | the token's state |
| 10 | `payId` | the payment reference's commitment; 0 = none ([PTX-0010](#PTX-0010)) | any | the call, signed |
| 11 | `envHash` | the hash of the envelopes; 0 = none ([PTX-0011](#PTX-0011)) | any | the token, from the call |

"Written by the token's state" means: the caller passes the value it signed and proved against, and the token requires
it to equal the value in force ([PTX-0009](#PTX-0009)); the payer chooses none of them. All amounts are shielded units,
before `shieldScale`. *Tests:* `rule.json` layout row read by both provers and `clientkeys`
(`test/tax.rule.test.js` `blockOrder`); a statement with two block words swapped is refused by the decoder
(`pqz-stmt` `tax_block_order`).

### 3.2 The rule

<a id="PTX-0002"></a>**PTX-0002 — The rule over the integers.** With hidden `N`, `T` and, only when `feePayee ≠ 0`,
`F`, each in `[0, 2^64)`:

```text
(L)  10^6·T + (10^6 − 1) ≥ taxRateLo·N + 10^6·taxFloor        ⟺  T ≥ ⌊taxRateLo·N / 10^6⌋ + taxFloor
(U)  taxRateHi·N + 10^6·taxCap ≥ 10^6·T                       ⟺  T ≤ ⌊(taxRateHi·N + 10^6·taxCap) / 10^6⌋
(M)  N ≥ minAmt
(F)  10^6·F + (10^6 − 1) ≥ feeRateLo·N + 10^6·feeFloor        ⟺  F ≥ ⌊feeRateLo·N / 10^6⌋ + feeFloor      (fee leg only)
```

Rounding is floor in every line, as [CTR-AS-0019](../../contracts/asset-suite.md#CTR-AS-0019) (owner 2026-12-22, Q29).
(L) ⟺ its right side: for integers `x`, `a/10^6 − 1 < x ⟺ x ≥ ⌊a/10^6⌋`.

**(R) The sum is in range:** `N + T + F + fee < 2^64`, with `fee` the public fee word of the statement (§5.3) and
`F = 0` without a fee leg. A builder checks (R) before the balance; the relation needs no row for it, because row 7
proves `N + T + F + fee ≤` the sender's balance, and a balance is `< 2^64`. An `N` has a valid `T` when
`taxRateLo ≤ taxRateHi` and `taxFloor ≤ taxCap`, which the setter enforces ([PTX-0006](#PTX-0006)), **and** (R) holds
at the least `T` of (L): near the top of the range it does not, and such an `N` cannot be paid (the top rows of
[PTX-0013](#PTX-0013)). The rate is on the net: the buyer's balance loses `N + T + F` and the public fees. The public
[`mtxPayWithTax`](../../contracts/asset-suite.md#CTR-AS-0018) takes its rate on the gross (`tax = ⌊value·rate/10^6⌋`,
payee gets `value − tax`); the two entries differ and neither changes. *Tests:* the known answers of
[PTX-0013](#PTX-0013), evaluated by the PQZL prover's witness check, `clientkeys` and every `ua-*`.

<a id="PTX-0003"></a>**PTX-0003 — Tax modes are settings of the four tax words.** The mode is a name in the token's
configuration and in wallets; the proof sees words only, and one relation serves all modes.

| Mode | `taxRateLo` | `taxFloor` | `taxRateHi` | `taxCap` | Enforces |
|---|---|---|---|---|---|
| T1 exact percentage `ρ` | `ρ` | 0 | `ρ` | 0 | `T = ⌊ρ·N / 10^6⌋` |
| T2 hidden within `ρ_min` and `ρ_max` | `ρ_min` | 0 | `ρ_max` | 0 | `⌊ρ_min·N/10^6⌋ ≤ T ≤ ⌊ρ_max·N/10^6⌋` |
| T2 without `ρ_max` | `ρ_min` | 0 | `10^6` | `2^64 − 1` | `T ≥ ⌊ρ_min·N/10^6⌋` |
| T3 hidden above `T_min` | 0 | `T_min` | `10^6` | `2^64 − 1` | `T ≥ T_min` |

With `taxRateHi = 10^6` and `taxCap = 2^64 − 1`, (U) reads `T ≤ N + 2^64 − 1` and holds for every `T < 2^64`. A fixed
public tax amount is not a mode (dropped, owner 2026-12-22). Only T1 enforces a rate class on chain; T2 and T3 enforce
a floor, and the tax account's holder cannot tell from `T` alone which rate was applied above it. *Tests:* one
known-answer group per row of this table, at each bound and one unit outside it.

<a id="PTX-0004"></a>**PTX-0004 — Fee modes.** A payment is one tax mode and one of:

| Mode | Fee leg | Words | The relayer decides on |
|---|---|---|---|
| (a) no relayer fee | none | `feePayee = feeRateLo = feeFloor = 0` | nothing to earn |
| (b) public fixed fee, today's model, unchanged | none | the same; the public `fee` of the route (§5.3) | the public fee, as today |
| (c) hidden, fixed floor | leg `F` to `feePayee` | `feeRateLo = 0`, `feeFloor = F_min` | `F_min` |
| (d) hidden, percentage floor | leg `F` to `feePayee` | `feeRateLo = p_min`, `feeFloor = 0` | `⌊p_min·minAmt / 10^6⌋` |

The public floor a relayer may rely on before relaying is `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`, from (F) and (M). No
upper bound on `F` (Q20). A payment without a relayer fee carries no fee leg and no ciphertext of 0; that "no hidden
fee" is then public is accepted (Q22). A present leg may encrypt 0 when the floor is 0; wallets send no leg for 0. In
(d) the relayer, once it reads `F`, knows `minAmt ≤ N < 10^6·(F + 1) / p_min` (accepted, Q14); in (c) it learns
nothing about `N`. A token whose floors are both 0 still admits a fee leg. The setter refuses both floors non-zero
([PTX-0007](#PTX-0007)), so the menu is exactly (a) to (d). *Tests:* known answers for (c) and (d) at the floor and one
unit below; `PqzTax.t.sol` `test_noFeeLeg_wordsZero`.

<a id="PTX-0005"></a>**PTX-0005 — `minAmt`.** A field of the token's creation configuration: `uint64 minAmt`, appended
to `ConfidentialConfig` as its last field, after `zetherPool`, so no existing field moves inside the struct. Immutable,
0 = no floor; no setter and no governance bit (Q11). `init` refuses
`minAmt > maxShielded` and a non-zero value on a kind without the taxed entry (`BadInit`, `ConfigFieldForOtherKind`).
Only the taxed payment reads it. Independent of the public fees: CTR-PQZ-0017's bound on them is unchanged. The field
is added once for every confidential kind, so the `TokenConfig` encoding moves once, in every layer that builds or
reads it (§6.3 to §6.8); the Zether kinds take it with their own spec. **Integrator note:** under T1 a net below
`10^6/ρ` pays a tax of 0 (the row `N = 9` of PTX-0013), so a payment split into such pieces pays none; where that
matters the creator sets `minAmt ≥ ⌈10^6/ρ⌉` for the lowest rate the token will run, at creation, because `minAmt`
never changes while the rate may. *Tests:* `PqzTaxConfig.t.sol` `test_minAmt_immutable`,
`test_minAmt_aboveMaxShielded_refused`, `test_minAmt_otherKind_refused`, `test_minAmt_lastConfigField` (the encoded
config of a kind without it is its old encoding plus one zero word at the end of the struct); known answers at
`N = minAmt` and `minAmt − 1`.

### 3.3 Configuration and governance

The taxed confidential payment exists on the regulated PQZ kinds 12 `NORMAL_PQZ_REGULATED` and 13
`WRAPPED_PQZ_REGULATED` only: bit 23 `TAX` is valid on kinds 8–13 ([CTR-GOV-0021](../../decisions/CTR-GOV-0021.md)), and
the plain PQZ kinds have no tax configuration and so no taxed entry.

**Reused from the public tax and where this differs.**

| Public tax ([pay-meta-tax](2026-11-05-pay-meta-tax.md), CTR-AS-0018, -0019) | Here |
|---|---|
| Bit 23 `TAX`, its holders, immediate revoke, the chain word on every setter, router twins at fee 0 | reused unchanged |
| An increase after the factory's `noticePeriod()`, a decrease at once; a matured pending folds in first | reused, generalised to four words ([PTX-0006](#PTX-0006)) |
| A payment in flight across a change is refused and signed again (`TaxMismatch`) | reused ([PTX-0009](#PTX-0009)) |
| `TaxRate.ratePpm`: one rate, on the gross, `taxMode` 1 PERCENT or 2 AMOUNT chosen by the payer | not reused: the confidential terms are their own words, on the net, and the payer chooses no mode |
| `taxRecipient`: a SIGNING UA paid in public units | not reused: the confidential tax account is a PQZ key holder, its own word and its own setter ([PTX-0008](#PTX-0008)); a token may run the confidential tax with no `taxRecipient` ([PTX-0014](#PTX-0014)) |
| Feature 23 as the switch of the tax, `requireFeature(TAX)` in the pay entry | reused: the taxed entry requires feature 23 ([PTX-0014](#PTX-0014)) |
| `PayMeta` in clear, `entryRef == metaPayId(meta)`, `save` | only the commitment function `metaPayId` is reused ([PTX-0010](#PTX-0010)) |
| `PaymentTaxed` with the tax amount | a new event without amounts (§5.5) |

`mtxPayWithTax` and its state are untouched but for the creation rule of PTX-0014; a kind 12 or 13 token may run
both, or the confidential tax alone.

<a id="PTX-0014"></a>**PTX-0014 — Features: what creation requires, and what a feature that is off does. The taxed
entry never moves a payment without its tax.** A power runs only while its feature is set (`GovernanceUse.use`
reverts `FeatureNotSet(bit)`), and features 21, 23 and 33 cannot be enabled after creation (only 8, 9 and 28 are
enableable), so each is chosen at creation and a disable is final.

| Feature | At creation | Off (never set, or disabled) |
|---|---|---|
| 23 `TAX` | required for the taxed entry. On kinds 12 and 13 `init` requires `taxRecipient ≠ 0 ⇒ feature 23` and no longer the reverse: feature 23 with `taxRecipient = 0` is a token with the confidential tax only. Kinds 8 to 11 keep `taxRecipient ≠ 0 ⇔ feature 23` | the taxed entry is refused `FeatureNotSet(23)` as its first check, whatever the stored mode; the terms setter and the default-account setter are refused; the stored terms stay readable. A disable (the admin's, at once, bit 23 is not delay-relaxed) so ends taxed payments on the token for good; it never turns one into an untaxed payment |
| 21 `MODERATE` | optional. Without it the token has the default tax account only | the per-seller setter is refused `FeatureNotSet(21)`. Entries already set stay in force and can no longer be changed or cleared; the taxed entry does not read feature 21 and keeps writing `taxAccountOf(payee)` into the statement, so the tax is paid as before. An admin clears the entries it does not want before it disables |
| 33 `FEE_FLOOR` | optional. Without it both floors are 0 for good | the floors setter is refused `FeatureNotSet(33)`. The floors in force stay in force, and a pending raise matures at its `eta` as announced; the taxed entry does not read feature 33 and checks a fee leg against the floors in force |

- With `taxRecipient = 0` the public `mtxPayWithTax` is refused `TaxRecipientInvalid(0)` before anything moves; today
  that state cannot exist, and without this line the public tax would be paid to the UA 0. `setTaxRecipient` can
  name a recipient later, as today.
- What no feature state can produce: a call of the taxed entry that moves `N` without a proven `T` to the tax account
  in force. The plain confidential transfer exists beside it on every token and pays no tax; that is R2 (no merchant
  flag) and §7.5, not a result of a feature.

*Tests:* `PqzTaxConfig.t.sol` `test_feature23_off_entryRefused` (never set, and disabled after a configured mode; each
beside the passing control, state hash unchanged), `test_feature23_off_settersRefused`,
`test_init_confTaxWithoutPublicRecipient` (accepted on kinds 12 and 13; `taxRecipient ≠ 0` without feature 23 still
`RegulatedConfigInvalid`; kinds 8 to 11 unchanged), `test_publicPayWithTax_noRecipient_refused`,
`test_feature21_off_mappingFrozen_taxStillPaid` (the payment lands and the mapped account is credited),
`test_feature33_off_floorsFrozen_feeLegChecked` (a fee leg below the frozen floor has no valid proof; the pending
raise matures), `test_features_notEnableable` (21, 23, 33: `FeatureNotEnableable`). Mutant: the entry without its
feature check must turn the first red.

<a id="PTX-0006"></a>**PTX-0006 — The confidential tax terms: mode and four words, under bit 23.** State: the mode
(0 none, 1 T1, 2 T2, 3 T3), the four words of [PTX-0003](#PTX-0003), a pending copy and its `eta`. Created with mode 0;
the taxed entry refuses while the mode is 0 (`ConfTaxNotConfigured()`). **Storage home** of PTX-0006 to PTX-0008: the
regulated namespace `scaas.regulated` (`RegulatedStorage`), appended after its last field `listFlags` (+7) in this
order: the terms in force, the pending terms with `eta`, the fee floors in force with the pending pair and `eta`, the
default tax account, the mapping seller → account. It is the namespace kinds 10 and 11 share, so the Zether spec reads
the same slots; nothing existing moves, and the layout pins of `test/v2/layout/` name each slot.

- One setter, direct for a holder of bit 23, with a router twin. Named parameters: the mode, `rateMinPpm`,
  `rateMaxPpm`, `capped` (T2 only: whether `ρ_max` applies), `floor` (T3 only), the chain word. A parameter the mode does
  not use must be 0 or false; rates `≤ 10^6`; `rateMinPpm ≤ rateMaxPpm` when capped; `floor < 2^64` and
  `≤ maxShielded`; else `ConfTaxTermsInvalid()`. The token derives the four words by the table of PTX-0003, so no
  setting outside that table is reachable.
- **Notice.** A matured pending folds in first. A change is a *relaxation* when the mode stays non-zero and
  `taxRateLo`, `taxFloor` do not rise and `taxRateHi`, `taxCap` do not fall; a relaxation, and any change from or to
  mode 0, applies at once and clears the pending. Every other change waits `eta = now + noticePeriod()` (the factory's;
  0 possible on a test chain, shown and never promised); a later relaxation relative to the terms in force cancels it.
- One view returns mode, words in force, pending words and `eta`.

*Tests:* `PqzTaxConfig.t.sol` `test_terms_modeTable` (each mode's words), `test_terms_unusedParam_refused`,
`test_terms_tighten_waits`, `test_terms_relax_atOnce_clearsPending`, `test_terms_maturedPendingFolds`,
`test_terms_missingRole`, `test_terms_wrongChainWord`.

<a id="PTX-0007"></a>**PTX-0007 — The fee floors, under bit 33 `FEE_FLOOR`.** State: `feeRateLo`, `feeFloor`, a
pending pair and `eta`; both 0 at creation. One setter, direct for a holder of bit 33, with a router twin; named
parameters `feeRatePpm`, `feeFloor`, the chain word; `feeRatePpm ≤ 10^6`, `feeFloor < 2^64` and `≤ maxShielded`, not
both non-zero; else `FeeFloorInvalid()`. A raise of either waits the notice period; a change that raises neither
applies at once and clears the pending (the rule of PTX-0006). One view. With `minAmt = 0` a percentage floor
guarantees a relayer nothing before relaying; that is the token creator's choice and no refusal. The bit:
[CTR-GOV-0035](../../decisions/CTR-GOV-0035.md). *Tests:* `PqzTaxConfig.t.sol` `test_feeFloor_raise_waits`,
`test_feeFloor_lower_atOnce`, `test_feeFloor_bothNonZero_refused`, `test_feeFloor_missingRole`,
`test_feeFloor_bit23HolderRefused`.

<a id="PTX-0008"></a>**PTX-0008 — The tax account: a default and a mapping per seller.** `taxAccountOf(seller)` is the
seller's entry when set, else the token's default.

- **The default** is set by a holder of bit 23, at once (as `setTaxRecipient`), by its own setter and router twin. It
  may be 0 only while the mode is 0: setting a non-zero mode with no default is `ConfTaxTermsInvalid()`.
- **A seller's entry** is set by a holder of bit 21 `MODERATE` (owner 2026-12-22;
  [CTR-GOV-0008](../../decisions/CTR-GOV-0008.md)'s Change), at once, by its own setter and router twin with the named
  parameters seller UA, account UA, chain word. An account of 0 returns the seller to the default. No delay: an entry
  can only point tax at another valid account, and it is set back at once.
- **The grant words of bit 21.** Bit 21 is a scalar bit on the regulated kinds (`_scalarBits()`, the amount of
  `moderatedTransfer`). The mapping setter moves no amount and calls `use(21, holder, 0)`. A whole-shape holder passes.
  For a limited holder: `validUntil` and `maxUses` bound it, each change one use, the grantor's too; `total` and
  `perWindow` are not spent by a scalar of 0, so they bound nothing here; a grant with `min > 0` is refused
  (`GrantExhausted(0)`); a grant's `scope` is applied to the seller UA as `moderatedTransfer` applies it to `from`. A
  grantor that wants to bound a delegate's mapping changes sets `maxUses`; a limited grant without it changes entries
  as often as a whole-shape holder, the risk PTX-0009 accepts, ended by the revoke (at once for bit 21). Bit 21 stays
  in `_scalarBits()`: no mask and no layout moves.
- **A valid account**, checked at set time for both setters, else `TaxAccountInvalid(ua)`: a UA holding a current PQZ
  key of the token's key class and scope (on an opening token its scoped record, which carries the opening KEM key,
  CTR-UA-0043); not the token's `auditorUA`; not a pool, the sink or the token; for a seller's entry, not that seller;
  eligible under the token's rules `R` and not frozen (`Frozen(ua)`), as `setTaxRecipient` checks its recipient.
- **After set time nothing re-validates an entry.** An account frozen later, or named `auditorUA` later, refuses every
  payment to the sellers mapped to it (the receiver hooks, `AuditorAsParty`) until the entry or the default is changed:
  fail closed, and visible only as those refusals. The auditor's setter does not look at the mapping.
- Every account is the token's own: tokens share no mapping, default or key scope.
- At a payment the tax account's key is read at its current version; a rotation between proof and landing fails the
  statement's key check, as for any recipient.
- **What the mapping changes for privacy:** nothing while the seller is public. Each tax credit sits in the entry
  that names the seller, so attribution is the same with an own account, a shared one or the default.

*Tests:* `PqzTaxConfig.t.sol` `test_taxAccount_defaultWhenUnset`, `test_taxAccount_entryWins`,
`test_taxAccount_zeroReturnsToDefault`, `test_taxAccount_invalid` (no PQZ key, the auditor, the seller itself, a pool,
the token, a frozen account, an account not eligible under `R`: one case each), `test_taxAccount_bit21Only`,
`test_taxAccount_bit23CannotMap`, `test_taxAccount_limitedGrant_maxUses` (a grant of two uses: the third change is
`GrantExhausted(5)`; its `total` is unspent), `test_taxAccount_grantMinRefused`, `test_taxAccount_grantScope` (a
seller outside the grant's scope is refused, one inside passes), `test_taxAccount_auditorNamedLater_paymentRefused`,
`test_taxAccount_keyRotated_oldProofRefused` (the account's key rotated between proof and landing: the proof fails,
nothing moves; the control lands).

<a id="PTX-0009"></a>**PTX-0009 — A payment made against terms no longer in force is refused, with nothing moved.**
The call carries `taxAccount`, the four tax words, `minAmt` and the two fee words as named parameters; the buyer's
signature and the proof cover them. Before any signature or proof work the token compares each with its state:
`taxAccount ≠ taxAccountOf(payee)` is `TaxAccountMismatch(expected, got)`; a tax word or `minAmt` that differs is
`TaxTermsMismatch()`; with a fee leg, a fee word that differs is `FeeFloorMismatch()`. There is no grace window: the
buyer reads the terms, proves and signs again. Consequences, both accepted with R7: a moderator that changes an entry
often makes payments to that seller fail until its role is revoked; ciphertexts already credited stay with the old
account. *Tests:* `PqzTax.t.sol` `test_mappingChanged_refused_nothingMoved` (state hash before and after),
`test_termsChanged_refused`, `test_feeFloorChanged_refused_onlyWithFeeLeg`, `test_pendingMatures_oldProofRefused`.

### 3.4 The payment reference

<a id="PTX-0010"></a>**PTX-0010 — `payId`: optional, a commitment, never a clear `payNo`.**
`payId = metaPayId(PayMeta)` as the public pay entries compute it
([CTR-MTX-0026](../../decisions/CTR-MTX-0026.md): `keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(payNo,
save, schema, body)))`), with a fresh 32-byte salt and `save = false` (a saved record would publish `payNo`). The word
is 0 when no reference is given. The taxed entries take **no** `PayMeta`, string or body parameter, so a clear `payNo`
cannot be attached then or later: that is the form of the refusal ([ARCH-POS-0017](../../decisions/ARCH-POS-0017.md)'s
Change). `payId` is a block word, so the proof and the buyer's signature cover it and a relayer can neither swap nor
strip it. The token does not require it to be unique: instalments may repeat it, and a repeated `payId` links those
payments (ARCH-POS-0017). Without an envelope the seller gets `payNo` and the salt off chain and checks them against
the word. *Tests:* `selector_audit` row of the entry (no `PayMeta`-typed or `string` parameter in its ABI);
`PqzTax.t.sol` `test_payId_bound` (a relayed call with the word changed fails the signature);
`rule.json` rows reproducing `metaPayId` with `save = false`.

<a id="PTX-0011"></a>**PTX-0011 — The payment envelope: `PayMeta` sealed to the payee's payment KEM record.**
Optional, only with `payId ≠ 0`. One format for every route; the family is the route's: `pqz-pool` (2) on a PQZ token,
`zether-pool` (1) on a Zether token. No new family, record type or registration
([ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054)'s Change).

- **Recipients.** Role 0: the payee. Role 1: the tax account, a second envelope, the payer's option per payment and off
  by default in wallets. Each needs a published payment KEM version of the family; the call names the version it
  sealed to, and the token refuses a version the registry does not hold (`PayEnvelopeNoKey(ua, version)`).
- **Plaintext:** `salt(32) ‖ u8(schema) ‖ be2(|payNo|) ‖ payNo ‖ be2(|body|) ‖ body`, zero-padded to 320 B, or to
  2,112 B when longer (`payNo ≤ 256` B; `|payNo| + |body| ≤ 2,048` B, the node's default `max_pay_meta_bytes`). Two
  sizes only, so the length shows one bit.
- **Sealing.** Scheme 1 of the record (ML-KEM-1024 with X25519, the combiner and checks of CLI-SGN-0043) gives `ss`;
  `key = HKDF-SHA256(ikm = ss, salt = ∅, info = "scaas/pay-envelope/v1" ‖ u8(family) ‖ u8(role))`;
  `sealed = AES-256-GCM(key, nonce = 0^96, plaintext, aad)`,
  `aad = chainUid ‖ token(20) ‖ recipientUA ‖ be8(kemVersion) ‖ payId ‖ u8(role)`. The label is used nowhere else: the
  pool's deliveries and notes derive under their own labels, so one KEM key never yields the same derived key for two
  purposes.
- **Coins.** `coins = SHAKE256("SCAAS-PAY-ENV-COINS-V1" ‖ seedPay ‖ u8(role) ‖ payId ‖ keccak256(kemPk))[0..64)`,
  the first 32 bytes the ML-KEM encapsulation randomness, the rest the X25519 ephemeral secret, as the sealed opening
  draws its coins (CTR-PQZ-0040). `seedPay` is the route's per-payment sender seed (`seed_enc` on this route). The
  sender can so re-open its own envelope from state and its seed; and a seed reused by a wallet fault never reuses a
  key and nonce on another plaintext, because another plaintext is another `payId`. No release build takes
  caller-supplied coins.
- **Bytes.** An envelope is `mlkemCt (1,568) ‖ x25519Eph (32) ‖ sealed (336 or 2,128)`: 1,936 B or 3,728 B
  [derived]. `envHash = keccak256` over the role 0 envelope, its `kemVersion`, then the role 1 envelope and its
  `kemVersion` (empty and 0 when absent), length-prefixed; 0 when no envelope is given.
- **Token checks**, nothing cryptographic: each envelope empty or exactly 1,936 B or 3,728 B
  (`PayEnvelopeLength(role, length)`); `payId ≠ 0` (`PayEnvelopeWithoutPayId()`); the KEM version exists.
- **In state.** Every envelope is kept in the op blob (§5.4), as the sender memo is.
- **Reading.** The recipient decapsulates, opens, recomputes `metaPayId` and compares it with `payId`; any failure is
  "no envelope", with the same local handling whatever failed. Erasure by deleting the salt is lost for a payment
  that used an envelope, which is why it stays an opt-in.
- **Accepted (owner 2026-12-22): one key, two exposures.** Whoever holds the KEM secret reads the pool deliveries and
  the envelopes, the holder of an exported view key of a tier that carries the KEM secret included (PQP-0126); the
  wallet's notice before that export says so.

*Tests:* `envelope.json` (both sizes, both roles, seal and open, read by `clientkeys` and every `ua-*`);
negatives, each against its positive control: a changed `payId`, token, recipient, version or role in the `aad` fails
to open; a pool-delivery key derived from the same `ss` does not open it; `PqzTax.t.sol` `test_envelope_noKemVersion`,
`test_envelope_withoutPayId`, `test_envelope_length`, `test_envelope_inBlob`.

### 3.5 Refusals

<a id="PTX-0012"></a>**PTX-0012 — Named refusals.** A prover, wallet or SDK refuses to build, by these names, what
the rule excludes; the token refuses what its state excludes. A witness outside the rule has no valid proof: on chain
that is the route's proof failure, never a named tax error, because the token never sees an amount.

| Where | Name | When |
|---|---|---|
| Builder | `TAX_BELOW_FLOOR` / `TAX_ABOVE_CAP` | (L) / (U) fails |
| Builder | `NET_BELOW_MIN` | (M) fails |
| Builder | `FEE_BELOW_FLOOR` | (F) fails |
| Builder | `AMOUNT_RANGE` | `N`, `T` or `F` `≥ 2^64`, or (R) fails: `N + T + F + fee ≥ 2^64`. Decided from the row alone |
| Builder | `BALANCE_BELOW_TOTAL` | `N + T + F + fee` above the sender's balance. Needs the balance, so it is no row of `rule.json`; each builder tests it beside its control |
| Builder | `EQUAL_KEYS` | two ciphertexts of one randomness group would be under equal key bytes at an equal window: the payee and the tax account, and with `S = 0` either of them and the sender. `Enc` refuses this (§4.2 of pq-zero-knowledge.md); the builder names it before proving. A registration proves knowledge of its key (`R_REG`), so equal bytes are one holder under two UAs, and such a pair cannot be paid and taxed in one payment |
| Builder | `PAY_ENVELOPE_NO_KEY` | the recipient has no payment KEM version of the family |
| Token | `ConfTaxNotConfigured()` | mode 0 |
| Token | `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch` | [PTX-0009](#PTX-0009) |
| Token | `FeatureNotSet(23)` | [PTX-0014](#PTX-0014) |
| Token | `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`, `PayEnvelopeLength` | [PTX-0011](#PTX-0011) |
| Token, setters | `ConfTaxTermsInvalid`, `TaxAccountInvalid`, `FeeFloorInvalid`, `FeatureNotSet(21 / 23 / 33)` | PTX-0006 to PTX-0008, PTX-0014 |

*Tests:* each builder name has a row of `rule.json` or, for `BALANCE_BELOW_TOTAL` and `EQUAL_KEYS`, a builder test
beside its control (`ua-rs` `tax_balance_below_total`, `tax_equal_keys`: one changed input each); each token name has
its negative in `PqzTax.t.sol` or `PqzTaxConfig.t.sol`.

### 3.6 Known answers

<a id="PTX-0013"></a>**PTX-0013 — One table, read by every implementation.** `smartcontracts/vectors/tax/rule.json`,
written by its generator, holds rows `{N, T, F, fee, block words} → accept | the builder's refusal name` and, per
row, the public fee floor `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`. A row holds everything its answer depends on: `fee`
is the public fee word (0 where the table below does not give it), and no row depends on a balance. Every prover of a
route, `clientkeys` and every `ua-*` evaluate the whole row; the node holds no amount and reads the public-floor
column only ([PTX-0040](#PTX-0040)). Editing one reproducer alone is a defect.
The rows below are part of it [derived; `10%` is `taxRateLo = 100,000`]:

| Row | Words `(ρ_lo, T_lo, ρ_hi, T_hi)`, `minAmt` | `N` | Valid `T` | One unit outside |
|---|---|---|---|---|
| T1 10 % | `(100000, 0, 100000, 0)`, 0 | 1,000 | 100 | 99 `TAX_BELOW_FLOOR`; 101 `TAX_ABOVE_CAP` |
| T1 10 %, small | the same | 9 | 0 | 1 `TAX_ABOVE_CAP` |
| T1 8 % | `(80000, 0, 80000, 0)`, 0 | 1,234,567 | 98,765 | 98,764; 98,766 |
| T1 10 %, top | `(100000, 0, 100000, 0)`, 0 | 16,769,767,339,735,956,014 | 1,676,976,733,973,595,601 (`N + T = 2^64 − 1`, `fee = 0`) | `N + 1` with the same `T`: (L), (U), (M) hold and `N + T = 2^64`, so `AMOUNT_RANGE` by (R); no `T` is valid for `N + 1` |
| T1 10 %, top, with a fee | the same, `fee = 1` | the same `N` | none | the same `T`: `AMOUNT_RANGE` by (R) (`N + T + fee = 2^64`) |
| T2 8–10 % | `(80000, 0, 100000, 0)`, 0 | 1 | 0 | 1 `TAX_ABOVE_CAP` |
| T2 8–10 % | the same | 49 | 3 to 4 | 2; 5 |
| T2 8–10 % | the same | 1,000 | 80 to 100 | 79; 101 |
| T2 8 %, no cap | `(80000, 0, 1000000, 2^64 − 1)`, 0 | 1,000 | 80 to `2^64 − 1` | 79 |
| T3 floor 5 | `(0, 5, 1000000, 2^64 − 1)`, 0 | 1,000 | 5 to `2^64 − 1` | 4 |
| T3 floor 5 | the same | 0 | 5 to `2^64 − 1` | 4 |
| `minAmt` | T1 10 %, `minAmt = 500` | 500 | 50 | `N = 499`: `NET_BELOW_MIN` |
| Fee (c) | `feeFloor = 7` | 1,000 | `F ≥ 7` | 6 `FEE_BELOW_FLOOR` |
| Fee (d) | `feeRateLo = 10000` (1 %), `minAmt = 500` | 1,000 | `F ≥ 10` | 9 `FEE_BELOW_FLOOR`; public floor 5 |

The row "T2 8–10 %, `N = 1`" is the case the ceiling form would have left without a valid `T`. *Tests:* the table's
checker regenerates and compares (`--check`); each consumer's reader test fails on one changed cell (mutant per
consumer).

## 4. `R_TX_TAX` (SPECIFIED; PQZL)

### 4.1 Forms and ids

<a id="PTX-0020"></a>**PTX-0020 — One relation, eight forms.** `R_TX_TAX` is `R_TXM`
([CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026)) with a fixed leg layout and the rows of
[PTX-0023](#PTX-0023): leg 0 the payee (`N`), leg 1 the tax account (`T`), leg 2 the fee payee (`F`) only when
`feePayee ≠ 0`. A form is `(S, F, A)`: `S` = 1 on an opening token (the sender's own randomness group, as `R_TXS`), 0
otherwise; `F` = 1 with the fee leg; `A` = 1 with the auditor on. No decoy leg exists in any form.

<a id="PTX-0021"></a>**PTX-0021 — Two new proof ids per set, as `PQZL_ID` and `PQZL_SPLIT_ID` are two.**
`PQZL_TAX_ID = keccak256("scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/tax-v1")` serves the four forms with `S = 0`;
`PQZL_TAX_SPLIT_ID = keccak256("…/tax-split-v1")` serves the four with `S = 1`. Both are generated by
`pqz-core/params/sets/gen_set.py` from `set.toml` into every generated header and `PqzSet.sol`; no hash is written by
hand. Under them `pqz-stmt` accepts `R_TX_TAX` only; every existing id refuses it; the split id is never served on the
precompile path, as `PQZL_SPLIT_ID` is not. The existing ids, their statements, vectors and id digests do not move
(R1). A token's `proofSystemId` is unchanged; the taxed entry uses the tax id of the token's opening flag, shown by its
own view. `opTag = keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-V1")` =
`0x76cbd0339975c91d83daf2dc941d5f1a8ece1636f1c98c04c9c71e323745141c` [computed; the generator pins it]. Each form has
its own ABDLOP code, assigned by the generator and distinct from every existing code. *Tests:* `pqz-stmt`
`tax_id_serves_only_tax` (each existing form under a tax id and each tax form under each existing id: refused as
`ProofSystemId`); `pqz-vectors --check` with the existing `proofs_fnv` lines byte-identical; `id-digests.json` rows of
the existing ids unchanged; a `PqzSet` test that the four ids of a set are pairwise distinct.

### 4.2 Groups and randomness

<a id="PTX-0022"></a>**PTX-0022 — Legs are grouped by trust; no group's seed opens another group.**

| Group | Legs and ciphertexts | `S = 0` (registry-key token, and `offchain-token` without the opening) | `S = 1` (opening token) |
|---|---|---|---|
| Sender's | the new balance `v_f` | inside the payment group, as `R_TX` | its own `(r_f, e1_f)` and `u_f`, as `R_TXS`; nobody gets a seed |
| Payment | `v_N`, `v_T`, their auditor copies | `(r_0, e1_0)`, `u_pay`; no seed is handed out | `(r_1, e1_1)`, `u_pay`; one sealed opening each to the payee and the tax account, and one to the auditor when on |
| Fee (`F = 1`) | `v_F`, its auditor copy | its own `(r, e1)`, `u_fee` (Q25) | its own `(r_2, e1_2)`, `u_fee`; one sealed opening to the fee payee, and one to the auditor when on |

- **Hint budget.** The payment group holds at most two legs with their auditor copies and, with `S = 0`, `v_f`: the
  shape of `R_TXM` at `M = 2`, `G = 1`, which every set builds (`S_AUD ≥ 2` at all four). Auditor windows as
  CTR-PQZ-0026: the payee's copy at window 0, the tax account's at 1, the fee payee's at 0 of its group.
- **Derivation, `S = 0`:** CTR-PQZ-0019's op 7 group rule unchanged: the payment group from `seed_enc`, the fee group
  from `seed_enc_1`.
- **Derivation, `S = 1`:** `(r_f, e1_f, e2_f)` from `seed_enc` as CTR-PQZ-0038. For group `g` (1 payment, 2 fee):
  `seed_grp(g) = SHAKE256("SCAAS-PQZ-ENC-TAXGRP-V1" ‖ seed_enc ‖ be4(g) ‖ (UA_j ‖ keccak256(pk_j)) for the group's
  legs in leg order)[0..32)`; `Enc` draws `r_g, e1_g`, then `e2` of each leg in leg order, then each auditor copy's
  `e2` in leg order. Each group seed is a one-way output of `seed_enc` with its own index; none is an input of
  another.
- **Openings, `S = 1`:** CTR-PQZ-0040 with `seed_leg` replaced by `seed_grp(g)` and two stated differences. The
  same: roles (0 a recipient, 1 the auditor), KEM and lengths (1,648 B); `aad`'s ciphertext hash is over `P(u_g)` and
  the reader's own `P(v)` (the auditor's: its copies of the group in leg order). **Difference 1, the leg index:** the
  coins and the `kek` derivation take `u8(leg)` after the role (the leg index of PTX-0020; for the auditor the group
  index), under the labels `SCAAS-PQZ-OPEN-TAX-COINS-V1` and `SCAAS-PQZ-OPEN-TAX-KEK-V1`. The payee and the tax
  account are both role 0 on one seed; without the index two UAs with equal opening KEM key bytes would get one `kek`
  at nonce 0 under two `aad`. The recipient's check is the holder check (CLI-SGN-0051) on its own leg: re-derive the
  group, re-encrypt, compare `u_g` and its `v` bytes; it never applies its PQZ secret to the credit. `memoHash` covers
  every opening (CTR-PQZ-0034's Change).
- **Difference 2, the seal guard is per payment.** CTR-PQZ-0040's guard is "one `seed_enc` seals one credit": a
  second credit under the same seed is `SeedReused`. A taxed payment seals up to five openings and two envelopes
  from one `seed_enc`, so as written the guard refuses the tax account's opening of every valid payment. Here: **one
  `seed_enc` seals one payment.** The payment fingerprint is `SHA3-256("SCAAS-PQZ-SEAL-GUARD-TAX-V1" ‖` the form
  `(S, F, A)` `‖ P(u_f)` or empty `‖ P(v_f) ‖ P(u_pay) ‖ P(u_fee)` or empty `‖` for each leg in leg order its UA, its key hash,
  `P(v)` and its auditor copy or empty `‖ auditorUA` and its key hash or empty `‖ payId ‖ envHash)`. The sealer keeps
  one fingerprint per guard key (the hash of `seed_enc`, as today, in the same table as the single transfer's, so a
  seed used for an op 1 credit is refused here and the reverse). Every opening and every envelope of the payment is
  sealed through `seal_payment(seed_enc, fingerprint, item)`: an equal fingerprint passes, for every item of the
  payment and for a rebuild of the same payment (the re-seal of the holder check); another fingerprint is
  `SeedReused` and nothing is sealed. So a reused seed with any other party, key, amount, ciphertext, `payId` or
  envelope is refused, which is what keeps `r_g`, the GCM key and nonce, and the envelope's key and nonce from a
  second use; and no valid payment is refused, because all its items carry one fingerprint. No release build seals an
  opening or an envelope of this route outside the guard; with `S = 0` there is no opening and the guard covers the
  envelopes.
- **What sharing the payment group reveals** (accepted, R8): the payee can compute `T` (which it knows from `N` and a
  T1 rate anyway); the tax account's holder reads `N` exactly; the auditor reads both. The fee payee holds only the
  fee group's seed and reads `F`.

*Tests:* `pqz-ffi` `opening` rows for both groups (`opening.json`); **separation:** the holder check of the fee leg
run with the payment group's seed fails, and the reverse, each beside its passing control (`ffi/tests/tax_groups.rs`
`payment_seed_does_not_open_fee`, `fee_seed_does_not_open_payment`); a mutant that derives the fee group from
`seed_grp(1)` must turn the first red; a salt reused with another payee gives another `seed_grp(1)`. **The guard**
(`ffi/tests/tax_guard.rs`): `guard_seals_whole_payment` (the positive control: all five openings and both envelopes of
form `(1,1,1)` seal, twice); `guard_refuses_reused_seed`, one case per changed input beside that control (another
payee, tax account, fee payee, key, `v_T`, `payId`, envelope): `SeedReused`, nothing returned;
`guard_shared_with_single_transfer` (a seed that sealed an op 1 credit is refused, and the reverse); a mutant that
keys the guard per credit must turn the control red, and one that drops the fingerprint comparison must turn the
refusals red. **The leg index:** `opening.json` rows where the payee and the tax account hold equal opening KEM key
bytes: the two `kek` differ; a mutant without the index makes them equal.

### 4.3 Statement

Serialization v1 ([§8.1](../../contracts/pq-zero-knowledge.md#serialization)): 32-byte big-endian words; a coefficient
canonical `< q`.

```text
statement = debit header (20 words, 640 B) ‖ rule block (12 words, 384 B, PTX-0001) ‖ body
body      = pk_f ‖ pk_payee ‖ pk_tax ‖ [pk_fee] ‖ [pk_a] ‖ u_Σ ‖ v_Σ ‖ u_pay ‖ [u_fee] ‖ [u_f]
            ‖ v_N ‖ v_T ‖ [v_F] ‖ v_f ‖ [v_aN ‖ v_aT ‖ [v_aF]]
length    = 1,024 + PK·(5 + 2F + A + S) + 128·(4 + F + A·(2 + F))        PK = the set's key size in a statement
```

`Σ = (u_Σ, v_Σ)` is the sender's total ciphertext that the token builds from state (`T` in pq-zero-knowledge.md; renamed
here because `T` is the tax). Header words as the debit header, with: word 0 the op tag of PTX-0021; word 1 the tax
id; word 6 `toUA` = 0 and word 10 `recipient` = 0 (the parties are block words); word 9 `amount` = 0; word 8 `fee` the
public fee (§5.3), `< 2^64`; word 14 `auditorOn` ∈ {0, 1}; word 19 `memoHash`.

**Decoder order** (`pqz-stmt`): op tag; id; header present; `auditorOn` ∈ {0, 1}; `F` from `feePayee ≠ 0`; `S` from
the id; the length equals the formula for `(S, F, A)`; the range of each block word (PTX-0001), with `feeRateLo =
feeFloor = 0` when `feePayee = 0`; `fee`, `amount`, salt; coefficients. Under one id `S` is fixed and the words fix
`F` and `A`, so the form is decided before the length is compared.

Lengths [derived from the formula]; all inside `MAX_INPUT` 524,288 B with a proof at `MAX_PROOF` 98,304 B (the
largest, 204,800 + 98,304 + 5 = 303,109 B):

| Set | `PK` | `(0,0,0)` | `(0,0,1)` | `(0,1,1)` | `(1,0,1)` | `(1,1,1)` |
|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 16,384 | 83,456 | 100,096 | 133,120 | 116,480 | 149,504 |
| `n2304-kmax4096` | 18,432 | 93,696 | 112,384 | 149,504 | 130,816 | 167,936 |
| `n2560-kmax16384` | 20,480 | 103,936 | 124,672 | 165,888 | 145,152 | 186,368 |
| `n2816-kmax65536` | 22,528 | 114,176 | 136,960 | 182,272 | 159,488 | 204,800 |

*Tests:* `pqz-stmt` `tax_len` (the formula against the encoder at four sets, eight forms); `pqz_kat.py --check`
rebuilds every vector statement independently; decoder negatives, one per rule above, each one change from a valid
statement.

### 4.4 Witness and rows

<a id="PTX-0023"></a>**PTX-0023 — Rows.** Witness: `s_f, e_f`; per group `r_g, e1_g`; per leg its 16 digits
`d_N, d_T, [d_F]` and `e2`; `e2_f`; with the auditor one `e2` per leg; `d′`; and derived by the prover `M_i`, `c_i`,
`e_Σ`, and the bound rows' digits and carries. Rows 1–7 are `R_TXM`'s (with row 2′ and row 4 over `(r_f, e1_f)` when
`S = 1`, as `R_TXS`), with the legs above and `f = digits(fee)`:

```text
row 7    M_i + c_{i−1} = d′_i + d_N[i] + d_T[i] + [d_F[i]] + f_i + 16·c_i,           i < 16,  c_{−1} = c_15 = 0
row L    10^6·d_T[i] + κ[i] + k[i−1]  = ρ_lo·d_N[i] + 10^6·τ_lo[i] + y[i] + 16·k[i],   i < 22,  k[−1] = k[21] = 0
row U    ρ_hi·d_N[i] + 10^6·τ_hi[i] + k′[i−1] = 10^6·d_T[i] + z[i] + 16·k′[i],         i < 22,  k′[−1] = k′[21] = 0
row M    w[i] + μ[i] + m[i−1] = d_N[i] + 16·m[i],                                      i < 16,  m[−1] = m[15] = 0
row F    10^6·d_F[i] + κ[i] + k″[i−1] = p_lo·d_N[i] + 10^6·φ[i] + x[i] + 16·k″[i],     i < 22,  k″[−1] = k″[21] = 0   (F = 1)
```

Public, computed by prover and verifier from the block: `ρ_lo, ρ_hi, p_lo` (the rate words); `τ_lo, τ_hi, μ, φ` the
base-16 digits of `taxFloor`, `taxCap`, `minAmt`, `feeFloor` (16 digits, 0 above); `κ` the digits of `10^6 − 1`
(`0xF423F`, 5 digits, 0 above). `d_N[i] = d_T[i] = d_F[i] = 0` for `i ≥ 16` (they are not witness there). Ranges, each
exact by binary decomposition: `y, z, x, w ∈ [0, 16)`; `k, k′, k″ + 2^21 ∈ [0, 2^22)`; `m ∈ {0, 1}`; the norms and the
ranges of `d`, `d′`, `M_i`, `c_i`, `e_Σ`, every `e2`, `r_g`, `e1_g` as `R_TXM` and `R_TXS` state them. Multiplying each
row by `16^i` and summing gives, with the end carries 0, exactly (L), (U), (M) and (F) of
[PTX-0002](#PTX-0002) with `Y = Σ y[i]·16^i ≥ 0`, `Z ≥ 0`, `X ≥ 0`, `N − minAmt = Σ w[i]·16^i ≥ 0`; row 7 gives
`Σ M_i·16^i = b′ + N + T + F + fee`, so no overspend. The same digit witnesses `d_N, d_T, d_F` enter rows 3 (and 5),
which bind them to the published ciphertexts. Soundness of the integer reading: [§7.4](#74-soundness-of-the-integer-rows).

**Binary witness bits** [derived by counting; the effect on proof size and prover time is not measured]: row L and
row U `22·4 + 21·22 = 550` each; row M `16·4 + 15 = 79`; row F 550. Rows L and F would fit 21 positions (`Y, X <
2^84 = 16^21`) and only row U needs 22 (`Z < 2^85`); all three keep 22 so that they are one row shape, at 26 bits
each (D4). With `R_TXM`'s part (`base − 64 + 64·legs`,
`base = 2·16·4 + 16·MBITS + 15·CBITS + 16·EBITS`):

| Set | `base` | `F = 0`: `base + 64 + 1,179` | `F = 1`: `base + 128 + 1,729` |
|---|---|---|---|
| `n2048-kmax1024` | 917 | 2,160 | 2,774 |
| `n2304-kmax4096` | 1,011 | 2,254 | 2,868 |
| `n2560-kmax16384` | 1,105 | 2,348 | 2,962 |
| `n2816-kmax65536` | 1,199 | 2,442 | 3,056 |

*Tests:* `pqzl/rust/tests/tax.rs`: a valid proof per form and set; per row one witness that violates only that row
(`T` one below (L), one above (U), `N = minAmt − 1`, `F` one below (F), a balance one short) has no accepting proof
through the honest prover's refusal **and** through a test-hook prover that skips the witness check (the verifier must
reject); a statement with one block word changed after proving is rejected. The same rows through the C oracle, wasm32,
and both the generic and the specialised verifier (`sv`, `tbox`, `fnv` steps). Mutants on each row's constants
(`10^6`, `κ`, the end-carry constraints, the range widths) through `scripts/mutant_guard.py`.

## 5. The token entry (SPECIFIED; EVM)

### 5.1 One entry

<a id="PTX-0030"></a>**PTX-0030 — One operation, one declared entry, relayable.** Kinds 12 and 13 declare
`mtxConfidentialPayWithTax` in their ABI ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); its body in a linked
external library first, a body module only behind the declared forwarder). As every PQZ op
([CTR-PQZ-0015](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0015), CTR-PQZ-0021) it is reachable as a direct call and
as the inner call of an envelope (`mtxExecute`, `uaExecute`) whose data is byte-identical to the direct calldata, at an
outer fee of 0 too; it is on `mtxSelectors()` and `_uaAllowed`, and stays refused in `mtxBatch` / `uaBatch`
(`MtxNotBatchable`). There is no `…Compact` twin: the entry follows the token's `disclosureMode`, and the mode is
folded into the statement binding exactly as CTR-PQZ-0025 folds it (the direct binding binds the verifier fee in force
on an `OFFCHAIN` token). *Tests:* `PqzTax.t.sol` `test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`,
`test_batch_refused`; `selector_audit/` and the node's allow-list equality tests in both directions.

<a id="PTX-0031"></a>**PTX-0031 — Named, typed parameters; nothing packed.** The arguments are one struct of named
fields, the proof, the buyer's authorization, the beneficiary and the optional `accHint`, as the single transfer has
them. The struct's fields, each a named typed member (a crypto object stays `bytes`):

| Group | Fields |
|---|---|
| Sender, as `PqzTransferArgs` | `p`, `validUntilBlock`, `shieldIn`, `fromUA`, `keyVersion`, `beneficiaryUA`, `salt`, `ownTag`, `vFrom`, `uFrom` (opening token only), `sealedMemo` |
| Parties | `payee`, `taxAccount`, `feePayee` |
| Terms the buyer signed against | `taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor` |
| Reference | `payId`, the payee's envelope with its `kemVersion`, the tax account's envelope with its `kemVersion` (each empty or complete) |
| Payment group | `uPay`, `vNet`, `vTax`, and with the auditor `vNetAuditor`, `vTaxAuditor` |
| Fee group (`feePayee ≠ 0`) | `uFee`, `vFee`, and with the auditor `vFeeAuditor` |
| Openings (opening token only) | one `PqzOpening` each: to the payee, the tax account, the auditor of the payment group, the fee payee, the auditor of the fee group |

A field its form does not use is empty or 0, else `BadPayload`. Node JSON carries the same names in snake case.
*Tests:* `PqzTax.t.sol` `test_unusedField_refused` (one case per optional field); the node's `guard.rs` rule refuses a
hex or packed form (`HEX_ARGS_REFUSED`).

### 5.2 Authorization

<a id="PTX-0032"></a>**PTX-0032 — The buyer signs a typed struct that names every block word.** `PqzTaxAuth`, in the
token's EIP-712 domain, checked through the registry's `requireAuthorized` with the purpose `PqzAuth` uses (an `msig`
by its m-of-n). Fields in order: `PqzAuth`'s fields from `op` to `memoHash` (with `to` and `recipient` 0 and `amount`
0), then the twelve block words under their names of PTX-0001, then `bodyHash` (the statement after header and block)
and `proofHash` (ARCH-POS-0033). Its type string and typehash are generated, pinned by a `*TypehashIsPinned` test and
by a row of `typed_ops.json`. A wallet shows the parties, the terms, the fee floor and `payId` from the typed data;
it shows `N`, `T`, `F` from its own build. Confidential value moves only on this signature and the proof; an envelope
signer authorizes only the outer fee, as today. *Tests:* `test_PqzTaxAuthTypehashIsPinned`; `typed_ops.json` digest
rows reproduced by `clientkeys`, `ua-rs` and forge, one of them relayed with a non-zero unbound `relayer` and
`feeRecipient` equal to the zeroed form; `PqzTax.t.sol` `test_auth_eachBlockWordBound` (one changed word per case:
`AuthRejected`).

### 5.3 Checks, in order

<a id="PTX-0033"></a>**PTX-0033.** Cheap first; every refusal moves nothing.

1. Feature 23 (`FeatureNotSet(23)`, [PTX-0014](#PTX-0014)); mode ≠ 0 (`ConfTaxNotConfigured`);
   `block.number ≤ validUntilBlock`; the regulated hooks of a confidential transfer
   on kinds 12 and 13 for the sender and the beneficiary, unchanged
   ([asset-suite.md §2.11](../../contracts/asset-suite.md#regulated-rules)); the three credits are shielded receivers
   and take the checks an op 7 leg takes there.
2. The terms ([PTX-0009](#PTX-0009)).
3. Parties: `fromUA`, `payee`, `taxAccount` and a non-zero `feePayee` pairwise distinct (`SelfTransfer`,
   `DuplicateRecipient`; `payee = taxAccount` is `TaxRecipientIsPayee`); each a registered UA holding a PQZ key of the
   token's class and scope (`AccountNotRegistered`); with the auditor on, none is `auditorUA` (`AuditorAsParty`), and
   under `FULL` the auditor is on (`AuditorRequired`).
4. Shapes: every field of its form present and of its length; no `u` all zero (`ZeroU`); coefficients `< q`; the
   reference ([PTX-0011](#PTX-0011)); the sender's checks of §7.4 (`p`, the inline window, `shieldIn`, `unitsOf ≤ K_MAX`,
   the beneficiary).
5. The public fee word: `fee = txFee + verifierFee` (`txFee = confidentialFee` with a beneficiary, else 0;
   `verifierFee` on `OFFCHAIN` only); no decoy fee exists on this entry. `≥ 2^64` is `AmountOutOfRange`.
6. The statement, built by the token from state and the arguments; `PqzTaxAuth`; then the proof: on a `PRECOMPILE`
   token `PQZ(OP_TRANSFER_TAX, statement ‖ proof)`, on an `OFFCHAIN` token the verifier's verdict (§6.2).

A statement view (arguments and binding in, statement bytes out) lets a prover and the node rebuild the exact bytes,
as `transferStatement` does. *Tests:* `PqzTax.t.sol` one negative per check with the state hash unchanged, each beside
the passing control; `test_statementView_equalsVerified`.

### 5.4 Effects and storage

<a id="PTX-0034"></a>**PTX-0034 — Every ciphertext, opening and envelope stays in contract state.**

- **Sender:** exactly a debit of §7.4: `acc` a reference to the new blob, `accUnits = 1`, `rolled = floor = p`,
  `sendCounter + 1`, the debit record; `totalShielded = totalShielded + shieldIn − fee`. `N`, `T` and `F` stay
  shielded, so the public supply invariants do not move.
- **Credits:** one pending slot per leg, in leg order, each one unit of its recipient's `K_MAX`; never refused for a
  full queue (CTR-PQZ-0008). Rollover is the existing one; on an opening token the holder-signed one with skip marks
  (CTR-PQZ-0041).
- **The blobs are the existing stored format, not a parameter.** An op blob is a concatenation of crypto objects in
  state (CTR-PQZ-0023, CTR-PQZ-0040), the one place the repository keeps such a format; the rule "no packed `bytes`
  holding several fields" governs call arguments, typed structs and node JSON, and PTX-0031 follows it. What a reader
  needs to parse a blob is not inferred from its length: it is the named record below.
- **The main blob** (one SSTORE2; `[x]` only in the form named):

  ```text
  salt(16) ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)]_A ‖ payee(32) ‖ P(v_T) ‖ [P(v_aT)]_A ‖ taxAccount(32) ‖ P(v_f) ‖ payId(32)
    ‖ [P(u_f) ‖ O_payee ‖ O_tax ‖ [O_aud]_A ‖ ownTag(32) ‖ kv(8·n) ‖ u8(n), n = 2 + A]_S
    ‖ [env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖ be8(kemVersion_1)]
  ```

  The prefix to `P(v_f)` is an op 7 blob at `M = 2`, `G = 1`; the envelopes, the only parts of two sizes, are last, so
  every other offset depends on `S` and `A` alone. `entryPtr[entryRef]` names the main blob; `entryRef` is CTR-PQZ's
  (`fromUA`, `sendCounter`), and `payId` is a separate word.
- **The fee blob** (a second SSTORE2, only with a fee leg, at every set):
  `P(u_fee) ‖ P(v_F) ‖ [P(v_aF)]_A ‖ feePayee(32) ‖ [O_fee ‖ [O_audF]_A ‖ kv(8·n) ‖ u8(n), n = 1 + A]_S`. The fee
  payee's pending slot points into it. One rule at every set: in one blob the largest form passes 64 KiB at
  `n2816-kmax65536` (43,669 + 22,569 = 66,238 B before any envelope) [derived from the layout].
- **Offsets** [derived; `U = n·PACK_BITS/8` the packed `u` (10,752 / 13,248 / 16,000 / 19,008 B per set), `V =
  2·PACK_BITS` the packed `v` (84 / 92 / 100 / 108 B), `a = A`, an opening 1,648 B]:

  | Object | Main blob offset | | Object | Fee blob offset |
  |---|---|---|---|---|
  | `salt` | 0 | | `P(u_fee)` | 0 |
  | `P(u_pay)` | 16 | | `P(v_F)` | `U` |
  | `P(v_N)`, `P(v_aN)` | `16 + U`, `16 + U + V` | | `P(v_aF)` | `U + V` |
  | `payee` | `16 + U + (1 + a)·V` | | `feePayee` | `U + (1 + a)·V` |
  | `P(v_T)`, `P(v_aT)` | `48 + U + (1 + a)·V`, `48 + U + (2 + a)·V` | | `O_fee` (`S = 1`) | `32 + U + (1 + a)·V` |
  | `taxAccount` | `48 + U + (2 + 2a)·V` | | `O_audF` (`S = 1`, `A = 1`) | `1,680 + U + (1 + a)·V` |
  | `P(v_f)` | `80 + U + (2 + 2a)·V` | | `kv`, `u8(n)` (`S = 1`) | after the last opening; `u8(n)` the last byte |
  | `payId` | `80 + U + (3 + 2a)·V` | | | |
  | `X` = end of the fixed part | `112 + U + (3 + 2a)·V` | | | |
  | `P(u_f)`, `O_payee`, `O_tax`, `O_aud` (`S = 1`) | `X`, `X + U`, `X + U + 1,648`, `X + U + 3,296` | | | |
  | `ownTag`, `kv`, `u8(n)` (`S = 1`) | `X + U + 1,648·(2 + a)`, then 32 further, then `8·(2 + a)` further | | | |
  | `env_0` | `Y = X + S·(U + 1,648·(2 + a) + 32 + 8·(2 + a) + 1)` | | | |
  | `env_1` | `Y`, or after `env_0 ‖ be8(kemVersion_0)` when both are present | | | |

- **Length does not identify the form** [computed for the four sets, `S` = 0 and 1]: the 18 forms `(A`, the envelope
  class of role 0, of role 1`)` of a token have 12 distinct main-blob lengths. One envelope to role 0 and one to role 1
  are equal in length, and so are small + large and large + small; a reader that guessed would hand the tax account's
  envelope to the payee's parser. No taxed blob length equals the length of an op 1 or op 7 blob at any set, but that
  is a coincidence of sizes and is not relied on either.
- **The blob record** (state, one word per blob of a taxed payment, written by the token; `PqzStorage`, a mapping
  appended after its last slot): `taxedBlob(address blob)` returns the named fields `part` (0 = not a blob of a taxed
  payment, 1 the main blob, 2 the fee blob), `opening` (`S`), `auditorOn` (`A`), `feeLeg` (`F`), `envelope0` and
  `envelope1` (0 none, 1 = 1,936 B, 2 = 3,728 B) and `other` (for a main blob its fee blob, 0 without a fee leg; for
  a fee blob its main blob). The record, with the offsets above, places every object; `part = 0` tells a reader that
  the blob belongs to another op and is parsed by that op's rule. Every reader starts from state it already has:

  | Reader | Path, all in state |
  |---|---|
  | Sender (recovery from its seed) | `sendCounter` → `entryRef` → `entryPtr` → the main blob → `taxedBlob` → `other` = the fee blob; the memo |
  | Payee, tax account's holder | its pending slot → the main blob → `taxedBlob` (`part = 1`) → its `v`, its opening, `payId`, the envelope of its role |
  | Fee payee (a relayer) | its pending slot → the fee blob → `taxedBlob` (`part = 2`) → its `v`, its opening; `other` → the main blob for the parties and `payId` |
  | Auditor, and a disclosure of any leg | `entryRef` → `entryPtr` → the main blob → `taxedBlob` → its copies and opening of the payment group; `other` → the fee blob for `v_aF` and its fee-group opening |

- **Ceiling.** A build assert holds each blob, with both envelopes at the large size, under the two limits that bound
  it at every set: the 64 KiB line of a stored blob (65,536 B with SSTORE2's one-byte prefix) and the pending slot's
  16-bit offsets (65,535). The largest main blob is 43,669 + 2 × 3,736 = 51,141 B at `n2816-kmax65536` [derived].
- **Sizes** [derived from the layout with `PACK_BITS`-packed objects, a 1,648 B opening, a key-version tail of
  `8·n + 1` B per blob on an opening token, no envelope; not measured], main + fee:

  | Set | `S=0, A=1`, no fee | with fee | `S=1, A=1`, no fee | with fee |
  |---|---|---|---|---|
  | `n2048-kmax1024` | 11,284 | + 10,952 | 27,037 | + 14,265 |
  | `n2304-kmax4096` | 13,820 | + 13,464 | 32,069 | + 16,777 |
  | `n2560-kmax16384` | 16,612 | + 16,232 | 37,613 | + 19,545 |
  | `n2816-kmax65536` | 19,660 | + 19,256 | 43,669 | + 22,569 |

- **Memo:** CTR-PQZ-0023's encoding with `M = 2` or `3` legs (`18 + 40·M`: 98 B or 138 B), so the sender recovers
  `N`, `T`, `F` and the parties from state and its seed.
- **Disclosure:** CTR-PQZ-0014 unchanged; a leg of a taxed entry is addressed by its leg index, under the token's own
  `proofSystemId`.

*Tests:* `PqzTax.t.sol` `test_blob_layout` (for each form `(S, F, A)` and envelope class: every object read back at
the offset the table gives from the record's fields, never from the length), `test_taxedBlob_record` (the fields of
every form; `other` in both directions; an op 1 blob and a burn's blob give `part = 0`),
`test_blob_equalLength_formsTold` (two payments whose main blobs are equal in length, one with the envelope to role 0
and one to role 1: each reader finds its own envelope; a mutant that swaps the two record fields turns it red),
`test_blob_feeGroupSeparate`, `test_blobSize_underCeiling` at four sets with both envelopes large (a mutant that
drops an envelope from the assert passes a blob the assert must refuse at a lowered ceiling),
`test_credits_oneSlotPerLeg`, `test_supply_unchanged`, `test_senderRecoversFromState`; `PqzTaxInvariants.t.sol`: `balanceOf(SHIELD_POOL) == totalShielded·shieldScale`, no
slot deleted, `unitsOf ≤ K_MAX` for every party after any sequence; `test_disclosure_eachLeg`.

### 5.5 Events and reads

<a id="PTX-0035"></a>**PTX-0035.** Events carry no amount but the public fee: `Debited` and one `Credited` per leg as
today, and `ConfidentialPaymentTaxed` with `entryRef`, `fromUA` and `payee` indexed, `taxAccount`, `feePayee`,
`beneficiary`, `fee`, `sendCounter`, `payId`, `mode` and both blob addresses. The setters emit one event each with the
old and new values and, for a pending change, its `eta`. **No reader needs an event:** the events repeat state and a
reader that lost every log loses nothing (recovery is state-only). Reads, all from state: the terms view (PTX-0006),
the fee-floor view (PTX-0007), `taxAccountOf(seller)` and the default, `minAmt`, the tax proof id, the statement view,
the blob record `taxedBlob` and through it both blobs of an entry ([PTX-0034](#PTX-0034)'s reader table: the sender,
the payee, the tax account's holder, the fee payee, the auditor and a disclosure each reach every ciphertext, opening
and envelope they need), the blobs' bytes through the existing blob read, and each stored envelope by `entryRef` and
role. *Tests:* `PqzTax.t.sol` `test_events_noAmount` (topics and data against the expected encoding);
`test_reads_recoverWithoutEvents`: after a payment of form `(1,1,1)` with both envelopes, and with no log read, each
of the five readers of that table and a disclosure of leg 2 reach their objects by views alone and the objects equal
the ones sent; a mutant that leaves `other` unwritten turns the sender's, the auditor's and the disclosure's case
red.

## 6. Layers

Each layer has its row here or a PLANNED reason. Build order is the layer order; nothing above L2 waits for the pqz
gate (it is a post-check).

### 6.1 L0 core (SPECIFIED)

`pqz-core/pqzl`: `R_TX_TAX` in the Rust production prover and verifier and in the C oracle, wasm32, the generic and
both specialised verifiers; generated parameters for eight forms at four sets; `pqz-stmt`: the forms, the block decoder,
the two ids; `pqz-ffi`: the group seeds and openings (PTX-0022) and the memo at `M = 2, 3`; `gen_set.py`: the labels,
ids and op tag. Any change here is a relation change: new ids (done by PTX-0021), new vectors in every client, and the
full pqz gate (`pqz-gate.yml`, four sets) once, on the final core tree. A transcript or statement bug fixed in one
implementation is checked in all of them. Requirement on the linear rows: the rate words enter as public coefficients
that prover and verifier compute from the statement, as the keys do in rows 3.

**Parameter records, per form and set, before any proof is trusted.** The eight forms are eight new ABDLOP specs per
set with a larger witness than any built one. Each needs its two records in the set's directory, which `make.sh` and
its scripts write and the gate does not: `e-s1.txt` (the lattice-estimator check of the spec: MSIS β, hiding MLWE
uSVP and dual_hybrid ≥ 450) and `e-s0.txt` (the set budget, the exactness of the binary and ℓ2 norm proofs of the
relation, the Fiat–Shamir soundness per round). §7.4's integer reading rests on the exactness record: a range that
is only approximate there is a row that can wrap. A form that misses a target at a set is a parameter ruling, the
owner's, with the record's numbers; it is not fixed by editing a generated file. *Tests:* `gen_set.py --all --check`
lists the new specs; the two records exist for each of the 32 form-and-set pairs and state every target met
(`test_gen_set.py` `tax_records_present`, which fails on a missing or a failing line).

### 6.2 L1 precompile and verifier service (SPECIFIED)

- **Precompile:** op 16 `TRANSFER-TAX` (ops 1–15 are taken, PQP-0050 to PQP-0054), framed as ops 1–7, served under
  `PQZL_TAX_ID` only; `PQZL_TAX_SPLIT_ID` answers `…00` there. Its gas row in `set.toml` is calibrated on measured
  verify time; no timing run starts without asking the owner. The Nethermind plugin gains the op.
- **Verifier service:** `pqz-offchain` `verify_offchain` dispatches both tax ids; the verdict binds the op, the id and
  the statement as for op 1; `scaas-pqz-verifier` serves it with the same refusals.
- **Without the precompile** ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)): the software path PQZ already uses
  on such a chain (an `OFFCHAIN` token and its verifier, §9.5 of pq-zero-knowledge.md) serves the taxed entry with
  the same checks, limits and refusals; the kind is never disabled.

*Tests:* `pqz-ffi` `verify_input` rows for op 16 (valid, each decoder negative, the split id on the precompile path);
the plugin's op 16 rows equal the library's; `pqz-offchain` rows for both ids; a verdict for op 1 does not admit a
taxed entry (`PqzTax.t.sol` `test_verdict_opBound`).

### 6.3 L2 contract (SPECIFIED)

§3.3 and §5, on kinds 12 and 13; `ConfidentialConfig` gains `minAmt` as its last field (PTX-0005); the creation rule
and the feature checks of PTX-0014 (`init`'s `taxRecipient` rule on kinds 12 and 13, `mtxPayWithTax`'s refusal
without a recipient); four setters with four GovernanceRouter typed ops (the terms, the default account, a seller's
entry, the fee floors), each with its pinned typehash and the chain word, relayable at fee 0; bit 33 in
`GovernanceBits` and the masks of kinds 12 and 13; the storage of PTX-0006 (`scaas.regulated`, appended) and the blob
record of PTX-0034 (`PqzStorage`, appended); the storage layout pins and the size baseline move with reasons stated
in the commit. Suites: every forge directory at the default set; the per-set run
as a PQZ change. If a kind passes its size line the split is a linked library first; a body-module split beyond the
standing rulings is the owner's.

### 6.4 L3 `ua-rs` and the other signers

- **`ua-rs` (SPECIFIED):** the only signer. Builds the witness check of PTX-0002 with the refusals of PTX-0012, the
  proof through `pqz-ffi`, the openings, the envelope (seal and open), the memo and the `PqzTaxAuth` digest; reads the
  terms through a list of nodes (ARCH-POS-0015). The holder check for a taxed credit: unseal, re-encrypt its own leg,
  compare; outcomes as CLI-SGN-0051. It offers no decrypt of an envelope or credit that returns anything to the
  source it came from. Its `ConfidentialConfig` encoder and its state readers take `minAmt` (PTX-0005); it seals
  through the payment guard of PTX-0022.
- **`clientkeys` (SPECIFIED):** the JS reference: the rule evaluation, `PqzTaxAuth`, the envelope, the vectors'
  generator side; its factory config encoder (`src/factory.js`) takes `minAmt`.
- **`zether-prover` (SPECIFIED, one line):** its reader of a token's creation config and `state.json` takes the new
  last field; nothing else of it changes in this spec.
- **`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` (PLANNED):** bindings over `ua-rs`;
  each gains the entry with its own round and reads the same vector rows. Reason: they follow `ua-rs`'s API, which this
  round fixes.

### 6.5 L4 SDK (SPECIFIED)

One call that reads terms, tax account and fee floors, builds and submits or relays; on `TaxAccountMismatch`,
`TaxTermsMismatch` or `FeeFloorMismatch` it re-reads and asks the wallet to sign again, never silently. It shows `N`,
`T`, `F`, the mode and its bounds before signing; sends no fee leg for a fee of 0; uses one default per token for
`payId` (on, fresh salt) and keeps the envelope and the second envelope off unless asked. Its token-creation call
takes `minAmt` as a named field and refuses a config without it by name, as the node does. No gas figure in code: the
rows of §6.9. *Tests:* SDK flow tests against anvil with the verifier fake: the three mismatches, the re-sign prompt,
no fee leg at 0.

### 6.6 L5 app cores, L6, L7 (PLANNED)

`scaas-app` and the TUI show a taxed payment, its terms and the seller's order match; PLANNED with their own rounds,
because their screens depend on the SDK call of §6.5 and on no rule of this spec. `pqvault-core` and `pqchat-core` are
not reached.

### 6.7 Node (SPECIFIED)

<a id="PTX-0040"></a>**PTX-0040 — The node relays on public words only.**

- **Row.** One `ua_metatx` row for the entry on contract kind `pqz` (`typed.rs`), its `guard.rs` rule equal to the
  token's allow-lists in both directions; args built from the named fields of PTX-0031, `pqzAuth`, `proof`,
  `pqz_verdict`, `pqz_fee`; every decode bounded by length and depth. No new job kind; never on the mesh.
- **Fee decision.** Without a fee leg: today's rules for the public fee, a fee of 0 included. With a fee leg the node
  reads `feePayee`, `feeRateLo`, `feeFloor` and `minAmt` from the job, takes the public floor
  `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`, which is in **shielded units**, and turns it into token base units,
  `floorBase = floor × shieldScale` (the token's creation word, read from the token), because the fee rule's `rate`
  prices a token **base** unit (NODE-JOB-0037). Only when the token's fee rule sets `convert = true` it then applies
  that rule's own comparison to `floorBase` as it does to a public fee (`⌊floorBase × rate / 10^k⌋ ≥ quote`): below ⇒
  `RELAY_FEE_REFUSED`. Of `rule.json` the node reads the public-floor column only (PTX-0013); it evaluates no row
  with an amount. A rule may name the operator's
  hidden-fee UA; a job whose `feePayee` is another UA is then `RELAY_FEE_REFUSED`. An operator without a policy relays
  with no check. The quote check is the operator's option, not a protocol rule (R10).
- **Never an oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The node holds no PQZ or KEM secret of the
  fee payee, so it cannot decrypt the fee leg or unseal its opening; no code path of the relay decision takes such a
  secret, and no operator hook may add one before inclusion (Q24). The operator reads its credit after inclusion, in
  its wallet, as any holder.
- **Simulation** refuses what the chain would refuse; the mismatch errors of PTX-0009 are terminal for the job
  (the buyer must sign again), named in the job's status; never `dead` while a sent transaction may still land.
- **Operators' note.** (1) **The create job's shape changes:** `ConfidentialConfig` gains the named field `minAmt`
  (the `typed.rs` row, last field), and a create job without it is refused by name
  (`args.config.confidential.minAmt: missing`), never filled with 0; a consumer on the old shape sees its create jobs
  refused. No other existing job changes shape. (2) One new entry and one new fee-file key (the operator's hidden-fee
  UA). (3) A hidden fee is a PQZ credit: the operator's UA needs a PQZ key of the token's class and scope, so one per
  own-key token it serves, and reads its fees in its wallet, never in the node.

*Tests:* `scaas-node` `tax_relay`: the row built from named fields and simulated; `tax_fee_floor_below_quote_refused`
and its control; `tax_fee_floor_scale` (`shieldScale = 10^6`: a floor that covers the quote only after the scale is
relayed, and one unit of floor less is refused; a mutant that compares the shielded floor at `rate` turns it red);
`create_config_min_amt_missing_refused` and its control; `tax_fee_payee_not_operator_refused`; **`tax_relay_ignores_opening`:** two jobs equal in every public
word, one with a well-formed and one with a garbage opening and fee ciphertext, get the same decision and the same
bytes sent; `tax_hex_args_refused`; `tax_terms_mismatch_terminal`; e2e on anvil with the verifier fake.

### 6.8 Vectors (SPECIFIED)

All generated, then checked; every language reads the same rows.

| File | Holds | Read by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` | the block layout and the known answers (PTX-0013) | PQZL prover, `clientkeys`, every `ua-*`, node guard; later the pool and the Zether provers |
| `smartcontracts/vectors/tax/envelope.json` | PTX-0011: both sizes and roles, negatives | `clientkeys`, every `ua-*` |
| `smartcontracts/vectors/pqz/<set>/proof_pqzl_tax.json`, `negative.json` rows | per form: statement, witness, proof; per decoder rule and per row a negative | `pqz-vectors --check`, `pqz_kat.py --check`, the C oracle, forge |
| `opening.json` rows | the group seeds and openings of PTX-0022 | `pqz-ffi`, `clientkeys`, `ua-rs` |
| `typed/typed_ops.json` rows | `PqzTaxAuth` and the four router ops: typehash and full digests | `clientkeys`, every `ua-*`, the node, forge |
| `factory/create_config.json`, `pqz/<set>/state.json` | regenerated: `ConfidentialConfig` with `minAmt` last, the creation `initArgs` and `initHash`, a token's state with the field | `clientkeys`, every `ua-*`, the node (`typed.rs`), `zether-prover`, forge |
| `governance/governance_bits.json` | a row for bit 33 `FEE_FLOOR`: number, name, kinds, masks | `clientkeys`, the node, forge |

The three regenerated families move because `minAmt` moves the creation encoding (PTX-0005); each reader's test fails
on the old rows (one mutant per reader: the field dropped).

A vector already canonical does not show a client that forgets to zero an unbound `relayer` or `feeRecipient`: the
relayed rows carry non-zero unbound values.

### 6.9 Deploy, catalogue and gas rows (SPECIFIED)

- **Releases.** `ConfidentialConfig`'s encoding moves, so every kind's release and the factory are rebuilt; kinds 12
  and 13 gain the entry; the GovernanceRouter gains four ops, which is a new router address and so a reset of each
  chain ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)'s Change); the precompile image gains op 16. Nothing deployed
  is upgraded: new versions enter the factory's catalogue, and every chain is test-only, so there is no migration.
  The deploy script's change runs the node e2e deploy on anvil before merge; every contract deployed is verified on
  the chain's explorer.
- **Catalogue.** The catalogue rows of kinds 12 and 13 state the taxed entry, the tax proof ids per set and
  `minAmt`'s presence; a token's terms hash document names the tax mode at creation where the issuer discloses it.
- **Gas rows.** A forge gas pin per form class (`S`, `F`, `A`) and key class at the default set and the set-sensitive
  pins at the others, each written old → new in its commit; `reference.json` and `sdk_gas.json` rows per chain
  profile; the `set.toml` op 16 precompile row and, if the entry is the cheapest or dearest built debit, the
  `debit_min_gas` family of bounds; the minimum block gas limit per set under EIP-8037 (regular + state within the
  block limit) recorded as CTR-PQZ-0037's Change records it. All of them are measurements of §8, none is known today.

## 7. Security

### 7.1 What each party learns

| Party | Learns | Does not learn |
|---|---|---|
| Public | `fromUA`, `payee`, `taxAccount`, time; the token's terms and `minAmt` (the mode's words: in T1 the rate); whether a hidden fee leg exists, `feePayee` and its floor; the public fee; whether `payId` and envelopes are present and each envelope's size class; `N ≥ minAmt` | `N`, `T`, `F`, the rate paid in T2, the document behind `payId` |
| Payee | `N`; on an opening token also `T`; `payNo` when given; the buyer's UA | `F`; the buyer's balance |
| Tax account's holder | `T`, the buyer and the seller; `N` within `10^6/ρ` units in T1, within the bounds in T2, only `N ≥ minAmt` in T3; on an opening token `N` exactly; `payNo` only with the second envelope or from a party | `F` |
| Fee payee | `F` after inclusion; in (d) `minAmt ≤ N < 10^6·(F + 1) / p_min` | `N` in (c), `T`, `payNo` |
| Auditor (when on) | `N`, `T`, `F` | `payNo` |
| Verifier of an `OFFCHAIN` token | the public statement | every amount |

The fee leg, `payId` and the envelope each split a seller's payments into public classes; none hides or reveals the
buyer, who is public on this route. A token that names the state as auditor gives it every amount; T2's and T3's
"the state does not learn `N`" then does not hold on that token.

### 7.2 Decryption oracles ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md))

| Holder | Ciphertext another party chose | Why no oracle |
|---|---|---|
| Payee, tax account's holder, fee payee on a registry-key token | its credit | rows 2, 3 and the norms prove it well formed on chain before it is readable; decryption of accepted state cannot fail (CTR-PQZ-0003), so the holder's reaction depends on nothing the sender can craft |
| The same on an opening token | its credit and opening | admitted by a verdict, not a proof, so the holder never applies its PQZ secret: it decapsulates (IND-CCA, outside the rule by its Change), re-encrypts and compares bytes. A bad opening is a skip mark, a reaction to what the sender already knows |
| The same on an `offchain-token` token without the opening (`S = 0`) | its credit | admitted by a verdict, and the holder applies its PQZ secret: the exposure CTR-PQZ-0037 accepts for that class (a key of that token only, toward that token's verifier). For a tax account it is one key under every seller's payments of the token; an issuer that does not accept that takes the opening |
| Payee (and tax account) | the envelope | not proven, therefore never under a PQZ key: an IND-CCA KEM and an AEAD. Every failure is "no envelope" with one local handling. Delivering or not after reading `payNo` depends on a plaintext the buyer chose, not on a secret |
| Relayer | the fee leg and its opening before inclusion | decides on public words and the proof's validity only (PTX-0040); it holds no secret that could open either, and may not unseal first (Q24). It carries the risk of a credit with a bad opening |
| Auditor | its copies | as the recipient's row of its token class |
| Verifier service, node, SDK | any | decrypt nothing; return nothing about a decryption to a source |

The seller's visible action after a payment (delivery) follows from `N` and `payNo`, both of which the buyer knows:
it tells the buyer nothing about a key.

### 7.3 Replay and binding

- **Replay:** `sendCounter` (in the statement, the signature and `entryRef`), `validUntilBlock`, the envelope's nonce
  for the outer fee, and `p` against the sender's state: a second submission fails the counter.
- **Cross-token and cross-chain:** `chainId`, `chainUid`, `token` and `registry` are header words and signed; the
  EIP-712 domain is the token's; the opening's and the envelope's `aad` carry `chainUid` and `token`.
- **Cross-relation:** the tax ids, the op tag and the per-form ABDLOP codes are in the transcript; an `R_TXM` proof at
  `M = 2` with the same legs is not a taxed payment and the reverse (PTX-0021's test).
- **Cross-party:** every party and term is a block word; the keys are in the body; a proof for another payee, tax
  account, fee payee or term does not verify, and the token writes the tax account and terms from its own state.
- **Relayer:** it can refuse or delay. It cannot change a word, strip `payId` or an envelope (`envHash`), swap an
  opening (`memoHash`), or redirect the fee (`feePayee`); the mode binding stops replay through another storage mode.
- **`payId`** is no replay guard and need not be unique.

### 7.4 Soundness of the integer rows

Each row is proven modulo `q`. It is an equation over the integers when the largest possible absolute difference of
its two sides, over the **proven** ranges and not the honest ones, is below `q`. Worked per row:

- **Rows L, U, F.** Terms and their proven maxima: `10^6·d ≤ 15·10^6` (three such terms across the two sides, with
  the public `10^6·τ` digit term and a rate word `≤ 10^6` times a digit), `κ[i], y[i] ≤ 15`, an incoming carry of
  magnitude `≤ 2^21`, and `16·k[i]` of magnitude `≤ 2^25`. The sum of all maxima is
  `3·15·10^6 + 30 + 2^21 + 2^25 = 80,651,614 < 2^27`.
- **Honest carries fit the proven range.** `k[i] = (side difference)/16` gives `|k| ≤ (30·10^6 + 15 + |k|)/16`, so
  `|k| ≤ 2,000,001 < 2^21`. Honest `Y < 2^84` and `Z < 2^85` (`10^6·2^64·2`) fit 22 digits (`2^88`).
- **Row M.** Terms `≤ 15 + 15 + 1` and `≤ 15 + 16`: at most 62.
- **Row 7.** As `R_TXM` with up to three legs: `2^MBITS + 2^CBITS + 5·15 + 16·2^CBITS`.

| Set | `q` | Rows L, U, F: `q` / 80,651,614 | Row 7 bound | Row 7: `q` / bound |
|---|---|---|---|---|
| `n2048-kmax1024` | 4,398,046,510,889 | 54,531 | 51,275 | 85,773,700 |
| `n2304-kmax4096` | 61,275,424,977,257 | 759,754 | 204,875 | 299,086,882 |
| `n2560-kmax16384` | 1,125,899,864,532,089 | 13,960,041 | 819,275 | 1,374,263,665 |
| `n2816-kmax65536` | 18,014,398,509,481,657 | 223,360,669 | 3,276,875 | 5,497,432,312 |

No row can wrap at any set; the tightest is rows L, U, F at `n2048-kmax1024`, a factor 54,531 below `q` [derived from
`pqz_set.h`]. The telescoping then needs only the two end carries fixed to 0, which are constraints of the rows.
Three further points the review must check: the digit witnesses of the bound rows are the *same* committed
coefficients as in rows 3 and 7, not copies; `d_N, d_T, d_F` above index 15 are constants 0 in the row, not witness;
and the public coefficients come from the decoded, range-checked block words. Noise and units: three fresh one-unit
credits and a fresh `v_f`; `B_FRESH`, `E` and `K_MAX` are untouched, so CTR-PQZ-0003's argument stands without a new
bound. *Tests:* §4.4's per-row negatives; a test-hook prover that sets an end carry to 1, or a digit above index 15,
is rejected by every verifier; `worstcase_noise.json` unchanged per set.

### 7.5 Trust and residual risks

- **Collusion** of buyer and seller on a low `N`, or a plain untaxed transfer, is not prevented, as with cash; no
  merchant flag (R2). The state's control is its audit.
- **An `OFFCHAIN` token trusts its verifier:** a false verdict admits a payment with a wrong tax, as it admits any
  wrong debit there. The sealed opening keeps key recovery out; it does not make the verdict a proof.
- **A moderator** can redirect a seller's tax to another valid account at once; the control is the owner's revoke
  and the setter's event.
- **Bit 23 and bit 33 holders** bind payers only after the notice period; relaxations are immediate. An immediate
  relaxation, like any change of a word, also refuses every payment in flight that was signed against the old words
  (`TaxTermsMismatch`, `FeeFloorMismatch`): a holder that relaxes and restores in a loop stops the token's taxed
  payments as a moderator does a seller's; the control is the same, the event and the revoke.
- **A buyer on an opening token can seal a good opening to the payee and junk to the tax account:** the seller is
  paid, the buyer has lost `T`, and the tax account's holder can neither read nor spend that credit (a skip mark). The
  buyer gains nothing. The state's evidence is the auditor's copy where the auditor is on, else the public record
  that a payment to that seller carried a tax credit its holder had to skip.
- All of §3 to §6 is `UNAUDITED` until an AI audit round covers the built code at its commit.

## 8. Numbers

Nothing of this spec has been measured; the estimates start from measured transactions of the built code, each
named. Every figure in this spec is one of: **[derived]**, with its working shown where it stands
(statement and blob lengths, witness bits, the wraparound bounds, the known answers, the op tag); or an
**[estimate]** below.

**Proof size** [estimate], KB, auditor on, per form `(S, F)`:

| Set | `(0,0)` | `(0,1)` | `(1,0)` | `(1,1)` | Against `MAX_PROOF` 98,304 B (kill criterion 96 KB) |
|---|---|---|---|---|---|
| `n2048-kmax1024` | 49 | 65 | 62 | 78 | under |
| `n2304-kmax4096` | 53 | 71 | 69 | 87 | under |
| `n2560-kmax16384` | 58 | 78 | 75 | 95 | `(1,1)` within about 3 KB of the limit |
| `n2816-kmax65536` | 63 | 85 | 82 | **104** | **`(1,1)` over**, by about 2 to 6 KB |

Basis: the codegen sizes in each set's `e-s1.txt` (at `n2304-kmax4096`: `tx` 48,724 B, `txs` 63,990 B, `burn`
47,844 B). A randomness group is 75 polynomials of the commitment (`txs − tx`: 15,266 B there), a leg `tx − burn`
(880 B), and the bound rows 19 polynomials of 64 bits without a fee leg and 28 with one (1,179 and 1,729 bits), priced
at the group's cost per polynomial. So `(0,0)` is `tx` + a leg + the rows; `(1,0)` is `txs` + the same; a fee leg
adds a group, a leg and nine polynomials. Codegen figures run about 4 % above measured proofs (`R_TX`: 48,724 against
46,670 measured), and a step in the commitment rank, as `txm2` takes at `n2816-kmax65536` (+2.1 KB), is not
modelled; the two roughly cancel. The earlier text of this row ("between 46,670 and 63,907 B, more with a fee group")
held for `S = 0` without a fee leg only.

**The two limits of a transaction** [estimate], M gas, auditor on, no envelope, the dearest relay path. A
transaction is included only if **both** hold: its regular gas is at most `2^24` = 16.78 M (EIP-7825, per
transaction, whatever the block limit), and its regular plus state gas is at most the block gas limit (EIP-8037;
`gas_used = max(…)` is accounting, not inclusion).

| Set | Form `(S, F)` | Regular, against 16.78 | State | Regular + state | In a 60 M block |
|---|---|---|---|---|---|
| `n2048-kmax1024` | `(0,0)` / `(0,1)` / `(1,0)` / `(1,1)` | 8.1 / 10.5 / 6.9 / 8.8: all under | 18.4 / 35.3 / 42.6 / 64.6 | 26.4 / 45.9 / 49.5 / 73.4 | yes / yes / yes / **no** |
| `n2304-kmax4096` | the same | 8.5 / 11.6 / 7.6 / 9.8: all under | 22.1 / 42.9 / 50.2 / 76.1 | 30.5 / 54.5 / 57.8 / 85.9 | yes / yes / yes / **no** |
| `n2560-kmax16384` | the same | 9.0 / 13.5 / 8.2 / 10.7: all under | 26.2 / 51.2 / 58.7 / 88.8 | 35.2 / 64.8 / 66.9 / 99.5 | yes / **no** / **no** / **no** |
| `n2816-kmax65536` | the same | 9.4 / 14.2 / 8.9 / 11.7: all under | 30.9 / 60.5 / 68.0 / 102.7 | 40.2 / 74.7 / 76.9 / 114.4 | yes / **no** / **no** / **no** |

Basis, each from a measured transaction of the built code plus the layout's added bytes:

- **Regular, `S = 1`** (an `OFFCHAIN` token, no precompile call): the transaction sits at the EIP-7976 calldata floor,
  `15,000 + 64` per calldata byte. The built op 1 on an opening token with the auditor is exactly there (7,123,864 =
  15,000 + 64 × 111,076 at `n2304-kmax4096`; 7,725,976 and 8,401,816 at the two larger sets; `n2048-kmax1024` scaled).
  Added calldata: a leg, an opening, the named words, the proof's growth; with a fee leg a packed `u`, a leg, two
  openings and the proof's growth.
- **Regular, `S = 0`** (a `PRECOMPILE` token): interpolated on proof size between two measured relayed debits of the
  set, the burn (7,468,098 at `n2304-kmax4096`, proof 45,857 B) and op 7 `M = 8` with the auditor (13,827,060, proof
  80,289 B). The op 16 precompile row is not calibrated, so this is the weakest figure of the table.
- **State:** the measured state gas of the built op 1 (21,612,780 on a registry-key token and 47,218,860 on an opening
  token at `n2304-kmax4096`) plus 1,530 per added stored byte (PTX-0034's sizes) and 97,920 per added slot. The blob
  records add about 0.1 M per blob and are inside the rounding.
- **An envelope** adds about 3.1 M (1,936 B) or 5.9 M (3,728 B), nearly all state gas. At `n2304-kmax4096` form
  `(1,0)` with any envelope (about 60.9 M, 63.7 M) and form `(0,1)` with the large one (about 60.4 M) pass 60 M.
- Without the auditor each form is lower by its auditor copies and, on an opening token, one opening per group
  (about 2.8 M per group there).

What the estimates say, to be confirmed by measurement: **no form is near the `2^24` cap at any set** (the least room
is about 2.6 M, form `(0,1)` at `n2816-kmax65536`); the binding limit is the block. At the default set every form
without a hidden fee on an opening token fits a 60 M block, form `(1,0)` with about 2 M to spare and not with an
envelope; the hidden fee on an opening token, form `(1,1)`, needs a block of about 86 M at `n2304-kmax4096` and about
73 M at `n2048-kmax1024`. It fits the SCaaS testnet's 200 M block, and is above the node's default
`max_gas_per_tx` of 64 M (NODE-OPS-0015), an operator setting.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

0. The parameter records of §6.1 (`e-s1.txt`, `e-s0.txt`) for each of the eight forms at each set: they come first,
   because the codegen sizes above and the exactness of every range of §7.4 are read from them.
1. PQZL proof size, prover time and verify time of `R_TX_TAX` for each of the eight forms at each set, against
   `MAX_PROOF` 98,304 B and the 60 ms verify criterion; with them the choice "one general pair of rows" (R3) is
   confirmed or brought back with numbers. Form `(1,1,·)` at `n2816-kmax65536` is estimated over `MAX_PROOF` and at
   `n2560-kmax16384` within about 3 KB of it.
2. The full transaction of each form class and key class, with no envelope, one and two: regular gas against `2^24`
   (EIP-7825, which forge does not enforce by default) and regular + state against the block limit (EIP-8037), at
   each set, the two results side by side as in the table above; the minimum block gas limit per set and form that
   results.
3. The op 16 precompile gas row; the verdict path's cost on `OFFCHAIN` tokens.
4. Runtime and init size of kinds 12 and 13 and of the GovernanceRouter with the four ops, against the size gate.
5. The signed rollover's `ROLL_MAX` is unchanged, but a tax account under load is measured once: credits per refresh
   (`K_MAX − 2`) and rollovers per day at a stated payment rate.

Per ARCH-POS-0018 a form that cannot fit a hard limit goes to the owner with these numbers; no form is disabled by the
round ([§12](#12-owner-questions), O3). *Test of this section:* the gas test that pins each form logs regular and
state apart and asserts each against its own limit (`PqzTaxGas.t.sol` `test_twoLimits_perForm`; a form over either is
a red row with its figure, never a skipped one); its summary in `runs/` sets each measured figure beside this
section's estimate.

## 9. Tests and gates

Every rule above names its tests. Round-level rules: a negative test runs beside a positive control and changes one
thing; each new refusal and each row has a mutant through `scripts/mutant_guard.py`; the per-task suites run at the
default set and the full matrix once at the round's end on CI (`ci-full`); the pqz gate runs once on the final core
tree and is recorded in `runs/`; pins move only with old → new figures.

## 10. Register entries

New, each SPECIFIED, normative here until built:

- [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md): the taxed confidential payment, the shared rule block and
  `R_TX_TAX`.
- [CTR-AS-0032](../../decisions/CTR-AS-0032.md): the confidential tax configuration (terms, tax-account mapping,
  `minAmt`).
- [CTR-GOV-0035](../../decisions/CTR-GOV-0035.md): bit 33 `FEE_FLOOR`.

Amended, each by a Change in its entry (the text is there, not repeated here):

| Entry | Change |
|---|---|
| [CTR-AS-0018](../../decisions/CTR-AS-0018.md) (ruling O8) | "no confidential site has a tax leg" is replaced: a confidential payment carries tax only as a proven tax ciphertext |
| [ARCH-POS-0017](../../decisions/ARCH-POS-0017.md) | a confidential payment takes no clear `PayMeta` |
| [CTR-PQZ-0039](../../decisions/CTR-PQZ-0039.md) | several groups in one relation on an opening token, one seed per group; op 7 stays unsupported there |
| [CTR-GOV-0008](../../decisions/CTR-GOV-0008.md) | bit 21 `MODERATE` carries the per-seller tax-account mapping |
| [ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054) | the payment envelope as a second use of the pool family's record, under its own label |

## 11. Deviations from the research note

| # | Note | Here | Why |
|---|---|---|---|
| D1 | §5.7 row 11: the fee's percentage floor as `10^6·F ≥ p_min·N` (a ceiling); the relayer's floor `⌈p_min·minAmt/10^6⌉` | the general lower row on the fee leg (floor form); the relayer's floor `⌊p_min·minAmt/10^6⌋` | the note's §4.6 already says the fee is "the same lower row"; one row and one rounding everywhere (Q29, Q30) |
| D2 | §4.4: the default tax account is the existing `taxRecipient` | its own word and setter under bit 23 | a confidential tax account must hold a PQZ key of the token's class and scope, a `taxRecipient` is a SIGNING UA paid in public; the Zether note §5.3 reaches the same result |
| D3 | "its own `proofSystemId`" | two ids per set, `tax-v1` and `tax-split-v1` | the split forms are never served by the precompile; the existing rule "an id is served on one path" carries over unchanged |
| D4 | about 1,050 witness bits for the general pair, 22-digit differences, carries of about 21 bits | 1,100 bits: 22 positions and exact 22-bit carry ranges | the honest carry reaches 2,000,001, which needs the range `[−2^21, 2^21)`. Rows L and F need only 21 positions and keep 22, one row shape for the three, at 26 bits each |
| D10 | every `u`, `v` and opening "in the op blob", read as the op blobs are | a named record per blob, `taxedBlob`, beside the blobs | the blob length does not identify the form (PTX-0034), and the fee blob must be found from the main one without an event |
| D11 | the tax under feature 23 as the public tax has it | feature 23 no longer requires a public `taxRecipient` on kinds 12 and 13 | a token may want the confidential tax alone ([PTX-0014](#PTX-0014)) |
| D5 | every `u`, `v` and opening in "the op blob" | a second blob for the fee group | one blob passes 64 KiB at `n2816-kmax65536` [derived]; one rule at every set |
| D6 | the second envelope's switch "is the spec's to state" | the payer's option per payment | no configuration, setter or role is needed; a token-required flag can be added later without touching the relation, since the word exists |
| D7 | the envelope's AEAD, padding and labels left to the spec | PTX-0011: AES-256-GCM, two sizes, coins derived from the sender's seed and `payId` | the sender recovers from state; no key and nonce is reused on another plaintext |
| D8 | the sender's `v_f` on a registry-key token not stated | inside the payment group there (`S = 0`), its own group on an opening token | as `R_TX` and `R_TXS`; a separate `u_f` on registry-key tokens would cost one stored `u` per payment for no reader |
| D9 | rate classes "from the token's allowed set and the seller's signed request" (§4.1, §7) | one set of terms per token | not in "Ready for spec", and CTR-AS-0019 rules one token-wide rate; see O1 |

## 12. Owner questions

Each has a proposal that this spec already applies; none blocks the plan.

- **O1. Two rates on one token (8 % and 10 %).** T1 on one token enforces one rate. *Proposal, applied:* one set of
  terms per token in part 1 (CTR-AS-0019's "no tax classes" stands); two classes are two tokens, or T2 with bounds 8 %
  to 10 % where a floor is enough. Rate classes (an allowed set under bit 23, the class from the seller's signed
  request) would be configuration and one signature check, with no relation change, because the terms are already
  per-payment words.
- **O2. The fee-floor bit.** *Proposal, applied:* bit 33 `FEE_FLOOR`, a power with no scalar and no scope, any holder,
  valid on kinds 12 and 13 (10 and 11 with the Zether spec), not granted with the issuer seat, not delay-relaxed
  ([CTR-GOV-0035](../../decisions/CTR-GOV-0035.md)). Bit 33 is free in `GovernanceBits.sol` (the highest is 32
  `AUDITOR`); a research note of 2026-11-24 once sketched bit 33 for another purpose and nothing was built or ruled.
- **O3. Forms that do not fit a limit** (§8, all figures [estimate] until measured). A transaction must pass two
  limits at once. **Regular gas against `2^24` per transaction (EIP-7825):** every form at every set is estimated
  under it (7 to 14 M); nothing to decide. **Regular plus state gas against the block (EIP-8037):** at the default
  set `n2304-kmax4096` a hidden fee on an opening token, form `(1,1,·)`, is about 86 M (about 73 M at
  `n2048-kmax1024`) and does not fit a 60 M block; form `(1,0,·)` is about 58 M and passes 60 M with an envelope;
  form `(0,1,·)` is about 54 M and passes 60 M with the large envelope. At `n2560-kmax16384` and `n2816-kmax65536`
  only the form without a fee leg on a registry-key token fits 60 M, as those sets already need larger blocks
  (CTR-PQZ-0037's Change). **A third limit, the proof itself:** form `(1,1,·)` at `n2816-kmax65536` is estimated at
  about 100 to 104 KB, above `MAX_PROOF` 98,304 B, which no block limit lifts. *Proposal, applied:* no design change
  and nothing disabled; measure first; the block requirement is then recorded per set and form as CTR-PQZ-0037's
  Change records block limits, and the node refuses by name what the connected chain cannot include
  (`TX_EXCEEDS_CHAIN_LIMIT`). Fee modes (a) and (b) are unaffected. *What the owner is asked, once measured:* (1) to
  accept that a hidden fee on an opening token needs a chain with a block of about 90 M (the SCaaS testnet has
  200 M); (2) if the measurement confirms it, what form `(1,1,·)` at `n2816-kmax65536` does about `MAX_PROOF`: a
  larger limit for the tax ids, or that one form at that one set left without a proof system, which is the owner's
  explicit call under ARCH-POS-0018.
- **O4. Bit 21 holders.** Bit 21 is contract-only today (an `msig` UA counts, CTR-AS-0020). *Proposal, applied:* keep
  that for the mapping.
