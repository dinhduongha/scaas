# Zether taxed confidential payment, part 1: `Z_TX_TAX`, from the confidential balance

**Status:** SPECIFIED as a text: each section keeps its tag until the code's writers bring it to the code. Code for it
is in the tree, with tests: `clients/zether-prover` (the taxed proof and its builder), `smartcontracts/evm/src/zether`
(`ZetherTaxLib`, `ZetherTaxVerifier`; the `ZetherTax*.t.sol` suites, the gas test among them), `clients/ua-rs`,
`clients/clientkeys` and `clients/scaas-sdk`. The figures of this text are not that code's measured rows unless a
section says so. Every relation, derivation and format here, and that code, is **UNAUDITED**. Date 2026-12-22. Zether
only: the PQZ counterpart is [its own spec](2026-12-22-pqz-taxed-payment.md) and the two are never lumped (Zether ≠
PQZ). They share one rule set, which is defined once, there, and is referred to here by its rule ids.

**Goal.** A buyer pays a seller from its confidential Zether balance and pays the tax in the same transaction. The
tax account's holder ("the state") learns the tax, buyer and seller know the payment, outsiders learn no amount,
and a buyer who underpays has no valid proof. Built before the freeze.

**Source.** [research/2026-12-22-zether-tax.md](../../research/2026-12-22-zether-tax.md) (the design, its estimates
and the owner's answer Z1), a fixed input; the shared rules and their owner rulings R1 to R30 in the
[PQZ spec](2026-12-22-pqz-taxed-payment.md). Neither is reopened; where this spec differs from the research note,
[§11](#11-deviations-and-conflicts) says so and why.

**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service. For Zether L0 is `clients/zether-prover` and L1 is
EIP-2537 on the chain with the verifier contracts.

- **Consumes:** Zether as built ([zether.md](../../contracts/zether.md): the multi-recipient transfer
  CTR-ZTH-0037, its stored forms CTR-ZTH-0038, the auditor modes CTR-ZTH-0049 and CTR-ZTH-0042, the sender memo
  CTR-ZTH-0050, the sender randomness CTR-ZTH-0030, the merged check CTR-ZTH-0053, the fees CTR-ZTH-0005); the
  shared rule block ([PTX-0001](2026-12-22-pqz-taxed-payment.md#PTX-0001) to PTX-0015); the payment KEM record
  ([ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054)); the regulated kinds
  ([asset-suite.md §2.11](../../contracts/asset-suite.md#regulated-rules)).
- **Offers:** the relation `Z_TX_TAX`, its id and op tag (§4); one token entry, its typed structs, storage and
  reads (§5); vectors (§6.7).
- **Rule ids:** `ZTX-NNNN`, defined once at their anchor here; the register entries are in §10.

## 1. Rulings specified here (owner 2026-12-22)

| # | Decided content | Where |
|---|---|---|
| Z-R1 | The taxed confidential payment is built for Zether too. Every rule of the shared set carries over; Zether and PQZ stay two designs with two proof systems | the research note §1, §9 |
| Z-R2 | On a token with `auditorMode = OPTIONAL` the payer chooses, per payment, whether the auditor copies are present, as on every transfer (CTR-ZTH-0042). The tax is enforced by the proof either way | the note's Z1 |
| Z-R3 | The envelope is sealed to the seller's existing payment KEM record of family `zether-pool`. No new family, record type or registration | the note §5.6 |
| Z-R4 | No new precompile: EIP-2537 only. A chain without EIP-2537 or EIP-8037 is refused already (NET-EVM-0006's Change) and needs no rule here | the brief of this spec |
| Z-R5 | No form is removed or refused because of today's block or transaction limit (R14 of the PQZ spec, for Zether) | [ZTX-0030](#ZTX-0030) |
| Z-R6 | Replaced by Z-R17. First: a seller's signed request checked by the token, with no single-use mark and no `buyer` word | [ZTX-0003](#ZTX-0003) |
| Z-R7 | Replaced by Z-R17. First: the request signed by the account's one Zether key | [ZTX-0003](#ZTX-0003) |
| Z-R8 | The credit index in state stays: a receiver finds the payment that paid it from state alone | [ZTX-0023](#ZTX-0023) |
| Z-R9 | One stored form, commit-reveal, on every token | [ZTX-0020](#ZTX-0020) |
| Z-R10 | The per-seller tax-account mapping is set under bit 34 `TAX_ACCOUNT` (R21 of the PQZ spec, for Zether): a power with no scalar and no scope, contract-only (an `msig` UA counts; replaced, owner 2026-12-24, [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md): any holder, narrowed by the token's holder level). Bit 21 `MODERATE` is not used and stays as built | [ZTX-0002](#ZTX-0002), PTX-0008, [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md) |
| Z-R11 | `minAmt` is one value per token, set and changed by the holder of bit 23 `TAX` (R25, for Zether): no creation field and no field of a class; a decrease applies at once, a raise waits the notice period. Its purpose is the relayer's floor under a hidden percentage fee | [ZTX-0002](#ZTX-0002), PTX-0005 |
| Z-R12 | At every taxed payment the tax account and a hidden-fee payee take the fee-leg seat; the payee is not read (R22, for Zether) | [ZTX-0022](#ZTX-0022) |
| Z-R13 | The terms an earlier payment was proven against are not kept in state after its class changed: the record holds the class id. **Reversed (owner 2026-12-27):** they are kept, by version ([PFS-0010](2026-12-27-payment-from-state.md#PFS-0010)); as built until that lands | [ZTX-0023](#ZTX-0023) |
| Z-R15, Z-R16 | Replaced by Z-R17. First: the request optional with a token setting that required it; then per-seller tax classes under bit 34 and no standing request | [ZTX-0003](#ZTX-0003) |
| Z-R17 | **The contract never sees or checks a seller's request** (R29 of the PQZ spec and its PTX-0015, for Zether; it replaces Z-R6, Z-R7, Z-R15 and Z-R16). The payer names a live class of the token, bound by the proof; the entry checks that the class is live and the proof that the tax meets it. No request struct, signature, setting or per-seller class exists on chain. The invoice is off chain and carries the class; the seller's signature on it is an option that only the buyer's wallet checks. The seller compares `taxClass`, the amount and `payNo` before it delivers. Bit 34 holds the seller's tax account only | [ZTX-0003](#ZTX-0003), PTX-0015 |
| Z-R14 | `ua-rs` keeps its opaque `msig` member call beside a new checked one (R26); accepted, not to be closed. A Zether payer and seller have one key each, so on this route it reaches only an `msig` that signs the relaying envelope | [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md), §6.4 |
| Z-R18 | **The invoice states the tax as a rate or as an amount, not as a class id** (R30 of the PQZ spec, taken whole for Zether). Where Z-R17 says the invoice "carries the class", it states `tax_rate_ppm` or `tax_amount`, and the wallet maps it to a live class; the reference is `meta` alone; the builder's names are `TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE` and `TAX_NO_MATCHING_CLASS` | [ZTX-0003](#ZTX-0003), PTX-0015 |

Z-R6 to Z-R9 are the owner's rulings after the first review of this spec (2026-12-22); Z-R10 to Z-R17 those of the
same day after the Codex review, whose findings were verified before they were fixed (ARCH-POS-0037). The rulings
R1 to R30 of the PQZ spec bind here wherever they speak of the shared rules (R27, the key cache, R29, no
request on chain, and R30, the invoice's tax fields, which Z-R18 records, among them); R8, R12, R18, R24 and R28 speak of PQZ mechanisms (sealed openings, parameter
sets, the opening KEM key, the verifier fee of a landing) and have no Zether reading.

## 2. Scope

**In (SPECIFIED):** the route from the confidential balance on the regulated Zether kinds 10
`NORMAL_ZETHER_REGULATED` and 11 `WRAPPED_ZETHER_REGULATED`, on BLS12-381; every layer the change reaches (§6).

**Named and not specified here:**

- **Part 2, the pool route** (`Z_POOL_OUT_TAX`, the taxed hidden withdraw of `zetherPool`): its own spec,
  [part 2](2026-12-22-zether-pool-taxed-payment.md). It takes §3 and the range rules of
  [ZTX-0013](#ZTX-0013) unchanged.
- The plain Zether kinds 2 and 3 have no tax configuration (bit 23 is valid on kinds 8 to 13,
  [CTR-GOV-0021](../../decisions/CTR-GOV-0021.md)) and so no taxed entry.
- Other families: PLANNED. Classical Zether is EVM-only today; a family's Zether round takes this spec's relation
  with it.

## 3. The shared rules on Zether (SPECIFIED)

<a id="ZTX-0001"></a>**ZTX-0001 — The shared rule block is taken by id; only what rests on a PQZ mechanism is
restated.** The PQZ spec's rule is the rule here unless this table says otherwise. A name of that spec that starts
with `Pqz` has a Zether name; nothing else is renamed.

| Shared rule | On Zether |
|---|---|
| [PTX-0001](2026-12-22-pqz-taxed-payment.md#PTX-0001) the twelve block words | unchanged: names, order, meaning, ranges. Placed in the statement by Zether's word rule ([ZTX-0011](#ZTX-0011)). Where it says "the call, signed" read "the call, proven": on Zether the proof alone authorizes |
| [PTX-0002](2026-12-22-pqz-taxed-payment.md#PTX-0002) the rule (L), (U), (M), (F), (R) | unchanged, over the integers. How each line is proven: [ZTX-0013](#ZTX-0013), [ZTX-0015](#ZTX-0015) |
| [PTX-0003](2026-12-22-pqz-taxed-payment.md#PTX-0003), [PTX-0004](2026-12-22-pqz-taxed-payment.md#PTX-0004) tax modes T1 to T3, fee modes (a) to (d) | unchanged. Fee mode (b) is Zether's built inner fee: `confidentialFee`, public in the statement, paid in public units from `SHIELD_POOL` to the beneficiary UA (CTR-ZTH-0005), a constant of the token |
| [PTX-0005](2026-12-22-pqz-taxed-payment.md#PTX-0005) `minAmt` | unchanged (Z-R11): `setConfMinAmt` and `confMinAmt()` on kinds 10 and 11 as on 12 and 13, in the same slots; `maxShielded` is `maxDecryptableShielded`. No creation field ([ZTX-0002](#ZTX-0002)) |
| [PTX-0006](2026-12-22-pqz-taxed-payment.md#PTX-0006), [PTX-0007](2026-12-22-pqz-taxed-payment.md#PTX-0007) tax classes, fee floors | unchanged: the same setters, parameters, notice rule, views, refusals and storage slots (`scaas.regulated`, which kinds 10 to 13 share); `maxShielded` is the token's `maxDecryptableShielded`; one fold of the pending values and one retirement boundary for the entry, the views, the SDK and the node (PTX-0006, "One fold, one boundary") |
| [PTX-0008](2026-12-22-pqz-taxed-payment.md#PTX-0008) the tax account | unchanged but for what a valid account is ([ZTX-0002](#ZTX-0002)): the default under bit 23, the seller's tax account under bit 34 `TAX_ACCOUNT` with the bit's grant words (Z-R10), the fee-leg seat the account takes at every payment |
| [PTX-0009](2026-12-22-pqz-taxed-payment.md#PTX-0009) a payment against terms no longer in force | unchanged, with the same names. "Signs again" reads "proves again" |
| [PTX-0010](2026-12-22-pqz-taxed-payment.md#PTX-0010) `payId` | unchanged. The proof covers the word; there is no buyer signature beside it |
| [PTX-0011](2026-12-22-pqz-taxed-payment.md#PTX-0011) the envelope | unchanged with family `zether-pool` (1); the sender seed and the storage are Zether's ([ZTX-0004](#ZTX-0004)) |
| [PTX-0012](2026-12-22-pqz-taxed-payment.md#PTX-0012) named refusals | the builder and token names carry over. Not used here: `KeyReused` (equal keys are equal UAs, [ZTX-0016](#ZTX-0016)), `PAY_ENVELOPE_OPENING_TOKEN`. No name that speaks of a seller's request exists on this route (Z-R17). `TAX_READ_UNVERIFIED` carries over ([ZTX-0005](#ZTX-0005)). Added: [ZTX-0022](#ZTX-0022), and the builder's `RECIPIENT_KEY_MISMATCH` ([ZTX-0005](#ZTX-0005)) |
| [PTX-0013](2026-12-22-pqz-taxed-payment.md#PTX-0013) the known answers `rule.json` | unchanged; `zether-prover` reads every row |
| [PTX-0014](2026-12-22-pqz-taxed-payment.md#PTX-0014) features 23, 33, 34 | unchanged on kinds 10 and 11. Its exception for the PQZ pool route (the taxed step B reads no feature) is PQZ's alone: the Zether pool entry requires feature 23 ([ZPX-0011](2026-12-22-zether-pool-taxed-payment.md#ZPX-0011) step 1) |
| [PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015) the class of a payment | unchanged: the payer names a live class and the contract sees no request (Z-R17). On Zether the class is bound by the proof, there being no buyer signature ([ZTX-0003](#ZTX-0003)) |
| [PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016) the reference sealed for the payment group | **not on Zether.** There is no sealed opening and no group seed; every Zether token carries the reference by the envelope |
| PTX-0020 to PTX-0023, PTX-0030 to PTX-0035 | PQZ's relation and entry; Zether's are §4 and §5 |
| [PTX-0040](2026-12-22-pqz-taxed-payment.md#PTX-0040) the node, [PTX-0041](2026-12-22-pqz-taxed-payment.md#PTX-0041) the fit at send time | [ZTX-0031](#ZTX-0031), [ZTX-0030](#ZTX-0030) |
| [PTX-0042](2026-12-22-pqz-taxed-payment.md#PTX-0042) checked signing | no Zether object: the proof authorizes the payment and nothing is signed for the token on this route. The member routes of PTX-0044 ([CLI-SGN-0088](../../decisions/CLI-SGN-0088.md)) reach no Zether key: a Zether UA signs by its Schnorr and is no `msig` (Z-R14) |
| [PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) a key authenticated before sealing | its build read, with Zether's own assignments and keys ([ZTX-0005](#ZTX-0005)), and the payment KEM record of an envelope ([ZTX-0004](#ZTX-0004)); the opening KEM key and the registration evidence of a PQZ key have no Zether object |

*Tests:* `ZetherTaxConfig.t.sol` runs the test list of PTX-0005 to PTX-0009 and PTX-0014 on kinds 10 and 11 (the
same names, one suite per kind family, so a rule fixed on one side and not the other is a red row);
`zether-prover` `tax_rule_rows` evaluates every row of `rule.json` and fails on one changed cell (a mutant per
consumer, as PTX-0013).

<a id="ZTX-0002"></a>**ZTX-0002 — Configuration on kinds 10 and 11.**

- **Kinds and bits.** Bit 23 `TAX` is in the masks of kinds 10 and 11 today; bits 33 `RELAY_FEE_MIN`
  ([CTR-GOV-0035](../../decisions/CTR-GOV-0035.md)) and 34 `TAX_ACCOUNT`
  ([CTR-GOV-0036](../../decisions/CTR-GOV-0036.md)) join them. The setters and their GovernanceRouter ops are the
  PQZ spec's (§6.3 there), `setConfMinAmt` among them, unchanged: one op set serves kinds 10 to 13. **A seller's
  entry is set under bit 34** (Z-R10) with PTX-0008's grant words: contract-only (an `msig` UA counts; built, replaced by
  [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md): the holder by the token's holder level), no scalar
  and no scope, so a limited holder maps any seller, bounded by `validUntil` and `maxUses`. **Kinds 10 and 11 add
  bit 34 in their own `_validBits()`, `_roleBits()` and `_contractOnlyBits()`**, as kinds 12 and 13 do; it is not
  added to the shared `GovernanceBits.REGULATED_ROLES`, which is also a mask of kinds 8 and 9, and an `msig` UA
  holds it through the grant check's own constant `MSIG_HOLDER_BITS` (PTX-0008). Bit 21 `MODERATE` is not used
  by this spec and is what it was.
- **`minAmt`** (Z-R11) is PTX-0005's word on kinds 10 and 11: 0 at creation, set by a holder of bit 23 through
  `setConfMinAmt` (`≤ maxDecryptableShielded`, else `ConfTaxTermsInvalid()`), a decrease at once and a raise after
  the notice period, read by `confMinAmt()`. It is no creation field: `ConfidentialConfig` and `init` of kinds 10
  and 11 are the built ones, and kinds 2 and 3 have no such word.
- **A valid tax account** (the default and a seller's entry, checked at set time, else `TaxAccountInvalid(ua)`): a
  UA registered as `zether-bls12381`; not the UA of the token's auditor key (`toUA(auditorKey)`); for a seller's
  entry, not that seller; eligible under the token's rules and not frozen, as `setTaxRecipient` checks its
  recipient. A pool, the sink `H_pool` and the token are not registered Zether UAs, so the first condition
  excludes them. The public `taxRecipient` (a SIGNING UA paid in public units) stays its own word (PTX-0014).
- **Nothing to rotate.** A Zether UA is its key: `UA = keccak256(TAG ‖ Y)` (CTR-UA-0022) and there is no key
  rotation. PTX-0008's "the key is read at its current version" has no Zether reading: the call carries the key
  and the token checks its hash against the account ([ZTX-0022](#ZTX-0022)).
- **After set time the setters re-validate nothing; each payment checks the account it pays**, as PTX-0008. At
  every payment the tax account takes the fee-leg seat ([ZTX-0022](#ZTX-0022) step 1): an account frozen, denied
  or no longer eligible after it was set refuses every payment to the sellers mapped to it
  (`FeeRecipientFrozen(ua)`, `Denied(ua)`, `NotEligible(ua, 0)`; kinds 10 to 13 carry no allow list,
  CTR-GOV-0017), and an auditor key replaced later (CTR-ZTH-0095) by the key of a tax account refuses them
  `AuditorKeyAsParty`, with the auditor copies or without them (ZTX-0022 step 3), until the entry or the default
  is changed. The built hooks of a Zether transfer read no credited account, so this is a check of
  this entry and nothing inherited.
- **A hidden-fee payee** (fee modes (c), (d)) is a registered `zether-bls12381` UA: a hidden fee is a confidential
  credit. It takes the same seat at every payment. The public fee of mode (b) pays any UA, as today.

*Tests:* `ZetherTaxConfig.t.sol` `test_taxAccount_invalid` (not registered, a SIGNING UA that is no Zether UA, the
auditor key's UA, the seller itself, a frozen account, one not eligible: one case each beside the passing
control); PTX-0005's `minAmt` tests on kinds 10 and 11 (`test_minAmt_zeroAtCreation`, `…_raise_waits`,
`…_lower_atOnce_clearsPending`, `…_aboveMaxShielded_refused`, `…_missingRole`) and
`test_configUnchanged_kinds10_11` (the encoded `ConfidentialConfig` and the create rows of kinds 10 and 11 equal
the built ones; a mutant that adds a creation field turns it red); `test_bits33_34_inMask_kinds10_11` (and
`FeatureInvalidForKind` for both on kinds 2 and 3); `test_bit34_msigHolder_kinds10_11` (an `msig` UA and a
contract are granted bit 34 and map a seller, an EOA is refused (with
[CTR-GOV-0038](../../decisions/CTR-GOV-0038.md): granted at holder level 0, refused at levels 1 and 2); the role and contract-only masks of kinds 8 and
9 equal the built ones; a mutant that puts bit 34 into `REGULATED_ROLES` makes it a role of kind 8 and turns it
red);
`test_taxAccount_auditorKeyReplacedLater_paymentRefused` (with the copies and, on an `OPTIONAL` token, without
them); PTX-0008's `test_taxAccount_bit34Only`, `test_taxAccount_grantWords_refused` and `test_bit21_unchanged` on
kinds 10 and 11 (a holder of bit 21 or of bit 23 cannot map; a non-zero scope on a grant of bit 34 is
`GrantWordRefused(34, …)`; the control with scope 0 maps two sellers); the account frozen, denied or made
ineligible after it was set: `ZetherTax.t.sol` `test_creditSeats` ([ZTX-0022](#ZTX-0022)).

<a id="ZTX-0003"></a>**ZTX-0003 — The class of a payment is the payer's word, a live class of the token, bound by
the proof; the contract never sees a seller's request** (Z-R17; PTX-0015).

- **On chain.** The payer names `taxClass`, a statement word ([ZTX-0011](#ZTX-0011)). The entry checks that the
  class is live and that the call's terms are its words in force (`ConfTaxClassUnknown`, `ConfTaxClassRetired`,
  `TaxTermsMismatch`, PTX-0009), and the proof shows that the tax meets that class's rule. Nothing else decides
  the class: a relayer or an envelope signer cannot move a payment to another class, also one with equal words,
  because the class is proven.
- **What does not exist.** No request struct, typed digest, signing purpose, parameter, job field, stored word,
  setting or refusal speaks of a seller's request: there is no `ZetherTaxRequest`, no request that a token
  requires, no standing request, and no set of classes per seller. Bit 34 holds the seller's tax account and
  nothing else (ZTX-0002).
- **The invoice is off chain and states the tax, never a class id: PTX-0015's invoice, unchanged** (R30 there).
  It is the QR `pay-request`
  on the amount-hidden path ([CLI-QR-0002](../../decisions/CLI-QR-0002.md),
  [QR §3.2](2026-11-28-qr-payloads.md#taxed-request)), which serves a Zether token as it serves a PQZ one: the
  chain, the `token`, the seller's UA `to` (here its Zether UA), `amount` (the net `N` in public base units,
  `N × shieldScale`), the tax as `tax_rate_ppm` or as `tax_amount` (at most one; `tax_amount` in public base
  units, `T × shieldScale`), the reference as `meta`, and `valid_until`. No field is added for Zether. The class id
  stays on chain, in the payer's proven word: the wallet maps the rate or the amount to a live class of the token
  from the classes' words in the build read ([ZTX-0005](#ZTX-0005)), by PTX-0015's rule.
- **The seller's signature on an invoice is the `pay-request`'s own option, and only the buyer's wallet checks
  it** (PTX-0015): under the off-chain purpose `scaas.ua.purpose.pay-request.v1`, by `to`; a wrong one is
  `QrSignatureInvalid` and nothing is built; an unsigned invoice is shown as unsigned and the buyer may go on.
  The token, the node and a relayer never see it.
- **The wallet and the builder** are PTX-0015's: the class is the live class the invoice's rate or tax amount
  maps to, one match used, several the person's choice, none refused; with no invoice, or with one that states no
  tax, it is the person's choice as PTX-0015 states it, among the token's live classes (`confTaxClasses()`). A
  builder never picks among classes: `TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE`, and `TAX_NO_MATCHING_CLASS`
  when no live class matches the invoice or the class named is not one that does.
- **What the seller checks.** The class of every payment is in its record (`taxedEntry.taxClass`, ZTX-0023) and
  in the event. The seller reads it with the amount and `payNo` and delivers only when all three are what its
  invoice meant (the invoice states a rate or an amount, and the seller knows the class it sells under); a payment in another live class is one it does not deliver against, as one of a wrong amount
  (accepted, R29). The token does not promise that the class is the one the seller wanted.
- **Integrator note: a Zether seller that signs its invoices signs with the key that spends.** The signer of a
  `pay-request` must be `to`, and a Zether UA has one key. So this concerns the signing option only: a seller
  that signs keeps its Zether secret in the signer that issues its invoices; a seller that does not want that
  issues unsigned invoices, which the buyer's wallet shows with the Caution, and its secret stays offline.
  Nothing on chain needs the key for a sale.

*Tests:* `ZetherTax.t.sol` **`test_class_payerNamed`** (with one live class and with three: a payment that names
a live class lands in it and `taxedEntry.taxClass` equals it; an unknown and a retired class are refused by
PTX-0009's names, state hash unchanged), **`test_class_boundByProof`** (two live classes with equal words, the
payer proved class 2: the call's `taxClass` set to 1 is `ProofRejected`; the control lands; a mutant statement
without `taxClass` lands the changed call), `test_noRequestSurface` (the ABI of kinds 10 and 11, `typed_ops.json`
and the node's row hold no request type, parameter, field or refusal; a mutant entry that takes one more
parameter turns the selector pin red). `ua-rs` `ztax_seller_checks_class` (the seller's reader returns the class
of the record with `N` and `payNo`; an invoice made at class 1's rate and paid in class 2 is reported as not matching; the
control matches), `ztax_invoice_signature_wallet_only` (a `pay-request` of a kind 10 token with `tax_rate_ppm`, signed by the
seller's Zether key, verifies; one whose signature does not verify is `QrSignatureInvalid`: the wallet refuses
before any read or proof, zero sends; an unsigned invoice builds; the calldata built from a
signed and from an unsigned invoice of equal content is byte-identical), **`ztax_invoice_class_match`**
(PTX-0015's `tax_invoice_class_match` table through this builder on a kind 10 token with classes 1 = T1 8 %,
2 = T1 10 % and 3 = T2 5 % to 9 %: `tax_rate_ppm = 80,000` builds in class 1 and the statement word `taxClass`
is 1; `90,000` is `TAX_NO_MATCHING_CLASS` with the prover never called; a `tax_amount` that classes 1 and 3 both
admit builds nothing until one is named, `TAX_CLASS_REQUIRED`; a `pay-request` that still carries `tax_class` or
`pay_id` is `QrFieldUnknown`; mutants that take the first match, and that
read a class id from the invoice, each turn one case red), `ztax_warns_paid_payId` (the wallet's
warning before it pays a `payId` its own record holds as paid). What warns, the payments `warning.paid` names so
that the word to confirm changes with them, and what the `submit` compares:
[OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010), point 8 (BUILT, UNAUDITED).

<a id="ZTX-0004"></a>**ZTX-0004 — The envelope on Zether.** PTX-0011 with `family = 1` (`zether-pool`) in the key
derivation, both roles, the same plaintext, sealing, bytes (1,680 B) and `envHash`. Zether's own:

- **The sender seed.** `seedPay = HKDF-SHA256(seed_zether, info = "ZTX/pay-env/v1" ‖ chainUid ‖ token(20) ‖ fromUA
  ‖ be32(sendCounter) ‖ salt, L = 32)`, the IKM and Extract as CTR-ZTH-0030's (`seed_zether` is `be32(x)`). The
  label is used by no other derivation (`ZTX/s/v2`, `SCAAS-ZETHER-AUD-T-V1`, `ZTX/memo/v1`), so the envelope's
  coins share nothing with `s`, a `t_j` or the memo key. The sender re-opens its own envelope from state and its
  key: the envelope and its version (`payEnvelope`), and the recipient's KEM key at that version
  (`paymentKemAt(recipient, 1, version)`), because PTX-0011's coins take `keccak256(kemPk)`. **It re-opens when
  the key state holds at that version is the key it sealed to**, which on one history of the chain is always,
  a version being published once; the one case where it is not is [ZTX-0005](#ZTX-0005)'s, a record replaced by
  a reorganisation under a retry.
- **The salt covers the envelope.** The hedged salt of CTR-ZTH-0030 takes the build "as the prover holds it before
  the salt". For a taxed build that context also holds the block words except `envHash`; `taxClass`; and, per
  envelope, its role, recipient, `be8(kemVersion)`, `keccak256(kemPk)` and `keccak256(salt_meta ‖ payNo)`
  (`salt_meta` the `PayMeta` salt). A stuck random source then repeats a salt, and with it `s`, every `t_j`,
  `seedPay` and the coins, only for a byte-identical payment. This is what the PQZ seal guard does there; Zether
  has no sealer and needs none.
- **No Zether key touches the envelope** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)): it is never an
  ElGamal ciphertext; it is the KEM and AEAD of PTX-0011.
- **The KEM key is authenticated before anything is sealed to it** (PTX-0043, "the payment KEM key of an envelope"). The token checks
  only that the version exists, and neither `aad` nor `envHash` holds the key, so a node that returns its own key
  at the recipient's real version would read `payNo`. Before sealing, the builder checks the stored record
  (`paymentKemAt`: the key, its hash, the stored signature) with the built check of a payment KEM record for the
  recipient UA, family 1, the version and the key bytes it is about to seal to; a record that fails, or that the
  check cannot decide, is `PAY_ENVELOPE_KEY_UNVERIFIED`, with nothing sealed and nothing proven. On Zether the
  check is local: the recipient's UA is the hash of its key `Y`, which the builder holds for the leg, and the
  record is signed by that key. The signature shows whose key it is, not that the version is the one to use.
- **Which version: PTX-0011's rule, unchanged.** The token accepts any version the registry holds, so the choice
  is the builder's: the version `paymentKemLatest(ua, 1)` names, the last published and not the highest number,
  taken in the build read ([ZTX-0005](#ZTX-0005)) with its record. The builder seals to no other version and has
  no option that names one: none from a relayer, a node's hint, its caller or a cache; a genuine record of
  another version is `PAY_ENVELOPE_KEY_UNVERIFIED`. **What this does not give: a KEM version dedicated to one
  token is not honoured.** A dedication (the pool wallet's rule, ZAP-0087) is a note in the seller's wallet and
  is in no chain state. When the version a seller dedicated to token A is its last published, an envelope of a
  taxed payment on token B is sealed to it, and the holder of that version's exported incoming key, given out to
  watch A, reads B's `payNo` (PTX-0011's "one key, two exposures", across tokens). The seller's wallet says so
  when it dedicates a version and when it exports a per-version key, and a seller that wants the separation
  publishes its general version after the dedicated one, so that the general one is the latest, or asks buyers
  for no envelope. Decided as applied: [O4](#12-owner-questions).
- **Storage:** [ZTX-0023](#ZTX-0023).

*Tests:* `envelope.json` rows with family 1 (seal, open, the recomputed `payId`), read by `zether-prover`,
`clientkeys` and `ua-rs`; `zether-prover` `tax_env_seed_apart` (`seedPay` differs from the first 32 bytes of the
`OKM` of `s`, of each `t_j` and from the memo key for the same build; a mutant that reuses the label `ZTX/s/v2`
turns it red), `tax_salt_covers_envelope` (**on the salt-context encoder itself**, the function that turns a build's fields
into the context bytes, called with synthetic inputs under a fixed random source. A whole build cannot move one
of these fields alone: a role comes with its recipient, and a key hash is fixed at an authenticated version. With
`payId`, the plaintext and every block word held fixed, five pairs of inputs that differ in exactly one envelope
field: whether the second envelope is present; the role byte, the recipient unchanged; the recipient, the role
unchanged; `kemVersion`; `keccak256(kemPk)`: two contexts and two salts in each pair, and the mutant that leaves
that one field out of the context gives one salt for its pair and turns it red. One whole build beside them shows
that the builder hands the encoder its own fields: the context it salted with equals the encoder's output for
that build's envelopes, and a builder mutant that passes role 0 for both envelopes turns it red. A pair that differs
in `payNo` is no test of this: `payId` moves with it and is a block word of the context already);
`ua-rs` `ztax_envelope_kem_record_checked` (a reader that returns another KEM key at the payee's published version
with the true record's signature, and one that returns a key with a record signed by another Zether key:
`PAY_ENVELOPE_KEY_UNVERIFIED`, nothing sealed and the prover never called; the control with the true record
seals; the same for role 1; a mutant that skips the check seals to the substituted key and turns the four cases
red), `ztax_envelope_latest_version` (versions 1 then 2 published: sealed to 2; published in the order 2 then
1: sealed to 1, the last published; a genuine record of the other version offered by the reader:
`PAY_ENVELOPE_KEY_UNVERIFIED`; the builder's interface has no version input; mutants that seal to the highest
number and to the first version read each turn one case red), `ztax_dedicated_version_notice` (the seller's
wallet, with version 2 dedicated to token A and published last: the dedication and the per-version export each
return the notice that a taxed envelope on another token is sealed to it; a version published after it: no
notice); the contract tests of PTX-0011 in `ZetherTax.t.sol`.

<a id="ZTX-0005"></a>**ZTX-0005 — State that selects who can read a ciphertext is read as a read that feeds an
encryption, before anything is encrypted or sealed.** A payment encrypts to accounts and keys a node names. A
wrong one is refused on chain (`TaxAccountMismatch`, `ProofRejected`, `BadTaxSigma`), but only after the
ciphertext left the wallet in a job or a transaction, and a refusal takes nothing back. The rule serves both
routes ([part 2](2026-12-22-zether-pool-taxed-payment.md) cites it) and every active leg.

- **It is PTX-0043's build read, with Zether's own objects.** What it covers here: the assignment
  `taxAccountOf(payee)` (the seller's entry or the default); the token's auditor key, its epoch and
  `auditorMode`; the Zether key of each receiver where the builder reads it (`keyOf`); per envelope
  `paymentKemLatest(ua, 1)` and the record at that version (ZTX-0004). A Zether key has no version and no
  registration evidence to read. The payee and the fee payee are the caller's inputs, as there. The classes,
  `minAmt` and the floors come in the same read; a wrong term can only fail.
- **How it is read** (PTX-0043, restated). One read at one block, answered whole by one answer and never mixed from two nodes, under
  [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)'s rule for a read that feeds a decryption, applied here to
  what feeds an encryption: a named or a default node may serve it alone; a discovered node only under the
  agreement option with at least three nodes (a strict majority). A read that does not meet this is
  `TAX_READ_UNVERIFIED`: no `s` is drawn, no leg is encrypted, no auditor copy is made, no envelope is sealed,
  the prover is not called and nothing is sent.
- **What is checked locally and needs no trust:** each leg's key hashes to its UA (`toUA(Y_j)`), for the payee,
  the tax account and the fee payee, with an envelope or without one, else `RECIPIENT_KEY_MISMATCH` before any
  draw; a KEM record's signature (ZTX-0004). **What no local check gives, and so rests on the read:** that the
  account is this seller's tax account, that the key is the token's auditor key, and that a version is the
  latest.
- **One read for a payment, kept with the pending operation** (owner 2026-12-22). The build read is made once,
  before the first build, and PTX-0043's one-block read is the rule for it. The wallet keeps its whole answer
  with the pending operation in its sealed store (on this route a sealed record in `sdk.state`,
  [ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s record form under the UA's scope; on the pool route
  in the pool's store), under the payment's keyed name; what the record and the payment's rows guarantee is
  [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010). **What the kept record contains** (the one list;
  both routes
  and every layer cite it, and part 2 adds its deposit data to it, §6.2 there): the read block; the seller and
  its tax account; the auditor's mode, epoch and key, and on the balance route the auditor the
  payment names, its listing, how it was chosen and the check flag
  ([ABS-0012](2026-12-24-auditor-by-sender.md#ABS-0012)); each leg's Zether key; **each fee payee the read covered,
  with its key**: the hidden-fee UA of the relayer the first build goes through and of every other relayer the
  wallet chose to ask about in that read; per envelope the latest version and its KEM record with the result of
  its check (and the `msig` state it was checked against, where PTX-0043 checks one; a Zether UA has one key);
  the class's words, `minAmt` and the floors; and **for each credited account the occupancy of the slots its
  credit writes** ([ZTX-0030](#ZTX-0030)); and, where the payment has one, **its reference: the salt and
  `payNo`**, which §7.1 denies to everyone but the payee, so the record is sealed wherever it is kept and never
  held in clear. **A retry or a rebuild of that payment** (a new fee quote, another
  relayer, a passed bound) **uses this record and asks a node nothing about the seller.** Which attempt
  a rebuild continues, and what stands for the nonce where a payment is sent direct, is
  [OPL-0005](2026-12-08-confidential-op-lifecycle.md#OPL-0005)'s Change (1).
- **One refresh rule, for both routes** (the SDK texts of §6.5 and of part 2 cite it and list nothing of their
  own). The wallet reads again, this same one-block read, directly and under the same rule, only in these
  cases, and the person confirms what changed before anything is proven again:
  1. **A refusal that shows a value of the record changed**, whether the chain, a simulation or a relayer
     reports it: `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch`; a class no longer live
     (PTX-0012's names); `PayEnvelopeNoKey` or `AccountNotRegistered` for a party of the record (a
     reorganisation removed what the read saw); `AuditorKeyAsParty` (the auditor key was replaced by a party's;
     nothing is proven again while a party holds it); `AuditorNotListed` and `AuditorNotAssigned`
     ([ABS-0007](2026-12-24-auditor-by-sender.md#ABS-0007)), for which the new read is compared in the auditor
     that the payment's check flag resolves to, as well as in the listed auditors: an assignment moved to
     another listed auditor is a changed value, shown and confirmed, and no refusal that stands (controller
     call 2026-12-26; review row E-4; test: under flags 1 and 2 an own and a group auditor moved to another
     listed one, the review shows the change and the rebuild opens, flag 0 the control); **a verifier's refusal
     of a proof that the wallet's own
     reference verifier accepts against the record and its own current account or note**: `ProofRejected` on
     this route, and on the pool route the refusal of whichever check takes the auditor key first
     (`BadAuditorLink`, `BadTaxSigma`). **A row the chain has decided keeps no proof to check:** the
     `ProofRejected` that stands on it makes the read without that check, a relayer's word too (controller call
     2026-12-26; owner: no, the owner may override; review row TX-11). Nothing of that row can land any more, so
     such a word costs at most one more read; while a row may still land, the wallet's own verifier decides, as
     above. BUILT, UNAUDITED: the SDK's `changed`; test `ztax_proof_rejected_reads_once` for a row that may
     still land, the decided row's half has no test of its own. The auditor key is the one value of the record a verifier takes from
     state, so such a refusal means it was replaced: on the pool route, which names no auditor (ABS-0009). On
     this route a replaced shared auditor is refused `AuditorNotListed` before the proof and a listed
     auditor's key never changes (ABS-0007, ABS-0011), so the case no longer fires for that reason and stays
     as the guard it is; and the node's `TX_EXCEEDS_CHAIN_LIMIT` for a payment
     that fits by the record's occupancy (ZTX-0030).
  2. The landed state shows a change, or the record is lost. **A record that does not open is a lost record**
     (changed, sealed by another key, or kept under another payment's name), never an unchecked build: nothing
     is built from it, the whole is read again and the person confirms it; a record of another account, token or
     chain under the name is a lost record too: with no row that binds the payment the review reads anew, writes
     over it and says `warning.record`, and a prepare answers `TaxReadUnconfirmed`; a row that may land, a landed
     and a spent payment answer first, whatever their token (OPL-0010 (2)). **A lost record has lost the reference's salt**, and what
     follows is [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010)'s (controller call 2026-12-26): the
     payment's rows still bind it, the review says that the record was lost, and an attempt that may still land
     is waited for and not built again.
  3. **A fee payee that is not in the record**: a retry through a relayer whose hidden-fee UA the first read
     did not cover. The wallet reads that UA's key and nothing else (`keyOf`, keyed by the relayer's UA and not
     by the seller, and checked locally against the UA as every leg's key), adds it to the record with no
     occupancy (its credit is priced at the dearest row, ZTX-0030), and shows that `F` now goes to another
     account. No assignment of the token selects the fee payee (PTX-0043); the tax account and the auditor
     key, which one selects, are never read alone, only in the whole read of cases 1, 2 and 4. A retry never
     encrypts the fee leg to the former relayer's key, and one whose new fee payee's key cannot be read is
     built without a fee leg or not at all.
  4. **The person's own new choice needs what the record does not hold**: an envelope the read did not cover,
     or a listed auditor it did not cover. The whole read is made again, as in cases 1 and 2 and never a part
     of it, and the person confirms; nothing is built without it, and the payment's id is not closed for it
     (review row S3-2 (b); as built).
  5. **A missing KEM version, on a record that has no operation** (controller call 2026-12-27; owner: no, the
     owner may override; BUILT, UNAUDITED: `ztax_missing_payment_key_is_read_again`,
     `zpool_tax_missing_payment_key_is_read_again`, and in the CLI `a_missing_payment_key_names_its_account`, which
     prints the ways out). Where the first read found no payment KEM version for a UA that an envelope of the
     payment is sealed to, and the payment has no operation, the next review makes the whole first read again, on both routes: the same batch with its other sellers, in
     the same requests, under the first read's own rule. **Only the missing KEM versions are taken from it;**
     every other word of the first read stays. A request for the payee's key alone would tell the node which
     seller of the batch is paid. A payment that has an operation never reads for this case. Still no version:
     the refusal (`PAY_ENVELOPE_NO_KEY`) names the UA that has none. A version found is a changed term: the
     review shows it and its word changes, so a confirmation given before does not pass. **Only the review
     reads.** A build asks a node nothing about the seller, as above: with a needed version missing from the kept
     read it answers `TaxReadUnconfirmed`. **A tax account reassigned before anything was built keeps its first
     value**, since the rest of the read stays: an envelope to it stays refused while that account publishes no
     key. The ways out are a new payment id, or no envelope to the tax account, and the refusal says so.
     **Reason:** the first read is kept before the refusal, so the id stayed refused after the payee had
     published a key. Tests, per route: a review refused for a payee without a version; the payee publishes one;
     the next review's requests are those of the first read, one for one, it shows the envelope's version, and a
     build under its word passes; a build before that review is `TaxReadUnconfirmed` with no request; a tax
     account reassigned between the two reads stays the first one, and the refusal names both ways out; the
     control, a payment with an operation, asks nothing. Mutants: the version taken from the kept record; the
     payee's key asked alone; another word of the record taken from the second read. **PQZ's door has the same
     class** (as built: `pqz_tax_fit` keeps the record before the envelope's key is checked, `clients/scaas-sdk`
     `src/confidential/pqz_tax.rs`; its way out, `pqz_tax_reread` then `pqz_tax_confirm`, is told by no refusal
     and no text): the same rule stands in [PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) "Once per
     payment", SPECIFIED.

  A retry for any other reason (a passed bound, a new quote, a stale root, the sender's own account moved, a revert that
  names no refusal)
  rebuilds from the record. A new read that changes nothing of the record but its block ends the retries:
  the refusal is
  reported and the same values are not proven again. It ends no attempt: the refusal may be a relayer's word,
  the signed bytes may still land, and only the chain decides that they cannot. While one may land the review
  names it (`warning.live`) and a prepare of those values is `LaneCommitted`. The refusal stands no longer than
  the attempts: once every one is decided and none landed, the next review reads anew (OPL-0010, 2).
- **What a reused record cannot notice:** PTX-0043's two stated limits, cited and not restated. On this route:
  a seller that must cut an old KEM key off asks its buyers for a new payment, not a retry. After a
  reorganisation replaced the record at the read's version (the retry sealed to `A`, state holds `B`), the
  recipient opens the envelope only with `A`'s secret and otherwise matches the payment by `payId` against its
  own invoice (PTX-0010); the wallet that holds the kept record re-opens it; one restored from the seed shows
  every amount, party, class and `payId` from state and reports the reference as unavailable.
- **A read, the first or a repeated one, may ask about several accounts in one batch**, as an option of the
  wallet (PTX-0043, owner 2026-12-22): nothing is built until every item of the batch is there, and a batch
  with an item missing or refused is `TAX_READ_UNVERIFIED` for the payment. **Every account of the batch is
  asked the same views, in one sorted order of the accounts** (controller call 2026-12-26; review row A-2): its
  tax account and that account's key, the auditor's words for it, and the payment KEM views where an envelope
  is asked, the paid account at its sorted place and not first. The requests are then equal whichever account
  of the batch is paid; as PTX-0043 says of the option, this may reduce what the node learns and guarantees
  nothing. Test: the request trace of a batch of three is equal whichever of the three is paid, on both routes.
- **No mutable selection from a cache, and a cached key only after the fresh evidence.** Across payments
  nothing mutable is carried over: the assignment, the
  auditor key and epoch, the latest version and the terms are read anew for every payment, in its build read.
  PTX-0043's cache rule (R27) for Zether's keys: a wallet may keep a Zether public key, whose UA is its hash and
  is rehashed at every use, and the bytes of a payment KEM record with the result of its signature check. **The
  cache saves that check and never a read.** The registry's only view that returns a record's `kemPkHash` is
  `paymentKemAt(ua, 1, version)`, which returns the key and the stored signature with it. So every build read
  calls it, for each envelope's recipient at the version `paymentKemLatest` names, whatever the wallet has cached.
  The read is for the fresh hash and hides nothing: a build reads its seller's state directly, and the node that
  serves it can link the client to that seller (part 2's §6.2, owner 2026-12-22). A cached entry is
  used only when the returned `kemPkHash`, key bytes and signature equal the entry's. Any difference is a miss (a
  reorganisation can replace a record at an unchanged version number): the returned record is checked in full,
  one that fails is `PAY_ENVELOPE_KEY_UNVERIFIED`, and the entry is replaced only after the check passed.
  **The cache's file is the wallet's own, sealed or authenticated** (review row R3-F1): a file says nothing of
  who wrote it, so an entry read from one is not a checked entry. A wallet that keeps the cache between runs
  seals or authenticates its file, as it does the kept record, and an entry that came from a file is checked
  in full at its first use, before it counts. As built (`70b1749f0`, UNAUDITED): `ua-rs` makes that first-use
  check (`KemCache::from_entries`); the SDK starts every build with an empty cache and writes no file.
- **The wallet shows what it resolved** before it proves: the tax account, whether the auditor reads, each
  envelope's recipient and version. A tax account other than the one its own record holds for its last payment
  to that seller is shown as changed and waits for the user (§6.5). **The last payment is looked for on both
  routes** (controller call 2026-12-26; review row A-4): among the kept records of the payments from a balance
  and of those from this token's pool, and among the payments' rows, the newest by the block it was read at
  winning. A payment from a note that another UA of the seed owns left only its row there. A payment that left
  neither a kept record nor a row does not count (a limit, OPL-0010, 4). Test: the warning after balance then
  note, note then balance, and note then note.
- **Residual, stated.** A named or a default node is trusted by ARCH-POS-0015 and a lie of one is not detected
  here: it can make a wallet encrypt the tax leg, and the second envelope when one is asked for, to another
  registered account, or the auditor copies to another key. The chain refuses the payment, and the holder of
  that account or key has read `T` (with the envelope `payNo`; with the copies `N`, `T`, `F`) from the job. The
  agreement option closes it against one lying node of three. A mapping or an auditor key changed between the
  read and the landing leaves the same with the party that was in force at the read: it was the authorized
  reader when the payment was built.
- **The fee payee** is the relayer's own word, from its quote or its announce. A wrong one pays `F` to another
  account and shows it `F` and nothing else.

*Tests:* `ua-rs` **`ztax_recipient_state_read_rule`**, table-driven. Substituted, one at a time: the tax account,
with that account's genuine key and genuine KEM record; the auditor key; a genuine older KEM version while a
later one is published; a receiver's key. Served by: one discovered node (`TAX_READ_UNVERIFIED`; counters show
zero draws of `s`, zero ciphertexts, zero seals, the prover never called, zero sends); two discovered nodes
(refused the same way); three discovered nodes of which one returns the substitute (built to what two agree on);
one named node that is honest (built). Mutants: a single discovered node let through builds to the substitute in the
tax-account, auditor-key and KEM-version rows and turns each first case red; in the receiver's-key row it cannot
build, because the substituted key does not hash to the leg's UA: there the mutant answers
`RECIPIENT_KEY_MISMATCH` where the case asserts `TAX_READ_UNVERIFIED` by name, which turns it red, with zero
ciphertexts either way; the assignment read by plain failover while the keys keep the rule turns the first
row red. `ztax_leg_key_checked_each_leg` (each of the three legs, with no envelope: a valid key of another
registered account in the leg's place is `RECIPIENT_KEY_MISMATCH` with zero ciphertexts; the control builds; a
mutant that checks only an envelope's recipient turns the three red). `ztax_no_cached_selection` (between two
payments to one seller its entry is changed, its latest KEM version replaced and the auditor key replaced, one
case each: the second build uses the new value and shows the change; a mutant that reuses the first build's
assignment encrypts to the former account and turns it red). **`ztax_kem_cache_fresh_hash`** (a recording
reader and a payment to a seller whose KEM record the wallet has cached: the build read calls `paymentKemAt`
and the unchanged record's signature is not verified a second time; then the reader serves, at the same version number, another record signed by that
seller, as after a reorganisation: the build seals to the returned key after its full check and never to the
cached one; the same with a returned record whose signature fails: `PAY_ENVELOPE_KEY_UNVERIFIED`, nothing
sealed; a mutant that skips the read on a cache hit seals to the cached key and turns the two replaced-record
cases red). SDK `ztax_changed_account_needs_approval` (the
changed account declined: zero proofs and zero sends). **`ztax_pending_record_reused`** (a recording reader. The
first build makes the build read once and the sealed store holds its answer. A retry with a new fee quote, one
through another relayer whose hidden-fee UA the first read covered, and a rebuild after the block bound passed:
zero requests keyed by the seller, the tax account, the auditor or a KEM record, and the legs and the envelope go
to the recorded keys. **A retry through a relayer that announces another hidden-fee UA, not in the record:** one
`keyOf` of that UA and no other request, the fee leg is encrypted to that UA's key, the change of `F`'s account
is shown and confirmed, and with it declined zero proofs; that UA's key unreadable: no fee leg to it is built. The seller
publishes a newer KEM version between the build and the retry: the retry seals to the recorded version and
lands, the stated limit. `TaxAccountMismatch` from the token: one new build read under ZTX-0005's rule, the
whole read (a mutant that reads `taxAccountOf` alone turns it red), the
change shown, and with it declined zero proofs and zero sends; the auditor key replaced by the fee payee's key:
`AuditorKeyAsParty`, one new read, the new auditor key shown and no proof made, where a mutant that rebuilds
from the record proves again; **the auditor key replaced between the build and
the retry: the token answers `ProofRejected` for a proof the reference verifier accepts, the wallet makes one
new read, shows the new auditor key and builds again only after the confirmation; the control, a `ProofRejected`
for a proof the reference verifier refuses too (a corrupted proof), makes no read; a `ProofRejected` that the
reference verifier does not share while the new read, one block later, equals the record in all else: the
refusal is reported and no second
proof is made, where a mutant that proves again loops**; the record deleted: the
next build reads again.
A second payment to the same seller reads anew. With the batch option on, the first read asks about three sellers in one batch: the build waits for
all three answers, and with one item unanswered it is `TAX_READ_UNVERIFIED`, zero draws and zero ciphertexts,
although the paid seller's own item arrived; a mutant that builds on its own item alone turns it red.
Mutants, each turning a case red: one that reads again at every
rebuild; one that rebuilds after the mismatch from the old record; one that proves the changed account without
the confirmation; one that retries after `ProofRejected` from the old record, which never lands; one that
encrypts the fee leg of the second relayer to the first relayer's recorded key).
**`ztax_envelope_reorg_replaced_key`** (a recording reader. The build read gives the payee's KEM key `A` at
version 7; the reader then serves `B` at version 7, signed by the same payee, as after a reorganisation; the
retry makes no read, seals to `A` and lands. The wallet that holds the record re-opens the envelope; a wallet
restored from the seed, which reads `B`, shows the amounts, the parties, the class and `payId` and reports the
reference as unavailable, with no `payNo`; the payee with `A`'s secret opens it and the payee with `B`'s alone has no
envelope. The control with the record unchanged: the restored wallet re-opens it. Mutants: a recovery that
reports a `payNo` without the open succeeding; a retry that reads the record again, which the zero-request
assertion turns red).

## 4. `Z_TX_TAX` (SPECIFIED; Σ-Bullets on BLS12-381)

### 4.1 Forms and ids

<a id="ZTX-0010"></a>**ZTX-0010 — One relation: the multi-recipient transfer with a fixed layout, the block and
added range proofs.** `Z_TX_TAX` is the relation of
[CTR-ZTH-0037](../../contracts/zether.md#CTR-ZTH-0037) with:

- **Legs:** leg 0 the payee (`N`), leg 1 the tax account (`T`), leg 2 the fee payee (`F`) only when
  `feePayee ≠ 0`; `M = 2 + F` with `F ∈ {0, 1}`. No decoy leg and no `decoyFee` word exist.
- **A form** is `(F, A)`: the fee leg, and `A = 1` when the auditor copies are present (`FULL`: always;
  `OPTIONAL`: the payer's choice, Z-R2; `NONE`: never). Which range proofs follow is fixed by the block words
  ([ZTX-0013](#ZTX-0013)), as `M` fixes the layout of a multi-recipient proof today.
- **Ids.** `proofSystemIdTax = keccak256(label ‖ "/tax")` with the verifier's built label
  `scaas/zether/sigma-bullets/bls12-381/n64-n64/v3`:
  `0xd9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534` [computed]. `n64-n64` in the label names
  the widths of the leg and balance proofs; the bound proofs' widths are fixed by the words.
  `opTag = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH")` =
  `0x4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea` [computed]; the suffix names the one
  stored form ([ZTX-0020](#ZTX-0020)). Both are generated constants pinned by a vector; no hash is written by
  hand.
- **Nothing existing moves.** `…/v3` and `…/v3/multi`, their statements, proofs, vectors, verifiers and gas pins
  are untouched. The transfer verifiers refuse the tax id and tag; the tax verifier refuses every other id and
  tag.

*Tests:* `zether-prover` `tax_id_serves_only_tax` and `ZetherTaxVerifier.t.sol` `test_idsAndTagsApart` (a valid
multi-recipient statement and proof at `M = 2` under the tax id or tag, and a taxed pair under `…/v3/multi` or a
multi tag: refused, each beside its passing control); `ZetherProverCross.t.sol` (through `zether-cli`) with the existing rows byte-identical; the
two constants against `tax_ids.json`.

### 4.2 Statement

<a id="ZTX-0011"></a>**ZTX-0011 — The statement the token builds.** 32-byte big-endian words; `P` = 128 B, one
point in the EIP-2537 encoding.

```text
statement = header (16 words, 512 B) ‖ rule block (12 words, 384 B, PTX-0001) ‖ taxClass
            ‖ Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ (Y_j ‖ C_out_j ‖ C_aud_j ‖ D_aud_j) for j = 0 .. M − 1
length    = 928 + 6P + 4P·M  =  2,720 B at M = 2,  3,232 B at M = 3
```

- **Header:** the common header of [zether.md §7](../../contracts/zether.md#statement-byte-layout) with word 0 the
  op tag and word 1 the id of ZTX-0010; `chainId`, `chainUid`, the token; `bindingTag` and `envelopeBinding` as
  every Zether debit (CTR-ZTH-0006, CTR-ZTH-0034): `ZTX_V1_DIRECT` with 0 where the payment has no auditor copy
  and, where it has one, with the digest of the two auditor fields, `auditorUA` and `auditorCheck`
  ([ABS-0011](2026-12-24-auditor-by-sender.md#ABS-0011)), or `ZTX_V1_RELAYED` with the envelope's binding;
  `sendCounter`, `accSeq`; `fee` the public inner fee (`confidentialFee` with a beneficiary, else 0);
  `beneficiary`; `amount = 0`, `recipient = 0`; the build salt; `memoHash`; `validUntilBlock`.
- **Block:** words 0 to 2 are computed by the token from the keys the call carries, `payee = toUA(Y_0)`,
  `taxAccount = toUA(Y_1)`, `feePayee = toUA(Y_2)` or 0; words 3 to 9 are the call's terms after they were
  compared with state (PTX-0009); word 10 `payId`; word 11 `envHash`, computed by the token from the call's
  envelopes.
- **`taxClass`** (the class id, 1 to 16): one word of this route, after the block and outside it, so the block
  stays the shared twelve.
- **Points:** as the multi-recipient statement without `be32(M)`: `M` follows from `feePayee`. With `A = 0`,
  `Y_a = O` and every `C_aud_j = D_aud_j = O`.
- **Decoder order** (the verifier and the prover's reference verifier): op tag; id; `M` from `feePayee ≠ 0`; the
  length for that `M`; the header's `fee < 2^64`; the range of each block word (rates `≤ 10^6`, `taxFloor`,
  `taxCap`, `minAmt`, `feeFloor` `< 2^64`), with `feeRateLo = feeFloor = 0` when `feePayee = 0`; `taxClass` in 1
  to 16. A statement outside these is refused before any point is read. **The verifier checks every range the
  integer argument uses itself**, the block's and the header fee's: the soundness of ZTX-0015 does not rest on the
  token having checked.

**What the proof binds, and where:**

| Bound | By |
|---|---|
| chain, token | header words 2 to 4 |
| direct or relayed, and the relaying envelope | header words 5, 6 |
| replay and expiry | `sendCounter`, `accSeq`, `validUntilBlock` |
| the public fee and its beneficiary | header words 9, 10 |
| the sender memo | `memoHash` |
| payee, tax account, fee payee | block words 0 to 2 and the keys `Y_0`, `Y_1`, `Y_2`, of which each word is the hash |
| the class, the rate words, `minAmt`, the fee words | `taxClass`; block words 3 to 9 |
| `payId`, the envelopes | block words 10, 11 |
| the auditor's presence and key | `Y_a` |
| every ciphertext | the points |

*Tests:* `zether-prover` `tax_statement_len` (the formula against the encoder, four forms);
`ZetherTaxStatements.t.sol` `test_statementView_equalsVerified` (the view's bytes equal the bytes the entry
verified); decoder negatives, one per rule above, each one change from a valid statement, in the Rust reference
verifier and in `ZetherTaxVerifier.t.sol` (`test_blockWordOutOfRange_refused`: a rate of `10^6 + 1`, a floor of
`2^64`, a non-zero fee word without a fee leg, `taxClass` 0 and 17, a header `fee` of `2^64`: each refused).
**A decoder mutant has its own fixture.** A word changed after proving fails by the transcript whether the
decoder checks it or not, so it shows nothing about a decoder check. For each check there is a fixture built
with the test hook and consistent in itself (the statement holds the out-of-range word and the proof was made
over that statement): the verifier refuses it, and the verifier without that one check accepts it, which is the
mutant's positive control. `test_eachBoundWordBound` is the separate binding test: one case per row of the
table, the word changed after proving, `ProofRejected`.

### 4.3 Witness, Σ protocol and proof

<a id="ZTX-0012"></a>**ZTX-0012 — The Σ part is the multi-recipient one, unchanged.** Witness: `x`, `s`, `N`, `T`,
`[F]`, `t_j` (with `A = 1`), `b′ = b − N − T − F − fee`, `γ_N`, `γ_T`, `[γ_F]`, `γ_b`. Ciphertexts, commitments,
Σ commitments, responses and equations E1, E2, E3_j, E4, E5, E6_j, E6′_j, E7_j, E8 are CTR-ZTH-0037's with
`v_0 = N`, `v_1 = T`, `v_2 = F`:

```text
C_out_j = [v_j]G + [s]Y_j     D_out = [s]G     C_deb = [N + T + F]G + [s]Y_f
C_aud_j = [v_j]G + [t_j]Y_a   D_aud_j = [t_j]G                  (A = 1; all O with A = 0)
V_j = [v_j]G + [γ_j]Hb        V_b = [b′]G + [γ_b]Hb
```

`s` and `t_j` are derived as CTR-ZTH-0030 derives them. No Σ commitment, response or equation is added: the bound
proofs stand on combinations of `V_0`, `V_1`, `V_2` that the verifier forms itself, and E3_j with E7_j already tie
each `V_j` to its ciphertext through the shared response `z_vj`. Nonces are hedged as built; the secrets of the
nonce seed are those of the multi-recipient transfer and the whole statement, block included.

```text
proof = V_b ‖ A_y ‖ A_D ‖ A_deb ‖ A_bal ‖ A_Vb ‖ (V_j ‖ A_out_j ‖ A_aud_j ‖ A_Daud_j ‖ A_Vj)_j
        ‖ z_x ‖ z_s ‖ z_b ‖ z_gb ‖ (z_vj ‖ z_gj ‖ z_tj)_j
        ‖ BP64(leg 0) ‖ BP64(leg 1) ‖ [BP64(leg 2)] ‖ BP64(b′) ‖ [BP_w(Y)] ‖ [BP_w(Z)] ‖ [BP128(X)]
BP64  = 16P + 160 = 2,208 B          BP128 = 18P + 160 = 2,464 B      (zether.md §10 with k = 6, 7)
```

The prefix to `BP64(b′)` is byte for byte a multi-recipient proof at `M = 2` or `3`
(`(6 + 5M)P + (4 + 3M)·32 + (M + 1)·2,208`: 8,992 B or 11,936 B) made over another statement; the bound proofs
follow. No length field: the statement's words fix every length.

*Tests:* `zether-prover` `tax_proof_len` (each row of ZTX-0013's table); `tax_roundtrip` (a valid proof per form
and per row of that table through the Rust reference verifier and, in forge, `ZetherTaxVerifier`); the removal
tests of the multi format re-run on the tax verifier (each of E1 to E8 removed must turn a test red:
`ZetherTaxMsm.t.sol`, the mutation list of CTR-ZTH-0053 with the tax form added).

### 4.4 Range proofs

<a id="ZTX-0013"></a>**ZTX-0013 — Which range proofs a statement carries, on which commitment, at which width.**
All of it is a function of the block words, computed the same way by prover and verifier. With `ρ_lo`, `T_lo`,
`ρ_hi`, `T_hi` the four tax words, `p_lo`, `F_lo` the fee words:

```text
lowerByShift = (ρ_lo = 0)                     upperFree = (ρ_hi = 10^6 and T_hi = 2^64 − 1)
exact        = (ρ_lo = ρ_hi and T_lo = T_hi)  feeByShift = (p_lo = 0)
w            = 64 if exact, else 128
```

| # | Present | Width | Commitment the verifier forms | Proves |
|---|---|---|---|---|
| 1 | always | 64 | `V_0 − [minAmt]G` | `N − minAmt ∈ [0, 2^64)`: (M) |
| 2 | always | 64 | `V_1 − [T_lo]G` if `lowerByShift`, else `V_1` | `T` in range; with the shift `T ≥ T_lo`: (L) at `ρ_lo = 0` |
| 3 | `F = 1` | 64 | `V_2 − [F_lo]G` if `feeByShift`, else `V_2` | `F` in range; with the shift `F ≥ F_lo`: (F) at `p_lo = 0` |
| 4 | always | 64 | `V_b` | `b′ ∈ [0, 2^64)` |
| 5 | not `lowerByShift` | `w` | `V_Y = [10^6]V_1 − [ρ_lo]V_0 + [10^6 − 1 − 10^6·T_lo]G` | `Y = 10^6·T + 10^6 − 1 − ρ_lo·N − 10^6·T_lo ≥ 0`: (L) |
| 6 | not `upperFree` | `w` | `V_Z = [ρ_hi]V_0 − [10^6]V_1 + [10^6·T_hi]G` | `Z = ρ_hi·N + 10^6·T_hi − 10^6·T ≥ 0`: (U) |
| 7 | `F = 1` and not `feeByShift` | 128 | `V_X = [10^6]V_2 − [p_lo]V_0 + [10^6 − 1 − 10^6·F_lo]G` | `X = 10^6·F + 10^6 − 1 − p_lo·N − 10^6·F_lo ≥ 0`: (F) |

Every scalar is taken mod `r` (a negative constant as `r −` its magnitude). The prover knows each combination's
blinding (`10^6·γ_1 − ρ_lo·γ_0` for `V_Y`, and so on; `γ_j` itself for a shift). The verifier never computes a
combination as a point: in BP-1 the term `−[z²]V` becomes its terms on `V_0`, `V_1`, `V_2` and `G`, which are slots
of the one MSM already.

**By mode** (PTX-0003, PTX-0004), proofs 5 to 7 only:

| Words | 5 (`Y`) | 6 (`Z`) | 7 (`X`) | Added bytes |
|---|---|---|---|---|
| T1 exact, `ρ ≠ 0` | 64 | 64 | | 4,416 |
| T2 within `ρ_min` and `ρ_max` | 128 | 128 | | 4,928 |
| T2 without `ρ_max` | 128 | none | | 2,464 |
| T3 above `T_min` | none (shift) | none | | 0 |
| fee (c) above `F_min` | | | none (shift) | 0 beside the leg |
| fee (d) above `p_min` | | | 128 | 2,464 beside the leg |

- **The predicates are the rule; the table shows each mode's ordinary setting.** Vectors are generated from the
  predicates. Settings a setter admits outside the table's rows: T2 with `ρ_min = ρ_max` and an equal floor and
  cap is `exact` and carries two 64-bit proofs, as T1; a lower rate of 0 (in T1, T2 or uncapped T2) is
  `lowerByShift` and drops row 5; an exact rate of 0 leaves row 6 alone, at 64 bits, with `Z = 10^6·(T_hi − T)`.
- **The rule is total.** It is stated on words, not on mode names, and gives a list for every block the decoder
  admits, also one the setters cannot produce. `upperFree` drops (U) exactly when it reads `T ≤ N + 2^64 − 1`,
  which every `T` of an account holds: `T ≤` the sender's balance `≤ 2^54` (ZTX-0015).
- **Why 64 bits are enough when `exact`.** Then `Y + Z = 10^6 − 1` as integers, so an honest `Y` and `Z` are below
  `10^6`; with `lowerByShift` and `exact`, `Z = 10^6·(T_hi − T) = 0`. Otherwise an honest difference reaches
  `10^6·2^54 ≈ 2^74` (T2, fee (d)) and needs 128 bits. Soundness holds at either width (ZTX-0015); the width only
  has to hold every honest value: `Y, X < 2^84`, `Z < 2^85` for values below `2^64`.
- **Each leg keeps its own range proof.** `Y ≥ 0` alone does not make `T` small: `10^6·T ≡ k (mod r)` has a
  solution for every `k`. Proofs 2 and 3 are never dropped.
- **Generators.** A 128-bit proof needs `G_0 … G_127`, `H_0 … H_127` and seven inner-product rounds. A generator is
  derived from its label and index ([zether.md §4](../../contracts/zether.md#4-nums-generators)), so the 64 built
  ones are the first 64. **The built serialization does not move:** `Gens::blob()` stays
  `Hb ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63` (130 points, 16,640 B) with its `blobKeccak`, its vector rows and the built
  store's bytes, and the built prover and verifier read it as today. **The extension has its own
  serialization**, `blob_ext() = G_64 … G_127 ‖ H_64 … H_127` (128 points, 16,384 B), with its own pinned hash and
  its own store. The 128-wide list is rebuilt in one slot order: `G_0 … G_63` from the built store (points 2 to
  65), `G_64 … G_127` from the extension (points 0 to 63), `H_0 … H_63` from the built store (points 66 to 129),
  `H_64 … H_127` from the extension (points 64 to 127). The two blobs laid end to end are not that order, and no
  code hashes or reads them so. `be4(n)` is absorbed in `"bp.AS"`, so a 64-bit and a 128-bit proof never stand in
  for each other. No aggregation: single-value proofs, as built.
- **The order in the transcript** is the wire order of ZTX-0012, each proof with the existing per-proof labels,
  right after `c = T.challenge("sigma.c")`. `V_Y`, `V_Z`, `V_X` are not absorbed: they are functions of `V_0`,
  `V_1`, `V_2` (absorbed in `"sigma.commit"`) and of block words (absorbed in `"statement"`).

*Tests:* `zether-prover` `tax_range_list` (the list for each row of the mode table, and for words outside it: `ρ_lo
= 0` with a cap; `exact` with a floor; both floors of the fee zero; T2 with equal rates, floor and cap; an exact
rate of 0; uncapped T2 with a lower rate of 0; against `tax_ranges.json`, which is generated from the predicates
and which forge reads too); **`tax_complete_on_rule`** (property test: random words the decoder admits and random
`N`, `T`, `F` below `2^64`: the lines (L), (U), (M), (F) of PTX-0002 hold ⇔ every difference of the list lies in
its width. **(R) is not part of this equivalence**, because the list has no balance input: it is tested apart, at
proof level, with a stated balance `a` and `b′ = a − N − T − F − fee`: PTX-0013's top row with a public fee of 1
holds the four lines and sums to `2^64`; the builder refuses it `AMOUNT_RANGE`, and it has no valid proof for any
balance a ledger can hold (`a ≤ 2^54`). The rows of `rule.json` are marked ledger-reachable (a sum `≤ 2^54`) or
arithmetic only: every accepting ledger-reachable row proves and verifies, an arithmetic-only row is evaluated
and never proven); `tax_generators_prefix` (the 128-wide list's first 64 `G_i`, `H_i` equal the built blob's
points; **`blob()` and its `blobKeccak` are byte-identical to the built ones with the extension compiled in**,
and `s2_crosscheck`'s `generators_match_s2` runs unchanged; `blob_ext()` against its own pinned hash);
`tax_generators_slot_order` (the list rebuilt from the two stores equals the derivation index by index, in Rust
and in forge; a mutant that reads the two blobs end to end puts `H_0` at slot 64 and turns it red); `ZetherTaxVerifier.t.sol` `test_widthBound` (a 64-bit proof in the place of a 128-bit one and the
reverse: refused), `test_boundProofDropped` (each of proofs 5 to 7 left out of a statement that needs it:
refused by length), `test_shiftApplied` (a proof made for `V_1` where the list has `V_1 − [T_lo]G`: refused; the
same for `minAmt` and `F_lo`). Mutants through `scripts/mutant_guard.py`: each predicate (`lowerByShift`,
`upperFree`, `exact`, `feeByShift`) forced true and forced false; `10^6 − 1` replaced by `10^6` and by 0; a sign of
each combination flipped; the shift dropped. Each must turn a named test red.

### 4.5 Transcript and merged check

<a id="ZTX-0014"></a>**ZTX-0014 — One transcript, the built one, with the tax statement in it.** `T.init()` under
`"SCAAS-ZETHER-TRANSCRIPT-V1"`; `T.absorb("statement", statement)` with the whole statement of ZTX-0011 before any
prover message (strong Fiat–Shamir); `T.absorb("sigma.commit", …)` in the multi-recipient order; `c`; then the
range proofs in wire order. The domain of a taxed proof is its statement: op tag and id in words 0 and 1, and the
block, exist in no other Zether statement.

The verifier folds every equation into one MSM as CTR-ZTH-0053: `ρ` from a fork of the state after `c` that
absorbs the whole proof; equations in the order `E1 E2, (E3_j E6_j E6′_j E7_j)_j, E4 E5 E8`, then BP-1 and BP-2 of
each range proof in wire order; each untrusted point in the MSM with its scalar, a zero scalar too; shared
generators and shared `V_j` added mod `r`. Slots: `G`, `Hb`, `U`; `G_0 … G_127`; `H_0 … H_127`; the proof's Σ
points; the statement's points; per range proof `A S T1 T2 L_1 R_1 …` (16 points at 64 bits, 18 at 128). A
statement with no 128-bit proof still folds over the full generator list with zero scalars on the upper half, or
over the first 64 only: the plan picks one and the gas rows name it. It picked
(the [plan](../plans/2026-12-22-zether-taxed-payment.md)'s controller call 1): the first 64 generators for a
statement with no 128-bit proof and all 128 for one with it, the path a function of the decoded block words and
never of the proof's length, the same in Rust and in Solidity. The five requirements of CTR-ZTH-0053 are
re-shown for this form, each with its test.

*Tests:* `ZetherTaxMsm.t.sol`: `test_everyTaxPointReachesTheMsm`, `test_rangeEquationsAloneRefused_tax` (each
BP-1 and BP-2 of each of the up to seven proofs broken alone leaves exactly its power of `ρ`),
`test_sharedSlotsAddModR_tax` (the terms a combination puts on `V_0`, `V_1`, `V_2` and `G` wrapped past `r`),
`test_lowOrderPairAcrossEquationsRefused_tax`; `ZetherTaxDifferential.t.sol`: the merged verifier against an
unmerged reference (one equation at a time) on the vectors and on every point, scalar, header word, block word and
length mutated; the transcript rows of `tax_transcript.json` in Rust and forge.

### 4.6 Soundness

<a id="ZTX-0015"></a>**ZTX-0015 — Every line of the rule holds over the integers; an underpaid tax, a wrong
recipient and an overspend have no accepting proof.** `r > 2^254` (BLS12-381). Take every exponent at its
canonical representative in `[0, r)`.

1. **What is extracted.** From Σ and E7_j, E8: `x`, `s`, `v_j`, `γ_j`, `b′`, `γ_b` with `C_out_j` an encryption of
   `v_j` under `Y_j` and `D_out`, and `V_j` a commitment to the same `v_j` (shared `z_vj`). From each range proof:
   an opening of its commitment with a value in `[0, 2^n)`. `G` and `Hb` are independent NUMS generators, so a
   commitment has one opening: the value a bound proof ranges is the stated combination of `v_0`, `v_1`, `v_2` mod
   `r`, or a discrete-log relation between `G` and `Hb` is found.
2. **The legs are small.** Proofs 1 to 3 give `N − minAmt`, `T − s_T`, `F − s_F ∈ [0, 2^64)` with shifts
   `< 2^64` (checked by the decoder), so `0 ≤ N, T, F < 2^65` as integers: a residue in `[0, 2^64)` plus a shift
   below `2^64` does not reach `r`. `b′ ∈ [0, 2^64)`.
3. **The balance is an integer equation.** E4 and E5 give `a ≡ b′ + N + T + F + fee (mod r)` for the balance `a`
   of `acc`. The right side is below `2^64 + 3·2^65 + 2^64 = 2^67 < r` (`fee < 2^64` is the decoder's check,
   ZTX-0011, and the token's before it builds the header), so `a = b′ + N + T + F + fee` exactly and `N + T + F + fee ≤ a`. **A payment of
   `N + T + F + fee` above the balance has no proof:** `b′` would be `a − (…) + r > 2^253`, which no 64-bit proof
   ranges. With the ledger invariant `a ≤ totalShielded ≤ 2^54` (CTR-ZTH-0026) every leg is `≤ 2^54`: PTX-0002's
   "each in `[0, 2^64)`" and its (R) hold, and each credit stays readable by BSGS.
4. **The products do not wrap.** As integers, with rates `≤ 10^6 < 2^20`, floors `< 2^64` and legs `< 2^65`:
   `|Y|, |X| < 2^85 + 2^84 + 2^20 < 2^86` and `|Z| < 2^85 + 2^84 < 2^86`. The ranged value `y` is in `[0, 2^128)`
   and `y ≡ Y (mod r)`; `|y − Y| < 2^128 + 2^86 < r`, so `y = Y` and `Y ≥ 0` over the integers. The same for `Z`
   and `X`, at 64 bits as at 128. The margin is `r / 2^129 > 2^125`. `ρ·N` and `10^6·T` are never reduced: each is
   below `2^85`.
5. **The rule follows.** `Y ≥ 0` is (L) (PTX-0002's equivalence with the floor); `Z ≥ 0` is (U); `X ≥ 0` is (F);
   the shifts are (M), and (L) or (F) where the rate word is 0. So `T < ⌊ρ_lo·N/10^6⌋ + T_lo` gives `Y < 0`, a
   residue above `2^253`, and no proof.
6. **The tax reaches the tax account.** The token takes `taxAccountOf(payee)` from its state and requires the
   call's `Y_1` to hash to it; `Y_1` and block word 1 are in the statement; E3_1 shows `C_out_1` encrypts the
   ranged `T` under `Y_1`; the token credits exactly `(C_out_1, D_out)` to that account. A proof made for another
   key is a proof of another statement. The same holds for the payee and the fee payee.
7. **What is not proven and need not be:** an upper bound on `F`, uniqueness of `payId`, anything about the
   envelope's plaintext (the reader checks it against `payId`, PTX-0011).

The points the review must check: the verifier's combination scalars are exactly those of ZTX-0013 for the decoded
words; the shift is applied to the commitment the proof is checked on; proofs 2 and 3 are present in every list;
the decoder's range checks, the header fee's among them, run before the scalars are formed.

*Tests:* `zether-prover` `tax_negative_rows`: for each row of `rule.json` that refuses, the honest prover refuses
by the row's name, **and** a test-hook prover that skips the witness check produces a proof every verifier
rejects (`T` one below (L), one above (U), `N = minAmt − 1`, `F` one below (F), a balance one short: one change
each beside its accepting neighbour). **`tax_wrap_rows`** (`tax_wrap.json`, built with the test
hook; **the verifier is called directly on a fabricated statement**, because on a ledger the balance proof refuses
these rows first: with a field-size leg, `b′ = a − N − T* − fee` is field-size too, so the fixture sets `C_acc` to
an encryption of `a ≡ b′ + N + T* + fee (mod r)` for a small `b′`): with T1 words and an `N` whose honest tax is
100, the field element `T* = (5 − (10^6 − 1) + ρ_lo·N + 10^6·T_lo)·(10^6)⁻¹ mod r`, which is no small integer and
makes `Y ≡ 5 (mod r)`: proof 5 verifies alone, proof 2 has no witness, and the statement is rejected; a mutant
verifier that drops proof 2 accepts it, which is the positive control of the negative. The same for `F*` with
proof 3, and for `N*`, the solution of `Y ≡ 5` in `N` for a fixed small `T`, with proof 1.
**`test_legProofDropped_ledger`** (forge, on a token, the control a ledger can reach): T3 words with `T_lo = 0`,
`T ≡ −1 (mod r)` beside `N + 1`, so the balance equation holds with a small `b′` and only proof 2 refuses it:
`ProofRejected`; the mutant verifier without proof 2 lands it and credits the tax account `[−1]G`.
`test_overspend_refused` in forge (balance 99, `N + T + fee = 100`). `test_taxToAccount`
(the tax account's holder decrypts exactly `T` from its credit and from `R`; a call whose tax leg carries
the key of another registered account is `TaxAccountMismatch`, nothing moved).
Mutants: the decoder's rate bound removed; the decoder's `fee` bound removed; each against its own consistent
fixture (ZTX-0011's tests), since a statement changed after proving kills neither.

### 4.7 Shared randomness

<a id="ZTX-0016"></a>**ZTX-0016 — One `s` serves the three legs and the debit; equal keys under it are refused,
and on Zether equal keys are equal accounts.**

- **What shares randomness.** `C_out_0`, `C_out_1`, `C_out_2` and `C_deb` are all `[value]G + [s]·key` with one
  `D_out = [s]G`. Two of them under one key `K` differ by `[Δ]G` in public: `C_out_0 − C_out_1 = [N − T]G`, and
  `C_deb − C_out_0 = [T + F]G` when the payee's key is the sender's. Each is a discrete log of at most 54 bits,
  which the table of any wallet reads, and with a T1 rate one difference gives both amounts.
- **What must be refused:** any two of `Y_f`, `Y_0`, `Y_1`, `Y_2` equal. Zether needs no rule of its own for
  "distinct accounts with equal keys": `UA = keccak256(TAG ‖ Y)`, so two accounts hold one key only by a hash
  collision. The token refuses equal UAs before the verifier, by name: `SelfTransfer` (a leg is the sender),
  `TaxRecipientIsPayee` (`Y_0`, `Y_1`), `DuplicateRecipient` (the fee payee equals another leg). **The verifier
  refuses the same pairs by their bytes** (all six), so the refusal does not rest on the token: equal bytes are
  equal points because G1MSM admits only the canonical encoding. `KeyReused` of the PQZ spec is not used here.
- **Related keys: what is guaranteed, and where it ends.** The token accepts registered UAs only, and a
  registered Zether key carries a proof of possession (the registration's Schnorr by `x`). That stops a party from
  registering a key built from **another party's** (`Y′ = [k]Y`, `Y′ = Y + [d]G`): who registers `Y′` knows `x′`,
  and with the relation it would know the other secret. It does not make two keys independent. **One custodian
  that creates both keys with a relation between them** registers both; they are two accounts and every check
  passes. Whoever knows or finds the relation then combines the two legs from public points alone: with
  `Y_1 = [k]Y_0`, `[k]C_out_0 − C_out_1 = [k·N − T]G`, a small discrete log for a small `k`, and under a T1 rate
  both amounts. **So a leg is confidential against outsiders for keys generated independently**; the token cannot
  test that and refuses nothing here. **Why this is accepted:** the relation exists only where one party chose
  both secrets. That party holds both, reads both legs and can publish both amounts without any of this, so
  nobody loses a secret that the creator of the two keys could not already give away. It reaches no other
  payment and no other account: the combination needs one payment's shared `s` and the two related keys. A
  seller cannot arrange it alone, since it does not choose its tax account (bit 34 does), and a relayer that is
  also the seller reads `N` and `F` in its two roles already. **A wallet's part:** each Zether secret is the
  output of a one-way derivation from its seed, never another key's secret plus or times a public value (as an
  unhardened hierarchical derivation would give): a requirement on `ua-rs` and on an integrator's key generation,
  because there the relation would be public by accident.
- **What a party's own secret opens.** Recipient `j` computes `[s]Y_j = [x_j]D_out` and nothing else: its own leg.
  The tax account's holder does not read `N` and the fee payee reads neither `N` nor `T`: there is no group seed
  to share, which is where Zether differs from a PQZ opening token.
- **The auditor copies** are under their own `t_j` per leg (CTR-ZTH-0037's fix), and the verifier refuses
  `D_aud_j = O` and two legs sharing `C_aud` or `D_aud`. The auditor key is no party
  (`AuditorKeyAsParty`, before the verifier and in the statement view), as built.
- **`D_out = O`** (`s = 0`) would publish every amount; the verifier refuses it, as built.
- **The sender's `s` opens all three legs.** A `SENDER_S` disclosure of a taxed payment shows `N`, `T` and `F`
  (CTR-ZTH-0040); a wallet that proves one leg uses `SENDER_CP`.
- **Across payments:** a repeated `s` at one recipient publishes the difference of two amounts; CTR-ZTH-0030's
  hedged salt over the whole build prevents it, extended by ZTX-0004.

*Tests:* `ZetherTax.t.sol` `test_equalParties_refused` (sender as payee, as tax account, as fee payee; payee as
tax account; fee payee as payee, as tax account: six cases by the names above, state hash unchanged, beside the
control with four distinct accounts); `ZetherTaxVerifier.t.sol` **`test_equalKeys_eachPair`** (the verifier
called directly with a statement and a test-hook proof in which two of the four keys are equal, block words
consistent: each of the six pairs returns false; the control verifies; a mutant without the byte comparison
accepts, and the test then recovers `N − T` from `C_out_0 − C_out_1` by a table lookup, which shows what the
refusal protects); `test_auditorCopiesDistinct_tax`, `test_auditorKeyAsParty_tax` (each of the three legs and the
sender); `test_dOutZero_refused`; `zether-prover` `tax_equal_keys` (the builder's `EQUAL_KEYS` for each pair before
proving); `tax_leg_isolation` (the tax account's secret applied to leg 0 gives a point that is not `[N]G` for any
`N` of the test range; the control on leg 1 gives `[T]G`); **`tax_related_keys_limit`** (a fixture whose tax
key is `[3]Y_0`, both registered by one test custodian: the payment verifies and lands, and the test reads
`3·N − T` from `[3]C_out_0 − C_out_1` by a table lookup. It pins the limit as stated: it turns red if the
combination stops working or a refusal appears, so the text cannot drift from the code unseen); `ua-rs`
`zether_key_derivation_one_way` (the secrets of two accounts of one seed against the derivation's known answers;
a mutant that derives the second as the first plus a public offset fails them).

## 5. The token entry (SPECIFIED; EVM)

### 5.1 One entry

<a id="ZTX-0020"></a>**ZTX-0020 — One operation, one declared entry, one stored form, relayable.** Kinds 10 and 11
declare `mtxConfidentialPayWithTax` in their ABI ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)):

- **Direct:** `(ZetherTaxPay t, bytes32 auditorUA, uint8 auditorCheck, bytes proof) returns (bytes32 entryRef)` (the two
  auditor fields of [ABS-0001](2026-12-24-auditor-by-sender.md#ABS-0001), 0 without the copies); the caller pays its gas; statement
  `ZTX_V1_DIRECT`, binding 0 without the copies, else the digest of the two fields (ABS-0011). The proof alone authorizes (CTR-ZTH-0013): there is no `auth` and no buyer
  signature.
- **Relayed, named:** the signed overload with the envelope first, as the built transfer entries have it. Its
  typed struct is `UAZetherPayWithTax(bytes32 from,ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes proof,uint256 batch,uint256
  nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)` with the nested types of
  ZTX-0021, generated and pinned; the envelope signer authorizes the outer fee only, a fee of 0 too, and the
  statement carries `ZTX_V1_RELAYED` with that envelope's binding. **Beside the fee the envelope binds
  `auditorUA` and `auditorCheck`, and they differ in authority by path** ([ABS-0011](2026-12-24-auditor-by-sender.md#ABS-0011)): a direct call's proof binds both (its
  binding word is their digest); on a relayed call the proof binds the auditor through its key `Y_a` and the
  envelope's signature alone binds the flag, so the signer of another account's envelope can wrap the same
  proof with another flag, never with another auditor, which is ABS-0011's stated limit.
- **Relayed, generic:** the inner call of `mtxExecute` (a UA envelope) and of `executeMetaTransaction` (an
  address envelope), with data byte-identical to the direct calldata (CTR-ZTH-0034). The two paths have two
  bindings (the UA tag with `from` as `bytes32`; the address tag), so a proof made for one fails in the other.
  **The named overload and `mtxExecute` have one binding:** both are UA envelopes under the built
  `_uaEnvelopeBinding` (CTR-ZTH-0051), which holds the envelope's fields (`from`, `batch`, `nonce`, `validUntil`,
  `mode`, the restricted `relayer` and `feeRecipient`, `fee`) and nothing of the path, so with every field equal
  the two statements are the same bytes and a proof made for one verifies under the other. What fixes the path is
  the envelope's signature: the two typed structs differ (`UAZetherPayWithTax` and the generic envelope's), so a
  signature for one opens the other never. A
  Zether token has no `uaExecute` and no `uaBatch`. The entry is on `mtxSelectors()` and `_uaAllowed`, fee class
  `ABSOLUTE` (an outer fee `NONE` or `FIXED`, never `PERCENT`, CTR-ZTH-0007), and refused in `mtxBatch`
  (`MtxNotBatchable`).
  **These rows are those of kinds 10 and 11 only.** The built `_isZetherOp` feeds the fee class and `_uaAllowed`
  of kinds 2 and 3 as well, which declare no taxed entry: the selector is on no allow-list and in no fee class
  there, and the cores' rule tables of kinds 10 and 11 are what gains the row.
- **One stored form on every token** (Z-R9). The record goes by SSTORE2 with the sender memo, the commit-reveal form of
  CTR-ZTH-0038, on a `BUNDLE` token as on a `COMPACT` one (a `BUNDLE` token accepts that form today through
  `…Compact`). There is no inline twin: one layout, one reader path and one row per form in every gas table. The
  form is in the op tag, so a later second form would be a new tag and would not move this one.

*Tests:* `ZetherTax.t.sol` `test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`,
`test_relayed_named_bindingInStatement` (a proof lifted from a pending envelope and called direct:
`ProofRejected`; put into another envelope: `ProofRejected`), `test_generic_bothPaths_crossBindingRefused` (one
payment proven for `mtxExecute` lands there and is `ProofRejected` inside `executeMetaTransaction`, and the
reverse; proven for the named overload it is `ProofRejected` inside `executeMetaTransaction` and as a direct
call; each beside its control), **`test_uaPaths_oneBinding_twoSignatures`** (the named overload and `mtxExecute`
with every envelope field equal: the two statements are byte-identical, and one proof lands through each path in
its own run, each under that path's envelope signature; the named overload's signature presented to
`mtxExecute`, and the reverse, is refused by the envelope's signature check with the verifier never called and
the state hash unchanged; with `nonce` alone differing between the envelope proven for and the one submitted:
`ProofRejected`; a mutant binding that leaves `nonce` out lands that case and turns it red),
`test_relayed_outerFeeRecipient` (an unrestricted envelope: another submitter's `feeRecipient` is paid the outer
fee and the three credits are unchanged; under `MODE_RESTRICT_FEE_RECIPIENT` a changed one is refused; the
hidden fee's payee changed in either: `ProofRejected`), `test_batch_refused`,
`test_percentOuterFee_refused`, `test_bothTokenModes_sameStoredForm`,
`test_UAZetherPayWithTaxTypehashIsPinned`; `selector_audit/` and the node's allow-list equality tests in both
directions, run on kinds 2 and 3 as on kinds 10 and 11 (`test_taxSelector_absentOnKinds2_3`: `mtxSelectors()`,
`_uaAllowed` and the fee class of a kind 2 and a kind 3 token do not hold the selector, and a relayed call of it
there is refused; a mutant that adds the selector to `_isZetherOp` turns it red).

<a id="ZTX-0021"></a>**ZTX-0021 — Named, typed parameters; nothing packed.** `ZetherTaxPay`, each a named typed
member; a point is a `G1 {x0, x1, y0, y1}`; only a crypto object is `bytes`.

| Group | Fields |
|---|---|
| Sender, as `ZetherMulti` without `decoyFee` and `legs` | `accSeq`, `sendCounter`, `validUntilBlock`, `salt`, `beneficiaryUA`, `yFrom`, `dOut`, `cDeb`, `sealedMemo` |
| Legs, each a `ZetherLeg {yTo, cOut, cAud, dAud}` | `net` (the payee), `tax` (the tax account), `relayFee` (the fee payee; every point `O` without a fee leg) |
| Class | `taxClass` |
| Terms the buyer proved against | `taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor` |
| Reference | `payId`; `envelopePayee` with `kemVersionPayee`; `envelopeTax` with `kemVersionTax` (each envelope empty or 1,680 B, its version 0 when empty) |

The parties' UAs are not parameters: each is the hash of its leg's key, so a UA and a key cannot disagree. A field
its form does not use is empty, 0 or `O`, else `BadPayload`.

- **Types**, those of the generated type strings, pinned by the typehash tests: the three rates `uint32`;
  `taxFloor`, `taxCap`, `minAmt`, `feeFloor` `uint64`; `taxClass` `uint8`; `payId` `bytes32`; `kemVersionPayee`,
  `kemVersionTax` `uint64`; an envelope, the memo and the proof `bytes`.
- **Node JSON, one mapping.** The struct's names in Solidity's spelling (`taxClass`, `payId`) under `op.args.args`
  (the inner `args` is the entry's own parameter of that name), and beside it, under `op.args`,
  `auditorUA`, `auditorCheck` ([ABS-0012](2026-12-24-auditor-by-sender.md#ABS-0012)) and `proof` (controller call 2026-12-26; owner: no, the owner may override: every built row, job-api.md, `ua-rs` and
  the SDK spell them so; it replaces "in snake case"). No other spelling or
  nesting is taken: the job decoder refuses an unknown field and a missing one, and a job that carries the struct's
  fields flat under `op.args` is `BAD_PAYLOAD`.

*Tests:* `ZetherTax.t.sol` `test_unusedField_refused` (one case per optional field, a half-filled `relayFee` leg
among them); the node's `guard.rs` rule refuses a hex or packed form (`HEX_ARGS_REFUSED`); `scaas-node`
`ztax_job_reproduces_calldata` (a job built by the wallet: the node's calldata equals the wallet's and the
contract's byte for byte; an unknown field, `tax_request` among them, and a missing one are each
`BAD_PAYLOAD`).

### 5.2 Checks, in order

<a id="ZTX-0022"></a>**ZTX-0022.** Cheap first; every refusal moves nothing.

1. Feature 23 (`FeatureNotSet(23)`); a live class exists (`ConfTaxNotConfigured`); `block.number ≤
   validUntilBlock` (`TransferExpired`); `accSeq` and `sendCounter` (`StaleAccSeq`, `StaleSendCounter`); the
   regulated hooks of a confidential transfer on kinds 10 and 11 for the sender and the beneficiary, unchanged:
   `PAUSE` is among them, so a paused token and a frozen or denied sender or beneficiary refuse this entry by
   the built names, as they refuse the confidential transfer of these kinds.
   **The credits, stated per party** (the built hooks read no leg of a multi-recipient transfer, so nothing is
   inherited), as PTX-0033 step 1:
   - **The tax account and a non-zero `feePayee`** take the fee-leg seat (the built `_feeRecipient`,
     [CTR-AS-0025](../../contracts/asset-suite.md#CTR-AS-0025)): frozen is `FeeRecipientFrozen(ua)`; under
     `DENYLIST` `Denied(ua)` (kinds 10 to 13 carry no `ALLOWLIST`, CTR-GOV-0017, so `NotAllowed` cannot occur
     here); with KYC on, not eligible is `NotEligible(ua, 0)`. Both are public
     names and this entry has no decoy, so a refusal names nobody that was hidden: the reason
     [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md) gives for reading no leg does not hold for these two. The
     amount is hidden, so the seat is taken whenever the leg exists.
   - **The payee** is not read, as a transfer's recipient is not (CTR-GOV-0017): a frozen or denied seller still
     receives the credit and, while frozen, cannot move it out. The plain transfer beside this entry pays the same
     seller unread, so a check here would stop nothing.
   - Cost before the proof: per seat one freeze read, one list read and, with KYC on, one bounded registry call.

   Ruled (owner 2026-12-22: R22 of the PQZ spec, Z-R12 here).
2. The class (live) and the terms against state; the tax account: `toUA(tax.yTo) = taxAccountOf(toUA(net.yTo))`, else
   `TaxAccountMismatch(expected, got)`; the fee words against state with a fee leg (`FeeFloorMismatch`), both 0
   without one (`BadPayload`). Names: PTX-0009.
3. Parties: the sender and each leg a registered `zether-bls12381` UA (`AccountNotRegistered`); pairwise
   distinct (`SelfTransfer`, `TaxRecipientIsPayee`, `DuplicateRecipient`, ZTX-0016). The auditor by the token's
   mode: `NONE` every copy `O` (`AuditorForbidden`), `FULL` every copy present (`AuditorRequired`), `OPTIONAL` all
   or none (`AuditorLegsMixed`; Z-R2). **On a token that has an auditor key (`FULL`, `OPTIONAL`) no party's key
   is that key, whether or not this payment carries the copies** (`AuditorKeyAsParty`): the comparison is with
   the key in the token's state, not with the call's `Y_a`. The built check returns when `Y_a = O`, so it would
   let a payment without copies through; this entry does not reuse it for that case. **With an auditor list**
   ([ABS-0001](2026-12-24-auditor-by-sender.md#ABS-0001)) the auditor's own checks come before this comparison:
   the copies by the mode, the named auditor's listing (`AuditorNotListed`) and the flag's range
   (`BadAuditorCheck`), so a payment with copies that names no listed auditor is never answered by a party's
   key (review row S4-2). The key compared is the named auditor's when the payment carries the copies
   (ABS-0001 (4)) and the shared auditor's of the token's state when it carries none; a listed auditor that the
   payment does not name is no party to it (controller call 2026-12-26; owner: no, the owner may override; as
   built in `ZetherTaxLib._auditorNoParty`). So `FULL` without copies and the auditor a party answers
   `AuditorRequired`.
4. Shapes: `sealedMemo` of `1 + 40·M` bytes (`BadPayload`); the envelopes (`PayEnvelopeLength`,
   `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey(ua, version)` against the registry's `zether-pool` record of the
   payee or the tax account: that the version exists, no more; the key is the builder's to check, ZTX-0004).
5. The public fee word: `confidentialFee` with a beneficiary (any UA under the unshield's recipient rule,
   CTR-ZTH-0005; the token itself is refused `TransferToSelf` before the proof, at a `confidentialFee` of 0
   too), else 0; `≥ 2^64` is `AmountOutOfRange`.
6. The statement, built by the token; then `verifyTransferTax(statement, proof)`: false is `ProofRejected`, a
   point outside the subgroup `BadPoint`.

The token has no gas, block or width condition on any form ([ZTX-0030](#ZTX-0030)). A statement view (the
arguments and the binding in, the statement bytes out, `ZetherStatements`' pattern) lets a prover and the node
rebuild the exact bytes. *Tests:* `ZetherTax.t.sol` one negative per check with the state hash unchanged, each
beside the passing control; **`test_creditSeats`** (the tax account frozen, denied under `DENYLIST`, not
eligible with KYC on, each after it was set: the payment is refused by the name above before the proof, state
hash unchanged; the same three for a hidden-fee payee; a payee in each of the three states: the payment lands
and credits it; each beside the control with all three in good standing; mutants: the tax account's seat removed
and the fee payee's seat removed each land their three cases, and a seat added for the payee turns the payee
cases red. `ALLOWLIST` has no case, because the kind has no such feature:
`test_allowlist_refused_kinds10_11`, creation with bit 8 and a later enable are each refused, beside the control
on kind 8); `test_auditorKeyAsParty_withoutCopies` (an `OPTIONAL` token, the copies left out, the auditor key
replaced by the tax account's, by the payee's and by the fee payee's key, one case each: `AuditorKeyAsParty`;
the control with another auditor key lands; a mutant that compares with the call's `Y_a` lands the three);
`test_auditorOptional_bothChoicesLand` (Z-R2: with and without the copies on an
`OPTIONAL` token; a proof made for one choice is `ProofRejected` under the other);
`test_auditorFull_optOut_refused`; `test_noGasCondition_inEntry` (the dearest form of §8 lands under a block limit
that holds it; the entry's code has no length, gas or width branch of its own).

### 5.3 Effects and storage

<a id="ZTX-0023"></a>**ZTX-0023 — Every ciphertext and envelope stays in contract state, and every reader starts
from state it already has.**

- **Sender:** `acc_f −= (C_deb + [fee]G, D_out)`; `sendCounter + 1`; `totalShielded −= fee`, and `fee · shieldScale`
  from `SHIELD_POOL` to the beneficiary's public balance, as every transfer. `N`, `T` and `F` stay shielded, so
  the supply invariants do not move.
- **Credits:** per leg `pending_j += (C_out_j, D_out)`, `pendingSeq_j + 1`; rollover is the existing one.
- **The record** `R = salt ‖ B_0 ‖ B_1 ‖ [B_2]`, `B_j = Y_j ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` (640 B a leg:
  1,296 B or 1,936 B), by SSTORE2 under `entryPtrs[entryRef]`: byte for byte a multi-recipient record at
  `M = 2` or `3`, so `transferEntry`, `transferCiphertext` and the four disclosure kinds serve a taxed payment
  with no change, a leg addressed as `(entryRef, j)`. `entryRef` is Zether's (`fromUA`, `sendCounter`); the
  entry's auditor is recorded as [ABS-0008](2026-12-24-auditor-by-sender.md#ABS-0008) has it (`entryAuditorMeta`,
  which took the place of CTR-ZTH-0095's `entryAuditorEpoch`, and `entryAuditorUA` on a token with bit 32).
  **Written once:** the record, the memo and the tax record below have one write per `entryRef`, the landing's
  (`sendCounter` moves with it), and the tax record is written by this entry alone.
- **The sender memo** (CTR-ZTH-0050), 97 B or 137 B, under `memos[entryRef]`: the sender recovers `N`, `T`, `F`,
  the parties and the auditor choice from state and its key.
- **The tax record** (new; `ZetherStorage`, a mapping appended after its last field, `entryAuditorMeta` since ABS-0008):
  `taxedEntry(entryRef)` returns the named fields `fromUA`, `sendCounter` (the counter before the increment),
  `taxClass` (1 to 16; 0 = not a taxed payment), `feeLeg`, `auditorOn`, `envelopePayee`, `envelopeTax` (whether
  that envelope is present), `payId` and the address of the envelope data. **Why the sender is stored:**
  `entryRef` is the hash of `fromUA` and `sendCounter`; the record `R` holds the receivers' keys and no sender
  key, and `transferEntry` returns `R` alone; so a receiver that reaches `entryRef` through the credit index could
  name no buyer and could not give the built reader the two words it needs. Three words: one for the address,
  the class, the four flags and `sendCounter` (160 + 8 + 4 + 64 bits); one for `fromUA`; one for `payId`
  (unwritten when 0).
- **The record holds the class, not the words the class had** (as PTX-0034's blob record does). The token lands a
  payment only after it compared the call's terms with the words in force (ZTX-0022 step 2), so every landed `T`
  held its class's rule at its landing, and the tax account's holder reads `T` exactly from its credit at any
  later time. What state does not keep, once a class is changed, is which words an earlier payment was proven
  against: the class view answers with the words in force and pending now, and the earlier words are in the
  setter's event and the chain's history only. **Reader rule:** the tax account's reader returns `T`, the class
  id, the parties and `payId`, and no `N` or rate computed from them; whoever estimates `N` from `T` (§7.1) needs
  the words of the landing time, which state gives only while the class is unchanged. Ruled (owner 2026-12-22,
  Z-R13): the terms of an earlier payment are not kept in state after its class changed.
- **Changed (owner 2026-12-27; BUILT with the payment-from-state round, UNAUDITED ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md))).** A payment is found from contract state
  ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)). (1) Z-R13 is reversed: every word a tax setter can change keeps
  its versions in state, the payment records the versions it was proven against, and the readers and the rebuild below
  take the terms from state ([PFS-0010](2026-12-27-payment-from-state.md#PFS-0010) to
  [PFS-0012](2026-12-27-payment-from-state.md#PFS-0012)). (2) The credit index and the tax record become the index and
  the record of every transfer entry, under general names ([PFS-0001](2026-12-27-payment-from-state.md#PFS-0001),
  [PFS-0002](2026-12-27-payment-from-state.md#PFS-0002)). (3) A payment from the pool writes the index too, its word
  the spend's nullifier, so a receiver has one walk ([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007)). (4) The
  record's flags say whether the public fee was charged ([PFS-0017](2026-12-27-payment-from-state.md#PFS-0017)). Until
  that is built this rule describes the contract.
- **Rebuilding a past statement: every word a setter can change has a source of the landing** (PTX-0034's rule
  for Zether), never the value in force now. The terms (block words 3 to 9: the class's words, `minAmt`, the
  fee floors), which bits 23 and 33 change and state does not keep (Z-R13): the named arguments in the
  transaction's calldata, with `taxClass` from the record. The tax account (word 1), which bit 34 or bit 23 can
  point elsewhere: the key `Y_1` in the stored `R`. The auditor key `Y_a`, which can be replaced
  (CTR-ZTH-0095): `auditorKeyOf(entryRef)`, the key of the entry's recorded epoch. `fromUA` and `sendCounter`:
  the tax record. `envHash`: recomputed from the stored envelopes. The public fee is `confidentialFee`, a
  creation word without a setter, and the beneficiary is in the calldata and the event. **Two inputs are in no
  record and come from the chain's history:** the sender's account `C_acc ‖ D_acc` is the one the entry read
  before its debit, and every later debit or rollover of that sender replaces it, so a rebuild takes it from the
  state just before **that call** (a replay of its block up to the call), never from the account now. The state
  before the transaction is that account only when no earlier call of the same transaction touched it: a
  rollover is callable by anyone, and one outer transaction can roll the sender over and then call the entry.
  And **the proof is that call's calldata**, as on every Zether entry: the token
  stores no proof. The header's other words (`accSeq`, the salt, `validUntilBlock`, `memoHash`) are the call's
  arguments or computed from them, and `bindingTag` with `envelopeBinding` is recomputed from the envelope that
  encloses that call (0 for a direct call). So a past statement is verified again only by who has the call and
  that earlier account; no reader of the table below needs either, and every ciphertext and envelope stays in
  state.
- **The envelopes** (only when present): one SSTORE2 data contract `[env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖
  be8(kemVersion_1)]`, each part 1,688 B. Which parts it holds is read from the record's two flags, never from
  its length (one envelope of either role is 1,688 B). View: `payEnvelope(entryRef, role)` returns the envelope
  and its version.
- **The credit index** (new; `ZetherStorage`, appended): `taxedCreditAt(ua, pendingSeq)` returns the `entryRef` of
  the taxed payment whose leg was that credit of `ua`, 0 for any other credit. One slot per leg, written at the
  credit with the `pendingSeq` it produced. `pendingSeq` only grows: a rollover deletes the `pending` points and
  keeps it (ZTX-0030), so a slot is written once and never again. Why it exists: a Zether credit is added into one `pending`
  ciphertext, so a receiver has no per-credit slot as a PQZ receiver has, and without the index it would find the
  payment that paid it only from an event. It stays (Z-R8). A payment from the pool writes no entry here: the
  pool keeps no index keyed by a receiver ([ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)), so that
  credit reads 0, as any other credit.

| Reader | Path, all in state |
|---|---|
| Sender (recovery from its key) | `sendCounter` → `entryRef(n)` → `taxedEntry` (taxed or not) → `transferEntry`, `transferMemo` → the legs, amounts, parties; `payEnvelope`, `paymentKemAt` of the recipient at the recorded version and `seedPay` → its own envelope (ZTX-0004; not after ZTX-0005's replaced record). The SDK's walk: [ZTX-0033](#ZTX-0033) |
| Payee | its `pendingSeq` → `taxedCreditAt` → `entryRef` → `taxedEntry` (`fromUA`, `sendCounter`, `taxClass`, `payId`) → `transferEntry` → leg 0; the buyer is `fromUA`, its key the registry's for that UA; `payEnvelope(entryRef, 0)` |
| Tax account's holder | the same → leg 1, the seller (leg 0's key), the buyer (`fromUA`); `payEnvelope(entryRef, 1)` |
| Fee payee (a relayer's wallet) | the same → leg 2 |
| Auditor, and a disclosure of any leg | `entryRef` → `transferEntry` → the copies; `auditorKeyOf(entryRef)` |

A receiver walks its own `pendingSeq` values from the last one it handled; the walk is a read keyed by its own
UA. **A receiver has two walks on a token with the pool:** this one for payments from a balance, and the pool's
ordered pages for payments from a note (ZPX-0012's table); a wallet that runs only the first misses every taxed
payment made from the pool.

*Tests:* `ZetherTax.t.sol` `test_record_isMultiRecord` (the stored `R` of a taxed payment equals the record the
multi-recipient entry stores for the same legs and salt; `transferCiphertext` and each disclosure kind verify on
each leg), `test_taxedEntry_record` (every form; `taxClass` of two payments in two classes; `fromUA` and `sendCounter`
hash to the `entryRef` they are stored under; a plain transfer gives `taxClass = 0`), `test_envelopes_toldByFlags` (two payments with one envelope each, role 0 and role 1: equal data
lengths, each reader finds its own; a mutant that swaps the flags turns it red), `test_creditIndex_eachLeg` (the
three receivers' entries at the `pendingSeq` each credit produced; a plain transfer's, a shield's and a pool
payment's credit give 0), **`test_reads_recoverWithoutEvents`** (after a payment of form `(1, 1)` with both
envelopes in class 1 and one of form `(0, 0)` in class 2, with no log read, each of the five readers reaches its
objects by views alone and they equal the ones sent; **each receiver starts from its own key and the token's
address alone** and runs the production reader (`zether-prover`'s entry reader) on what the views return: it
names the buyer and rebuilds `entryRef` from `taxedEntry`'s `fromUA` and `sendCounter`; **then class 1 is changed from 8 % to 10 % and class 2 is
retired, and the same reads are made again:** every object, each payment's `taxClass` and each opened amount are
the same, the class view gives the words now in force for class 1 and the retired class 2 by its id, and no read
returns the earlier words; mutants: the index unwritten turns the three receivers' cases red, `fromUA` unwritten their buyer and
the reader's `entryRef`, `taxClass` unwritten the class read, the envelope pointer unwritten the envelope reads, and a record rewritten by the class
setter turns the second pass red), `ua-rs` `ztax_taxCredit_reader_no_net` (the tax account's reader of a credit
landed at 8 %, read after the class changed to 10 %: it returns `T = 80`, the class id, the parties and `payId`,
equal to its answer before the change, and its result has no field for `N` or a rate; a mutant reader that fills
an `N` from the class view gives 800 after the change against 1,000 before and turns it red),
`test_supply_unchanged`; **`test_pastStatement_rebuilt_afterEverySetter`** (after a class change, a `minAmt`
change, a floor change, a changed mapping and an auditor key replacement, one case each, **a sixth after a
second payment by the same sender, and a seventh where one outer transaction rolls the sender over and then
calls the direct entry**: the statement rebuilt from the call's calldata, the records,
`auditorKeyOf(entryRef)` and the sender's account as it was read just before the call equals the bytes the
entry verified, and the proof bytes of that call's calldata verify against it; a rebuild that reads the
terms, the tax account, the auditor key or, in the sixth case, the sender's account in force now gives other
bytes in its case and turns it red, and in the seventh a rebuild from the state before the transaction does;
the control of the seventh, the same payment in a transaction of its own, rebuilds from either state);
`ZetherTaxInvariants.t.sol`: `balanceOf(SHIELD_POOL) == totalShielded·shieldScale` and the sum of all balances
`= totalShielded` after any sequence of taxed payments, transfers, shields and unshields; the layout pins of
`test/v2/layout/` name the two appended mappings.

### 5.4 Events and reads

<a id="ZTX-0024"></a>**ZTX-0024.** Events carry no amount but the public fee: `ConfidentialPaymentTaxed` with
`entryRef`, `fromUA` and `payee` indexed, `taxAccount`, `feePayee`, `beneficiary`, `fee`, `sendCounter`, `payId`,
`taxClass`; and `TransferBundles(entryRef, R)` as the commit-reveal form emits it. The setters' events are
PTX-0035's. **No reader needs an event** (ZTX-0023's table). Every field of the payment's event is in state but
`beneficiary`, the UA paid the public fee: state keeps its effect (that UA's public balance) and this spec adds
no word for it; no reader of the table uses it. Reads,
all from state: the class, floor and account views of PTX-0006 to PTX-0008, `confMinAmt()`, `proofSystemIdTax`, the
statement view, `taxedEntry`, `payEnvelope`,
`taxedCreditAt`, and the built `transferEntry`, `transferMemo`, account state and disclosure. *Tests:*
`ZetherTax.t.sol` `test_events_noAmount` (topics and data against the expected encoding).

### 5.5 Placement and the size gate

<a id="ZTX-0025"></a>**ZTX-0025 — New code goes into new contracts; nothing built grows but the forwarders and the rule tables of kinds 10 and 11, and the cap of release dependencies.**

| Unit | Kind | Holds | Size |
|---|---|---|---|
| `ZetherTaxVerifier` | a stateless verifier, an env dependency of the release beside the transfer and burn verifiers (CTR-ZTH-0020) | the decoder, the Σ part for the fixed layout, the range list of ZTX-0013, the fold | [estimate] 14 to 20 KB runtime, from the transfer verifier's share of the same work; to measure |
| The inner-product verifier, a new instance | stateless | per-proof width 64 or 128, a commitment given as terms on slots, 256 generators | [estimate] within 2 KB of the built one; to measure |
| A second generator store | SSTORE2 data | `blob_ext()`: `G_64 … G_127 ‖ H_64 … H_127`, 16,384 B, with its own pinned hash; the built store (`h ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63`) is read unchanged; the slot order of the merged list is ZTX-0013's | 16,385 B [derived] |
| `ZetherTaxLib` | a linked external library (ARCH-POS-0029: a library first), called by DELEGATECALL as `ZetherLib` is (CTR-ZTH-0094) | the entry's body: checks, statement, effects, the two appended mappings' writes, the statement view's builder | [estimate] 12 to 18 KB; to measure |
| The configuration library | linked, one for kinds 10 to 13 | PTX-0005 to PTX-0009, PTX-0014: setters and views | the PQZ spec's unit; built once |
| Kinds 10 and 11, their body modules | releases and modules | the declared entry (two overloads), its rows in those kinds' rule tables (`mtxSelectors()`, `_uaAllowed`, the fee class; ZTX-0020), the setters' forwarders, the views | [estimate] + 1 to 2 KB on a release and on one module; to measure |

- The built `ZetherVerifier`, burn verifier, inner-product verifier, generator store, `ZetherLib` (its file gains the two mappings of `ZetherStorage`; its bytecode does not move) and
  `ZetherDisclosure` are not edited, so no existing bytecode, vector or gas pin moves.
- Baseline today [measured, `size-baseline/`]: `NormalZetherRegulatedToken` 26,630 B with modules of 25,900 to
  30,398 B; `WrappedZetherRegulatedToken` 33,864 B with modules of 26,536 to 31,247 B; `ZetherLib` 34,134 B. All
  far below the ceiling; the baseline is a ratchet and moves with the reason stated in the commit.
- A library split is checked for DELEGATECALL storage, `this`, `msg.sender`, return data, the ticket's binding
  read (`msg.sender == address(this)`) and the `LinkClosure` release pins. No `fallback()` routing. A body-module
  split beyond the standing rulings is the owner's.
- **Constructor cost.** The inner-product verifier derives its generators in its constructor; 128 more
  hash-to-curve derivations is a deploy cost [to measure] and may need its own transaction for the second store.
- **Release dependencies** ([CTR-TOK-0029](../../decisions/CTR-TOK-0029.md)'s Change). A Zether release names four
  dependencies, five with the pool, and five is the cap today: `ChainEnvCode.MAX_DEPS`, the node's
  `ENV_MAX_DEPS`, and `ZetherLib.validateEnv`, which takes a length of 4 or 5 and nothing else. A taxed release
  needs its verifier, so **two positions are added and the cap becomes 7**: `ENV_ZETHER_TAX = 5`
  (`ZetherTaxVerifier`) and `ENV_ZETHER_POOL_TAX = 6` (part 2's `ZetherPoolTaxVerifier`). The tax verifier has its
  inner-product verifier fixed inside it, and that one its two generator stores, as the built verifiers have
  theirs: they take no position. A taxed release of kinds 10 and 11 has six dependencies without the pool
  (position 4 is `address(0)`) and seven with it, and no other length. **Validation** is `ZetherTaxLib`'s, which
  the factory calls once per release and chain: positions 0 to 3, and 4 when it is non-zero, pass the built
  `ZetherLib.validateEnv` unchanged (it is handed that slice of four or five; `ZetherLib` is not edited);
  position 5 has code and answers `proofSystemIdTax()` with ZTX-0010's id; position 6 is present exactly when
  position 4 is non-zero, has code and answers the same id; **and each is in its role, shown by a call that only
  the right verifier answers**, as the built pair is told apart by `ringSize()`: `ZetherTaxVerifier` declares the
  one-word view `taxRoleBalance()`, `ZetherPoolTaxVerifier` the one-word view `taxRolePool()`, and neither
  declares the other's. Validation requires that position 5 answers `taxRoleBalance()` and does not answer
  `taxRolePool()`, and that position 6 answers `taxRolePool()` and does not answer `taxRoleBalance()`, each
  probe made as the built `_answers` makes it; **and that the two addresses differ**, as the built pair's
  check has `address(t) == address(b)` beside its probes; else `BadInit`. A `proofSystemIdTax()` call that fails,
  or answers anything but the one word, is `BadInit` as well, never the callee's own revert (review row R6-14). The probes alone do not give two
  contracts: one that answers by what the transaction has already touched could pass each position's pair of
  calls. The shared id names the
  proof system and not the relation: without the role check a release with the two swapped, or with one verifier
  in both positions, would validate, and every taxed payment of a route would be refused for the life of that
  release (nothing is accepted wrongly; the entry is dead). **A length above the cap never reaches this
  validation:** the factory's publication refuses it first with `EnvInvalid()` (`OpenFactory._publish`). Kinds 2 and 3 and every built release
  keep four or five. **What moves with the cap**, each copy CTR-TOK-0029's Change of the pool round lists:
  `ChainEnvCode.MAX_DEPS` 5 → 7 (the factory's bytecode and its baseline row, old → new in the commit),
  `clientkeys`' `factory.js`, the node's `ENV_MAX_DEPS`, `zether-read-balance`'s bound, `IOpenFactory.sol`'s
  comment, `docs/node/job-api.md`, `test/v2/Factory.t.sol`, and new rows of six and seven dependencies in
  `create3_kat.json` beside the unchanged ones. Decided as applied: [O3](#12-owner-questions).

*Tests:* the size gate on every new unit; `LinkClosure` pins; `ZetherTaxLib.t.sol` `test_delegatecallContext`
(the library reads the token's storage and ticket, never its own); `Factory.t.sol`
`test_env_taxedRelease_lengths` (publication and creation of a taxed release with six dependencies and no pool,
and with seven and the pool, land; five, six with a non-zero position 4, seven with a zero position 4, a
position 5 without code and one that answers another id are each `BadInit`; **eight is refused at publication
with `EnvInvalid()`, the cap's own assertion, and the validation is not reached** (a mutant factory that keeps
the cap at 5 refuses the six too and turns the first case red); a kind 2 release with six is
refused; a built release with four and with five is created as today); **`test_env_taxVerifierRoles`** (seven dependencies with positions 5 and 6
swapped; with the balance route's verifier in both; with the pool's in both; six with the pool's taxed verifier
at position 5: each `BadInit`; the control with each in its place is created and a taxed payment of each route
verifies; a fifth case, a test verifier that answers both role calls, in either position: `BadInit`; **a sixth,
the address check alone: one test verifier in both positions that answers each probe as the position asking
expects (each probe gets the same gas and no state can be written, so it tells the calls apart by which of its storage slots the transaction has already read): `BadInit`**; mutants: a
validation that compares the id alone accepts all six; one that asks only for the right answer and not for the
absence of the other's accepts the fifth; one without the address comparison accepts the sixth; each turns its
cases red); the node's `env_max_deps_equals_factory`
(the two constants, both directions); the six- and seven-dependency rows of `create3_kat.json` read by
`clientkeys`, the node and `zether-read-balance`.

## 6. Layers

Each layer has its row here or a PLANNED reason.

### 6.1 L0 `zether-prover` (SPECIFIED)

`Z_TX_TAX` in the Rust prover and its reference verifier, native and wasm32: the statement and its decoder
(ZTX-0011); the range list (ZTX-0013); Bulletproofs at `n = 128` (a 128-wide generator list and seven rounds
beside the built width; `Gens::blob()`, its `blobKeccak` and the built vectors do not move, and the extension is
serialized by its own `blob_ext()`, ZTX-0013); proofs on a shifted or combined commitment with the blinding the prover derives; the witness check
of PTX-0002 with the builder refusals of PTX-0012, before any proof work; the memo at `M = 2, 3`; `seedPay` and
the extended salt context (ZTX-0004); the typed digest `UAZetherPayWithTax`; the envelope
(seal and open); the vectors' generator side. Requirements: the bound proofs' blindings are computed mod `r` from
`γ_j`, never drawn; every nonce and blinding is hedged as built; a build is refused by name (`EQUAL_KEYS`,
`BALANCE_BELOW_TOTAL`, the rule's names) before it draws a salt. The prover's built gas table and its literal cap
(`TX_GAS_CAP`, `build_gas`) are not applied to a taxed build ([ZTX-0030](#ZTX-0030)); they stay as they are for
the transfers.

A transcript or statement bug fixed here is checked in the Solidity verifier and in wasm32 in the same change.
*Tests:* those named in §3 and §4; `bulletproofs` `range_128_roundtrip`, `range_128_rejects_2pow128` (a value of
`2^128` through the test hook), `range_width_in_transcript`; wasm32 runs the same vector rows.

### 6.2 L1 verification (SPECIFIED)

EIP-2537 only (Z-R4): G1ADD, G1MSM and MAP_FP_TO_G1, as today; no new precompile and no off-chain verifier. The
units of ZTX-0025. `isSupportedOnThisChain` and its probes are the built ones; a chain that fails them refuses the
token at `initialize`, taxed entry or not. ARCH-POS-0018 has no case here: Zether has no software path for a
missing EIP-2537, and such a chain is refused by the standing ruling, not by this spec.

### 6.3 L2 contract (SPECIFIED)

§3 and §5 on kinds 10 and 11; `setConfMinAmt` and `confMinAmt()` there, with no creation field; bits 33 and 34 in
their masks; the cap of release dependencies (ZTX-0025); the two mappings appended to
`ZetherStorage` and the shared slots of `scaas.regulated`; the storage layout pins and the size baseline move with
reasons stated in the commit. Suites: every forge directory at the default set; at the other three sets only the
set-sensitive tests and the modules run, as for any non-PQZ contract change. No PQZ gate: nothing of `pqz-core`
is touched.

### 6.4 L3 `ua-rs` and the other signers

- **`ua-rs` (SPECIFIED):** under its feature `zether` it wraps the prover's taxed build (`wallet/entries`), takes
  the classes, `minAmt`, the accounts, the floors, the auditor key and the keys from the SDK's read through a list of nodes (`ua-rs` has no network code; the serving rule's tests run in the SDK) under
  [ZTX-0005](#ZTX-0005)'s rule, before any draw, and checks each leg's key against its UA; maps the invoice's rate or tax amount to a live class, or takes the class its caller names, and never picks among several (`TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE`, `TAX_NO_MATCHING_CLASS`, PTX-0015); checks an invoice's signature when it carries one, before any read or proof, and sends nothing of it to the chain (ZTX-0003); keeps public keys by PTX-0043's cache rule (R27: a Zether key and a
  KEM version's record, immutable bytes with the result of their check; never the assignment, the auditor key
  or `paymentKemLatest`, and a cached record only after the build read's `paymentKemAt` returned the same hash and bytes, ZTX-0005); authenticates a payment KEM record before it seals to it (ZTX-0004); warns before it pays
  a `payId` its own record holds as paid; signs the relaying envelope; reads a receiver's taxed
  credits by ZTX-0023's path and decrypts only legs read from chain state at named locations. It offers no decrypt of a leg or an envelope that returns anything to the source it came from. An `msig` that signs a relaying envelope signs through the checked member call (PTX-0044, [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md)); the opaque member call stays as it is (Z-R14).
- **`clientkeys` (SPECIFIED):** the JS reference for the rule evaluation, the typed digest `UAZetherPayWithTax`, the envelope
  with family 1 and the statement bytes; it holds no Zether prover (the wasm build of `zether-prover` is the
  prover in a browser).
- **`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` (PLANNED):** bindings over
  `ua-rs`; each gains the entry with its own round and reads the same vector rows.

### 6.5 L4 SDK (SPECIFIED)

The PQZ spec's §6.5 flow with Zether's names: one call that reads the terms, maps the invoice's rate or tax amount to a live class (PTX-0015) or takes the class the caller names, builds and submits or relays; **when it reads again is [ZTX-0005](#ZTX-0005)'s refresh rule and no list of its own**: on a refusal of that rule it re-reads and asks the wallet to **prove again**, never silently, and a retry for any other reason uses the pending record and reads nothing about the seller; on a class no longer live
it maps again after that read, and on `TAX_NO_MATCHING_CLASS` it asks for a new invoice. A second call makes a seller's invoice, the `pay-request` of PTX-0015 with the price, the tax as a rate or as an amount, and the reference, signed or not (ZTX-0003). Before it pays a `payId` its own record holds as paid it warns and waits
for the caller (a reference whose row was pruned is answered from the stub,
[OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010), 8). It shows
`N`, `T`, `F`, the class, its mode and bounds and what ZTX-0005 resolved (the tax account, whether the auditor
reads, each envelope's recipient and version) before the proof, and waits for the user when the tax account is
not the one of its last payment to that seller; sends no fee leg for a fee of 0; on an `OPTIONAL`
token it offers the auditor choice with the built default; `payId` on by default with a fresh salt, both
envelopes off unless asked. A receiver's call lists its taxed credits from state, and a sender's call its own taxed
payments ([ZTX-0033](#ZTX-0033)). No gas figure in code. The
taxed `prepare` and its review quote make the same requests whether or not the balance covers the payment
([OPL-0007](2026-12-08-confidential-op-lifecycle.md#OPL-0007)).

<a id="ZTX-0030"></a>**ZTX-0030 — Whether a payment fits is decided at send time from the connected chain's own
limits; nothing in the token or the prover refuses a form for a gas or block reason** (PTX-0041 for Zether; Z-R5;
every other proving `prepare`: [CLI-SDK-0042](../../clients/scaas-sdk.md#CLI-SDK-0042)).

- The token and the verifier have no gas, block or width condition on any form.
- The limits are read, never literals: the chain's block gas limit and its per-transaction cap on regular gas,
  through the list of nodes. No constant `60 M` or `2^24` appears in the decision.
- The SDK decides before the proof is made, **on the payment and not on the form alone** (PTX-0041). From
  everything that moves the cost and is known before the proof it takes the measured regular and state gas on
  that chain profile: the form (tax mode, fee mode, auditor) and its envelopes; direct or relayed, and for a relayed payment the kind
  of the envelope's signer; **for each credited account the occupancy of the slots its credit writes**, read
  from the account's state: an account never credited; one whose `pending` holds points; and one just rolled
  over, whose two `pending` points were deleted while `pendingSeq` stayed (`_rollOver`), so that its next credit
  writes them anew. A non-zero `pendingSeq` does not say the slots are filled, and a `pending` with one point
  set is priced as it stands; what the built entry writes for the auditor's epoch. Two payments of one form can
  so fall on both sides of a limit: by §8's estimate the dearest form is about 1.7 M under a cap of `2^24`. It
  requires regular ≤ the cap and regular + state ≤ the block gas limit (EIP-8037). The regular gas is CLI-SDK-0009's
  regular figure, the chain's own `max(floor, standard)` with no margin (SPECIFIED;
  [its Change of 2026-12-27](../../decisions/CLI-SDK-0009.md)).
  When it does not fit it refuses `TX_EXCEEDS_CHAIN_LIMIT` with the two figures and the two
  limits, makes no proof, and names what fits on that chain (the same payment with fee mode (a), (b) or (c), or
  without an envelope). It never changes the payment itself. **Where the chain profile has no gas row of the
  form, nothing is refused here** (controller call 2026-12-26; owner: no, the owner may override: to refuse would
  end the kind on every chain whose profile has no measured row, against the intent of
  [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). A relayed payment's guard is then the node's read, below;
  one sent from an own account has no quote and is `GasUnquoted`, as every self-relay without a figure. Where the
  form's row is there and the row of
  another part of the payment is not (the signer's verify, the transaction's own), the answer is
  `GasUnquoted`, never "fits".
- The node refuses the job by the same name from its own read of the chain, terminal for that chain, nothing sent.
- **At a retry the occupancy is the record's** (ZTX-0005), not read again; a fee payee with no recorded
  occupancy is priced at the dearest row. Occupancy moves with no refusal of
  the token (a rollover, which anyone may call for an account; a credit by anyone), at a retry and between any
  build and its landing. So the SDK's decision is the payer's early answer and never the guard: the guard is
  the node's own read at send time, above, and for a direct send the wallet's gas estimate of the built
  transaction at the node it sends it through. A `TX_EXCEEDS_CHAIN_LIMIT` from either, for a payment that fits
  by the record, is a changed value of ZTX-0005's refresh rule: one new read, the decision made again, and
  where the payment no longer fits the refusal with what fits, before any further proof.

*Tests:* SDK **`ztax_fit_retry_after_rollover`** (a recording reader and a block gas limit set between a payment to
a receiver whose `pending` is occupied and the same payment after that receiver's rollover. The first build
reads the occupancy and its attempt does not land for a passed bound; the receiver is rolled over; the retry is
decided from the record with zero requests keyed by a receiver and is built; the node's own read refuses it
`TX_EXCEEDS_CHAIN_LIMIT` with zero sends; the wallet makes one new read and refuses before any further proof,
naming what fits. The control without the rollover: the retry lands with zero such requests. Mutants: a node
that takes the occupancy the job's sender assumed sends a transaction the chain refuses; a wallet that reads the
occupancy at every retry turns the control's zero-request assertion red; one that retries from the old record
after the node's refusal builds a second proof. **A fee payee added at the retry,** its `pending` occupied: a
block gas limit between the payment at that row and at the dearest row refuses it before any proof, with no
occupancy read, and one above the dearest row builds it; a mutant that prices the new payee at its cheapest
row builds the first), `ztax_fit_capRead` (the dearest form against two local chains that differ only in the
per-transaction cap, one under and one over the form's regular gas: refused with the prover never called, and
built and landed), `ztax_fit_blockRead` (the same on the block gas limit), **`ztax_fit_paymentAtTheBoundary`** (a
cap set between a direct and a relayed payment of one form; a block gas limit set between a payment whose receivers were
credited before and the same payment to new receivers; **and one set between a payment to a receiver whose
`pending` is occupied and the same payment right after that receiver's rollover**: in each pair the first is
built and lands, the second is refused before the proof; a mutant that decides on the form alone builds the
second, which the chain refuses, and so does one that prices a credit by `pendingSeq ≠ 0` in the rollover pair);
node
`ztax_exceeds_chain_limit_twoLimits`. Mutants: a literal `2^24` in place of the read turns the raised-cap case
red; a decision on regular gas alone turns the block case red. `zether-prover` `tax_build_ignores_gas_table` (a
taxed build above the built table's cap is produced; the transfer builds keep their refusal).

<a id="ZTX-0033"></a>**ZTX-0033 — A sender lists its own taxed payments made from a balance through one read,
which walks its own `sendCounter` in state and opens its own entries alone** (controller call 2026-12-26; owner:
no, the owner may override; review row R5-19; BUILT, UNAUDITED: `zether_tax_sent`,
`clients/scaas-sdk/src/confidential/zether_tax_sent_tests.rs`). The call is `zether_tax_sent`, the mirror of the receiver's `zether_tax_credits`.

- **What the caller names.** Its own Zether account, by a seed's name and an account, the chain, the token, and
  `from`, the first `sendCounter` to read (0 after a restore), with the table and the bound as the other reads
  take them. No entry, ciphertext, word or key data.
- **One final block.** A block final by the chain profile's rule, named by number and hash in the answer. Every
  word is read at it, as storage words and code hashes, never views but `holderOf` (where a recipient's KEM key is
  held: an address, asked by public words), and marked as feeding a decryption
  ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)), through the list of nodes
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)).
- **The walk.** From `from` to the account's `sendCounter` at that block, at most 64 counters a call. For each
  counter `entryRef` is computed from the account's UA and the counter (ZTX-0023's sender path), and the tax
  record at it is read: a counter whose record is no taxed payment's is passed over. The answer gives `next`,
  the counter the following call starts from, and `complete`, whether the walk reached the account's counter. A
  `from` above the account's counter is `Argument`.
- **Every request before the key.** The words of all counters of the call (the tax record, the entry's record
  and memo, the envelopes, each recipient's payment KEM key at the recorded version, the entry's auditor words)
  are chosen by the location and by public words, and are all read before the key is used. After it the call
  asks nothing, whatever opens ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). A walk of more than 64
  counters is several calls: a caller that walks on starts the next call on its own clock, not when the last one
  returns, since that moment carries the time the amount search took. The limit is stated to the app.
- **What it returns** for each taxed payment: its counter and `entryRef`, the class, the payee, the tax account
  and the fee payee where there is one, `payId`, the net, the tax and the hidden fee, and for each envelope its
  reference, that the payment has none, or **reference unavailable** when the envelope does not open again
  (ZTX-0005's replaced record). An envelope that does not open never yields a `payNo`, from this call or from a
  kept record.
- **Faults.** A payment whose words do not hold together is named at its counter as refused, with no value, and
  hides no other. A fault ends the call, with nothing reported and `next` not moved; a fault is one that no word
  read can cause (the device, a key that is absent or locked). Every failure to open or to check is its counter's
  refusal: a word that could end the call would make the caller ask for the same range again, which a node sees.
- **Nothing below the SDK changes.** The call hands each taxed counter's words to `ua-rs`'s built recovery of one
  payment; `ua-rs` and `zether-prover` stay as they are.
- **What the list is not.** It writes no row, record or stub, and binds no payment: what a restored store knows
  of a payment's id is still limit (iv) of [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010). A payment made
  from the
  pool has no `sendCounter` entry and is not on this walk; its readers are the pool route's
  ([ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)).

*Tests:* SDK `ztax_sent_walks_the_counter` (taxed payments of each form between ordinary transfers, more than 64
counters: two calls, `next` and `complete`, every amount, party, class and `payId` as paid, in a store restored
from the seed with no row and no record); `ztax_sent_reference_unavailable` (the recipient's KEM record replaced
at the recorded version: unavailable and no `payNo`; the control re-opens it); `ztax_sent_requests_before_the_key`
(the request traces of a payment that opens, of one whose envelope does not and of one refused are equal, and
none has a request after the key was used); `ztax_sent_final_block_only`; `ztax_sent_fault_ends_the_call` (a
device fault at the third payment: an error, nothing reported; the control lists all). Mutants: the walk stops at
the first counter that is no taxed payment; a refused payment hides the next; a refused payment ends the call;
`next` moves past a call that failed; one request is added after the key was used; an envelope that does not open
is filled from a kept record; the words are read at the head.

<a id="ZTX-0032"></a>**ZTX-0032 — An auditor reads a taxed payment made from a balance through the call that
reads any balance entry, and that call returns the payment's tax parts** (controller call 2026-12-26; owner: no,
the owner may override; BUILT, UNAUDITED: `zether_audit_read`). The call is
[ABS-0016](2026-12-24-auditor-by-sender.md#ABS-0016)'s, one for an ordinary transfer and for a taxed payment:
what its caller names, the block, the key and its version, a copy that does not open and the no-oracle rule are
stated there and hold here unchanged. The pool's auditor keeps its own scan (ZAP-0074). For a taxed payment:

- **Read.** The payment's tax record, at the entry's location and block, and held to that entry: a record that
  names another `fromUA` or `sendCounter` is a refusal with nothing decrypted. Its `auditorOn` says whether the
  payment carries auditor copies; the key is the entry's, by its auditor words
  ([ABS-0008](2026-12-24-auditor-by-sender.md#ABS-0008), [ZTX-0023](#ZTX-0023)).
- **Returned.** With the entry's public record: the class, the parties, whether a fee leg exists, `payId`. The
  legs are the net, the tax and, where it exists, the hidden fee, each with its amount or that its copy did not
  open; a leg that did not open is never filled from the class's rate or from another leg.
- **Not read.** `payNo` and the envelopes are not the auditor's (§7.1).

*Tests and mutants:* the [L6 plan](../plans/2026-12-09-zether-anonymity-l6.md)'s Task 25 (the call) and Task 22
(its command).

### 6.6 L5 to L7 (PLANNED) and the node (SPECIFIED)

`scaas-app` and the TUI show a taxed Zether payment, its class and terms and the seller's order match, and carry
the seller's invoice, the QR `pay-request` with its tax rate or amount (CLI-QR-0002), in the QR and the PqChat carrier; PLANNED with their own rounds, because their
screens depend on the SDK call and on no rule of this spec.

<a id="ZTX-0031"></a>**ZTX-0031 — The node relays on public words only** (PTX-0040 for Zether).

- **Row.** One `ua_metatx` row for the entry on contract kind `zether` (`typed.rs`), its `guard.rs` rule equal to
  the allow-lists of kinds 10 and 11 in both directions (ZTX-0020). The node's kind `zether` is all four Zether
  contracts: a job for a token of kind 2 or 3, which declares no such entry, is refused with nothing sent; args built from the named fields of ZTX-0021 (the three legs with
  their named points, `taxClass`, the terms, `payId`, the envelopes with their versions) under `op.args.args`, and `auditorUA`, `auditorCheck` and `proof` beside it, in ZTX-0021's one mapping; every decode
  bounded by length and depth. No new job kind; never on
  the mesh.
- **Fee decision:** PTX-0040's, unchanged, its counting included: `paid = pub + floorBase` in token base
  units, converted once at `rate`, only when the token's fee rule converts. `pub = envFee + benFee` as defined
  there, its `txFee` being this entry's public fee word (ZTX-0022 step 5); this route has no verifier's fee.
  `benFee` and `floorBase` count only for the UA the rule names in `hidden_fee_ua` (the fee file's key, defined
  once in part 2's [ZPX-0015](2026-12-22-zether-pool-taxed-payment.md#ZPX-0015)): with it set, a job whose
  `feePayee` is another UA is `RELAY_FEE_REFUSED`; a converting rule that names none counts neither. `minAmt`
  is the value in force at send time, which the job must carry.
- **Never an oracle.** The node holds no Zether secret of the fee payee and no KEM secret; no code path of the
  relay decision decrypts leg 2, and no operator hook may add one before inclusion. The operator reads its
  credit after inclusion, in its wallet.
- **Fit:** ZTX-0030. **Simulation** refuses what the chain would; the refusals of PTX-0009 are
  terminal for the job (the buyer proves again). What ends is the node's job and never the payment: the
  wallet's row ends by the chain alone (OPL-0010 (2b)), and the proof made again is another job on the same
  nonce. The pool job differs ([ZPX-0015](2026-12-22-zether-pool-taxed-payment.md#ZPX-0015)) because it is a
  pool job, which waits under NODE-JOB-0031's named reason; this row is a meta-tx job and has no such wait. The
  auditor's two refusals (`AuditorNotListed`, `AuditorNotAssigned`) are no part of PTX-0009's names and keep
  [ABS-0012](2026-12-24-auditor-by-sender.md#ABS-0012)'s rule: such a job is not `dead` while it is valid. Never
  `dead` while a sent transaction may still land.
- **Operators' note.** (1) One new entry on kind `zether`. (2) A hidden fee is a Zether credit: the operator's
  fee UA is a registered `zether-bls12381` account whose secret stays in the operator's wallet. (3) The node's
  `max_gas_per_tx` must hold the forms the operator relays (§8). (4) No job changes shape and the create job is
  the built one: `minAmt` is set on the token by `setConfMinAmt`, the relay floor of mode (d) moves with it, and
  the holder of bit 23 can lower it at once (PTX-0005). The create row's masks admit bits 33 and 34 on kinds 10
  and 11, checked by the token.

*Tests:* `scaas-node` `ztax_relay` (the row built from named fields and simulated),
`ztax_fee_floor_below_quote_refused` and its control, `ztax_fee_floor_scale` (PTX-0040's cases on this row, and
one that only a single conversion passes: `shieldScale = 100`, `rate = "5/1000"`, a quote of 1, a floor of 1 with
an envelope fee of 100 token base units to the operator: `paid = 200`, `⌊200 × 5/1000⌋ = 1`, relayed; a mutant
that
converts each part apart and adds the results gets 0 + 0 and refuses it), `ztax_fee_pub_reaches_operator`
(PTX-0040's `tax_fee_pub_reaches_operator` on this row, without its verifier's-fee case: the envelope fee and
the beneficiary each apart, and a sufficient floor under a converting rule that names no UA, refused, with their
mutants; and a floor of 0 with `txFee = 2` to the operator at the scale, rate and quote of PTX-0040's case:
relayed, and refused with the UA's setting alone removed, which a mutant that then counts `benFee` relays), `ztax_fee_payee_not_operator_refused`
(the fee file's `hidden_fee_ua` set, ZPX-0015's key; the control with `feePayee` equal to it is relayed),
**`ztax_relay_ignores_fee_leg`** (two valid jobs equal in every public word, whose hidden `F` differs: one at the
floor, one far above it: the same relay decision for both, and each job's own bytes forwarded unchanged; its
control is `ztax_fee_floor_below_quote_refused`, where a public word differs and the decision does),
`ztax_kind2_token_refused` (zero sends), `ztax_hex_args_refused`, `ztax_terms_mismatch_terminal`,
`ztax_fee_floor_reads_current_minAmt` (PTX-0040's test on this row: after a decrease of `minAmt` the job that
carries the old value is refused in the simulation, terminal, nothing sent; a mutant that takes the floor from a
cached value relays against the old one),
`ztax_job_reproduces_calldata` (ZTX-0021);
e2e on anvil with real proofs.

### 6.7 Vectors (SPECIFIED)

All generated, then checked; every language reads the same rows.

| File | Holds | Read by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` | PTX-0013, unchanged | `zether-prover`, `clientkeys`, `ua-rs`, the node (the public-floor column) |
| `smartcontracts/vectors/tax/envelope.json` | rows with family 1 | `zether-prover`, `clientkeys`, `ua-rs` |
| `smartcontracts/vectors/zether/tax_ids.json`, `tax_ranges.json`, `tax_transcript.json` | the id and op tag; the range list per block; the challenges of one proof per form | `zether-prover`, forge, `clientkeys` (ids, ranges) |
| `smartcontracts/vectors/zether/tax_proofs.json` | per form `(F, A)` and per row of ZTX-0013's mode table: the arguments, statement, witness, proof, the stored `R`, memo and tax record | `zether-prover` (native, wasm32), forge, `ZetherProverCross.t.sol` |
| `smartcontracts/vectors/zether/tax_negative.json`, `tax_wrap.json` | per decoder rule, per rule line and per equal-key pair a negative beside its positive; the wraparound rows of ZTX-0015 | `zether-prover`, forge |
| `typed/typed_ops.json` rows | `UAZetherPayWithTax`: typehash and full digests, one relayed with non-zero unbound `relayer` and `feeRecipient` equal to the zeroed form | `clientkeys`, `ua-rs`, `zether-prover`, the node, forge |
| `governance/governance_bits.json` | bits 33 and 34 on kinds 10 and 11 | `clientkeys`, every `ua-*`, the SDK, forge |
| `smartcontracts/vectors/zether/generators_ext_<curve>.json` | `G_64 … G_127`, `H_64 … H_127`, the hash of `blob_ext()` and the merged slot order; the built `generators_<curve>.json` is not touched | `zether-prover`, forge |
| `smartcontracts/vectors/factory/create3_kat.json` rows | an env of six and of seven dependencies (ZTX-0025), beside the unchanged rows | `clientkeys`, `ua-rs`, the SDK, `zether-read-balance`, forge |

### 6.8 Operations (SPECIFIED)

- **Releases.** Kinds 10 and 11 gain the entry: new releases in the factory's catalogue whose env names the tax
  verifier at position 5 and, with the pool, the pool's taxed verifier at position 6 (ZTX-0025); the new
  inner-product verifier and the second generator store are fixed inside the verifier. Nothing deployed is
  upgraded; every chain is test-only, so there is no migration. The router ops (`setConfMinAmt` and the setter of
  bit 34 among them) are the PQZ spec's release changes and land once for kinds 10 to 13; `ConfidentialConfig` is
  the built one.
- **Deploy.** The deploy script's change runs the node e2e deploy on anvil before merge; every contract deployed,
  the data contract's creator included, is verified on the chain's explorer; the second store's bytes are
  checked against the prover's list after deploy.
- **Catalogue.** The rows of kinds 10 and 11 state the taxed entry and `proofSystemIdTax`.
- **Gas rows.** A forge gas pin per row of §8's table, regular and state apart, old → new in its commit;
  `clients/scaas-sdk/gas/reference/` and `test/vectors/sdk_gas/` rows per chain profile, which ZTX-0030 reads.
- **Operators:** ZTX-0031's note. **Sellers:** a payment KEM version of family `zether-pool` before an envelope
  can be sent; ZTX-0003's note for a seller that signs its invoices.

## 7. Security

### 7.1 What each party learns

| Party | Learns | Does not learn |
|---|---|---|
| Public | `fromUA`, `payee`, `taxAccount`, time; the token's classes and `minAmt`, and the class of each payment (in T1 its rate; accepted, R11); whether a hidden fee leg exists, `feePayee` and its floor; the public fee; whether `payId` and each envelope are present; on an `OPTIONAL` token whether the auditor was left out; `N ≥ minAmt` | `N`, `T`, `F`, the rate paid in T2, the document behind `payId` |
| Payee | `N`; the buyer's UA; `payNo` with its envelope | `T` beyond what the class implies (in T1, `T` from `N`), `F`, the buyer's balance |
| Tax account's holder | `T`, the buyer and the seller; in T1 at a rate `ρ > 0` the integers `N` that give this `T`, an interval of at most `⌈10^6/ρ⌉` values and so `N` exactly whenever it holds one (always at `ρ = 10^6`, where `T = N`; at 75 % `T = 76` leaves `N = 102` alone), and at `ρ = 0` nothing from the rate; within the bounds in T2, in T3 only `minAmt ≤ N ≤` the token's ceiling less `T` (its own `T` lowers the ceiling on `N`); `payNo` only with the second envelope or from a party | `N` exactly, except in T1 where the interval holds one value; `F` |
| Fee payee | `F` after inclusion; in (d) `minAmt ≤ N < 10^6·(F + 1)/p_min` | `N` in (c), `T`, `payNo` |
| Auditor, when its copies are present | `N`, `T`, `F` | `payNo`; anything of a payment that left it out |
| Node, explorer | the public row | every amount |
| RPC node a wallet reads through | which UAs this client asks about (a seller, its tax account, their KEM records) and when; a node that is trusted alone can also do what ZTX-0005's residual says | every amount; nothing else the public row does not hold |

Per mode: T1 at a positive rate gives the state the interval of `N` above, one value wherever it holds one (always at 100 %), and at a rate of 0 nothing; T2 a range; T3 nothing but
`minAmt ≤ N ≤` the ceiling less `T`; fee (a) and (b) show the public fee, (c)
gives the relayer `F` alone, (d) also a range for `N`. A token that names the state as auditor under `FULL` gives
it every amount, and T2's and T3's "the state does not learn `N`" does not hold there; under `OPTIONAL` it holds
for the payments that leave the auditor out, a choice that is public (Z-R2). The buyer is public on this route:
Zether has no sender anonymity, and the taxed payment has no decoys. The fee leg, `payId`, each envelope and the
auditor choice split a seller's payments into public classes. Every row is stated for keys generated
independently: two legs under related keys of one custodian are outside it (ZTX-0016).

**An amount is hidden only inside what the public words leave open** (PTX's §7.1, which holds here word for
word). Everybody knows `N ≥ minAmt`, the class's bounds, the fee floors and the ceiling: `N + T + F` cannot pass
the token's `maxDecryptableShielded`, nor what the buyer holds shielded, which its public shields bound from
above. Where those leave one value, that value is public: with a ceiling of 1,100, `minAmt = 1,000`, a T1 class
of 10 % and no fee, every payment is `N = 1,000`, `T = 100`. Every "does not learn" of the table is read with
that bound. The token refuses no narrow setting; the creator keeps `minAmt` and the floors far below the ceiling
(PTX-0005's integrator note).

### 7.2 Decryption oracles ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md))

The rule binds Zether without exception; ElGamal is malleable.

| Holder | Ciphertext another party chose | Why no oracle |
|---|---|---|
| Payee, tax account's holder, fee payee | its leg, and its `pending` | E2, E3_j and the leg's range proof show it well formed, under its key, with a value the ledger bounds by `2^54`, on chain before it is credited; the holder reads it only from contract state. Decryption of accepted state cannot be made to fail by the sender, and the amount it yields is one the sender knows. A device whose BSGS bound is below the value handles that locally and signals nothing |
| Payee, tax account's holder | the envelope | not proven, therefore never under a Zether key: the IND-CCA KEM and the AEAD of PTX-0011 (the KEM is outside the rule by its Change). Every failure is "no envelope" with one local handling; a delivery after reading `payNo` follows from a plaintext the buyer chose |
| Relayer | leg 2 before inclusion | decides on public words and the simulation only (ZTX-0031); the node holds no secret that opens it. It cannot be handed a malformed credit: a leg that verifies is a credit of at least the floor |
| Auditor | its copies | E6_j, E6′_j and the leg's range proof, verified on chain; read from state, by the payment's own record ([ABS-0016](2026-12-24-auditor-by-sender.md#ABS-0016), [ZTX-0032](#ZTX-0032)) |
| Disclosure verifier, node, SDK | any | decrypt nothing; a disclosure check is a public view over state |

Unlike a PQZ opening token, no party checks anything the sender could have malformed: there is no opening and no
skip mark. The seller's visible action after a payment follows from `N`, which the payer knows, and from `payNo`,
which the payer **carried and need not know**: the envelope's `aad` names the chain, the token, the recipient,
the version, `payId` and the role, and no sender, so anyone can copy a landed envelope with its `payId` into a
payment of its own. That an envelope opens is therefore no evidence that this payer knew `payNo` or is the
customer of that order: the seller matches by the amount it opens, as ZTX-0003 says. The copier
learns nothing from the seller's reaction that a payment of the public `payId` without an envelope would not
show.

### 7.3 Replay and binding

- **Replay:** `sendCounter` and `accSeq` (statement and state), `validUntilBlock`, the envelope's nonce for the
  outer fee: a second submission fails the counter.
- **Cross-token, cross-chain, cross-entry:** header words 2 to 4; the tax id and op tag are in no other
  statement, so a multi-recipient proof with the same legs is not a taxed payment and the reverse (ZTX-0010).
- **Direct or relayed:** the binding tag and word; a proof lifted from an envelope fails as a direct call and in
  another envelope (CTR-ZTH-0006).
- **The class:** a statement word, so a proof made for one class fails under another (ZTX-0003).
- **Relayer and envelope signer:** each can refuse or delay. Neither can change a party, a term, the class,
  `payId`, an envelope, the memo, the public inner fee, its beneficiary or the hidden fee's payee: all are
  statement words or hashed into one. **The outer fee is the envelope's own:** its amount is signed; its
  `relayer` and `feeRecipient` are bound only under `MODE_RESTRICT_RELAYER` and `MODE_RESTRICT_FEE_RECIPIENT`,
  and an unrestricted one is zeroed in the binding, so whoever submits names it, as on every built relayed
  entry.
  Unlike the unshield-unwrap's `u` and `minOut` (CTR-ZTH-0034), nothing of this entry is protected by the
  envelope signature alone.
- **`payId`** is no replay guard and need not be unique.

### 7.4 Trust and residual risks

- PTX's §7.5 carries over where it speaks of the shared rules: collusion on a low `N` and the plain untaxed
  transfer are not prevented; a holder of bit 34 can redirect a seller's tax at once; bit 23 and bit 33 holders
  bind payers after the notice period, a holder of bit 23 lowers `minAmt`, and with it the relay floor of fee
  mode (d), at once, and any change refuses payments in flight; anyone can pay a seller in any live class of the token (Z-R17), so a seller checks the class with the amount and
  `payNo` before it delivers; only a T1 class enforces a rate.
- **The proof is the authority.** A leaked Zether secret spends the account, reads it and signs whatever that key signs (CTR-UA-0030, accepted for Zether).
- **Classical assumptions.** The tax is enforced under the discrete-log assumption on BLS12-381 G1 and the
  random-oracle soundness of the Σ and Bulletproof arguments; a party that breaks them forges any Zether proof,
  the taxed one included. Amounts are hidden under DDH, not against a quantum adversary: the PQ route is PQZ.
- **Related keys of one custodian** are outside the confidentiality claim; the limit and why it is accepted are
  ZTX-0016's.
- **A node trusted alone that lies** can make a wallet encrypt the tax leg or the auditor copies to another key
  before the chain refuses (ZTX-0005's residual); the agreement option is the remedy.
- **Blind member signing** through `ua-rs`'s opaque member call stays (accepted, Z-R14,
  [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md)). It reaches this route only through an `msig` that signs a
  relaying envelope, which authorizes an outer fee and nothing of the payment.
- **A second range width** is new verifier code on the money path; its soundness argument is ZTX-0015 and its
  tests are the removal and mutation lists of §4.
- All of §3 to §6 is `UNAUDITED` until an AI audit round covers the built code at its commit.

## 8. Numbers

Nothing of this spec has been measured, and no measurement was run for it. Every figure is one of: **[measured]**,
of the built code, with its source; **[derived]**, from a formula shown where it stands (lengths, bit bounds, the
two hashes); or **[estimate]**.

**Basis** [measured, [zether.md §19](../../contracts/zether.md#gas-measured), commit-reveal form, auditor on,
relayed, every credit a first credit, 2026-10-27]: `M = 2` 5,469,533 regular and 5,693,130 state; `M = 3`
7,189,978 and 7,847,370; so a leg is about 1.72 M regular and 2.15 M state. A 64-bit range proof is about 1.5 M
(`verifyTransfer` 2,962,817 against `verifyBurn` 1,457,771) and a 128-bit one about 2.6 M (the 1.06 M of
CTR-ZTH-0018 on top), both from figures taken before the one-MSM verifier, so the real ones may be lower. State
gas: 97,920 a new slot and about 1,530 a stored byte.

**Proof and statement bytes** [derived]: statement 2,720 B (`M = 2`) or 3,232 B (`M = 3`); proof
`8,992 + 2,944·F + 2,208·n64 + 2,464·n128` with `n64`, `n128` the bound proofs of ZTX-0013.

**Regular gas per form**, M gas [estimate], relayed, auditor on; without the auditor each is lower by about
0.05 M. The per-transaction cap on our chains is `2^24` = 16.78 M (EIP-7825):

| Tax mode | Fee (a) or (b): `M = 2` | Fee (c): `M = 3` | Fee (d): `M = 3`, one 128-bit proof |
|---|---|---|---|
| T3 above `T_min` (no bound proof) | 5.5 · 8,992 B | 7.2 · 11,936 B | 9.8 · 14,400 B |
| T2 without `ρ_max` (one 128-bit) | 8.1 · 11,456 B | 9.8 · 14,400 B | 12.4 · 16,864 B |
| T1 exact (two 64-bit) | 8.5 · 13,408 B | 10.2 · 16,352 B | 12.8 · 18,816 B |
| T2 within bounds (two 128-bit) | 10.7 · 13,920 B | 12.4 · 16,864 B | 15.0 · 19,328 B |

Not in the table, each [estimate]: the new writes about 0.05 M regular; the two credit seats of ZTX-0022 two cold
reads each, and one bounded registry call each with KYC on, below 0.05 M together. The dearest form with them is
about 15.1 M: under the cap by about 1.7 M, and only a measurement settles it. (No request is checked on chain,
Z-R17: the 0.1 to 0.2 M an earlier draft counted for one is gone.)

**State gas, and regular plus state against a block** [estimate]: the measured state of the multi-recipient form
(5.69 M or 7.85 M) plus the tax record (two or three slots since it names the buyer, 0.2 to 0.3 M) and the
credit index (`M` slots, 0.2 or 0.3 M): about 6.2 M at `M = 2` and 8.5 M at `M = 3`, less where a receiver's
`pending` slots are occupied, which is not the same as "credited before" (ZTX-0030). An envelope adds
about 2.6 M (1,688 stored bytes) and 0.03 M of calldata.

| Form | Regular | State | Regular + state | 60 M block |
|---|---|---|---|---|
| Cheapest: T3, fee (a), no envelope | 5.5 | 6.2 | 11.7 | fits |
| T1, fee (a), one envelope | 8.5 | 8.8 | 17.3 | fits |
| T1, fee (c), one envelope | 10.2 | 11.1 | 21.3 | fits |
| Dearest: T2 within bounds, fee (d), two envelopes | 15.1 | 13.7 | 28.8 | fits |

"60 M" is an example limit, information only: the decision is ZTX-0030's, from the chain's own limits. On Zether
the binding limit is the regular-gas cap, not the block: the reverse of the PQZ route, whose cost is stored bytes.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

1. A 64-bit and a 128-bit range proof alone on the one-MSM verifier, and a 64-bit proof folded over 128 against
   64 generators (ZTX-0014's open choice).
2. `Z_TX_TAX` for each of the twelve cells above, auditor on and off, direct and relayed, with no, one and two
   envelopes, to new receivers, to receivers with an occupied `pending` and to
   receivers just rolled over, with KYC on and off:
   regular gas against the cap (which forge does not enforce by
   default) and regular + state against the block limit, the two side by side.
3. Prover time and memory for a 128-bit proof and for the dearest form, native, in wasm32 and on a phone.
4. Runtime and init size of every unit of ZTX-0025 against the size gate; the deploy cost of the new
   inner-product verifier and the second generator store, regular and state.
5. With 1 to 3: whether the levers the research note names are wanted (T1 at 32 bits; one aggregated proof for
   `Y` and `Z`). They change cost only, never the rule, and are not taken here.

*Test of this section:* the gas test that pins each form logs regular and state apart and asserts each against
its own limit (`ZetherTaxGas.t.sol` `test_twoLimits_perForm`; a form over either is a red row with its figure,
never a skipped one); its summary in `runs/` sets each measured figure beside this section's estimate.

## 9. Tests and gates

Every rule above names its tests. Round-level rules: a negative test runs beside a positive control and changes
one thing; each new refusal, each equation, each predicate of ZTX-0013 and each bound of ZTX-0015 has a mutant
through `scripts/mutant_guard.py`; known answers are `rule.json` (shared) and the files of §6.7; the per-task
suites run at the default set and the full matrix once at the round's end on CI (`ci-full`); pins move only with
old → new figures. No pqz gate.

## 10. Register entries

New, SPECIFIED, normative here until built:

- [CTR-ZTH-0054](../../decisions/CTR-ZTH-0054.md): the taxed confidential payment on Zether, `Z_TX_TAX` from the
  confidential balance.

Amended, each by a Change in its entry (the text is there, not repeated here):

| Entry | Change |
|---|---|
| [CTR-ZTH-0007](../../decisions/CTR-ZTH-0007.md) | a hidden relayer-fee leg with a public floor (fee modes (c), (d)) is no percentage fee on a hidden amount; `PERCENT` stays refused |
| [CTR-ZTH-0005](../../decisions/CTR-ZTH-0005.md) | a taxed payment may carry a hidden fee leg beside the inner fee; the inner fee is unchanged |
| [CTR-ZTH-0018](../../decisions/CTR-ZTH-0018.md) | 128-bit range proofs exist for the bound differences of a taxed payment; `n_v = n_b = 64` stand |
| [CTR-ZTH-0037](../../decisions/CTR-ZTH-0037.md) | the taxed payment is the multi-recipient relation with a fixed layout and no decoys, under its own id and tag |
| [CTR-AS-0032](../../decisions/CTR-AS-0032.md) | kinds 10 and 11 are specified: a valid account, the class bound by the proof in place of the buyer's signature |
| [CTR-AS-0018](../../decisions/CTR-AS-0018.md) | Zether's two relations are named: `Z_TX_TAX`, and `Z_POOL_OUT_TAX` from the pool |
| [CTR-GOV-0035](../../decisions/CTR-GOV-0035.md) | bit 33 on kinds 10 and 11 is specified by this spec |
| [CTR-TOK-0029](../../decisions/CTR-TOK-0029.md) | the cap of release dependencies 5 → 7, two positions for the taxed verifiers ([ZTX-0025](#ZTX-0025)) |

Read as they stand, with no further text: [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md) names kinds 10 and 11
for bit 34; [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md)'s Change holds the credit seats (R22);
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) holds the two member routes.

ZAP-0054's Change of 2026-12-22 already names family `zether-pool` for the envelope and needs no further text.

## 11. Deviations and conflicts

**From the research note:**

| # | Note | Here | Why |
|---|---|---|---|
| D1 | §4: one entry per storage mode, as the multi transfer has | one entry, one stored form (commit-reveal) on every token; the form named in the op tag | one entry point per operation; one layout and one reader path; a `BUNDLE` token accepts that form today. Ruled: Z-R9 |
| D2 | §4: the public words are the tax, floor and fee words and `payId` | the twelve block words, then `taxClass` | Zether has no buyer signature, so the class, which `PqzTaxAuth` signs beside the block, must be proven (ZTX-0003) |
| D3 | §5.6, §7: envelopes and credits "in state", readers not stated | a tax record per entry and a credit index per receiver (ZTX-0023) | state-only recovery: a Zether receiver has no per-credit slot. Ruled: Z-R8 |
| D4 | §3, §10: mode-specific checks or the general rows at `n = 128`, left to the spec | a total rule on words: floors by shift, the exact case at 64 bits, every other bound at 128 (ZTX-0013) | T3 costs nothing and T1 two 64-bit proofs; the general rows at 128 bits would cost T3 about 5 M more gas and T1 about 2 M more [estimate]. The levers T1 at 32 bits and aggregation are not taken |
| D5 | §5.2: fee (d) as `10^6·F − p_min·N ≥ 0`; the relayer's floor `⌈p_min·minAmt/10^6⌉` | PTX-0002's (F), floor form, and the public floor `⌊p_min·minAmt/10^6⌋` | one row and one rounding in both designs (the PQZ spec's D1) |
| D6 | §3: `n = 128` as "256 generators instead of 128" | a second generator store beside the built one | the built store and verifier stay byte-identical; a data contract of 16 KB makes no assumption about a chain's code limit |
| D7 | §4: the token writes the public words | and the verifier checks their ranges itself | the integer argument uses the ranges; it should not rest on the caller |
| D8 | §2: the prover refuses a build over the cap less 1 % | not applied to a taxed build (ZTX-0030) | owner ruling Z-R5 |

**Where an input conflicts with the code (the code wins for pinned bytes):**

- The note's §4 says the token reads the tax account's key with `keyOf`, "from the registry and never from
  calldata". As built, a Zether entry takes each receiver key from the call and derives the UA from it
  (`ZetherLib._recipients`, `toUA`); the registry is asked only whether that UA is a Zether account. This spec
  follows the code: the key is in the call, and the token requires its hash to be the account its state names.
  The guarantee is the same.
- PTX-0008's key-version rule and PTX-0033's `KeyReused` have no Zether object: a Zether UA is the hash of its
  key (ZTX-0002, ZTX-0016).

## 12. Owner questions

**Ruled (owner 2026-12-22), no longer questions:** the credit index in state stays (Z-R8); one
stored form, commit-reveal (Z-R9); the mapping's bit is 34
`TAX_ACCOUNT` (Z-R10); `minAmt` is set under bit 23 (Z-R11); **O1**, the credit seats: as applied (Z-R12, R22 of
the PQZ spec); **O2**, the words an earlier payment was proven against: not kept in state after the class changed
(Z-R13, reversed by the owner on 2026-12-27: [PFS-0010](2026-12-27-payment-from-state.md#PFS-0010)), with the
reader rule of ZTX-0023; the opaque member call of `ua-rs` stays (Z-R14); **the contract never
sees a seller's request**: the payer names a live class, the invoice is off chain, and the earlier rulings on a
request (its fields, its signer, the setting that required it, per-seller classes) are replaced (Z-R17).

**Decided as applied** (controller's call 2026-12-22; owner: no, the owner may override), from the Codex review of 2026-12-22; no question
is open.

- **O3. The cap of release dependencies goes from 5 to 7** (ZTX-0025): one position for the tax verifier, one for
  the pool's taxed verifier, each read from the env as the pool's verifier is. *Proposal, applied.* Not taken: a
  getter on a built verifier (rejected for the pool round, CTR-TOK-0029), and one verifier for both routes (one
  position, at the price of a unit that holds two relations).
- **O4. A KEM version dedicated to one token is not honoured by a taxed envelope** (ZTX-0004): the envelope is
  sealed to the last published version, PTX-0011's rule, so a per-version key exported for one token can read
  another token's `payNo`. *Applied:* stated as a limit, with the seller's wallet notice. Not taken, each a
  change of the shared rule: the version of the seller's payment request for the token, or a version named by the invoice.
- **O5. The tax record names the buyer** (ZTX-0023): one more word a payment, about 0.1 M state gas [estimate].
  *Applied*, because without it a receiver cannot name the buyer or rebuild `entryRef` from state, which Z-R8
  promises.
- The read of the assignment and the auditor key (ZTX-0005) is the shared build read of PTX-0043 and raises no
  question of its own here.

**Decided as applied in the closing check** (controller's call 2026-12-22, run Z6 of the Codex review, each
finding verified first; owner: no, the owner may override):

- **O6. Each taxed verifier answers a role call** (ZTX-0025): `taxRoleBalance()` on the balance route's and
  `taxRolePool()` on the pool's, each position checked at release validation for its own call and against the
  other's, as the built pair is told apart by `ringSize()`. *Proposal, applied.* Not taken: a proof-system id per route, which would move
  ZTX-0010's id and its vectors.
- **O7. A past statement is rebuilt from the transaction and the sender's account before it, not from state
  alone** (ZTX-0023): the token stores neither the proof nor the account's earlier ciphertext, as on every Zether
  entry. *Applied* as a stated limit. Not taken: a copy of the account before the debit and of the proof in
  every payment's record.
- **Ruled (owner 2026-12-22; owner: yes): the build read is made once and kept with the pending operation**
  (ZTX-0005): a retry or a rebuild uses the sealed record and reads nothing about the seller; a new read, direct
  and confirmed by the person, only after a refusal or a landed state that shows a change, or when the record is
  lost; whoever could open the seller's KEM key at the time of the read can open the envelope.
- **O8. The invoice states a rate or an amount** (ZTX-0003): R30 of the PQZ spec, taken whole; Zether adds no
  field and no builder name.

**Decided as applied in the second closing check** (controller's call 2026-12-22, run Z7 of the Codex review,
each finding verified first; owner: no, the owner may override, but for the ruled item). The owner's retry rule stands in each:

- **O9. A retry through a relayer whose hidden-fee UA is not in the kept record reads that UA's key and nothing
  else** (ZTX-0005's refresh rule, case 3): a read keyed by the relayer, not by the seller, shown and confirmed.
  *Proposal, applied.* Not taken: reading every relayer's UA in the first read by rule (the wallet may, as its
  option), or refusing such a retry.
- **Ruled (owner 2026-12-22; owner: yes), was O10: after a reorganisation replaced a recipient's KEM record at
  an unchanged version, a payer that restores from its seed may be unable to re-open the envelope it sent**
  (ZTX-0005; stated once in PTX-0043): the wallet reports the reference as unavailable, the amounts are not
  affected, and the recipient opens it only with the replaced key's secret. An accepted limit: no read of a
  final block, no new mechanism, and a retry still reads nothing.
- **O11. The SDK's fit decision at a retry uses the recorded occupancy; the node's own read is the guard**
  (ZTX-0030). *Applied.* Not taken: pricing every credit at its dearest occupancy, which refuses payments that
  fit.
- **O12. The fee file's key for the operator's hidden-fee UA is `hidden_fee_ua`** (part 2's ZPX-0015, P9
  there), one key for the three routes.
