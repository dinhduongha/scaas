> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PQZ arithmetic for spending and tax: scalar multiplication against a proven split

Date 2026-12-22. Design research for a later spec; no code changes. Cryptography named here is UNAUDITED design work.
The companion note on a network-key FHE model is `2026-12-22-fhe-network-key.md` (written on another branch).

## 1. Question

The owner asks (2026-12-22) whether multiplying a PQZ ciphertext by a public constant (interest, a fee as a percentage,
a pro-rata share) fits spending and paying tax. The target case: ten buyers buy one item and each pays a consumption tax
of 8 % or 10 %. The tax authority ("the state") learns the tax, the buyer and the seller learn the purchase, nobody else
learns anything. The owner's objection to a split by the buyer: the state cannot be sure that the buyer sends the full
10 %; the buyer might send 2 %.

The first answer given was: "BFV does this with no relinearization; re-derive the worst-case noise bound so decryption
still cannot fail; the trust model does not change." This note tests it.

**Result in short.** Each of the three statements is true, and together they do not give a tax. `c·Enc_pk(m)` costs
`c` units of the account's `K_MAX` budget, is an integer multiple (never a percentage), and stays under the same key, so
it can move no value to the state. The target case needs the payer to prove the split inside the transfer relation:
one new relation over the existing multi-recipient transfer, with the rate supplied by the contract. The state's balance
then grows by the existing homomorphic addition only. The same rule (net, tax, an optional hidden percentage fee to
the relayer, an optional minimum) runs on two routes: from the buyer's confidential balance, or from the anonymity
pool with the buyer hidden (§6).

## 2. PQZ as built: the facts used

All line numbers are in `docs/contracts/pq-zero-knowledge.md` unless a file is named.

| Fact | Source |
|---|---|
| Encryption is BFV-style and additive only: `v[i] = (pkᵀr)[i] + e2[i] + Δ·m[i]`, `i < 16`; the plaintext is 16 digits base 16 of a value `< 2^64`. No ciphertext product, so nothing to relinearize | lines 165, 378, 388 |
| There is no separate plaintext modulus `t`. Per coefficient the plaintext range is `q/Δ` = 2^16 / 2^18 / 2^20 / 2^22 at the four sets; the debit proof shows the digit sums `M_i < 2^MBITS` (14 / 16 / 18 / 20), a quarter of it | `pqz-core/params/sets/<set>/pqz_set.h` lines 11, 13 |
| Fresh noise per ciphertext, worst case over proven norms: `B_FRESH = 2·β_e·β_s + β_2` | lines 404–409 |
| A sum of `K_MAX` units decrypts with `|noise| < E` and `M_i ≤ 15·K_MAX < 2^MBITS`; `E < Δ/2`; decryption of an accepted state cannot fail (CTR-PQZ-0003) | lines 173–174, 426–431 |
| A true noise of `Δ − E` or more lets a prover claim `M + 1`, which mints; the cap is enforced at every rollover and every debit (`unitsOf(T) ≤ K_MAX`) | lines 437–441, 1042 |
| Every debit re-encrypts the balance fresh: the proof shows `Σ M_i·16^i = b′ + v + fee` over Z with carries (row 7) and publishes a fresh `Enc(b′)`; `accUnits` returns to 1. No homomorphic subtraction of an amount (CTR-PQZ-0005) | lines 1080, 1093–1097, 848–849 |
| The only subtraction is the un-roll: `T = acc − Σ window` removes exactly the stored entries that a rollover added, so units and noise go down, never an unrelated ciphertext | lines 1040–1042 |
| `R_TXM` (op 7) already encrypts `M ≤ 8` legs to `M` keys in one proof, with `Σ a_j + fee ≤ balance` and each `a_j < 2^64`; the legs are independent witnesses | lines 1162–1185 |
| The auditor gets a proven copy of every leg under `pk_a` (row 5). The auditor's UA is never a sender or recipient (`AuditorAsParty`) | lines 1078, 1177, 530–533 |
| Credits are never refused: an unbounded queue, rolled into `acc` at most `ROLL_MAX` (80 / 64 / 48 / 32) per call, the holder refreshing by a burn of 0 | lines 837–850, 1275 |
| Ciphertexts stay in contract state (CTR-PQZ-0007); `MAX_TOTAL_SHIELDED = 2^62` | lines 878, 903 |
| A leg's amount is disclosed by a zero-knowledge proof (`R_DS` sender, `R_DR` receiver or auditor), never by revealing randomness (CTR-PQZ-0014) | lines 1437–1479 |
| Public tax exists on the regulated kinds 8–13, public balances only: `mtxPayWithTax`, `tax == floor(value × rate / 10^6)`, one token-wide rate in ppm, the recipient read from the token, never signed. "No confidential site has a tax leg" (O8) | `docs/contracts/asset-suite.md` lines 610–623, 627–634 |
| The fees of a PQZ debit (`confidentialFee`, `verifierFee`, `decoyFee`) are public scalars | lines 863–869, 1136–1144 |
| Senders and recipients of a PQZ transfer are public UAs; only amounts are hidden. Hiding parties is the pool's job | lines 1030, 1186–1190 (`recipientsHash`, `UA_0 … UA_{M−1}` in the payload) |

Per-set figures, derived from `pqz_set.h` (lines 9–18 of each set):

| Set | `Δ` | `B_FRESH` | `K_MAX` | reachable noise `(K_MAX − 1)·B_FRESH` | `E` | `E` / reachable | mint threshold `Δ − E` / reachable |
|---|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 67,108,863 | 2·164·36 + 64 = 11,872 | 1,024 | 12,145,056 | 2^24 | 1.38 | 4.14 |
| `n2304-kmax4096` | 233,747,196 | 2·173·38 + 64 = 13,212 | 4,096 | 54,103,140 | 2^26 | 1.24 | 3.08 |
| `n2560-kmax16384` | 1,073,741,783 | 2·182·40 + 64 = 14,624 | 16,384 | 239,584,992 | 2^28 | 1.12 | 3.36 |
| `n2816-kmax65536` | 4,294,967,295 | 2·189·42 + 64 = 15,940 | 65,536 | 1,044,627,900 | 2^30 | 1.03 | 3.08 |

The last row's product is the figure `pqz-core/params/sets/README.md` line 29 states. The margins above `K_MAX` are
3 % to 38 %: there is no spare budget for a scalar outside the unit accounting.

## 3. Analysis

### 3.1 The plaintext space

`c·(u, v)` for an integer `c ≥ 1` decrypts to digits `c·d_i` and noise `c·e`. It is the same ring element as the
ciphertext added to itself `c` times, so it fits the existing accounting exactly when it is charged **`c` units**.
Nothing new has to be proven for it; nothing is free either.

- **Largest `c`.** One account holds `K_MAX` units, one reserved for the plain term. A fresh one-unit ciphertext can
  be scaled by at most `c = K_MAX − 1` = 1,023 / 4,095 / 16,383 / 65,535, and then the account holds nothing else until
  its holder refreshes. A balance `acc` that already holds `u` units costs `c·u`. The physical limits are barely
  higher: digits `⌊(2^MBITS − 1)/15⌋` = 1,092 / 4,369 / 17,476 / 69,905, noise `⌊E / B_FRESH⌋` = 1,413 / 5,079 / 18,355
  / 67,361.
- **Largest `m`.** The digits stop being canonical (`c·d_i > 15`). The value `c·m` is still read correctly as
  `Σ M_i·16^i` (line 387), and the next debit normalises it through row 7, which needs `b′ + v + fee < 2^64` with the top
  carry 0. So `c·m < 2^64`, or the account can never debit again: its ciphertext is in state and unspendable. The
  contract cannot check this on a hidden `m`.
- **Carries.** Row 7's carries are proven in `[−64, 2^CBITS − 64)` and honest carries stay below `M_i/15`; inside the
  unit cap this holds as for `K_MAX` credits.
- **A polynomial constant** (`X^j`, to shift digits) does not work: `v` stores coefficients 0..15 only, and a shift
  needs the coefficients that were never stored.
- **Supply.** `c·Enc(m)` creates `(c − 1)·m` hidden units. On one account the contract cannot add that to
  `totalShielded`; only an operation applied to every account (total known: `c·totalShielded`) keeps the supply public.

### 3.2 Noise

Worst case `c·B_FRESH` per scaled unit, which the unit charge above already covers. Scalars compose by product:
`c_1·c_2·… ≤ K_MAX − 1`. On a fresh ciphertext that is 9 / 11 / 13 / 15 doublings, or 3 / 3 / 4 / 4 multiplications by
10, at the four sets. A rate in ppm (`c = 80,000` for 8 %) fits no set; in percent (`c = 8` or `10`) it fits every set.

A refresh resets it: the holder's debit (a burn of 0, `R_BURN`) proves the decryption and publishes a fresh
`Enc(b′)` with canonical digits and one unit (lines 848–849, 1250–1260). It costs a full debit: 3,831,003 contract gas
plus the precompile row (line 2628, the state-redesign table; `PQZ_DEBIT_MIN_GAS` 6,359,000 for the cheapest relayed debit at `n2304-kmax4096`,
`set.toml`) and a 45,857 B proof (line 476). Only the key holder can do it.

The charge must be exact. An operation that scales by `c` and counts one unit reaches the mint threshold on a full
account at `c = 4` at three sets and `c = 5` at `n2048-kmax1024` (margins 3.08 to 4.14 above): this is the accounting bug class of lines 437–441.

### 3.3 Rates are rational

The scheme has integer multiples and no division or rounding. `8·Enc(m)` is an encryption of `8·m`, a number in
hundredths of the token's unit. It cannot be added to a balance of the same token, and no public operation turns it
into `⌊8·m / 100⌋`. Scaled units only move the problem: the denominator must be removed by someone who knows the value.

A percentage therefore needs a **rounding proof by a party that knows the plaintext**. The rule that exists for the
public kinds is floor (`CTR-AS-0019`): `T = ⌊ρ·B / 10^6⌋` with `ρ` in ppm and `B` the base. As an integer relation:
`10^6·T + R = ρ·B`, `0 ≤ R < 10^6`. The payer knows `B` and `T` and proves it in the transfer relation
([§4](#4-the-target-case-ten-buyers-one-item-tax-at-8--or-10-)). A compounding factor `(1 + r)` is worse: each period
multiplies the denominator, `10^4` four times is `10^16`, and the fifth passes `2^64` (`2^64 / 10^16 ≈ 1,845`).

### 3.4 The key

`c·Enc_pk(m)` is under the same `pk`. A scalar product of the seller's credit is still the seller's; of the payer's
balance, still the payer's. Moving value to another key needs a new encryption under that key by someone who knows the
amount (a proven transfer leg), or a key-switching key issued by the holder, which is the machinery of the network-key
FHE model and not PQZ's.

| Reader | Needs a ciphertext under | Built today |
|---|---|---|
| The seller (net amount) | the seller's key | a transfer leg (rows 3) |
| The state (tax as money) | a key the state holds | a second leg of `R_TXM` |
| The state or another auditor (seeing amounts) | the auditor key | the auditor copy of every leg (row 5) |
| The buyer (both amounts) | none: the buyer chose them | the sender memo (CTR-PQZ-0023) |

### 3.5 Per use case: who computes

Route (a): the payer proves the arithmetic in the relation. Route (b): the contract multiplies homomorphically.

| Use case | Route | Relation or state change | Cost class | Ciphertext in state | Public leak |
|---|---|---|---|---|---|
| Consumption tax on a purchase | **(a)**. (b) fails on key, division and enforcement | new relation `R_TXT` over op 7's legs ([§4](#4-the-target-case-ten-buyers-one-item-tax-at-8--or-10-)) | one debit, op 7 class | both legs in the op blob, as op 7 | parties, the rate word, timing; no amount |
| Withholding tax on a payment received | **(a)**, the payer withholds | the same `R_TXT`; the rate from the payee's class | the same | the same | the same |
| Percentage fee to a relayer or platform | none needed if the fee may be public (as today); else **(a)** with the platform's key as the second leg | today's public fee, or `R_TXT` | none, or the same | the same | a public fee reveals the fee; with `R_TXT` only the rate |
| Interest on a balance | neither. A public index over shares: balances are share counts, value per share is a public number | no ciphertext operation; the wrapped kind's exchange rate | none in PQZ | unchanged | the rate (public by nature) |
| Pro-rata distribution in the same token | the same index | the same | none in PQZ | unchanged | the total distributed |
| Pro-rata distribution in another token | (b) is possible only for an integer amount per unit, `c ≤ K_MAX − 1` shared with the account's units, over every holder's `acc` and queue; else **(a)**, a claim relation by the holder | (b): one scaled entry per source entry, charged `c` units each; (a): a new claim relation | (b): per holder at least a rollover's work; (a): one debit-class proof per claim | (b): a pointer to the immutable source blob plus `c` is recomputable from state | `c` and the total |
| Tax report or audit | no arithmetic on chain | the auditor copies and `R_DR` / `R_DS` disclosures; the auditor adds plaintexts | built | built | none |

### 3.6 Process cost of each route

- **A relation change** (`R_TXT`): a new `proofSystemId`; generated parameter headers at four sets; the Rust prover
  and both verifiers (generic and specialised), the C oracle, wasm32; the PQZH circuit where the set has PQZH value
  tokens, or PQZL only as the split relation is; a precompile op with a calibrated gas row and its software path on
  chains without the precompile (ARCH-POS-0018); vectors read by every client; the full pqz gate at four sets; an AI
  audit round, since the changed code is `UNAUDITED` again; a new contract entry with typed parameters; the owner's
  ruling O8 ("no confidential site has a tax leg") replaced.
- **A contract-only scalar operation**: no relation. A lane-wise multiply mod `q` like the rollover's sum (lines
  1281–1283), in Solidity without a precompile; a unit charge of `c`; an entry kind for scaled entries so that un-roll
  and the debit window rebuild `T` exactly; the mint-threshold argument of §3.2 and its invariant test. Cheap, and it
  serves only the last-but-one row above.
- **Contract-only, no new arithmetic** (op 7 with a fixed leg layout and the auditor): an entry point and its checks.

### 3.7 Zether

Classical Zether (lifted ElGamal, `(C, D) = (m·G + r·Y, r·G)`) has the same scalar property without noise:
`c·(C, D)` encrypts `c·m` exactly for any `c`. Its limits are the same in kind. The result must stay inside what the
client decrypts by BSGS, `bound_bits ≤ 54` with `MAX_TOTAL_SHIELDED = 2^54` (`docs/contracts/zether.md` lines 86–96),
and inside the 64-bit range proofs. It stays under the same key, has no division, and changes a hidden part of the
supply. A proven tax split for Zether is a change to its own Σ-protocol and range proofs, a separate item.

## 4. The target case: ten buyers, one item, tax at 8 % or 10 %

Each buyer `B_k` sends one debit with two legs: `N` to the seller `S`, `T` to a tax account under a key the state
holds. The state's balance grows by homomorphic addition of the `T` credits, one unit each: no scalar multiply.

```mermaid
flowchart LR
  B["buyer B_k<br/>proves R_TXT"] -->|"leg 0: Enc_pkS(N)"| S["seller S<br/>decrypts N"]
  B -->|"leg 1: Enc_pkTax(T)"| TA["tax account of S<br/>state key: Add only"]
  C["contract"] -.->|"rate ρ and taxAccountOf(S)<br/>written into the statement"| B
```

### 4.1 Can the buyer send 2 % instead of 10 %?

Not with the relation below; yes with op 7 as built, where the legs are independent.

1. **The contract enforces the ratio.** `R_TXT` is `R_TXM` at `M = 2` (rows 1–7, lines 1163–1185) with the public word
   `ρ` in the statement and two more rows over Z on the same digit witnesses `d_0 = digits(N)`, `d_1 = digits(T)`:

   ```
   row 8   ρ·d_0[i] + k[i−1] = 10^6·d_1[i] + g[i] + 16·k[i],   i < 16,  k[−1] = k[15] = 0,  g[i] = 0 for i ≥ 5
           hence ρ·N = 10^6·T + R with R = Σ g[i]·16^i
   row 9   g[i] + h[i] + k′[i−1] = digit_i(10^6 − 1) + 16·k′[i],  i < 5,  h[i] ∈ [0, 16)
           hence 0 ≤ R ≤ 10^6 − 1
   ```

   So `T = ⌊ρ·N / 10^6⌋`, floor as CTR-AS-0019. Both ciphertexts are bound to these digits by rows 3. Every term is
   below `15·10^6 + 2^21 < 2^25`, far under `q/2` at the smallest set, so the rows are integer equations. A buyer
   sending 2 % has no valid proof. The variant on the gross amount, as `mtxPayWithTax` computes it, replaces `d_0[i]`
   by `d_0[i] + d_1[i]`. Added witness: 15 carries of about 21 bits and two 20-bit values, about 360 bits beside the
   981 of `R_TXM` at `M = 2` (`917 − 64 + 64·M`, line 1180) [estimate; proof size and prover time not measured].
2. **The base is what the seller gets.** `S` decrypts `N` and does not deliver below its price. Shrinking `T` means
   shrinking `N`.
3. **The buyer does not choose the rate.** The contract writes `ρ` into the statement; the buyer's proof fails for any
   other. Three sources:

   | Source | Binding | Fit |
   |---|---|---|
   | The token's tax configuration (`setTaxRate`, bit 23 `TAX`, CTR-AS-0019, CTR-GOV-0021) | read from the token | built for the public kinds; one rate per token, so 8 % and 10 % cannot both live on one token |
   | A rate class per seller or per product entry, set by the holder of bit 23 | `rateOf(S, class)` read from the token; the buyer names the class | small extension of the same storage; the class is public |
   | The seller's signed order or invoice naming `ρ` | the contract verifies the seller's UA signature and requires `ρ` in the token's allowed set | the seller is the party liable for the classification; costs one more signature check (151,712 gas for ML-DSA-65, `set.toml` `debit_min_gas` comment); fits the payment-request path (CTR-MTX-0026) |

   The allowed set from the token's governance, the choice inside it from the seller's signed request, is the fit:
   the state controls the rates, the seller answers for the class, the buyer supplies neither.
4. **Residual risk: collusion.** Buyer and seller agree on a low on-chain `N` and settle the rest elsewhere, or use a
   plain untaxed transfer. No proof prevents it, as with cash. The state can still check: the public count and timing
   of credits to `S` against tax credits to its tax account; every amount `S` receives if the state is the token's
   auditor; the totals against `S`'s declaration. A token rule "a UA flagged as a merchant accepts only the taxed
   form" removes the untaxed transfer on that token. The state cannot see value moved off the token.
5. **The whole payment to the seller, tax computed afterwards, does not work.** `ρ·Enc_pkS(G)` is under the seller's
   key (§3.4), is not a percentage (§3.3), and the contract can neither subtract it from the seller's balance
   (CTR-PQZ-0005) nor re-encrypt it to the state. The seller would have to send the tax itself, which is the trust the
   owner's objection removes.

Small amounts: floor gives `T = 0` for `N < 10^6/ρ` (10 units at 10 %). Splitting a purchase into such pieces costs a
full debit each (6,359,000 gas minimum at the default set), so it does not pay.

### 4.2 Attribution: which seller's tax is it?

| Design | How | The state learns | Cost and limits |
|---|---|---|---|
| **A. A tax account per seller under the state's key** | the token maps `S → taxAccountOf(S)`; the contract requires leg 1's UA to be it | every `T` at once, with the buyer's UA; from `T` and `ρ` the net `N` within `10^6/ρ` units (±10 at 10 %): in effect every purchase | one registration per seller (`R_REG` proof 30,371 B at the default set, line 477); the state refreshes each account every `K_MAX − 2` credits (4,094 at the default set) |
| **B. A restricted tax account under the seller's key** | the seller owns a second UA that may only pay other tax accounts or the state; leg 1 goes there | only what `S` remits: one total per period | a contract rule on that UA's debits; the state cannot force a remittance, only see that the account can pay nobody else |
| **C. One state account, the seller's id inside the ciphertext** | not available | — | the plaintext is the 64-bit amount and nothing else (line 388); an unproven encrypted note could name any seller |
| **D. The state as the token's auditor** | the auditor copy of every leg (row 5) | every amount of every transfer on the token | built; the tax account must then be another UA with an unrelated key (`AuditorAsParty`, lines 530–535) |

Design B (not chosen by the owner's answer; kept as the totals-only route) also answers the seller's declaration. Output tax minus input tax is a subtraction, which PQZ refuses on
ciphertexts. In B the seller pays its suppliers' tax legs **from** its tax account, by ordinary debits (each a proven
fresh re-encryption), so the account's balance is the net position and the remittance is one transfer. In A the state
holds the key of both sides, decrypts and subtracts in the clear, and refunds by its own debit. Neither needs
arithmetic on ciphertexts.

### 4.3 What the public chain sees

| | A or B, rate public | with decoy legs | through the pool |
|---|---|---|---|
| Amounts `N`, `T` | hidden | hidden | hidden |
| Rate | public word, so the rate class of the purchase (8 % or 10 %) | public | public |
| Item or category | not on chain, beyond the rate class; a clear order reference would add it (ARCH-POS-0017) | the same | the same |
| Buyer → seller link | public: `fromUA`, both leg UAs, and `taxAccountOf(S)` names `S` again | the seller hidden among the pairs of the transfer: `M = 8` gives 4 (seller, tax account) pairs, if `R_TXT` is built per pair | hidden by the pool's rules, not designed for a taxed form |
| Timing | public | public | public |

**The ten buyers.** The chain sees ten UAs each paying `S` and `S`'s tax account, when, and at which rate class. They
are linked to one another as customers of `S`, and nothing shows that they bought the same item: equal amounts give
unrelated ciphertexts. A UA is a person only where a KYC provider says so. To the state under A, the ten `T` values
are equal, so the ten purchases are visibly the same price.

### 4.4 The tax account: a default and a mapping per seller (owner 2026-12-22)

The owner rules: the token's admin, or a moderator role, sets the tax-account address per seller UA; the token has
one default tax account, used when a UA has none set. Each token has its own tax accounts and configuration; tokens
share nothing. All accounts are under the state's key. The contract reads `taxAccountOf(S)` (the seller's entry, else
the default) and writes that UA into the statement; the payer names no tax account, and a proof built for any other
fails.

The earlier three options are configurations of this one mapping: no entry set is one account for the token; an
entry per seller with its own address is an account per seller; the same address set for several sellers is a shared
account. The table compares them.

**Attribution is the same in all of them.** Every tax credit sits in a transaction whose other leg names the seller in
clear (`UA_0` in the payload, `recipientsHash` in the statement, lines 1186–1190). The state decrypts `T` from its
credit and reads `S` from the same entry. A seller id inside the ciphertext is not needed, and the plaintext has no
room for one (design C).

| | An own address per seller | One address set for several sellers | The default only |
|---|---|---|---|
| The state gets a seller's tax | as the account's balance: one decryption of the rolled `acc`; and per payment | by adding the credits whose entry names `S`; and per payment | the same |
| Attribution if the seller leg is hidden among decoys | by the account, if each decoy carries its own account pair | only as the token's auditor (design D) | only as the token's auditor |
| Public sees, beyond §4.3 | `S` named a second time; the mapping is public state | which sellers share an account | nothing more |
| Setup | one registration per seller (`R_REG` 30,371 B at the default set), a mapping entry per seller | one registration, an entry per seller | one |
| Load on the state per account | a seller's own payments | those sellers' | all: at `n2304-kmax4096` one million credits a day are 15,625 rollovers and 245 refreshes (10^6 / 64, 10^6 / 4,094) |

Three facts hold for every column:

- "A total only" is not available under the state's key. Each tax credit is its own ciphertext in state
  (CTR-PQZ-0007), the key holder can decrypt each one and, with `ρ`, rebuild each `N` within `10^6/ρ` units. Totals
  only needs the seller-key account (design B).
- While the seller leg is public, a per-seller account leaks nothing new: the count and timing of a seller's sales
  are already visible on its own credits. It matters only against a future form that hides the seller: there the
  per-seller address would name the seller again, so such a form needs a shared or the default account.
- The seller's declaration (question 4): the state adds a seller's output tax and the input tax that seller paid as
  a buyer in the clear. No subtraction on ciphertexts.

**The role, the bit and the delay.** The public kinds already have the default: `taxRecipient`, set by the holder of
bit 23 `TAX` with `setTaxRecipient`, immediate and not delay-relaxed (CTR-AS-0019, CTR-GOV-0021). The mapping is the
same power one level down, so bit 23 is the bit that fits; bit 21 `MODERATE` is the moderator bit
(CTR-GOV-0008; `asset-suite.md` line 109 speaks of it as not built yet). Which of the two, or the admin, holds the per-seller setter is the owner's choice between "the tax
collector sets it" and "the token's moderator sets it" (question 1). A delay is not needed for safety: an entry can
only point tax at another account under the same rules, and the holder of the bit can set it back at once, as for
the default today.

**The setter, under explicit parameters.** One entry per operation, named typed parameters, a relayed twin through
the router with its own typed struct: the seller's UA, the tax account's UA and the chain word, as `setTaxRecipient`
carries it. Setting an entry to 0 returns the seller to the default. One view gives the account in force for a UA.
The account must be a registered PQZ holder with a current key, and not the auditor's UA, the seller itself, a pool,
the sink or the token, as `TaxRecipientInvalid` and `TaxRecipientIsPayee` refuse today.

**Payments in flight.** The statement holds the tax account's UA and key. After a change the contract writes the new
account, a proof built for the old one no longer verifies, and the payment reverts with nothing moved; the payer
proves again. It is the rule of a rate change today (`TaxMismatch`, CTR-AS-0018). Two consequences: a holder of the
bit that changes an entry often makes payments to that seller fail, which only its revocation stops; and ciphertexts
already credited stay with the old account, which its key holder still reads and spends. If reverts in flight are
not acceptable, the alternative is to accept the old account for a short window after a change: one more stored
value per entry.

## 5. A minimum confidential amount

The owner adds (2026-12-22): an operation may require that the hidden amount sent is at least a public threshold
`minAmt`. Plain transfers do not need it; it belongs to the payment-with-tax operation (`R_TXT`) or another named op.

### 5.1 The relation

Amounts are `< 2^64` by 16 base-16 digits (line 388, CTR-PQZ-0017 at line 903). The bound is on the **net `N`**: it
is what the seller receives and the tax base, and since `T = ⌊ρ·N / 10^6⌋` is fixed by `N`, a floor on `N` is a floor
`minAmt + ⌊ρ·minAmt / 10^6⌋` on `N + T`. With the rate on the gross (question 5) the bound goes on the gross.

Two routes, both linear and both inside `R_TXT`:

- **A second decomposition.** Witness `y = N − minAmt` as 16 digits `w[i] ∈ [0, 16)` and one row over Z, with
  `μ = digits(minAmt)` public:

  ```
  row 10   w[i] + μ[i] + k″[i−1] = d_0[i] + 16·k″[i],   i < 16,  k″[−1] = k″[15] = 0,  k″[i] ∈ {0, 1}
           hence y + minAmt = N with 0 ≤ y < 2^64, so N ≥ minAmt
  ```

  Cost: 64 digit bits and 15 carry bits, **79 witness bits at every set** (the digit base and the 64-bit width are the
  same at the four sets; only row 7's `MBITS` / `CBITS` follow `K_MAX`), beside about 360 for rows 8–9 and 981 for
  `R_TXM` at `M = 2` [estimate; proof bytes and prover time not measured]. On the total of two legs the carries are in
  `{−1, 0, 1}`: 94 bits [estimate]. `minAmt = 0` makes the row hold with `y = N`, so one relation serves tokens with
  and without a minimum.
- **A shift, with no new witness.** The leg encrypts `y`, and the contract adds the public `Trivial(digits(minAmt))`
  to the credit, as it adds `Trivial(digits(shieldIn))` today (line 384). Row 7 and row 8 take `μ[i]` as a public term,
  like the fee digits `f[i]`. `y < 2^64` is already proven, so `N = y + minAmt ≥ minAmt` costs nothing in the proof.
  It costs elsewhere: the credit is two units of the recipient's `K_MAX` (a ciphertext and a plain term), or a second
  queue entry (about 26 k gas, line 841); the auditor copy, the memo and the disclosure relations must all read
  "amount = decrypted value + `minAmt`".

The decomposition is the simpler one: 79 bits against a change to the credit accounting. Either way it rides in the
`R_TXT` change: one relation, one `proofSystemId`, one gate, one audit round, with `ρ` and `minAmt` as two public
statement words. It must not become a second relation change later.

With decoy pairs (§4.3) a floor per leg would forbid the zero-amount decoys or mark the real pair. There the floor
goes on the sum over the pairs, which a decoy leaves unchanged.

### 5.2 Where `minAmt` comes from

| Source | Who sets it | Fit |
|---|---|---|
| A statement word written by the contract | whatever the contract reads; never the payer | required in every case: the payer's proof fails for any other value |
| The token's configuration, immutable | the creator, at `initialize` | simplest; a dust floor that never moves, like `minDecoyFee` (line 1136) |
| The token's configuration, under governance | the holder of bit 23 `TAX` on kinds 12 and 13, as `setTaxRate`: a raise after the notice period, a decrease at once (CTR-AS-0019) | a tax threshold that the state may move |
| The seller's signed request | the seller, per request | a purchase floor; it leaks (§5.3) |
| Per op | the entry point: the taxed payment has it, a plain transfer does not | as the owner states it |

Fit: the token's configuration under bit 23, read by the taxed-payment entry only. A seller's own floor, if wanted, is
the larger of the two and comes from the token's allowed tiers, not a free value.

Bounds: `minAmt < 2^64` by its 16 digits, and `minAmt ≤ maxShielded` (`≤ 2^62`, line 827), since a floor above the
shielded supply makes the operation unusable for everyone; the setter refuses it. It is in shielded units, before
`shieldScale`. It is independent of the fees: `confidentialFee`, `verifierFee` and `decoyFee` are public, paid on top
and not part of `N` (lines 863–869), so the existing condition `confidentialFee + verifierFeeMax + 8·minDecoyFee <
2^64` (line 904) is unchanged; the payer's balance must cover `N + T + fees` as today.

ABI shape under explicit parameters: a named `uint64`-range field in the token's tax configuration with its own
setter and view beside the rate's; one named 32-byte statement word; a named typed field in the seller's EIP-712
request if that source is used. The payer's entry takes no `minAmt` argument: the contract reads it.

### 5.3 Leakage

The chain learns `N ≥ minAmt` for every taxed payment, by design, and with the rate `T ≥ ⌊ρ·minAmt / 10^6⌋`. The
bound is one-sided, so the rate class narrows nothing further.

- A token-wide value links nothing: every payment carries the same word.
- A per-seller value adds no link either, as the seller is already public (§4.3).
- A **per-request** value is a public fingerprint of the order. Ten buyers of one item would carry the same unusual
  word and be linked to the item. A seller that sets it to the price publishes the price, since a buyer pays exactly
  the floor. This is why the seller's value should come from a few public tiers.
- A value that governance moves over time gives one inequality per payment at the value then in force.

No party decrypts anything for another (ARCH-POS-0013): the payer proves a fact about its own plaintext.

### 5.4 What it does and does not do

It does: stop dust and spam credits on the taxed form (beside `minDecoyFee`); give a purchase floor; give a tax
threshold ("this form is for payments of at least `minAmt`").

It does not stop a payer splitting a payment to stay **under** a reporting threshold: that needs an upper bound. A
confidential maximum `N ≤ maxAmt` is the same construction, `y′ = maxAmt − N` with 16 digits and one row, another 79
bits [estimate], and both together publish an interval. But a maximum per payment does not stop splitting either; it
forces it. A threshold on what one payer sends in a period is a bound on a sum over that payer's past debits, a
different and much larger relation, not designed here.

### 5.5 Zether

Classical Zether proves the amount in `[0, 2^64)` by a Bulletproof on a commitment to it (`n_v = 64`, line 73). A
minimum is that proof on the commitment shifted by the public `minAmt·G`: the verifier does one more fixed-base
multiplication and addition, and the proof keeps its size, with the amount then bounded by `2^64 + minAmt` and the
balance's own range proof and `MAX_TOTAL_SHIELDED = 2^54` holding the top. Keeping both bounds as separate ranges adds
one 64-bit range to the aggregate [estimate, not measured]. It is a change to Zether's own statement and vectors, a
separate item from PQZ's.

### 5.6 The intended use: a hidden percentage fee to the relayer (owner 2026-12-22)

`minAmt` is an option of a token or an op, off unless set. The owner's intended use is a **token fee to the relayer
that is hidden and charged as a percentage**.

**Construction.** The fee is one more proven share: `F = ⌊p·N / 10^6⌋` to the relayer's key, by the same rows as the
tax. `R_TXT` is then "a net amount and percentage shares to named parties": per share a public rate word and a
recipient, rows 8–9 once per share (about 360 witness bits each [estimate]), row 7 summing every leg. With tax, fee
and the floor at `M = 3`: `917 − 64 + 64·3 = 1,045` bits of `R_TXM`, plus `2·360 + 79`, about 1,850 [estimate]. Three
legs share one randomness group with the auditor at `n2304-kmax4096` and above (`s_aud` 3 / 4 / 4); `n2048-kmax1024`
(`s_aud = 2`) needs two groups.

**What `minAmt` is for.** A relayer pays gas before it earns. With a hidden percentage and no floor the fee may be 0,
and the relayer cannot know. With the floor it knows `F ≥ ⌊p·minAmt / 10^6⌋` from two public words and a valid proof,
before it relays and without its key.

**ARCH-POS-0013.** A relayer that decrypted the submitter's fee ciphertext and then chose whether to relay would be a
decryption oracle: the ciphertext is the submitter's choice, and relaying or not is a later action that depends on
the result. PQZ is IND-CPA, and 288 such answers recover the key at `n2304-kmax4096`. So the rule for a spec: the
relay decision reads public words only (`p`, `minAmt`, the public fees, the proof's validity by a public check); the
relayer decrypts its fee only after inclusion, as any holder reads its credits. The floor is what makes a hidden
percentage fee compatible with the rule. Without it relayers have a reason to decrypt first.

**Who sets `p`.** Unlike the tax rate, the payer may name `p`: it is a public word, and a relayer that finds it too
low does not relay. A token may also fix it. A fee of 0 stays valid, as every `mtx*` write is relayable with a fee
of 0: it is the payment without a fee leg (§5.7).

**Fit with the fees that exist.** `confidentialFee` (to the beneficiary), `verifierFee` and `decoyFee` are public
amounts added to row 7 as the digits `f` and paid to public balances; the envelope's outer fee is public too
(`metatx.md`). `F` is none of them: it is a transfer leg, hidden, credited to the relayer's PQZ queue. So:

- the relayer needs a registered PQZ key, and each fee is one unit of its `K_MAX` and a credit it must roll and spend;
- CTR-PQZ-0017's sum bound (`confidentialFee + verifierFeeMax + 8·minDecoyFee < 2^64`, line 904) is about the public
  fee digits and does not change; `F < 2^64` by its own digits, and `N + T + F + f ≤ balance` by row 7;
- the public fees may stay beside it or be set to 0; a token that wants the fee hidden sets `confidentialFee = 0`.

**Leak.** The relayer learns `F`, and so `N` within `10^6/p` units: at `p` = 0.1 % the purchase amount to ±1,000
units. Today's public fee amount tells the relayer nothing about `N`. A hidden percentage fee hides the fee from the public
and shows the amount, roughly, to the relayer. This is the trade to decide.

**Other uses of `minAmt`, open:** a dust floor on credits to a tax account (each credit is rollover work for the
state, §4.4); a minimum order for a seller class; a floor on a bid or a fill. None is designed here.

### 5.7 The relayer fee: optional, with a hidden rate above a public minimum (owner 2026-12-22)

The owner states: the relayer fee may be absent; when present it may be a percentage whose rate outsiders do not
learn, with an optional public minimum rate, for example at least 1 %. §5.6 is the variant with the exact rate public;
this is the variant wanted. It applies to both routes of §6.

**The relation: no rate witness.** The buyer chooses `F`; the proof shows `10^6·F ≥ p_min·N` with `p_min` a public
word. `Y = 10^6·F − p_min·N ≥ 0`, and with `F, N < 2^64` and `p_min ≤ 10^6 < 2^20`, `Y < 2^84`: 21 base-16 digits.

```
row 11   p_min·d_N[i] + y[i] + k‴[i−1] = 10^6·d_F[i] + 16·k‴[i],   i < 21,  d_N[i] = d_F[i] = 0 for i ≥ 16,
         y[i] ∈ [0, 16),  k‴[−1] = k‴[20] = 0
         hence 10^6·F = p_min·N + Y with Y ≥ 0
```

Cost: 84 digit bits and 20 carries of about 21 bits, about 500 witness bits [estimate], in place of the 360 of the
exact-rate rows 8–9; every term stays below `2^25`. The other form, `F_min = ⌊p_min·N / 10^6⌋` by rows 8–9 and
`F ≥ F_min` by a 16-digit difference, is about 440 bits [estimate]: no real saving. The tax rows are unchanged: the
tax rate is exact and public.

**An upper bound.** Nothing stops `F` above `p_min`: the buyer, as prover, picks it, up to its balance. A bound
`10^6·F ≤ p_max·N` is the same row mirrored, about 500 bits more [estimate], and it protects the buyer only from a
faulty wallet or a template it did not read, since the wallet that builds the proof also sees `F`. An owner question.

**The relayer's guarantee without an oracle.** Before relaying the relayer has, from public words and a valid proof,
`F ≥ ⌈p_min·minAmt / 10^6⌉` (from `10^6·F ≥ p_min·N` and `N ≥ minAmt`). It decides on that alone (ARCH-POS-0013,
§5.6) and decrypts its own share after inclusion. It then knows `F` and the bounds `minAmt ≤ N ≤ 10^6·F / p_min`, an
interval and not the amount; it never learns the exact rate, because `N` is not encrypted to it.

**Where `p_min` comes from, against the fee model that exists.** Today a relay fee is an amount in the same token
that the payer signs (`metatx.md` line 146). A node whose fee rule for the token sets `convert = true` relays only
if that public amount, at the rule's `rate`, covers its quote of the gas, else `RELAY_FEE_REFUSED`; the rule also has
`min_amount` (`docs/node/job-api.md` lines 176–180, 250–267, NODE-JOB-0037; a pool job: `POOL_FEE_BELOW_QUOTE`, lines
854–860). That check is the relayer's own policy, not a rule of the protocol. Three sources for `p_min`:

| Source | Fit |
|---|---|
| The relayer's published fee rule (one more field of the node's per-token rule) and the payer naming a `p_min` at least that | fits the open relayer: the word is public, and a node that has a policy reads it |
| The token's configuration, as a floor for every relayer | fits a token that wants one rate floor everywhere |
| The seller's request | no: the seller is not the party paid |

**The quote check is optional (owner 2026-12-22).** The node is open and a relayer's fee policy is its own. For a
hidden fee the public floor `⌈p_min·minAmt / 10^6⌉` is what a relayer with a policy compares with its quote, at its
own `rate`. So a relayer may:

- relay or refuse by the public floor alone, with no decryption (ARCH-POS-0013);
- relay with no check at all.

No public flat fee beside the hidden one is needed or proposed. A payer that wants a relayer with a strict policy
names a `p_min` and a `minAmt` whose floor reaches that relayer's quote, and so publishes that lower bound on `N`; a
payer that does not, finds a relayer that asks less.

**No fee (owner 2026-12-22): no fee leg, and no ciphertext of 0.** A payment without a relayer fee carries no fee
leg, no row 11 and no credit to the relayer, so it costs nothing and it is public that the payment pays no hidden
fee. The owner accepts that. A fee of 0 stays valid, as every `mtx*` must be relayable at a fee of 0: it is the form
without the leg. A payment the buyer submits itself has no relayer and uses the same form; in route (2) a
self-submitted withdraw also shows the submitting address, which is the larger leak. A leg that is present means a
fee: wallets send none for 0. The relation does not forbid a present leg that encrypts 0 (forcing `F ≥ 1` would cost
a 79-bit decomposition [estimate]); with `p_min > 0` and `N ≥ minAmt > 0` row 11 already gives `F ≥ 1`.

**The public view of the four cases.**

| Case | Public sees | The relayer learns after inclusion | Classes it makes in route (2) |
|---|---|---|---|
| Exact rate public (§5.6) | `p` | `F`, so `N` within `10^6/p` units | one per value of `p` |
| Rate hidden, public floor | `p_min`, and that `F ≥ ⌈p_min·minAmt / 10^6⌉` | `F`; `minAmt ≤ N ≤ 10^6·F / p_min` | one per value of `p_min`, in practice one per relayer, which is public already |
| Fee hidden, no floor (`p_min = 0`, leg present) | that a hidden fee is paid | `F`; nothing about `N` beyond `minAmt` | the class of payments with a fee leg; the public floor is 0, so only a relayer without a fee policy relays it |
| No fee: no leg | that there is no hidden fee | nothing | the class of payments without a fee leg |

Fee present or absent is a public partition (accepted, owner 2026-12-22), and so are the values of the words. They
split payments into classes of look-alike payments; none of them narrows the deposits a payment may come
from. The real risk is a wallet that always uses an unusual `p_min` or `minAmt`: its payments are then recognisable
as one wallet's.

## 6. Two routes for one tax and fee rule: from the balance, or from the pool

The owner asks (2026-12-22) whether the tax payment can be anonymous, and answers that the pool is not required: the
buyer may pay **(1)** directly from its confidential balance, or **(2)** from the PQZ anonymity pool. The rule is the
same in both; only the proof system and what is visible differ. This is the PQZ pool only (ARCH-POS-0031); the Zether
pool is a separate design with its own proofs and is not analysed.

### 6.0 The rule, written once, and the two routes

**The rule.** Public words, all written by the contract except `p` where the payer may name it: the tax rate `ρ`
(§4.1), the fee rate `p` and the relayer (§5.6), the optional floor `minAmt` (§5), the tax account by the token's
mapping (§4.4). Hidden: the net `N` to the seller, `T = ⌊ρ·N / 10^6⌋` to the tax account, an optional fee `F`
(a leg only when a fee is paid, §5.7) to the relayer with `10^6·F ≥ p_min·N` (§5.7; or the exact `F = ⌊p·N / 10^6⌋` of §5.6), with `N ≥ minAmt`. Rows 8–11
over the base-16 digits of each amount.

| | Route (1): from the confidential balance | Route (2): from the pool |
|---|---|---|
| Relation | `R_TXT`: `R_TXM`'s rows 1–7 and rows 8–10 | the hidden withdraw with two or three output ciphertexts and rows 8–10 (§6.2) |
| Proof system, id | PQZL (LNP22), a PQZL `proofSystemId` | PQZH (Ligero), the token's `poolPsid` |
| Authority | the buyer's UA signature and the proof | the proof of the spend secret; no UA signature |
| Transactions | one debit | a deposit earlier (two transactions), then the withdraw in two steps |
| Proof size at `n2304-kmax4096` | between `R_TX` 46,670 B and op 7 `M = 4` 63,907 B (line 474, 479) [the taxed form not measured] | about 210–217 KB per step [the taxed form not measured] |
| Gas class | an op 7 debit (4,464,033 contract gas at `M = 4`, line 2627, plus the precompile row and state gas) | each step near the calldata floor, 14–15 M (`verifier_rest_floor_gas`); the deposit 9.17 M and 13.5–14.8 M (ARCH-POS-0031) [estimate] |
| Public sees | the buyer's UA, the seller, the tax account, `ρ`, whether a hidden fee is paid and its `p` or `p_min`, `minAmt`, time | the seller, the tax account, `ρ`, whether a hidden fee is paid and its `p` or `p_min`, `minAmt`, time; not the buyer |
| Seller learns | `N` and the buyer's UA | `N`; the buyer only from its own order data |
| State learns | each `T`, the seller and the buyer's UA | each `T` and the seller; the buyer only with tracing on (§6.6) |
| Relayer learns | the public data; with the hidden fee, `F` and so `N` roughly | the same, without the buyer |
| Buyer's anonymity set | none: the UA is public (a person only through a KYC provider) | every admitted deposit of the token, less what §6.5 lists |
| Tax account (§4.4) | `taxAccountOf(S)`: the seller's entry, else the token's default | the same |

**Can one statement layout serve both?** The rule can be written once; the bytes cannot be the same. Both systems
already hold each amount as 16 digits in `[0, 16)` (the encryption rows need them), so rows 8–10, the rounding, the
order and meaning of the public words and the refusals are one definition. The statements differ in their own
encoding: a PQZL statement is 32-byte words in serialization v1, a pool statement is field words over `F_q`. So: one
"rule block" of named words in a fixed order, placed in each statement by that statement's word rule; one contract
library that reads the token's configuration and writes the block for both entries; one table of known answers
(`N, ρ, p, minAmt → T, F`, and the refusals) in `smartcontracts/vectors/` read by both provers and every client. Two
proof systems, two ids, one rule.

**Order.** Route (1) first: it needs no pool layer, it is one PQZL relation with its gate and audit round, and it
fixes the rule block. Route (2) does not wait for the pool's L3; the dependency runs the other way. Its relation
change is in L0 to L2, which are built, and L3 (the signers) builds on them. If route (2) belongs to the pool's first
release, its L0–L2 change goes in before L3 starts; users reach it when L3 and L4 exist, as for every pool op. If it
may come later, it is a pool round of its own that reopens L0 to L7 for one more op.

### 6.1 The pool as specified

Source: `docs/superpowers/specs/2026-11-30-pqz-anonymity.md` (overview; L0, L1 and L2 BUILT, L3 upward SPECIFIED, line
3) and `docs/research/2026-12-17-pqz-anonymity-explained.md`.

- A deposit becomes a note in a Merkle tree; a withdraw proves ownership of some note and publishes a nullifier. The
  authority is the proof of the spend secret, with no UA signature (overview line 155).
- Every pool op is a PQZH (Ligero) proof under the token's `poolPsid`, over the same `F_q` as the ciphertexts.
- Op 10 `WITHDRAW-HIDDEN` pays a hidden amount as a PQZ ciphertext to the recipient's key, proven in the circuit. The
  recipient UA, the fee and the relayer are public; the amount and the deposit are hidden (overview §13, line 440).
- The merged one-transaction form exists only with association mode `ALL`, no auditor link, `hashMatrix = 0`,
  `PRECOMPILE`, at `n2304-kmax4096` or `n2048-kmax1024`, and its worst rows sit about 0.13 M gas from 2^24 (overview
  lines 835–845). Every other token takes two steps: step A spends the note, step B (op 11 `NOTE-OUT`) delivers the
  ciphertext. Kinds 12 and 13 must use `CHAIN_DERIVED` (ARCH-POS-0031), so they are two-step already.
- Options at creation: an association set, ragequit, the auditor link (op 14), view keys off chain.

### 6.2 Route (2): the taxed hidden withdraw

```mermaid
flowchart LR
  NT["a note of the buyer<br/>value v, in the tree"] --> W["taxed hidden withdraw (Ligero)<br/>v = N + T + F + fee + v′"]
  W -->|"Enc_pkS(N)"| S["seller S (public UA)"]
  W -->|"Enc_pkTax(T)"| G["tax account"]
  W -->|"Enc_pkR(F), only when a fee is paid"| R["relayer"]
  W -->|"change note v′"| NT2["tree"]
```

The relation is the hidden withdraw with more outputs: two or three ciphertexts in place of one, the value equation
over all of them, and the rows of §4.1 and §5 (`T = ⌊ρ·N / 10^6⌋`, `F = ⌊p·N / 10^6⌋`, `N ≥ minAmt`) with `ρ`, `p`,
`minAmt` and the tax account written into the statement by the contract. Ligero proves integer rows directly; the
field is 46 bits at the design set, so a 64-bit product is carried in the digits the encryption already has, with
carries as in rows 8–10.

**Cost [estimate, nothing measured].** The extra ciphertexts share the first one's `(r, e1)`, as `R_TXM`'s legs do,
within the hint budget of the set (`s_aud` legs per group). Each adds 16 linear rows, 16 digit ranges and an `e2`
range; the percentage rows add about 360 witness bits each and the floor 79. This is small beside the Merkle path
(32 hashes), the key chain and the first encryption. The limit is not the circuit but the transaction: a pool proof
is about 210–217 KB (`set.toml`: 216,594 B and 210,568 B), paid at the calldata floor of 64 gas per byte, and the
largest pool entry at `n2304-kmax4096` is 14,896,024 gas (`verifier_rest_floor_gas`). To 2^24 that leaves
`(16,777,216 − 14,896,024) / 64 ≈ 29,000 B` of proof growth for a step of that size. The merged form has no room
(0.13 M); the taxed form is two-step, its rows in step B's relation, which is the form kinds 12 and 13 use anyway.

**Place in the schedule.** It is a pool-relation change: L0 (the circuit, the statement, a new circuit id), L1 (the
verify and precompile row, its calibration), L2 (the entry, the statement words, the tax account and rate reads),
a new `poolPsid`, new vectors, the pool gate and an audit round. L0 to L2 are built and L3 (`ua-rs`: builders,
proving through the facade, vectors in every wrapper) is planned next. If the taxed form is wanted, decide it before
L3 starts, so that L3's builders and vector rows are written once; added after L3, every layer from L0 to L7 is
reopened. It is independent of `R_TXT` in PQZL (a different proof system and id), but the rows, the rounding and the
statement words should be one definition used by both.

### 6.3 Compliance: the association set

The withdraw proves that the note's label is in the set the provider publishes; under `CHAIN_DERIVED` the admission
is decided at the deposit's step 1 and the issuer may exclude a label by a governance call (ARCH-POS-0031). So a
taxed purchase from the pool proves "this money came from an admitted deposit" without naming it. The association
set gives the state exclusion of funds, not the buyer's name.

### 6.4 Route (2): who learns what

| Party | Learns | Does not learn |
|---|---|---|
| Public | that a taxed purchase was paid to `S` at a time; the tax account; `ρ`, whether a hidden fee is paid and its `p` or `p_min`, `minAmt`, the public fee, the relayer, the root used | the buyer, the deposit spent, `N`, `T`, `F`; whether ten payments to `S` come from ten buyers or one |
| Seller | `N`; the buyer only through its own order data, off chain | the buyer's UA or deposit from the chain |
| State | `T` per payment and the seller (the same entry), so `N` within `10^6/ρ` units; that the funds are in the association set | the buyer, unless tracing is on (§6.6) |
| Relayer | what the public learns; with a hidden fee, `F` after inclusion, and so `N` within `10^6/p` units (exact rate) or `N ≤ 10^6·F / p_min` (hidden rate) | the buyer, `T` |
| Auditor of the token (`FULL`) | the amounts of the output ciphertexts; with the link option, which deposit | without the link, the deposit |

The ten buyers of the target case: the chain shows ten taxed payments to `S`. Nothing links them to one another, to
their deposits or to the item.

### 6.5 What still partitions the anonymity set

The set of a hidden withdraw is every admitted deposit of the token (overview §13). A taxed withdraw adds public
words, and each value of a word is a class:

- **The rate class.** Buyers at 8 % and at 10 % are distinguishable; only buyers at the same rate mix with one
  another as purchasers. The owner accepts this (question 2). It does not split the set of deposits a payment may
  come from.
- **`minAmt` and `p`.** A token-wide value splits nothing. Tiers split payments by tier. A per-request value marks
  the order (§5.3).
- **The tax account (§4.4).** It follows from the seller, and the seller is public as the recipient, so no setting
  of the mapping shrinks the buyers' set. An own address per seller shows, in one public place and over time, how
  many pool payments that seller received, which its own credits show already. It becomes a real leak only if a
  later form hides the seller: an own address would then name the seller, a shared one would narrow it to the
  sellers sharing it, the default would add nothing.
- **The form.** A taxed withdraw is visibly a purchase; a plain withdraw is not.
- **The fee leg.** Present or absent is public (owner 2026-12-22, accepted): payments with a hidden relayer fee and
  payments without one are two classes.
- **Timing and amounts at the edges.** A deposit shortly before a purchase, or a public deposit denomination next to
  a known price, links the two in practice. The rule of every pool applies: deposit early, keep a balance in notes.
- **The seller.** Public. Hiding the seller too means paying into a note of the seller, a transfer inside the pool,
  which is not in the pool's design.

### 6.6 Tracing a buyer on order: an option

Not required (owner 2026-12-22); available per token, off by default, by what the pool already specifies:

- **The auditor link** (op 14, a creation option): each withdraw carries the link to its deposit, encrypted to the
  auditor key and proven; the payout waits for the link. Whoever holds that key can name the depositor UA of any
  payment. It is always technically on for the token; "on order" is the custody rule of the key (a court-held or
  threshold key), outside the chain. It is the auditor reading its own ciphertexts, not an oracle (ARCH-POS-0013).
- **A view key from the buyer**: voluntary. A full view key shows every spend of that seed, past and future, in
  every pool, more than one payment.
- **The association set**: excludes a deposit from further withdraws; it traces nothing that was already paid.

Tracing is per token (owner 2026-12-22): each token has its own accounts, configuration and auditor link, and tokens
share nothing. There is no tracing across tokens or by a group of sellers.

## 7. Options and recommendation

| Option | What it is | Enforces the rate | Core change |
|---|---|---|---|
| 1 | Contract-only scalar multiply | no; no tax at all (§3.3, §3.4) | none |
| 2 | Op 7 with a fixed leg layout, the state as auditor (design D) | no; the state detects every wrong ratio, per payment, with the payer's UA | none |
| 3 | `R_TXT`, rate from the token's allowed set and the seller's signed request, the tax account by the token's mapping (§4.4) | yes | one relation, §3.6 |

**Recommendation: option 3**, with the rate public and floor rounding as CTR-AS-0019, and the tax account under the
state's key: the token's default, or the address set for the seller (§4.4). It is the only option that answers the owner's objection on chain.
Option 2 needs no cryptographic work and can ship first if detection is enough for a pilot. Do not build option 1 for
tax. The minimum amount (§5) rides in the same relation as row 10, and the hidden percentage fee to the
relayer (§5.6) as one more share. The buyer pays by either route (§6.0, owner 2026-12-22):
route (1) from the balance is built first and fixes the rule; route (2) puts the same rows into the pool's hidden
withdraw, in L0 to L2 before the pool's L3 if it belongs to the pool's first release. For interest and same-token distributions use a public index over shares, with no change to PQZ. A scalar entry
is worth building only for an integer distribution in another token, and has no claimant today.

**The first answer.** "No relinearization" holds trivially: PQZ never multiplies two ciphertexts. "Re-derive the
noise bound" holds and is simpler than stated: charge `c` units; but the budget is small (`c ≤ K_MAX − 1`, margins of
3 % to 38 %) and a wrong charge mints. "The trust model does not change" holds, and is the reason the route fails for
tax: the product stays under the payer's or the seller's key. The answer missed division and rounding, the key, the
`2^64` bound on `c·m`, and the hidden change of supply.

## 8. Open questions for the owner

1. **Does the state learn each purchase, or only a total per seller per period? Which tax account?** *Answered (owner
   2026-12-22, replacing the two earlier answers of that day): the token's admin or a moderator role sets the tax
   account per seller UA; the token has one default tax account for a UA with none set; each token has its own
   accounts and configuration.* The contract reads the mapping and writes the account into the statement (§4.4).
   Under the state's key the state can read every `T`; totals only needs the seller-key account (design B). Open:
   whether the per-seller setter is bit 23 `TAX`, bit 21 `MODERATE` or the admin; and whether a change reverts
   payments in flight (as a rate change does today) or the old account stays valid for a window.
2. **Is the rate public, or hidden among {8 %, 10 %}?** *Answered (owner 2026-12-22): hiding the rate class is not
   needed.* The rate stays a public word (rows 8–9); only buyers at the same rate mix with one another. The
   selector-bit variant is dropped.
3. **Does the state learn the buyer's identity?** *Answered (owner 2026-12-22): tracing a buyer on order is an
   option, not a requirement.* Outside the pool the buyer's UA is public on every transfer. In the pool it is hidden
   and tracing is the token's auditor-link option (§6.6).
4. **Must the seller's declaration (output minus input tax) be computed on ciphertexts?** PQZ refuses the
   subtraction. Under the state's key the state subtracts plaintexts it can read (§4.4). A "no" costs nothing.
5. **The base of the rate.** On the net (`T = ⌊ρ·N⌋`, the buyer pays `N + T`) or on the gross as `mtxPayWithTax`
   does (`T = ⌊ρ·(N + T)⌋`). One row differs.
6. **Ruling O8** ("no confidential site has a tax leg", `asset-suite.md` lines 621–622) must be replaced for kinds 12 and
   13 before a spec.
7. **A separate `proofSystemId` for `R_TXT`**, as the split relation has (`pqzl_split_id`, `set.toml`), so the v7
   statements and vectors stay as they are; or one bump of everything. To settle in the spec.
8. **Merchant flag.** Should a token refuse untaxed transfers to a flagged seller (§4.1 point 4)? It closes on-chain
   evasion and makes every payment to a merchant a two-leg debit.
9. **Op 7 is off on opening tokens** (`OpUnsupported`, line 1239). A taxed transfer there needs the split-randomness
   form as well.
10. **Is a minimum confidential amount wanted on the taxed payment, and on which amount?** *Answered (owner
    2026-12-22): an option, not always on; its intended use is a hidden percentage token fee to the relayer (§5.6);
    other uses are open.* On the net `N`, 79 witness bits [estimate], in the same relation change as `R_TXT`.
11. **Who sets `minAmt`?** Immutable at creation, or the holder of bit 23 `TAX` with the rate's delay rule. A
    seller's own floor leaks the order or the price unless it comes from a few public tiers (§5.3).
12. **Is a confidential maximum wanted as well?** The same construction, another 79 bits [estimate]; the two publish
    an interval. It does not stop splitting below a reporting threshold.
13. **Is a bound on a payer's total per period wanted?** That is the control against splitting. It is a relation over
    the payer's past debits, not designed and not sized.

14. **Hidden percentage relayer fee: is the relayer allowed to learn `N` within `10^6/p` units?** It follows from
    the construction (§5.6); with the hidden rate of §5.7 it learns only `minAmt ≤ N ≤ 10^6·F / p_min`.
15. **Who names `p`:** the payer per payment (a public word the relayer accepts or not) or the token's
    configuration?
16. **Is the taxed form wanted in the pool's first release?** *Answered in part (owner 2026-12-22): the buyer may
    pay from the confidential balance (route 1) or from the pool (route 2); the pool is not required.* Open: whether
    route (2) is in the pool's first release. Decided before L3 it costs one pass over L0 to L2 and a
    new `poolPsid`; after L3 every layer is reopened (§6.2). The proof growth must stay under about 29,000 B at
    `n2304-kmax4096` [estimate], to be measured first.
17. **Tracing per token or per group.** *Closed (owner 2026-12-22): the question was wrong as asked. Tokens share no
    tax account or configuration; tracing is per token, through the token's auditor link (§6.6).*
18. **Decoys on the taxed form outside the pool.** With decoy legs the state attributes a tax credit only by a
    per-seller account pair or as the token's auditor (§4.4). Else the taxed form has no decoys.

19. **The relayer fee.** *Answered (owner 2026-12-22): the fee is optional, and a hidden rate with an optional public
    minimum rate is wanted.* Row 11, about 500 witness bits [estimate] (§5.7).
20. **Is an upper bound `p_max` on the fee wanted?** About 500 bits more [estimate]; it guards the buyer against a
    faulty wallet, not against the relayer.
21. **Gas and the hidden fee.** *Answered (owner 2026-12-22): the node's fee-quote check is not mandatory; a
    relayer's fee policy is its own option.* A relayer with a policy compares the public floor
    `⌈p_min·minAmt / 10^6⌉` with its quote and decrypts nothing; a relayer may also relay with no check. No public
    flat fee is added beside the hidden fee.
22. **Does every relayed payment carry a fee leg, also at a fee of 0?** *Answered (owner 2026-12-22): no. A payment
    with no relayer fee carries no fee leg and no ciphertext of 0; that "no fee" is then public is accepted.*
23. **Where `p_min` is set:** the relayer's published fee rule with the payer naming the word (the proposal), or a
    floor in the token's configuration, or both.

## 9. References

- `docs/contracts/pq-zero-knowledge.md`: §4.2–4.3 (encoding, noise), §7.2 (CTR-PQZ-0006), §7.4 (`R_TX`, `R_TXM`,
  CTR-PQZ-0005, CTR-PQZ-0026), §7.5 (burn and refresh), §7.9 (disclosure).
- `docs/contracts/asset-suite.md` §2.12 (CTR-AS-0018, CTR-AS-0019); `docs/decisions/CTR-GOV-0021.md` (bit 23 `TAX`).
- `docs/contracts/zether.md` (CTR-ZTH-0004, CTR-ZTH-0026, the BSGS limits).
- `docs/node/job-api.md` (the relay fee and the quote, NODE-JOB-0037); `docs/contracts/metatx.md` (fees).
- `docs/decisions/ARCH-POS-0031.md` (the pools); `docs/superpowers/specs/2026-11-30-pqz-anonymity.md` (overview, §13
  privacy) and its layer specs; `docs/research/2026-12-17-pqz-anonymity-explained.md`.
- `docs/decisions/ARCH-POS-0013.md` (never a decryption oracle: none of the options decrypts for another party),
  `ARCH-POS-0018.md` (software path), `ARCH-POS-0004.md` (no market named: rates here are examples).
- `pqz-core/params/sets/<set>/set.toml` and `pqz_set.h`; `pqz-core/params/sets/README.md`.
