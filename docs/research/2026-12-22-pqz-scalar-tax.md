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
one new relation, `R_TX_TAX`, over the existing `R_TXM` (the multi-recipient transfer), with the rate supplied by the
contract. The state's balance
then grows by the existing homomorphic addition only. The tax has three modes, a menu as the fee has: exact at a public rate, hidden within public
percentage bounds, or hidden above a fixed floor (§4.6). The same rule (net, tax, an optional minimum; the relayer fee in one of four modes: none, public and
fixed, hidden above a fixed floor, hidden above a percentage floor) runs on two routes: from the buyer's confidential balance, or from the anonymity
pool with the buyer hidden (§6). A payment may carry a hidden reference for the seller: an optional salted commitment `payId`, and with it
an envelope under the seller's pool payment KEM key; a clear `payNo` is refused on a hidden payment (§4.7).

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
| Consumption tax on a purchase | **(a)**. (b) fails on key, division and enforcement | new relation `R_TX_TAX` over the legs of `R_TXM` (the multi-recipient transfer, `mtxConfidentialTransfer`) ([§4](#4-the-target-case-ten-buyers-one-item-tax-at-8--or-10-)) | one debit, op 7 class | both legs in the op blob, as op 7 | parties, the rate word, timing; no amount |
| Withholding tax on a payment received | **(a)**, the payer withholds | the same `R_TX_TAX`; the rate from the payee's class | the same | the same | the same |
| Percentage fee to a relayer or platform | none needed if the fee may be public (as today); else **(a)** with the platform's key as the second leg | today's public fee, or `R_TX_TAX` | none, or the same | the same | a public fee reveals the fee; with `R_TX_TAX` only the rate |
| Interest on a balance | neither. A public index over shares: balances are share counts, value per share is a public number | no ciphertext operation; the wrapped kind's exchange rate | none in PQZ | unchanged | the rate (public by nature) |
| Pro-rata distribution in the same token | the same index | the same | none in PQZ | unchanged | the total distributed |
| Pro-rata distribution in another token | (b) is possible only for an integer amount per unit, `c ≤ K_MAX − 1` shared with the account's units, over every holder's `acc` and queue; else **(a)**, a claim relation by the holder | (b): one scaled entry per source entry, charged `c` units each; (a): a new claim relation | (b): per holder at least a rollover's work; (a): one debit-class proof per claim | (b): a pointer to the immutable source blob plus `c` is recomputable from state | `c` and the total |
| Tax report or audit | no arithmetic on chain | the auditor copies and `R_DR` / `R_DS` disclosures; the auditor adds plaintexts | built | built | none |

### 3.6 Process cost of each route

- **A relation change** (`R_TX_TAX`): a new `proofSystemId`; generated parameter headers at four sets; the Rust prover
  and both verifiers (generic and specialised), the C oracle, wasm32; the PQZH circuit where the set has PQZH value
  tokens, or PQZL only as the split relation is; a precompile op with a calibrated gas row and its software path on
  chains without the precompile (ARCH-POS-0018); vectors read by every client; the full pqz gate at four sets; an AI
  audit round, since the changed code is `UNAUDITED` again; a new contract entry with typed parameters; the owner's
  ruling O8 ("no confidential site has a tax leg") replaced.
- **A contract-only scalar operation**: no relation. A lane-wise multiply mod `q` like the rollover's sum (lines
  1281–1283), in Solidity without a precompile; a unit charge of `c`; an entry kind for scaled entries so that un-roll
  and the debit window rebuild `T` exactly; the mint-threshold argument of §3.2 and its invariant test. Cheap, and it
  serves only the last-but-one row above.
- **Contract-only, no new arithmetic** (`R_TXM` with a fixed leg layout and the auditor): an entry point and its checks.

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
  B["buyer B_k<br/>proves R_TX_TAX"] -->|"leg 0: Enc_pkS(N)"| S["seller S<br/>decrypts N"]
  B -->|"leg 1: Enc_pkTax(T)"| TA["tax account of S<br/>state key: Add only"]
  C["contract"] -.->|"rate ρ and taxAccountOf(S)<br/>written into the statement"| B
```

### 4.1 Can the buyer send 2 % instead of 10 %?

Not with the relation below; yes with `R_TXM` as built (the multi-recipient transfer,
`mtxConfidentialTransfer`), where the legs are independent.

1. **The contract enforces the ratio.** `R_TX_TAX` is `R_TXM` at `M = 2` (rows 1–7, lines 1163–1185) with the public word
   `ρ` in the statement and two more rows over Z on the same digit witnesses `d_0 = digits(N)`, `d_1 = digits(T)`:

   ```
   row 8   ρ·d_0[i] + k[i−1] = 10^6·d_1[i] + g[i] + 16·k[i],   i < 16,  k[−1] = k[15] = 0,  g[i] = 0 for i ≥ 5
           hence ρ·N = 10^6·T + R with R = Σ g[i]·16^i
   row 9   g[i] + h[i] + k′[i−1] = digit_i(10^6 − 1) + 16·k′[i],  i < 5,  h[i] ∈ [0, 16)
           hence 0 ≤ R ≤ 10^6 − 1
   ```

   So `T = ⌊ρ·N / 10^6⌋`, floor as CTR-AS-0019. Both ciphertexts are bound to these digits by rows 3. Every term is
   below `15·10^6 + 2^21 < 2^25`, far under `q/2` at the smallest set, so the rows are integer equations. A buyer
   sending 2 % has no valid proof. The rate is on the net price and the buyer pays `N + T` (owner 2026-12-22); the
   public `mtxPayWithTax` computes it on the gross, so the two entries differ and a spec must say so. Added witness: 15 carries of about 21 bits and two 20-bit values, about 360 bits beside the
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
   auditor; the totals against `S`'s declaration. There is no merchant flag (owner
   2026-12-22): a seller may still receive plain transfers. The state cannot see value moved off the token.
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

The taxed payment has no decoy legs (owner 2026-12-22).

| | From the confidential balance | Through the pool (§6) |
|---|---|---|
| Amounts `N`, `T` | hidden | hidden |
| Rate | by tax mode (§4.6). T1: `ρ`, so the rate class of the purchase (8 % or 10 %); T2: `ρ_min` and `ρ_max` only; T3: `T_min` | the same |
| Item or category | not on chain, beyond the rate class; a clear order reference would add it (ARCH-POS-0017) | the same |
| Buyer → seller link | public: `fromUA`, both leg UAs, and `taxAccountOf(S)` names `S` again | the seller public, the buyer hidden |
| Timing | public | public |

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

**The role, the bit and the delay.** (Ruled since, owner 2026-12-22: the mapping has its own bit, 34 `TAX_ACCOUNT`, [CTR-GOV-0036](../decisions/CTR-GOV-0036.md); bit 21 is as it was.) The per-seller mapping is set by the holder of **bit 21 `MODERATE`**, the
moderator (owner 2026-12-22; CTR-GOV-0008; `asset-suite.md` line 109 speaks of the bit as not built yet). The default
is the existing `taxRecipient`, set by the holder of bit 23 `TAX` with `setTaxRecipient`, immediate and not
delay-relaxed (CTR-AS-0019, CTR-GOV-0021). A delay on the mapping is not needed for safety: an entry can only point
tax at another account under the same rules, and it can be set back at once.

**The setter, under explicit parameters.** One entry per operation, named typed parameters, a relayed twin through
the router with its own typed struct: the seller's UA, the tax account's UA and the chain word, as `setTaxRecipient`
carries it. Setting an entry to 0 returns the seller to the default. One view gives the account in force for a UA.
The account must be a registered PQZ holder with a current key, and not the auditor's UA, the seller itself, a pool,
the sink or the token, as `TaxRecipientInvalid` and `TaxRecipientIsPayee` refuse today.

**Payments in flight: refused (owner 2026-12-22).** The statement holds the tax account's UA and key. After a change
the contract writes the new account, a payment signed and proved against the old one no longer verifies, it is
refused with nothing moved, and the buyer signs again: the rule of a rate change today (`TaxMismatch`, CTR-AS-0018).
There is no grace window. Two consequences: a moderator that changes an entry often makes payments to that seller
fail, which only its revocation stops; and ciphertexts already credited stay with the old account, which its key
holder still reads and spends.

### 4.5 `R_TX_TAX` on tokens with the sealed opening: groups by trust (owner 2026-12-22)

The owner rules: `R_TX_TAX` is offered on sealed-opening tokens from the start, with its legs grouped by trust.

**Why `R_TXM` is off there.** On an opening token a recipient does not decrypt a credit with its key. The sender
seals the leg's seed to it (`O_t`, CTR-PQZ-0040); the recipient re-derives `(r, e1, e2)` from the seed, re-encrypts
and compares (CTR-PQZ-0037). Whoever holds a group's seed can therefore read every leg of that group. `R_TXM` puts
all legs of a group under one seed, so its recipients would read each other's amounts (CTR-PQZ-0039, lines
3117–3121). The form named there for later is one group per leg.

**The grouping.**

| Group | Legs | Who gets the seed | What that reveals to them |
|---|---|---|---|
| The sender's own | the new balance `v_f` under `(r_f, e1_f)`, `u_f`, as `R_TXS` | nobody | nothing |
| The payment group | the seller's leg `N` and the tax account's leg `T`, one seed, one `u` | the seller and the tax account's holder, one sealed opening each; the auditor's when the auditor is on | the seller reads `T`, which it knows from `N` and the public rate; the state reads `N` exactly, where without the opening it had `N` within `10^6/ρ` units |
| The fee group, only with a hidden fee | the relayer's leg `F`, its own seed and `u` | the relayer; the auditor's when on | the relayer reads `F` only |

**No seed opens another group.** Each group's seed is derived from the sender's seed with the group's own label, as
`seed_leg` is today (CTR-PQZ-0019's Change); none is derived from another. A recipient holds one group's seed and
the public data. The spec must state this as a property with its test: from the payment group's opening the fee
leg's digits are not recoverable, and the reverse.

**Cost.** Against `R_TXS`, the single-recipient transfer of an opening token (two `u`: the sender's and the leg's):

- Without a hidden fee: no further `u`. One more leg (`v` of 16 coefficients, its `e2` norm, its digits), one more
  sealed opening in the op blob, and the tax rows 8–9 (and 10).
- With a hidden fee: one more group. Its `u` (16,384 B and about 0.5 M gas at `n2048-kmax1024`, line 574; `k·64`
  coefficients at each set), row 2 for it and the norms of its `(r, e1)` in the proof, one more sealed opening, and
  row 12 or 11. Proof size not measured.
- State: every `u`, `v` and opening stays in the op blob (CTR-PQZ-0007); one pending slot per credited leg.
- It needs the multi-group form in `pqzl` with per-group seeds, under the split proof system id's family. That is
  the mechanism that later turns `R_TXM` on for opening tokens, with one group per leg.

**ARCH-POS-0013 for each recipient.** The seller, the state and the relayer each unseal their own opening,
re-encrypt and compare; none uses a PQZ secret key on a ciphertext another party chose, which is the reason the
opening exists. One point was open and is ruled (question 24, owner 2026-12-22: no check before relaying): the opening itself is not proven on chain, and a holder marks a
credit with a bad opening (CTR-PQZ-0041). A relayer that unsealed its opening before relaying and refused on a bad
one would act on the result of opening a ciphertext the submitter chose; the rule names "opens". So by the rule as
written the relayer decides on `F_min` and the proof alone and carries the risk of a bad opening.

**The pool route.** The pool runs on opening tokens too (`set.toml` names "pool step A of an opening token"), and
`R_NOTE_OUT_TAX` takes the same grouping there: the payment group for the seller and the tax account, the fee group
for the relayer; there is no sender's group, since the change is a note. In Ligero each group is a full
`u = Aᵀr + e1` block with its ranges, so the hidden fee's second group is the part that is not shown to fit
(§6.7).

### 4.6 The tax modes: a menu, as for the relayer fee (owner 2026-12-22)

The tax supports several modes, as the relayer fee does (§5.6), not one fixed mode (owner 2026-12-22). In every mode
`T` travels as a tax ciphertext under the tax account's key, so a hidden payment pays its tax hidden (question 6);
the state decrypts `T`; the contract, not the buyer, writes the mode's words into the statement.

| Mode | Statement | Rows | Added witness bits [estimate] | Can a buyer underpay? |
|---|---|---|---|---|
| (T1) Exact percentage | `T = ⌊ρ·N / 10^6⌋`, `ρ` public | 8–9 (§4.1) | about 360 | no: `T` is determined |
| (T2) Hidden, bounded by percentage | `10^6·T ≥ ρ_min·N`, optionally `10^6·T ≤ ρ_max·N` | 13, optionally 14 | about 500, about 1,000 with `ρ_max` | not below `ρ_min` |
| (T3) Hidden, above a fixed floor | `T ≥ T_min`, `T_min` public | 15 | about 79 | not below `T_min`; the floor does not follow the price |

```
row 13   ρ_min·d_N[i] + y[i] + k[i−1] = 10^6·d_T[i] + 16·k[i],   i < 21,  d_N[i] = d_T[i] = 0 for i ≥ 16,
         y[i] ∈ [0, 16),  k[−1] = k[20] = 0
         hence 10^6·T = ρ_min·N + Y,  Y ≥ 0:   the lower bound, what the state needs
row 14   10^6·d_T[i] + z[i] + k′[i−1] = ρ_max·d_N[i] + 16·k′[i],  i < 21,  z[i] ∈ [0, 16),  k′[−1] = k′[20] = 0
         hence ρ_max·N = 10^6·T + Z,  Z ≥ 0:   the upper bound, which protects the buyer
row 15   x[i] + τ[i] + k″[i−1] = d_T[i] + 16·k″[i],   i < 16,  τ = digits(T_min) public,  x[i] ∈ [0, 16)
         hence T = T_min + X,  X ≥ 0:   row 12 of §5.6 on the tax leg
```

Rows 13 and 14 are row 11 of §5.7 with other words: a 21-digit difference (`T, N < 2^64`, rates `≤ 10^6 < 2^20`, so
each difference is below `2^84`), 84 digit bits and 20 carries of about 21 bits each. Every term in rows 13–15 is
below `2^25`. Rows 1–7, row 10 (`minAmt`) and the fee rows are the same in every mode. A buyer sending 2 % has no
valid proof in T1, nor in T2 with `ρ_min` above 2 %: both answer the owner's first objection (§4.1).

**What each party learns.**

| Mode | The public learns | The state learns | Fit |
|---|---|---|---|
| T1 | `ρ` of each payment, so its rate class | `T`, hence `N` within `10^6/ρ` units (10 at 10 %): `N` almost exactly | a tax on value with rate classes enforced on chain |
| T2 | `ρ_min` and `ρ_max` only; not the rate paid, not a rate class | `T`, and `10^6·T/ρ_max ≤ N ≤ 10^6·T/ρ_min` (at 8 % and 10 %: `10·T ≤ N ≤ 12.5·T`); with the lower bound only, `minAmt ≤ N ≤ 10^6·T/ρ_min` | one legal rate with tolerance, or a floor the state accepts as enough |
| T3 | `T_min`, and that a tax is paid | `T`; nothing about `N` beyond `N ≥ minAmt` | a flat levy per payment. It does not scale with the price, so it is not a tax on value: a purchase of any size is valid at `T = T_min` |

A fourth mode, a fixed public tax amount, was considered and dropped (owner 2026-12-22): not sensible for a tax.

**What T2 and T3 do not give.** The chain enforces the floor and nothing above it. In T2, on a token whose goods
carry 8 % and 10 %, a payment for a 10 % good at 8 % has a valid proof, and the state, which reads `T` and not `N`,
cannot tell which rate was applied. It learns the effective rate only where it learns `N`: as the token's auditor,
or from the seller's declaration (question 4). Rate classes enforced on chain need T1 with the class sources of
§4.1, or one `ρ_min` per class, which makes the class public again. In T2 and T3 the buyer, as prover, picks `T`
inside the bounds; in practice the seller's request names it. Without `ρ_max` nothing stops an over-payment but the
buyer's wallet, which shows it.

**Finding: rounding at T2's lower bound.** `10^6·T ≥ ρ_min·N` is `T ≥ ⌈ρ_min·N / 10^6⌉`, a ceiling, while T1 and the
public kinds floor (CTR-AS-0019). With row 14 this can leave no valid `T`: `N = 1`, 8 % and 10 % ask `T ≥ 1` and
`T ≤ 0`. A valid `T` is certain only for `N ≥ 10^6 / (ρ_max − ρ_min)` (50 units at 8 % and 10 %), and with
`ρ_min = ρ_max` only where `ρ·N` is a multiple of `10^6`. The floor form avoids it at the same cost: row 13 with the
public constant `10^6 − 1` on the left, `10^6·T + 10^6 − 1 = ρ_min·N + Y`, which is `T ≥ ⌊ρ_min·N / 10^6⌋`. Then
every `N` has a valid `T`, and `ρ_min = ρ_max` is T1 exactly. Ruled: the floor form (owner 2026-12-22, question 29).

**One relation per route, or one per mode?** A question for the spec, with a proposal.

| | One relation per mode | One relation per route, a mode word selecting rows | One relation per route, one general pair of bound rows (proposal) |
|---|---|---|---|
| Ids | up to 3 per route, 6 in all, each with its gate, vectors in every client and a verifier dispatch arm; more with the fee modes | 1 per route | 1 per route |
| Circuit | the mode's rows only: about 79 to about 1,000 bits | every mode's rows with selectors: about 1,440 bits (`360 + 1,000 + 79`) and the unused rows constrained to zero, a place for soundness errors | about 1,050 bits, always |
| Public words | the mode's | a mode word and every mode's words | `ρ_lo`, `T_lo`, `ρ_hi`, `T_hi`; no mode word in the proof |
| A new mode later | a new relation and id | a new id | none, if it is a setting of the four words |

The general pair, in the floor form, with 22-digit differences (`10^6·T_lo < 2^84`, sums below `2^86`):

```
row 13′   10^6·T + 10^6 − 1 = ρ_lo·N + 10^6·T_lo + Y,   Y ≥ 0        T ≥ ⌊ρ_lo·N / 10^6⌋ + T_lo
row 14′   ρ_hi·N + 10^6·T_hi = 10^6·T + Z,              Z ≥ 0        T ≤ ⌊(ρ_hi·N + 10^6·T_hi) / 10^6⌋
```

| Mode | `ρ_lo` | `T_lo` | `ρ_hi` | `T_hi` |
|---|---|---|---|---|
| T1 | `ρ` | 0 | `ρ` | 0 |
| T2 | `ρ_min` | 0 | `ρ_max`, or `10^6` when absent | 0, or `2^64 − 1` when absent |
| T3 | 0 | `T_min` | `10^6` | `2^64 − 1` |

Two rows of 88 digit bits and 21 carries of about 21 bits, about 1,050 witness bits [estimate], against 360 for a
relation that offers T1 only: about 700 bits more on a statement whose base is 981 (`R_TXM` at `M = 2`). The effect
on proof size and prover time is not measured; it is the number that decides between the columns. The combined
forms come free (`T ≥ ⌊ρ_lo·N / 10^6⌋ + T_lo`, a percentage floor with a fixed amount added); `max(⌊ρ·N / 10^6⌋, T_min)` does
not, and neither does a levy per quantity, which needs a hidden quantity witness; neither is proposed. The fee is
the same lower row on the fee leg: mode (c) is `(0, F_min)`, mode (d) is `(p_min, 0)` (§5.6), so one bound row,
used twice on the tax leg and once on the fee leg, carries the whole menu. The modes stay names in the token's
configuration and in the docs; the proof sees words.

**Fit.** No mode adds a leg, a ciphertext or a group: the bytes sent and stored differ by statement words only (up
to four, 128 B in a PQZL statement). For `R_NOTE_OUT_TAX` the same rows enter the circuit, and the fit of §6.7 does
not change class in any mode.

**The anonymity set.** The words are public, and each value is a class (§6.5). Chosen per token, they are one value
for every payment of the token and split nothing. Chosen per seller, they follow from the seller, who is public as
the recipient, so they split nothing more than the seller does. T1 with several rates on one token splits by rate
class (question 2, accepted); T2 with one pair of bounds does not, which is its gain over T1.

**Where the mode is chosen (owner 2026-12-22).** In the token's tax configuration beside the rates, under bit
23 `TAX` and the rate's notice rule, as the fee mode and its floors are token configuration (§5.6, §5.7). The other
choice, per seller beside the tax account in the bit-21 `MODERATE` mapping (§4.4), was not taken (question 31).

**Fee modes × tax modes.** A payment is one tax mode and one fee mode, both read from configuration by the
contract, neither chosen by the buyer beyond paying a relayer fee or not:

| | Fee (a) none | Fee (b) public fixed | Fee (c) hidden, floor `F_min` | Fee (d) hidden, floor `p_min` |
|---|---|---|---|---|
| Legs | 2 | 2 | 3 | 3 |
| Tax T1 to T3 | rows 13′–14′ | rows 13′–14′; the fee in row 7's public digits | rows 13′–14′ and the lower row on the fee leg | the same, with `minAmt > 0` |

Twelve combinations, two leg layouts, one relation per route under the proposal.

### 4.7 An optional `payNo`: telling the seller what the payment is for (owner 2026-12-22)

The owner asks whether a taxed confidential payment can carry an optional `payNo`, so that the seller knows which
order or invoice it settles. It can; the question is who else reads it. Ruled (owner 2026-12-22): `payId` is
optional; a hidden payment's `payNo` is hidden too, so a clear `payNo` is refused on these entries; the envelope
uses the seller's pool payment KEM key (revised the same day from "a new key attribute") and is stored in state; a second envelope to the tax account is optional and
off by default. The table keeps option 1 for the record.

**As built.** The public pay entries carry a `PayMeta` (`salt`, `payNo` up to 256 B, `save`, `schema`, `body`); their
`entryRef` is its commitment `metaPayId(PayMeta)`, salted with 32 random bytes (CTR-MTX-0003, its Change of
2026-11-10; CLI-SGN-0038). A clear `payNo` or a schema 1 or 2 body is not recommended and never refused; wallets
warn; schema 4 is the encrypted body, and its encryption is not specified (ARCH-POS-0017; `architecture.md`, the
four-condition test). A PQZ transfer's `entryRef` is another thing: `keccak256` over the token, `fromUA` and
`sendCounter` (`pq-zero-knowledge.md` line 1066), and the pool withdraw has no `fromUA`. So the taxed payment needs
its own word, called `payId` here: `payId = metaPayId(PayMeta)`.

**Binding, in every option.** `payId`, when given, is a public statement word; without one the word is zero, and a
real commitment is never zero. It is a word of `R_TX_TAX` and of `R_NOTE_OUT_TAX`, written by
the contract from the call, as `memoHash` is a header word today (CTR-PQZ-0023). The proof then covers it, and on
route (1) the buyer's signature does too: a relayer can neither swap nor strip it. No row and no witness is added.

| | 1. Public `payNo` (schema 1 or 2): refused (owner 2026-12-22) | 2. `payId` only, a salted commitment | 3. An encrypted envelope to the seller, beside `payId` |
|---|---|---|---|
| On chain | `payId` and the `PayMeta` in clear | `payId` (32 B) | `payId`, the envelope, and its hash `envHash` as a second statement word |
| How the seller learns `payNo` | reads the chain | off chain, from the buyer: `payNo` and the salt; it checks `metaPayId` against `payId` | decrypts the envelope (`salt`, `payNo`, body) and checks it against `payId` |
| The public learns | the document number, forever and searchable; with it, who pays which invoice | a random-looking word | the same word, that an envelope is present, and its length |
| The state learns | as the public | nothing, unless the seller or buyer hands it the preimage | nothing, or `payNo` if a second envelope goes to the tax account; it checks the same `payId`, so buyer and seller cannot show it another document |
| The relayer learns | as the public | the word | the word and the envelope bytes |
| Route (2), the buyer's anonymity | undone towards anyone who can map the document to a customer (the seller's books, the state, a leak); instalments under one `payNo` are linked | with a fresh salt the value links nothing; present or absent is a class; a repeated `payId` links payments (ARCH-POS-0017) | the same, and the envelope is a second class by its presence, and by its length unless padded to fixed sizes (§6.5) |
| Cost | up to 256 B of calldata and log data, as the public entries | one word | per envelope about 1.7 to 1.9 KB [estimate: an ML-KEM-1024 ciphertext of 1,568 B, a 16 B tag, the salt and a padded `payNo`]: about 0.11 to 0.12 M gas of calldata at the floor, and about 2.6 to 2.9 M state gas if stored (at about 1,530 per byte, §6.7) |

In every option the seller learns who the buyer is from its own order, once it matches `payNo`: that is the purpose,
and on route (2) it is the buyer's choice (§6.4).

**The key of option 3, against ARCH-POS-0013.** The seller acts on what it decrypts: it delivers, or not. The amount
leg is safe because rows 3 prove the ciphertext well-formed before the seller reads it. The envelope is not proven.
So:

- **Not under the seller's PQZ key.** That key is IND-CPA; a buyer-chosen ciphertext under it, followed by a visible
  action of the seller, is the decryption oracle the rule forbids (288 crafted queries recover the key).
- **Under a CCA-secure KEM key of the seller's UA**: ML-KEM with its FO transform, then an AEAD whose associated
  data is `payId`, the token and the seller's UA. A malformed envelope decrypts to a reject that depends on nothing
  secret; the seller treats it as "no envelope".
- **Which KEM key.** Not the sealed-opening holder key (opening tokens only, CTR-PQZ-0037 to 0041) and not the
  PqChat member key.
- **What exists (corrected 2026-12-22; the first text of this section said no general KEM key exists).** The
  registry specifies a payment KEM record, `UAPaymentKemRecord`, in ZAP-0054 of
  `docs/superpowers/specs/2026-11-30-zether-anonymity-contract.md`, "the one definition both designs use": per
  `(ua, family)`, scheme 1 (ML-KEM-1024 with X25519, a 1,601 B key), written by `setPaymentKemKey` under the UA's
  own signature, with versions written once and rotation by a new version, a seed path per family and version, and
  the views `paymentKemAt`, `paymentKemCount`, `paymentKemVersions`, `paymentKemLatest`. Its families are
  `zether-pool` (1) and `pqz-pool` (2); any registered UA may publish one. The UA-6 design
  (`docs/superpowers/specs/2026-10-20-ua6-encryption-key-attributes.md`) names the PQZ key as an attribute and no
  KEM key; the chat KEM key is CTR-UA-0032's separate record and is never a payment key.
- **Ruled (owner 2026-12-22): the envelope reuses the pool's payment KEM key.** It is sealed to the seller's
  existing `UAPaymentKemRecord` of family `pqz-pool` (ZAP-0054); a Zether token uses `zether-pool` (the Zether note). No new family,
  no new record type, no new registration. History, all of 2026-12-22: the owner first ruled "a new key attribute",
  then that it be a new family of the record (named `pay` in an earlier text of this note), and revised
  it the same day to reuse the pool family's key.
- **Domain separation.** The envelope's AEAD key is derived from the KEM shared secret under its own label, for
  example `scaas/pay-envelope/v1`, distinct from every label of the pool's deliveries and notes, with `payId`, the
  token and the seller's UA bound in. One KEM key, two purposes, never the same derived key, as HPKE separates uses
  by `info`. The envelope names the key version it was sealed to.
- **Accepted by the owner: one key, two exposures.** Whoever holds the KEM secret reads both the pool deliveries
  and the envelopes. That includes the holder of an exported view key of a tier that carries the KEM secret
  (PQP-0126, the view-key tiers); the wallet's notice before the export says so. A compromise of that one key exposes
  the pool notes it opens and the `payNo` of every envelope sealed to it.
- **The seller needs a published payment KEM version** of that family to be sent an envelope, the condition of a
  pool payment by UA; without one the entry refuses the envelope by name.
- **The spec to amend is ZAP-0054's** (and `contracts/accounts.md`, where the rule moves when built): the
  envelope as a second use of the record, and its label. The UA-6 key-attribute design is not touched.
- **Or prove the envelope in the relation.** That puts an encryption of up to 256 B and its key agreement into the
  circuit, far more than every tax row together. Not proposed.

**Storage: in state (owner 2026-12-22).** The envelope is kept in contract state, in the op blob, as the sender memo
is (CTR-PQZ-0023); "never lose ciphertext" (AGENTS.md) is thereby applied to it, though that rule is written for PQZ
and Zether ciphertexts. Cost: about 2.6 to 2.9 M state gas per envelope [estimate], against a few thousand as event
data.

**The second envelope (owner 2026-12-22): optional, off by default.** With it the tax account receives the same
`PayMeta` under its own KEM attribute and checks it against the same `payId`; it doubles the envelope's bytes and
gas. Where it is switched on (the token's tax configuration, or the payer) is the spec's to state.

**Erasure.** In option 2 deleting the salt off chain makes `payId` unlinkable for good (the four-condition test,
item 2). In option 3 the seller's key opens the envelope for as long as the key exists, so that erasure is gone for
payments that used it. This is a reason to keep option 3 an opt-in.

**The result (owner 2026-12-22).** A taxed confidential payment carries no payment reference, or `payId` alone
(option 2), or `payId` with an envelope to the seller (option 3), at the payer's choice; never a clear `payNo`.

**The public view and the pool's anonymity set.** Since `payId` is optional, three public classes exist: no
reference, `payId` only, `payId` with an envelope (four with the second envelope). On route (1) the buyer's UA is
public already, so the class says only that this buyer's payment settles a document. On route (2) the class does
not shrink the set of deposits the withdraw may come from, which is every admitted deposit of the token; it does
split the purchases: an observer can sort a seller's incoming payments by class, and a buyer who alone uses a rare
class with that seller is recognisable across its payments there. What limits it: wallets set one default per
token (the reference on, a fresh salt each time) so that most payments share a class, and the envelope is padded to
fixed sizes. Making `payId` mandatory would remove the class and was not chosen.

**ARCH-POS-0017 must be amended.** Its rule says a clear `payNo` is "not recommended and never refused by the
contracts". The owner narrows it for confidential payments. Proposed Change text for the spec to carry into
`docs/decisions/ARCH-POS-0017.md`:

> Change (owner 2026-12-22): on a confidential payment (PQZ `R_TX_TAX`, `R_NOTE_OUT_TAX`) the payment reference is
> hidden as the amount is. These entries take no clear `PayMeta`: only its commitment `payId`, optional, and an
> optional envelope encrypted to the payee's payment KEM key. A clear `payNo` or a schema 1 or 2 body cannot be
> given there. "Never refused" stands for the public pay entries. Status: SPECIFIED, not built.

"The entries take no clear field" is the form of the refusal: there is nothing to revert on, and nothing clear can
be attached later, since the statement word binds the call.

## 5. A minimum confidential amount

The owner adds (2026-12-22): an operation may require that the hidden amount sent is at least a public threshold
`minAmt`. Plain transfers do not need it; it belongs to the payment-with-tax operation (`R_TX_TAX`) or another named op.

### 5.1 The relation

Amounts are `< 2^64` by 16 base-16 digits (line 388, CTR-PQZ-0017 at line 903). The bound is on the **net `N`**: it
is what the seller receives and the tax base, and since `T = ⌊ρ·N / 10^6⌋` is fixed by `N`, a floor on `N` is a floor
`minAmt + ⌊ρ·minAmt / 10^6⌋` on `N + T`.

Two routes, both linear and both inside `R_TX_TAX`:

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
`R_TX_TAX` change: one relation, one `proofSystemId`, one gate, one audit round, with `ρ` and `minAmt` as two public
statement words. It must not become a second relation change later.

### 5.2 Where `minAmt` comes from

`minAmt` is **fixed at token creation and immutable** (owner 2026-12-22), like `minDecoyFee` (line 1136): a field of
the token's configuration set at `initialize`, 0 meaning no floor. The contract writes it into the statement of the
taxed payment; the payer supplies none, and a plain transfer does not read it. No setter, no governance bit, no
seller-supplied value.

Bounds: `minAmt < 2^64` by its 16 digits, and `minAmt ≤ maxShielded` (`≤ 2^62`, line 827), since a floor above the
shielded supply makes the operation unusable for everyone; `initialize` refuses it. It is in shielded units, before
`shieldScale`. It is independent of the public fees: `confidentialFee`, `verifierFee` and `decoyFee` are paid on top
and are not part of `N` (lines 863–869), so the existing condition `confidentialFee + verifierFeeMax + 8·minDecoyFee <
2^64` (line 904) is unchanged; the payer's balance must cover `N + T + F` and the public fees as today.

ABI shape under explicit parameters: one named field of the creation parameters in the `uint64` range, one view, one
named 32-byte statement word.

### 5.3 Leakage

The chain learns `N ≥ minAmt` for every taxed payment, by design, and with the rate `T ≥ ⌊ρ·minAmt / 10^6⌋`. The
bound is one-sided, so the rate class narrows nothing further.

The value is one per token and never changes, so it links nothing: every taxed payment of the token carries the same
word.

No party decrypts anything for another (ARCH-POS-0013): the payer proves a fact about its own plaintext.

### 5.4 What it does and does not do

It does: stop dust and spam credits on the taxed form (beside `minDecoyFee`); give a purchase floor; give a tax
threshold ("this form is for payments of at least `minAmt`").

It does not stop a payer splitting a payment to stay under a reporting threshold. A confidential maximum and a bound
on a payer's total per period are not wanted (owner 2026-12-22) and are not analysed.

### 5.5 Zether

Classical Zether proves the amount in `[0, 2^64)` by a Bulletproof on a commitment to it (`n_v = 64`, line 73). A
minimum is that proof on the commitment shifted by the public `minAmt·G`: the verifier does one more fixed-base
multiplication and addition, and the proof keeps its size, with the amount then bounded by `2^64 + minAmt` and the
balance's own range proof and `MAX_TOTAL_SHIELDED = 2^54` holding the top. Keeping both bounds as separate ranges adds
one 64-bit range to the aggregate [estimate, not measured]. It is a change to Zether's own statement and vectors, a
separate item from PQZ's.

### 5.6 The relayer fee: hidden with a fixed public minimum recommended, a hidden percentage as an option (owner 2026-12-22)

**The four modes (owner 2026-12-22).** The fee and the tax are one design: each is a menu of modes set in the
token's configuration, and a payment is one of each (the grid in §4.6). A payment carries one of:

| Mode | Legs and groups | Rows beyond the tax rows | Public sees | The relayer learns |
|---|---|---|---|---|
| (a) No relayer fee | seller and tax account, one group | none | that no fee is paid | nothing |
| (b) A public fixed fee: today's model | the same; no fee leg | none: the fee is in row 7's public digits `f` | the fee | the fee, before relaying |
| (c) A hidden fee above a fixed public floor `F_min` (recommended when the fee is to be hidden) | a third leg to the relayer, in its own group | row 12, about 79 witness bits [estimate], and the group's `u` | `F_min`, and that a hidden fee is paid | `F` after inclusion; nothing about `N` |
| (d) A hidden percentage above `p_min`: the opt-in variant of (c) | as (c) | row 11, about 500 witness bits [estimate]; `minAmt > 0` for a non-zero floor | `p_min`, and that a hidden fee is paid | `F` after inclusion, and `minAmt ≤ N ≤ 10^6·F / p_min` |

On an opening token the fee leg must be its own group (§4.5). On a registry-key token no seed is handed out, so the
fee leg could share the payment legs' randomness within the set's hint budget; the proposal is its own group there
too, one leg layout for both key classes at the price of one `u`. In every mode the relayer decides before relaying
on public words only: the fee in (b), `F_min` in (c), `⌈p_min·minAmt / 10^6⌉` in (d).

**Mode (c): a hidden fee with a fixed public minimum** (owner 2026-12-22): a fee ciphertext `F` to the
relayer's key, with `F ≥ F_min`, where `F_min` is a fixed amount and not a percentage of `N`.

- **The row.** `F − F_min ≥ 0` by a second 16-digit decomposition, as row 10 does for `N`:

  ```
  row 12   x[i] + φ[i] + k⁗[i−1] = d_F[i] + 16·k⁗[i],   i < 16,  φ = digits(F_min) public,  x[i] ∈ [0, 16),
           k⁗[−1] = k⁗[15] = 0,  k⁗[i] ∈ {0, 1}
           hence F = F_min + X with X ≥ 0
  ```

  64 digit bits and 15 carry bits, about 79 witness bits [estimate], against about 500 for the percentage row 11.
- **The legs.** `R_TX_TAX` has a third leg (the relayer) when a fee is present, and no fee leg at a fee of 0
  (question 22); the same in `R_NOTE_OUT_TAX`.
- **Where `F_min` lives.** In the token's configuration, a floor that can be changed, like `p_min` (question 23):
  the contract writes the value in force into the statement, a raise waits the notice period and a decrease applies
  at once (the same proposal), and the bit that holds the setter is open. `F_min < 2^64` and at most `maxShielded`.
- **How a relayer decides.** By the public `F_min` and a valid proof: it relays, or refuses, without decrypting
  anything (ARCH-POS-0013), and reads its fee after inclusion. A relayer may also relay with no check.
- **What it reveals.** The public learns that a hidden fee of at least `F_min` is paid. The relayer learns `F`, and
  nothing about `N`: the fee does not depend on the amount.
- **Its cost beside the relation.** The relayer needs a registered PQZ key; each fee is a credit in its queue and one
  unit of its `K_MAX`.

**Mode (b), today's public fee model, stays.** The payer-signed relay fee in the same token (`metatx.md` line
146), `confidentialFee` to the beneficiary and `verifierFee` up to `verifierFeeMax` on an `OFFCHAIN` token (lines
863–869), and in the pool the public fee bound in the withdraw's context word (the pool overview, line 155) are
unchanged and enter row 7 as the public digits `f`. A payment may use the public fee, the hidden fee, or neither.
The public fee adds nothing to the relation and shows the fee to everyone.

**What `minAmt` serves now.** Nothing for this form: the relayer's floor is `F_min`, whatever `N` is. `minAmt`
remains a dust floor on the taxed payment and on credits to a tax account, and the guarantee behind the percentage
opt-in below. A token with neither need creates with `minAmt = 0`.

**Mode (d): a hidden percentage.** `minAmt` was introduced for it (owner 2026-12-22): a token fee to the relayer
that is hidden and charged as a percentage. The rest of this section is the variant with the exact rate public;
§5.7 is the variant with the rate hidden above the token's floor `p_min`, which is the opt-in form.

**Construction.** The fee is one more proven share: `F = ⌊p·N / 10^6⌋` to the relayer's key, by the same rows as the
tax. `R_TX_TAX` is then "a net amount and percentage shares to named parties": per share a public rate word and a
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

**Who sets the rate.** In this exact-rate variant the payer could name `p`, a public word that a relayer accepts or
not. The owner's choice is the hidden rate above the token's floor `p_min` (§5.7), which replaces it. A fee of 0 stays valid, as every `mtx*` write is relayable with a fee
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

### 5.7 The opt-in form: a hidden rate above a public minimum (owner 2026-12-22)

The owner states: the relayer fee may be absent; when present it may be a percentage whose rate outsiders do not
learn, with an optional public minimum rate, for example at least 1 %. This is the opt-in form; the recommended form
is the hidden fee with the fixed floor `F_min` of §5.6. It applies to both routes of §6.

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

**No upper bound.** Nothing stops `F` above the floor: the buyer, as prover, picks it, up to its balance, and its
wallet shows it. No bound `p_max` (owner 2026-12-22, question 20).

**The relayer's guarantee without an oracle.** Before relaying the relayer has, from public words and a valid proof,
`F ≥ ⌈p_min·minAmt / 10^6⌉` (from `10^6·F ≥ p_min·N` and `N ≥ minAmt`). It decides on that alone (ARCH-POS-0013,
§5.6) and decrypts its own share after inclusion. It then knows `F` and the bounds `minAmt ≤ N ≤ 10^6·F / p_min`, an
interval and not the amount; it never learns the exact rate, because `N` is not encrypted to it.

**Where `p_min` comes from, against the fee model that exists.** Today a relay fee is an amount in the same token
that the payer signs (`metatx.md` line 146). A node whose fee rule for the token sets `convert = true` relays only
if that public amount, at the rule's `rate`, covers its quote of the gas, else `RELAY_FEE_REFUSED`; the rule also has
`min_amount` (`docs/node/job-api.md` lines 176–180, 250–267, NODE-JOB-0037; a pool job: `POOL_FEE_BELOW_QUOTE`, lines
854–860). That check is the relayer's own policy, not a rule of the protocol.

`p_min` is **a floor in the token's configuration, and it can be changed** (owner 2026-12-22). The contract writes
the value in force into the statement; the payer pays any `F` at or above it. `F_min` and `p_min` are changed by the holder of one new
governance bit, shared by both floors (owner 2026-12-22). (Ruled since, owner 2026-12-22: bit 33 is named
`RELAY_FEE_MIN`, [CTR-GOV-0035](../decisions/CTR-GOV-0035.md); `FEE_FLOOR`, here and below, is this note's proposed
name.) Proposal for the spec: bit 33 `FEE_FLOOR`, the first free
bit of the SCaaS band (bits 33–127 are free), valid on the PQZ kinds, a power with no scalar and no scope, any holder,
relayed as every `mtx*` write; the delay is the rate's rule (CTR-AS-0019), a raise after the factory's notice period and a decrease at
once, because a raise is what binds payers. A payment proved before a raise takes effect carries the old word and
is refused after it, as a rate change refuses today; the notice period is what lets wallets avoid that. The setter
is one entry with the named rate and the chain word, relayable, as `setTaxRate`.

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

**The public view of the cases.**

| Case | Public sees | The relayer learns after inclusion | Classes it makes in route (2) |
|---|---|---|---|
| (c) Fee hidden, fixed public floor (§5.6) | `F_min`, and that a hidden fee of at least that is paid | `F`; nothing about `N` | none inside a token: `F_min` is the token's |
| A variant of (d): exact rate public (§5.6) | `p` | `F`, so `N` within `10^6/p` units | one per value of `p` |
| (d) Rate hidden, public floor | `p_min`, and that `F ≥ ⌈p_min·minAmt / 10^6⌉` | `F`; `minAmt ≤ N ≤ 10^6·F / p_min` | none inside a token: `p_min` and `minAmt` are the token's |
| (c) or (d) with a floor of 0, leg present | that a hidden fee is paid | `F`; nothing about `N` beyond `minAmt` | the class of payments with a fee leg; the public floor is 0, so only a relayer without a fee policy relays it |
| (a) No fee, or (b) a public fixed fee: no fee leg | that there is no hidden fee; in (b) the fee | in (b) the fee | the class of payments without a fee leg; in (b) one per fee amount |

Fee present or absent is a public partition (accepted, owner 2026-12-22), and so are the values of the words. They
split payments into classes of look-alike payments; none of them narrows the deposits a payment may come
from. With `p_min` and `minAmt` set by the token, a wallet cannot mark its payments through them.

## 6. Two routes for one tax and fee rule: from the balance, or from the pool

The owner asks (2026-12-22) whether the tax payment can be anonymous, and answers that the pool is not required: the
buyer may pay **(1)** directly from its confidential balance, or **(2)** from the PQZ anonymity pool. The rule is the
same in both; only the proof system and what is visible differ. This is the PQZ pool only (ARCH-POS-0031); the Zether
pool is a separate design with its own proofs and is not analysed.

### 6.0 The rule, written once, and the two routes

**The rule.** Public words, all written by the contract: the tax rate `ρ`
(§4.1), the fee-rate floor `p_min` and the relayer (§5.7), the optional floor `minAmt` (§5), the tax account by the token's
mapping (§4.4), the fee floor `F_min` (§5.6). Hidden: the net `N` to the seller and `T = ⌊ρ·N / 10^6⌋` to the tax
account (tax mode T1; in modes T2 and T3 of §4.6 a `T` within the mode's public bounds, by its rows in place of rows 8–9,
or the general rows 13′–14′ for all three), with `N ≥ minAmt`; and, when a relayer fee is paid, a third leg `F` to the relayer with `F ≥ F_min`
(§5.6, recommended) or, on a token that opts in, `10^6·F ≥ p_min·N` (§5.7). No fee leg at a fee of 0. Rows 8–10
and row 12, or row 11 with the opt-in, over the base-16 digits of each amount.

| | Route (1): from the confidential balance | Route (2): from the pool |
|---|---|---|
| Relation | `R_TX_TAX`: `R_TXM`'s rows 1–7 and rows 8–11 | `R_NOTE_OUT_TAX`: `R_NOTE_OUT` (the hidden withdraw's step B) with two or three output ciphertexts and rows 8–11 (§6.2) |
| Proof system, id | PQZL (LNP22), its own `proofSystemId` | PQZH (Ligero), its own pool id beside `poolPsid` (§6.2; owner 2026-12-22, as proposed) |
| Authority | the buyer's UA signature and the proof | the proof of the spend secret; no UA signature |
| Relayer fee | modes (a) to (d) of §5.6 | the same four modes; (b) is the public fee in the withdraw's context word |
| Transactions | one debit | a deposit earlier (two transactions), then the withdraw in two steps |
| Proof size at `n2304-kmax4096` | between `R_TX` 46,670 B and op 7 `M = 4` 63,907 B (line 474, 479) [the taxed form not measured] | two legs 203,784 B, bound 207,688 B [measured, §6.8] |
| Gas class | an op 7 debit (4,464,033 contract gas at `M = 4`, line 2627, plus the precompile row and state gas) | each step near the calldata floor, 14–15 M (`verifier_rest_floor_gas`); the deposit 9.17 M and 13.5–14.8 M (ARCH-POS-0031) [estimate] |
| Public sees | the buyer's UA, the seller, the tax account, `ρ`, whether a hidden fee is paid and its floor (`F_min` or `p_min`), `minAmt`, time | the seller, the tax account, `ρ`, whether a hidden fee is paid and its floor (`F_min` or `p_min`), `minAmt`, time; not the buyer |
| Seller learns | `N` and the buyer's UA | `N`; the buyer only from its own order data |
| State learns | each `T`, the seller and the buyer's UA | each `T` and the seller; the buyer only with tracing on (§6.6) |
| Relayer learns | the public data and, after inclusion, its fee `F`; nothing about `N` with the fixed floor; a range for `N` with the percentage opt-in (accepted, question 14) | the same, without the buyer |
| Buyer's anonymity set | none: the UA is public (a person only through a KYC provider) | every admitted deposit of the token, less what §6.5 lists |
| Tax account (§4.4) | `taxAccountOf(S)`: the seller's entry, else the token's default | the same |

**Can one statement layout serve both?** The rule can be written once; the bytes cannot be the same. Both systems
already hold each amount as 16 digits in `[0, 16)` (the encryption rows need them), so rows 8–10, the rounding, the
order and meaning of the public words and the refusals are one definition. The statements differ in their own
encoding: a PQZL statement is 32-byte words in serialization v1, a pool statement is field words over `F_q`. So: one
"rule block" of named words in a fixed order, placed in each statement by that statement's word rule; one contract
library that reads the token's configuration and writes the block for both entries; one table of known answers
(`N, ρ, p, minAmt → T, F`, and the refusals; for the tax modes of §4.6 `T` is an input:
`N, T, ρ_lo, T_lo, ρ_hi, T_hi → accept or the named refusal`, with rows for each of T1 to T3 at its bounds, one
unit outside each, and the small `N` of §4.6's rounding finding) in `smartcontracts/vectors/` read by both provers and every client. Two
proof systems, two ids, one rule.

**Order.** Both routes are built before the freeze (owner 2026-12-22). Route (1) first: it needs no pool layer, it
is one PQZL relation, `R_TX_TAX`, with its gate and audit round, and it fixes the rule block. Route (2) is a new
relation beside `R_NOTE_OUT`, named `R_NOTE_OUT_TAX`: the taxed step B; step A is unchanged. It does not wait for the
pool's L3; the dependency runs the other way. Its change is in L0 to L2, which are built, and L3 (the signers)
builds on them, so it goes in before L3 writes its builders and vector rows.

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

**Cost [estimate; sizes measured since, §6.8].** The extra ciphertexts share the first one's `(r, e1)`, as `R_TXM`'s
legs do, within the hint budget of the set (`s_aud` legs per group). Each adds 16 linear rows, 16 digit ranges and an
`e2` range; the percentage rows add about 360 witness bits each and the floor 79. This is small beside the Merkle path
(32 hashes), the key chain and the first encryption. The limit is not the circuit but the transaction: a pool proof is
paid at the calldata floor of 64 gas per byte under the cap of 2^24. The merged form has no room (0.13 M); the taxed
form is two-step, its rows in step B's relation, the form kinds 12 and 13 use anyway. §6.7 gives the fit per number of
legs and groups: two legs fit, three legs in one group fit, three legs in two groups do not (§6.8).

**Place in the schedule.** `R_NOTE_OUT_TAX` touches L0 (the circuit, the statement, a new circuit id), L1 (the verify
and precompile row, its calibration) and L2 (the entry, the statement words, the tax account and rate reads), with
new vectors, the pool gate and an audit round. It cannot share a `proofSystemId` with `R_TX_TAX`: that one is a PQZL (LNP22) relation and this one a PQZH (Ligero)
circuit, and an id names one proof system with its transcript. So there are two ids, but the rows, the rounding and the statement words are one definition used by both (§6.0).

**The pool route's proof id.** Today every pool relation of a token runs under one id, the token's `poolPsid()`: the
node and the verifier build a verdict with it for step 2, the withdraws, step A, step B, the ragequit and the link
(`docs/node/job-api.md` lines 1260–1262, NODE-JOB-0022), and it is word 32 of every pool statement (the core spec,
line 278). The id is `keccak256` of a label per set and `hashMatrix` (`…/pqzh-pool/…/v1`), and its digest row in
`id-digests.json` covers, among others, the ordered statement layout of every relation tag; a change under an
existing label is refused, "bump the version" (PQP-0051, the verify spec lines 103–116). So:

| | `R_NOTE_OUT_TAX` under `poolPsid` | `R_NOTE_OUT_TAX` under its own pool id |
|---|---|---|
| What moves | the label goes to `v2`: the new tag's layout is in the digest row. Word 32 changes in every pool statement, so every pool relation's vectors, the contract's pinned ids and the node's and verifier's rows are regenerated, and the full pool gate runs for all of them | a second label and digest row holding only the new tag. The existing id, its statements, its vectors and L3's rows stay as they are |
| What is added | nothing beside the relation | one more generated id per set and matrix, one more view on the token, one more case where the id is chosen by entry (contract, node, verifier service, precompile dispatch), and the swapped-id refusals in the tests |
| Audit | every pool relation's statement changed again | the new relation and the dispatch |

**Proposal: its own pool id**, as `R_TX_TAX` has its own beside `R_TXM`'s and the split relation has
`PQZL_SPLIT_ID`. L0 to L2 have vectors and pins on `poolPsid` today and L3 is about to write its rows on it; a second
id costs one dispatch case and leaves all of that untouched. One point for the spec to settle: step A is unchanged
and stays under `poolPsid`, so the token must accept a taxed step B after an ordinary step A and bind the two by
what step A already commits to. [Read from the specs; no generator was run.]

### 6.3 Compliance: the association set

The withdraw proves that the note's label is in the set the provider publishes; under `CHAIN_DERIVED` the admission
is decided at the deposit's step 1 and the issuer may exclude a label by a governance call (ARCH-POS-0031). So a
taxed purchase from the pool proves "this money came from an admitted deposit" without naming it. The association
set gives the state exclusion of funds, not the buyer's name.

### 6.4 Route (2): who learns what

| Party | Learns | Does not learn |
|---|---|---|
| Public | that a taxed purchase was paid to `S` at a time; the tax account; `ρ`, whether a hidden fee is paid and its floor (`F_min` or `p_min`), `minAmt`, the public fee, the relayer, the root used | the buyer, the deposit spent, `N`, `T`, `F`; whether ten payments to `S` come from ten buyers or one |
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
- **`minAmt` and `p_min`.** Both are the token's, one value for every payment, so they split nothing.
- **`payId` and the envelope (§4.7).** `payId` is optional (owner 2026-12-22), so present or absent is a class, and
  the envelope a further one by its presence and, unpadded, its length. The classes sort purchases; they do not
  shrink the set of deposits. A clear `payNo` is refused there.
- **The tax mode and its words (§4.6).** Per token they split nothing; per seller they follow from the public
  seller. Mode T2 removes the rate-class split above.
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

### 6.7 `R_NOTE_OUT_TAX` in detail: fee modes, groups and fit (owner 2026-12-22)

Figures are at `n2304-kmax4096` from the pool's contract spec
(`docs/superpowers/specs/2026-11-30-pqz-anonymity-contract.md`, the fit table at lines 1245–1252, the block note at
1345–1348) and `smartcontracts/evm/test/vectors/pqz-pool-gas/n2304-kmax4096.json` (the `mtxPoolWithdrawStepB` rows).

**Step A and step B.** Step A (unchanged) spends the note and records a commitment `cw` to the amount withdrawn `w`,
the recipient and the public fee of step B, `feeB` (the contract spec, line 418). `R_NOTE_OUT` then proves that one
ciphertext to the recipient encrypts `w`. `R_NOTE_OUT_TAX` proves instead that `cw` opens to `w = N + T` (`+ F` with
a hidden fee), that the legs encrypt `N`, `T` and `F`, and rows 8–12 as the mode needs. The recipient of step A is
the seller; the contract reads the tax account for it.

**The four fee modes in the pool.**

| Mode | Legs of step B | Groups | Rows beyond the encryptions |
|---|---|---|---|
| (a) No relayer fee | seller, tax account | one | 8–9, 10 if `minAmt > 0` |
| (b) Public fixed fee | the same; the fee is `feeB`, paid from the note to whoever sends step B, as today | one | the same |
| (c) Hidden fee above `F_min` | seller, tax account, relayer | one on a registry-key token, two on an opening token | the same and row 12 |
| (d) Hidden percentage above `p_min` | as (c) | as (c) | the same and row 11 |

**Groups and randomness in the circuit.** `R_NOTE_OUT` has one leg; its auditor copy shares the leg's `(r, e1)`. The
sealed opening exists in the pool: a pool token may be an opening token, always `OFFCHAIN`, and step B then carries
the openings (the fit table's "opening token" figures). Kinds 12 and 13 use `CHAIN_DERIVED` and the two-step form
whatever their key class. So:

- On a **registry-key** token no seed is handed out. The legs of step B may share one `(r, e1)`: three legs with
  their auditor copies is exactly `s_aud = 3` at this set. One `u`.
- On an **opening** token the trust grouping of §4.5 applies: the seller and the tax account share a group and each
  gets its opening; the relayer's hidden fee is a second group with its own `u` and opening.

**Bytes per leg** (packed as stored and as sent, 46 bits per coefficient): a `u` is `36·64·46/8 = 13,248` B, a `v` is
`16·46/8 = 92` B (the op 1 bundle `16 + 13,248 + 2·92 + 32 = 13,480` B, line 1105). A leg in an existing group adds
92 B, 184 B with its auditor copy. A leg in a new group adds 13,340 B, 13,432 B with the copy. A sealed opening adds
about 1.6 to 1.7 KB [estimate: an ML-KEM-1024 ciphertext of 1,568 B, 32 B and the sealed seed].

**The fit.** Step B today: proof 202,856 B (the spike's of 2026-11-28; the transaction counts the bound, 206,248 B),
transaction 14,168,984 gas at the calldata floor, 14,590,872 in its dearest built form (an opening token with an
`mldsa65` verdict); state gas 21,514,860, about 1,530 per stored byte (20,410,200 for 13,340 B); regular and state
together 35,683,844 (the forge pin's 28,759,857 leaves the calldata out), and 61,418,052 on an opening token [derived,
§6.8]. The transaction cap is `2^24 = 16,777,216` (EIP-7825), and every added byte of calldata costs 64 gas at the
floor.

| Form | Added calldata and state bytes | Regular gas added at the floor | Room left for proof growth under `2^24` | State gas added | Regular + state |
|---|---|---|---|---|---|
| Step B today | — | — | 40,753 B (registry), 34,161 B (dearest form) | — | 35.7 M; opening token 61.4 M |
| 2 legs, one group (modes a, b) | 184 B | 11,776 | about 40,500 B / 33,900 B | about 0.28 M | about 29.1 M; opening token about 63 M with one more opening |
| 3 legs, one group (modes c, d, registry-key) | 368 B | 23,552 | about 40,300 B / 33,700 B | about 0.56 M | about 29.3 M |
| 3 legs, two groups (modes c, d, opening token) | 13,616 B and two more openings | about 1.1 M | about 17,000 B in the dearest form | about 26 M | about 87 M |

All rows but the first are [estimate], kept as the record and **replaced by §6.8**: bytes from the layout, gas at 64 per
calldata byte and 1,530 per stored byte; their last column left the calldata floor out.

**The tax modes** (§4.6) add no leg, no ciphertext and no group: up to four statement words, and between about 79
witness bits (T3) and about 1,050 bits (the general rows 13′–14′) in place of rows 8–9's 360 [estimate]. Every row of the table stands; the
proof growth it needs is circuit rows only and is unmeasured, like the rest.

**Verdict** (before the measurement; §6.8 confirms the first two points, and two groups do not fit).

- **Two legs fit** [estimate]: the added bytes are negligible, and the proof may grow by more than 30,000 B, far
  above what one more `v` row block and the tax rows should need. Modes (a) and (b) work in the pool on both key
  classes. On an opening token step B is already about 60.5 M of regular and state gas, so it needs a block above
  that, with or without tax.
- **Three legs in one group fit** [estimate] on a registry-key token: modes (c) and (d) cost 368 B and a few rows.
- **Three legs in two groups are not shown to fit.** A second `u` leaves about 17,000 B of proof growth in the
  dearest form, and the circuit gains a whole second `u = Aᵀr + e1` block with its ranges, the largest part of
  `R_NOTE_OUT` after the hashes. Its proof size is unknown. The state gas is about 26 M more, about 87 M with the
  regular gas, which no block under that holds (the inclusion rule is regular plus state within the block limit).
- **What that means.** On opening tokens the pool route offers modes (a) and (b) first: a public fee, which is the
  pool's fee today. A hidden fee there is one of: a separate third step for the fee leg (a second proof of step B's
  size, about 14 M regular and 21 M state gas for the fee alone); or measured first. Ruled in question 26.

**To measure before a spec fixes this** (the sizes are in §6.8; the verify cost waits for a calibration): the Ligero
proof size and the verify cost of `R_NOTE_OUT_TAX` with 2 legs and one group, 3 legs and one group, 3 legs and two
groups, for both hash matrices, with and without the openings; then the full transaction of each at the floor.

**Who learns what, per fee mode.** The seller learns `N`; the state `T`, the seller and so `N` (exactly on an
opening token, within `10^6/ρ` units otherwise); the buyer is hidden from all (§6.4). The relayer learns: (a)
nothing; (b) `feeB`, in public; (c) `F` after inclusion; (d) `F` and `minAmt ≤ N ≤ 10^6·F / p_min`.

**Partitions of the anonymity set, per fee mode.** The mode is public: the relation form and its words are in the
statement. Payments fall into classes: (a) and (b) without a fee leg, split in (b) by the public `feeB` as pool
withdraws are today; (c); (d). Inside a class nothing splits further, since `F_min`, `p_min` and `minAmt` are the
token's. A wallet that always uses the same mode as everyone else on the token loses nothing; a rare mode marks its
payments as a small class. None of this narrows which deposit a payment may come from.

### 6.8 `R_NOTE_OUT_TAX` measured (2026-12-22)

Sizes and counts at `n2304-kmax4096`, no timing. Code: `pqz-core/research/pool-spike/src/tax.rs` (the production pool
builder, gadgets, prover and verifier, with the bound rows as the draft of the taxed-payment spec writes them);
summary: `pqz-core/research/pool-spike/runs/2026-12-22-note-out-tax.txt`. Auditor on, Cauchy matrix; Poseidon2 has the
same rows. The baseline reproduces the recorded op 11: statement 55,856 B, bound 206,248 B (61 rows).

| Form | Rows [measured] | Constraint weights [measured] | Statement B [measured; the layout is the spike's] | One proof B [measured, verified] | Bound B [formula at the measured rows] |
|---|---|---|---|---|---|
| Step B today | 61 | 7,399 | 55,856 | 202,386 | 206,248 |
| 2 legs, one group | 63 | 7,549 | 74,928 | 203,784 | 207,688 |
| 3 legs, one group | 64 | 7,655 | 93,616 | 203,856 | 208,408 |
| 3 legs, two groups | 121 | 14,571 | 112,048 | 246,152 | 249,448 |

A row costs `t·6 = 720` B. A proof's own length varies by some thousand bytes with its opened columns, so the fit
takes the bound, as the contract spec does.

**The modes.** T1, T2 with and without `ρ_max`, T3 and both fee floors are settings of the public words: one circuit,
one size. A relation with fewer bound rows would save at most one Ligero row, 720 B: two legs take 62 rows with no
bound row, with T1's or with T3's alone, and 63 with the lower row alone or the general pair. With three legs a row
for `F_min` alone saves nothing in one group and one row in two. The general pair decides no form's fit.

**The fit** [derived: calldata = the padded bound, the packed ciphertexts, op 11's counted ABI of 1,444 B and 48 more
words for the taxed fields; no envelope]. Regular gas is the calldata floor, `15,000 + 64·B`. State gas is 1,530 per
stored byte, 183,600 per blob and 97,920 per new slot (at most two per further leg, one record word per blob). An
opening token carries its openings and an `mldsa65` verdict.

| Form at `n2304-kmax4096` | Key class | Calldata B | Stored B | Regular gas | Against `2^24` | State gas | Regular + state | Against 60 M |
|---|---|---|---|---|---|---|---|---|
| Step B today | registry | 221,156 | 13,621 | 14,168,984 | 2,608,232 under | 21,514,860 | 35,683,844 | fits |
| Step B today | opening | 227,748 | 30,165 | 14,590,872 | 2,186,344 under | 46,827,180 | 61,418,052 | **1,418,052 over** |
| 2 legs, one group | registry | 224,324 | 13,728 | 14,371,736 | 2,405,480 under | 21,972,330 | 36,344,066 | fits |
| 2 legs, one group | opening | 232,548 | 18,729 | 14,898,072 | 1,879,144 under | 29,623,860 | 44,521,932 | fits |
| 3 legs, one group | registry | 225,220 | 13,944 | 14,429,080 | 2,348,136 under | 22,498,650 | 36,927,730 | fits |
| 3 legs, two groups | registry | 279,524 | 27,192 | 17,904,536 | **1,127,320 over** | 43,051,140 | 60,955,676 | **955,676 over** |
| 3 legs, two groups | opening | 291,012 | 35,506 | 18,639,768 | **1,862,552 over** | 55,771,560 | 74,411,328 | **14,411,328 over** |

- **The precompile price** of a taxed form is unknown until a calibration. The floor stays the larger side up to a
  price of 9,435,284 (two legs) and 9,476,471 (three legs, one group) on a registry-key token, against 5,900,000 for
  today's row (`engine-pqz.json`) [derived with today's entry work, 1,110,000, and codec bound; the taxed entry's own
  work is not measured].
- **An envelope** (§4.7) of 1,936 B adds 124,928 regular and 2,974,320 state gas; one of 3,728 B adds 239,616 and
  5,716,080 [derived]. Two legs still fit both limits with two large ones.
- **Two legs on an opening token need a blob without placeholders.** Today's payout blob keeps op 1's layout and
  stores a zero `u_f` and `v_f`, 13,340 B, 20,410,200 of state gas; without them step B today would be about 41 M there.
  The taxed forms of the table leave them out, since the draft's blob record names each object. With them, two legs
  would be 64,932,132, over 60 M.
- **Two groups do not fit.** The second `u = Aᵀr + e1` adds 57 rows, 41,040 B. A registry-key token would need
  17,615 B less calldata, about 25 rows, an opening token 29,103 B, about 41.
- **Three legs in one group conflict with question 25**, which gives the fee leg its own group on registry-key tokens
  too. Ruled for the pool since (owner 2026-12-22): the fee leg shares the payment group there on registry-key tokens
  (question 25, second answer).

**The other sets** [derived from the circuit's counts at each set; owner 2026-12-22: noted only, they may run on
customer chains with their own limits]. Regular gas, then regular + state, each registry-key / opening:

- `n2048-kmax1024`: two legs 13,247,384 / 13,773,720, 31.4 M / 39.5 M, fit; two groups 16,782,232 (5,016 over `2^24`)
  / 17,517,464 (over), 52.1 M / 65.6 M. Three audited legs in one group are not admitted there: `S_AUD` is 2.
- `n2560-kmax16384`: two legs 16,200,600 / 16,726,936 (50,280 under `2^24`), 42.4 M / 50.6 M, fit without an envelope;
  three legs in one group 16,325,528, 43.1 M, fit; two groups 21,339,032 / 22,074,264, 72.9 M / 86.3 M, over both.
- `n2816-kmax65536`: no figure. The set has no PQZH and no pool hash, so it has no step B.

**Estimates this replaces.** Regular and state together for step B today was given as 28.76 M: that sum left the
calldata out. With the floor it is 35.68 M; so two legs are 36.3 M, not 29.1 M, and three legs in one group 36.9 M,
not 29.3 M. Two legs on an opening token are 44.5 M, not 63 M (the placeholders); three legs in two groups are
74.4 M, not 87 M. Two legs add 3,168 B of calldata, not 184 B (ABI words, padding and two proof rows). The proof bound
grows by 43,200 B with the second group, against the room of about 17,000 B estimated for it.

## 7. Options and recommendation

| Option | What it is | Enforces the rate | Core change |
|---|---|---|---|
| 1 | Contract-only scalar multiply | no; no tax at all (§3.3, §3.4) | none |
| 2 | `R_TXM` (the multi-recipient transfer, `mtxConfidentialTransfer`) with a fixed leg layout, the state as auditor (design D) | no; the state detects every wrong ratio, per payment, with the payer's UA | none |
| 3 | `R_TX_TAX` (the taxed payment, a new relation over `R_TXM`), rate from the token's allowed set and the seller's signed request, the tax account by the token's mapping (§4.4) | yes | one relation, §3.6 |

**Recommendation: option 3**, with the rate public and floor rounding as CTR-AS-0019, and the tax account under the
state's key: the token's default, or the address set for the seller (§4.4). It is the only option that answers the owner's objection on chain.
Option 2 needs no cryptographic work and can ship first if detection is enough for a pilot. Do not build option 1 for
tax. The tax is a menu of three modes in the token's configuration (§4.6): exact at a public rate (T1), hidden within
`ρ_min` and an optional `ρ_max` (T2), hidden above a fixed `T_min` (T3); T2 and T3
enforce a floor only, and only T1 enforces a rate class. A payment may carry `payId`, the salted commitment of its payment metadata, as a statement
word, so the seller can match it to an order, and with it an envelope encrypted to the seller under a new ML-KEM key
attribute of the UA, stored in state; never a clear `payNo` (§4.7, owner 2026-12-22). Proposal: one relation per route with one general pair of
bound rows, so the tax modes and the hidden fee modes are settings of public words and need no id each. The minimum amount (§5) rides in the same relation as row 10, the relayer fee is one of four modes (§5.6): none, today's public
fixed fee, a hidden leg above the fixed floor `F_min` (row 12), or the hidden percentage opt-in (§5.7). `R_TX_TAX` is
offered on sealed-opening tokens from the start, its legs grouped by trust (§4.5). The buyer pays by either route (§6.0, owner 2026-12-22):
route (1) from the balance is built first and fixes the rule; route (2) puts the same rows into the pool as `R_NOTE_OUT_TAX`,
in L0 to L2 before the pool's L3. Both are built before the freeze. For interest and same-token distributions use a public index over shares, with no change to PQZ. A scalar entry
is worth building only for an integer distribution in another token, and has no claimant today.

**The first answer.** "No relinearization" holds trivially: PQZ never multiplies two ciphertexts. "Re-derive the
noise bound" holds and is simpler than stated: charge `c` units; but the budget is small (`c ≤ K_MAX − 1`, margins of
3 % to 38 %) and a wrong charge mints. "The trust model does not change" holds, and is the reason the route fails for
tax: the product stays under the payer's or the seller's key. The answer missed division and rounding, the key, the
`2^64` bound on `c·m`, and the hidden change of supply.

## 8. Questions for the owner: all answered

Every question below is answered (owner 2026-12-22). "As proposed" means the proposal written in the entry is the
ruling. The list for the spec follows the questions.

1. **Does the state learn each purchase, or only a total per seller per period? Which tax account?** *Answered and
   closed (owner 2026-12-22, replacing the two earlier answers of that day): each token has one default tax account
   and a mapping seller UA → tax account, set by the holder of bit 21 `MODERATE`; tokens share nothing; when the
   mapping changes, a payment signed against the old account is refused and the buyer signs again, as with a rate
   change.* The contract reads the mapping and writes the account into the statement (§4.4). Under the state's key
   the state can read every `T`.
2. **Is the rate public, or hidden among {8 %, 10 %}?** *Answered (owner 2026-12-22): hiding the rate class is not
   needed.* The rate stays a public word (rows 8–9); only buyers at the same rate mix with one another. The
   selector-bit variant is dropped.
3. **Does the state learn the buyer's identity?** *Answered (owner 2026-12-22): tracing a buyer on order is an
   option, not a requirement.* Outside the pool the buyer's UA is public on every transfer. In the pool it is hidden
   and tracing is the token's auditor-link option (§6.6).
4. **Must the seller's declaration (output minus input tax) be computed on ciphertexts?** *Answered (owner 2026-12-22): as proposed: no
   declaration on ciphertexts.* PQZ refuses the
   subtraction. Under the state's key the state subtracts plaintexts it can read (§4.4). A "no" costs nothing.
5. **The base of the rate.** *Answered (owner 2026-12-22): on the net price. `T = ⌊ρ·N / 10^6⌋` and the buyer pays
   `N + T`.* The public `mtxPayWithTax` takes the rate on the gross; the two differ.
6. **Ruling O8** ("no confidential site has a tax leg", `asset-suite.md` lines 621–622, in CTR-AS-0018). *Answered
   (owner 2026-12-22): replaced, under one condition: a hidden transaction pays its tax hidden.* Proposed text for
   the spec, in place of that sentence: "A confidential payment carries tax only as a tax ciphertext proven in its
   own relation (`R_TX_TAX` from a confidential balance, `R_NOTE_OUT_TAX` from the pool), to the tax account the
   token gives for the payee. No confidential site has a public tax leg; `mtxPayWithTax` stays on public balances."
7. **The relation's name and id.** *Answered (owner 2026-12-22): the relation is `R_TX_TAX`, with its own
   `proofSystemId`, so `R_TXM`'s statements and vectors stay as they are.*
8. **Merchant flag.** *Answered (owner 2026-12-22): no merchant flag.* A seller may receive plain transfers; the
   control is the state's audit (§4.1 point 4).
9. **Should `R_TX_TAX` be offered on tokens with the sealed opening at first, or only on registry-key tokens?**
   *Answered (owner 2026-12-22): on sealed-opening tokens from the start, grouped by trust. The seller's leg and
   the tax account's leg share one group; the relayer's hidden-fee leg is its own group.* This replaces the earlier
   proposal "registry-key tokens only at first". It needs the multi-group form in `pqzl`, the mechanism that later
   enables `R_TXM` on opening tokens (§4.5).
10. **Is a minimum confidential amount wanted on the taxed payment, and on which amount?** *Answered (owner
    2026-12-22): an option, not always on; its intended use is a hidden percentage token fee to the relayer (§5.6);
    other uses are open.* On the net `N`, 79 witness bits [estimate], in the same relation change as `R_TX_TAX`.
11. **Who sets `minAmt`?** *Answered (owner 2026-12-22): fixed at token creation, immutable.*
12. **A confidential maximum.** *Answered (owner 2026-12-22): not wanted.*
13. **A bound on a payer's total per period.** *Answered (owner 2026-12-22): not wanted.*
14. **Hidden relayer fee: may the relayer learn a range for `N`?** *Answered (owner 2026-12-22): accepted.* Why it
    learns one: the relayer decrypts its own fee `F` after inclusion; the proof has shown `10^6·F ≥ p_min·N` and
    `N ≥ minAmt`, with `p_min` and `minAmt` public, so `minAmt ≤ N ≤ 10^6·F / p_min`. Example: `p_min` = 1 % and
    `F` = 500 give `N ≤ 50,000`. It learns neither `N` nor the rate the buyer chose. With the fixed floor `F_min`
    it learns nothing about `N`.
15. **Who names the fee rate?** *Answered (owner 2026-12-22): as proposed.* In mode (b) the payer names the public fee, as today;
    in the hidden modes, by questions 19 and 23: the floors `F_min` and `p_min` are the token's; the
    payer chooses `F` at or above the floor.
16. **Is the pool route wanted, and when?** *Answered (owner 2026-12-22): both routes are built before the freeze;
    the buyer may pay by either.* The pool route is a new relation `R_NOTE_OUT_TAX` beside `R_NOTE_OUT` (the taxed
    step B; step A unchanged). Its proof id (owner 2026-12-22, as proposed): its own pool id beside `poolPsid`, so the existing pool
    relations' statements and vectors and L3's rows stay untouched (§6.2). Fit: §6.7.
17. **Tracing per token or per group.** *Closed (owner 2026-12-22): the question was wrong as asked. Tokens share no
    tax account or configuration; tracing is per token, through the token's auditor link (§6.6).*
18. **Decoys on the taxed payment.** *Answered (owner 2026-12-22): no decoys.*
19. **The relayer fee.** *Answered (owner 2026-12-22): four modes. (a) no relayer fee; (b) a public fixed fee,
    today's model, no fee leg; (c) a hidden fee with a fixed public floor `F_min`, a fee leg in its own group;
    (d) as the opt-in variant of (c), a hidden percentage with `p_min`.* Row 12 for (c), about 79 witness bits
    [estimate]; row 11 for (d), about 500 [estimate] (§5.6, §5.7). `F_min` is a changeable floor in the token's
    configuration, as `p_min`; one governance bit changes both (question 23).
20. **Is an upper bound `p_max` on the fee wanted?** *Answered (owner 2026-12-22): as proposed: no `p_max`.* About 500 bits more [estimate]; it guards the buyer against a
    faulty wallet, not against the relayer.
21. **Gas and the hidden fee.** *Answered (owner 2026-12-22): the node's fee-quote check is not mandatory; a
    relayer's fee policy is its own option.* A relayer with a policy compares the public floor
    `⌈p_min·minAmt / 10^6⌉` with its quote and decrypts nothing; a relayer may also relay with no check. No public
    flat fee is added beside the hidden fee.
22. **Does every relayed payment carry a fee leg, also at a fee of 0?** *Answered (owner 2026-12-22): no. A payment
    with no relayer fee carries no fee leg and no ciphertext of 0; that "no fee" is then public is accepted.*
23. **Where `p_min` is set.** *Answered (owner 2026-12-22): a floor in the token's configuration, and it can be
    changed.* Who changes it (owner 2026-12-22): one new dedicated governance bit, shared by `F_min` and `p_min`.
    Proposal for the spec: bit 33 `FEE_FLOOR` (bits 33–127 of the SCaaS band are free); a raise after the factory's
    notice period, a decrease at once, as the tax rate (CTR-AS-0019, §5.7); a payment signed against a lower floor
    than the one in force is refused and signed again.

24. **On an opening token, may a relayer check its sealed opening before it relays?** *Answered (owner 2026-12-22): as proposed: no
    check before relaying.* The opening is not proven on
    chain. By ARCH-POS-0013 as written ("opens") it may not act on that check, so it relays on `F_min` and the proof
    and carries the risk of a credit with a bad opening. Allowing the check needs the owner's ruling (§4.5).
25. **The fee leg on registry-key tokens: its own group or the payment legs' group?** Its own group is one leg
    layout for both key classes and costs one more `u`; sharing saves it within the hint budget (§5.6). *Answered (owner 2026-12-22): as proposed:
    its own group.* That stands for `R_TX_TAX`, the payment from the balance.

    *Second answer, for the pool route after the measurement of §6.8 (owner 2026-12-22): on registry-key tokens the
    fee leg of `R_NOTE_OUT_TAX` shares the payment group*, on two conditions:
    - The token refuses two parties of one group with the same account or the same public key (payee, tax account,
      fee payee, auditor). Two legs under one key and one `r` at the same window reveal their digit difference to
      anyone (CTR-PQZ-0004, findings F-4 and R0-1). A payee therefore cannot relay its own payment under a hidden fee.
    - The cryptography review checks the hint margin: three audited legs are 96 hints on one `(r, e1)`, the most
      `s_aud = 3` allows at `n2304-kmax4096`, with dual − offset β about 453 against the 450 margin, a heuristic.

    What sharing adds: colluding payees pool their hints, and a leaked `r` opens the fee leg with the other two. The
    amounts of that one payment are exposed, no key and no balance.

26. **A hidden relayer fee in the pool on opening tokens.** It needs a second group in step B: about 13,616 B more,
    about 26 M more state gas, and a proof of unknown size with about 17,000 B of room [estimate] (§6.7). Options:
    modes (a) and (b) only there at first; the fee leg as a separate third step; or admit it after
    the measurement. *Answered (owner 2026-12-22): as proposed: modes (a) and (b) only, until measured.*
    Measured since: it does not fit today's limits (§6.8). *Ruled (owner 2026-12-22):* the fee leg keeps its own group,
    since a holder of the group's seed reads every leg of it. The form is specified and stays available: no form is
    removed for a chain's limit. The SDK and the node read the connected chain's limits at send time and refuse by
    name; modes (a) and (b) serve until a chain's limits admit it.

27. **Which tax modes are offered?** *Answered (owner 2026-12-22): several modes, as for the relayer fee, not one
    fixed mode.* Recorded as T1 exact percentage, T2 hidden within percentage bounds, T3 hidden above a fixed
    floor (§4.6); a fixed public amount was dropped by the owner. T1 is the only one that enforces a rate class on chain; T3 does not
    follow the price.
28. **Is `ρ_max` required, optional or absent?** *Answered (owner 2026-12-22): as proposed: optional.* It costs about 500 witness bits [estimate] and
    protects the buyer from an over-payment its own wallet already shows; it also bounds `N` from below for the
    state.
29. **Rounding at the lower bound: floor or ceiling?** `10^6·T ≥ ρ_min·N` as stated is a ceiling and, with `ρ_max`,
    leaves small amounts with no valid `T`. *Answered (owner 2026-12-22): as proposed.* The floor form `T ≥ ⌊ρ_min·N / 10^6⌋`, as CTR-AS-0019 and the
    exact mode (§4.6).
30. **One relation per route, or one per tax mode?** *Answered (owner 2026-12-22): as proposed.* One per route, with one general pair of bound rows
    and four public words (`ρ_lo`, `T_lo`, `ρ_hi`, `T_hi`), about 1,050 witness bits against 360 for T1 alone
    [estimate, unmeasured]; no id, gate and vector set per mode (§4.6). The proof size is still to be measured.
31. **Where is the tax mode chosen: per token, or per seller?** *Answered (owner 2026-12-22): as proposed.* Per token, in the tax configuration
    under bit 23 `TAX` with the rate's notice rule. The other choice: per seller, in the bit-21 `MODERATE` mapping
    beside the tax account (§4.4).
32. **An optional `payNo` on a taxed confidential payment (§4.7).** *Answered (owner 2026-12-22): `payId` is
    optional, not always present.* Present or absent is then a public class; the effect is in §4.7 and §6.5.
33. **Is a clear `payNo` offered on these entries?** *Answered (owner 2026-12-22): no. A hidden payment's `payNo`
    is hidden too; a clear `payNo` is refused on `R_TX_TAX` and `R_NOTE_OUT_TAX`.* This narrows ARCH-POS-0017's
    "never refused" for confidential payments; the spec amends that entry (Change text proposed in §4.7).
34. **The envelope's key.** *Answered (owner 2026-12-22, revised the same day): the envelope reuses the pool's
    payment KEM key, the seller's `UAPaymentKemRecord` of family `pqz-pool` (ZAP-0054); no new family, record type
    or registration.* The first answer was "a new UA key attribute", the second a new family of the record; the revision
    replaces both. The AEAD key has its own derivation label; that an exported view key carrying the KEM secret
    reads `payNo`, and that one compromise exposes pool notes and envelopes, is accepted (§4.7). The spec amends
    ZAP-0054's; the UA-6 design is not touched.
35. **Is the envelope kept in contract state?** *Answered (owner 2026-12-22): yes, like the sender memo.*
36. **A second envelope to the tax account?** *Answered (owner 2026-12-22): optional, off by default.*

### Ready for spec

**The decided design.**

- A taxed confidential payment is one relation per route: `R_TX_TAX` (PQZL, from the confidential balance) and
  `R_NOTE_OUT_TAX` (PQZH, the pool's taxed step B), each with its own proof id; both before the freeze, route (1)
  first.
- Legs: the net `N` to the seller and the tax `T` to the tax account, the rate on the net; an optional hidden fee
  leg `F` to the relayer. No decoys, no merchant flag, no maximum, no per-period bound, no ciphertext of 0.
- Tax modes, per token under bit 23 `TAX`: T1 exact, T2 hidden within `ρ_min` and an optional `ρ_max` (floor form),
  T3 hidden above `T_min`. One general pair of bound rows over four public words carries all three.
- Fee modes: (a) none, (b) public fixed, (c) hidden above `F_min`, (d) hidden above `p_min`; no `p_max`; the floors
  under one new governance bit (proposed: bit 33 `FEE_FLOOR`); a relayer's quote check is its own option.
- `minAmt`: optional, on `N`, fixed at token creation.
- Tax account: the token's default, or the seller's entry set by bit 21 `MODERATE`; a change refuses payments in
  flight. Tracing a pool buyer: the token's auditor link, optional. No declaration on ciphertexts.
- Sealed-opening tokens from the start: seller and tax account one group, the fee leg its own group (on
  registry-key tokens too); a relayer does not check its opening before relaying. In the pool on opening tokens:
  fee modes (a) and (b) only, until measured.
- Payment reference: an optional `payId` as a statement word; an optional envelope to the seller under a new ML-KEM
  pool payment KEM key (family `pqz-pool`, ZAP-0054; its own derivation label), stored in state; an optional second envelope to the tax account, off by default; no
  clear `payNo`.

**To measure first** (the pool sizes are in §6.8; prover time and `R_TX_TAX` are open). The Ligero proof size and prover
time of `R_NOTE_OUT_TAX` at each set, for two legs and for three legs in one group, against the room under `2^24`
(§6.7); the same for three legs in two groups before a hidden fee is admitted in the pool on opening tokens. For
`R_TX_TAX`: proof size and prover time with the general bound rows (about 1,050 witness bits [estimate]) and with the
multi-group form. Every figure for these in this note is an estimate. Timing and gas runs are asked for before they
start.

**Specs and decisions to amend.**

- CTR-AS-0018, ruling O8 (`asset-suite.md` lines 621–622): the replacement text of question 6.
- ARCH-POS-0017: the Change of §4.7 (no clear `payNo` on a confidential payment).
- ZAP-0054's payment KEM record (`docs/superpowers/specs/2026-11-30-zether-anonymity-contract.md`): the envelope
  as a second use of the pool family's key, and its derivation label (§4.7).
- CTR-PQZ-0039: several groups in one relation, one seed per group (§4.5).
- The pool specs (`docs/superpowers/specs/2026-11-30-pqz-anonymity*.md`): `R_NOTE_OUT_TAX` and its pool id beside
  `poolPsid` (§6.2).
- New entries: the fee-floor bit (CTR-GOV), the tax modes and the tax-account mapping (beside CTR-AS-0019 and
  CTR-GOV-0021), the two relations with their `proofSystemId`s, vectors in every client.

**Left to the spec, not to the owner.**

- The envelope's derivation label (`scaas/pay-envelope/v1` is an example) and what it binds; scheme 1 of the
  payment KEM record is ML-KEM-1024 with X25519, and it rotates by version.
- Where the second envelope is switched on: the token's tax configuration, or the payer.
- The number, name and holders of the fee-floor bit (bit 33 `FEE_FLOOR` is a proposal), and the kinds it is valid
  on.
- The envelope's AEAD, its padding sizes and its derivation labels.

All of it is `UNAUDITED` design; nothing here is built.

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
- `docs/decisions/ARCH-POS-0017.md` (business identifiers in clear), `CTR-MTX-0003.md` (the `PayMeta` commitment),
  `CTR-PQZ-0023.md` (the sender memo); `docs/architecture.md` (the four-condition test);
  `docs/clients/signers-clientkeys.md` (CLI-SGN-0038).
- `pqz-core/params/sets/<set>/set.toml` and `pqz_set.h`; `pqz-core/params/sets/README.md`.
