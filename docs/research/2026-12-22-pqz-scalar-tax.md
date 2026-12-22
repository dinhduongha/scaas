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
then grows by the existing homomorphic addition only.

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

Design B also answers the seller's declaration. Output tax minus input tax is a subtraction, which PQZ refuses on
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

## 6. Options and recommendation

| Option | What it is | Enforces the rate | Core change |
|---|---|---|---|
| 1 | Contract-only scalar multiply | no; no tax at all (§3.3, §3.4) | none |
| 2 | Op 7 with a fixed leg layout, the state as auditor (design D) | no; the state detects every wrong ratio, per payment, with the payer's UA | none |
| 3 | `R_TXT`, rate from the token's allowed set and the seller's signed request, tax account by design A or B | yes | one relation, §3.6 |

**Recommendation: option 3**, with the rate public and floor rounding as CTR-AS-0019; design B if the state should
see totals only, A if it should see every payment. It is the only option that answers the owner's objection on chain.
Option 2 needs no cryptographic work and can ship first if detection is enough for a pilot. Do not build option 1 for
tax. The minimum amount (§5) rides in the same relation as row 10. For interest and same-token distributions use a public index over shares, with no change to PQZ. A scalar entry
is worth building only for an integer distribution in another token, and has no claimant today.

**The first answer.** "No relinearization" holds trivially: PQZ never multiplies two ciphertexts. "Re-derive the
noise bound" holds and is simpler than stated: charge `c` units; but the budget is small (`c ≤ K_MAX − 1`, margins of
3 % to 38 %) and a wrong charge mints. "The trust model does not change" holds, and is the reason the route fails for
tax: the product stays under the payer's or the seller's key. The answer missed division and rounding, the key, the
`2^64` bound on `c·m`, and the hidden change of supply.

## 7. Open questions for the owner

1. **Does the state learn each purchase, or only a total per seller per period?** Each purchase: design A or D,
   simplest, the state can rebuild every `N` within ±`10^6/ρ` units. Totals only: design B, one more contract rule,
   and the state depends on the seller's remittance.
2. **Is the rate public, or hidden among {8 %, 10 %}?** Public: rows 8–9 as written, about 360 witness bits
   [estimate]. Hidden: a secret selector bit times the digits, 16 quadratic terms that LNP22 can carry, not designed
   and not sized; it hides one bit (the rate class) from the public, and the state and seller know it anyway.
3. **Does the state learn the buyer's identity?** Today the buyer's UA is public to everyone on every PQZ transfer.
   Hiding it means a taxed form of the pool, which is a second, larger design.
4. **Must the seller's declaration (output minus input tax) be computed on ciphertexts?** PQZ refuses the
   subtraction. Design B gives the net as an account balance; design A lets the state subtract plaintexts. A "no"
   costs nothing.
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
10. **Is a minimum confidential amount wanted on the taxed payment, and on which amount?** The net `N` (79 witness
    bits [estimate], §5.1) is the proposal; it must be decided with `R_TXT` so that there is one relation change.
11. **Who sets `minAmt`?** Immutable at creation, or the holder of bit 23 `TAX` with the rate's delay rule. A
    seller's own floor leaks the order or the price unless it comes from a few public tiers (§5.3).
12. **Is a confidential maximum wanted as well?** The same construction, another 79 bits [estimate]; the two publish
    an interval. It does not stop splitting below a reporting threshold.
13. **Is a bound on a payer's total per period wanted?** That is the control against splitting. It is a relation over
    the payer's past debits, not designed and not sized.

## 8. References

- `docs/contracts/pq-zero-knowledge.md`: §4.2–4.3 (encoding, noise), §7.2 (CTR-PQZ-0006), §7.4 (`R_TX`, `R_TXM`,
  CTR-PQZ-0005, CTR-PQZ-0026), §7.5 (burn and refresh), §7.9 (disclosure).
- `docs/contracts/asset-suite.md` §2.12 (CTR-AS-0018, CTR-AS-0019); `docs/decisions/CTR-GOV-0021.md` (bit 23 `TAX`).
- `docs/contracts/zether.md` (CTR-ZTH-0004, CTR-ZTH-0026, the BSGS limits).
- `docs/decisions/ARCH-POS-0013.md` (never a decryption oracle: none of the options decrypts for another party),
  `ARCH-POS-0018.md` (software path), `ARCH-POS-0004.md` (no market named: rates here are examples).
- `pqz-core/params/sets/<set>/set.toml` and `pqz_set.h`; `pqz-core/params/sets/README.md`.
