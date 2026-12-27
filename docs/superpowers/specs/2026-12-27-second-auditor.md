# A second auditor on a confidential payment: an optional third party with its own copy on chain

**Status:** SPECIFIED; nothing is built. **UNAUDITED**. Date 2026-12-27. The rules SAU-0001 to SAU-0080 are defined
here. Ruling: [CTR-GOV-0039](../../decisions/CTR-GOV-0039.md) (owner 2026-12-27). What the owner ruled and what is a
controller call the owner may override is listed in [§13](#13-what-is-ruled-and-what-is-a-controller-call--specified).
Background, the alternatives and the figures' sources: the research note
[2026-12-27-second-auditor.md](../../research/2026-12-27-second-auditor.md); this spec does not repeat its survey.

**Goal.** A payer may add to one confidential payment a **second auditor**: a third party (a bank, a law firm, another
organisation) that gets its own ciphertext of the paid amount on chain, proven equal to the payee's, so that it reads
that one payment from chain state with its own key and can act at once without waiting for the payer, the payee or the
token's auditor. It reads; it neither holds nor moves money.

**Names.** **A** the payer, **B** the payee, **the state's auditor** the one auditor a payment names today
([CTR-GOV-0037](../../decisions/CTR-GOV-0037.md)), **C** the second auditor. Zether and PQZ are two schemes: each has
its own sections, relations, ids, entries, tests and commits.

**What stays, byte for byte.** Every built payment with one auditor or none: its entries, selectors, typed structs and
typehashes, statements, relations, proofs, `proofSystemId` values, op numbers, stored forms and vectors. `auditorMode`,
the token's auditor list, the assignments, the check flag, the record and the readers of the state's auditor
([the auditor-by-sender spec](2026-12-24-auditor-by-sender.md)). A payment with C is a payment kind of its own, as the
taxed payment is: own entries, own forms, own ids. No built id accepts a form with C and no id of this spec accepts a
built form.

**What this reopens.** CTR-GOV-0037 rejected "a copy for the auditor of each side", and its rule ABS-0001 says there is
no payment with two auditors and no second copy. That sentence now holds for the built entries only. Still in force
from that ruling: one **state's** auditor per payment, taken from the token's list and checked as specified; C is not a
second auditor of the token, is never on its list, takes no assignment and no check flag, and gives the token no
coverage. The reason of the rejection (a ciphertext more and a changed statement) is met by new forms under new ids,
paid only by the payments that use them.

## 1. Scope and forms — SPECIFIED

| Form | Zether | PQZ |
|---|---|---|
| Payment to one payee | the transfer with C, one leg (§3) | the transfer with C, one leg; on an opening token the split form (§4) |
| Payment to several payees | the transfer with C, `M` legs | the transfer with C, `M` legs; not on an opening token, as op 7 today |
| Taxed payment to one payee | the taxed payment with C | the taxed payment with C |
| Payout from the anonymity pool | the hidden withdraw with C | the hidden payout with C, merged or in two steps, by the token's `poolWithdrawForm()` |

Out of this spec's first build, each refused by name until its own step ([§14](#14-open-questions-for-the-owner)): the
taxed payout from a pool with C; a pool deposit, a burn, an unshield or a public withdraw with C (they pay nobody
confidentially). Families other than EVM: [§10](#10-the-other-families--planned).

## 2. The rule (both schemes) — SPECIFIED

<a id="SAU-0001"></a>**SAU-0001 — C is optional, chosen by the payer per payment, and signed.** A payment with C
carries the named field `bytes32 secondAuditorUA` (a UA, never an address) and, on PQZ, `uint64
secondAuditorKeyVersion`, the version of C's key the copy was encrypted to. On a payment from a balance both are under
the payer's signature, direct and relayed, so no relayer and nobody who copies a pending call can change, add or strip
them ([SAU-0031](#SAU-0031)). On a pool payout, which nobody signs, they are fields of the struct whose hash is the
proof's `ctx` ([SAU-0033](#SAU-0033)). The contract does **not** check that C is the party A and B agreed on: the
agreement is off chain and the token cannot know it. C gives no consent on chain and is not enrolled anywhere.

<a id="SAU-0002"></a>**SAU-0002 — One C per payment.**

| Form | C's copies | Why |
|---|---|---|
| One payee | one, of the paid amount | — |
| Taxed | one, of the **payee's leg** (the net amount `N`) | the tax and a hidden fee are not the arbiter's matter; under a public rate the tax follows from `N`; one copy keeps the PQZ hint count inside what is accepted ([SAU-0021](#SAU-0021)) |
| Several payees | one **per leg, every leg**, all to the one C | a copy on some legs only would show in public which legs are real and which are decoys; one C per leg would need a key, a record and a hint budget per leg. A payer with two arbiters sends two payments, as a transfer under check flag 2 is split today |
| Pool payout | one, of the payout's credit | C learns the payee and the amount, not the payer ([SAU-0005](#SAU-0005)) |

On the payment to several payees C therefore reads every leg, decoys included, and knows which legs are real. On an
opening token C holds the seed of the payment's group and so also reads the tax leg of a taxed payment
([SAU-0023](#SAU-0023)); both are stated to the payer before it proves ([SAU-0040](#SAU-0040)).

<a id="SAU-0003"></a>**SAU-0003 — The table of modes.** "State's copy" is the auditor copy of today, with its list
checks; `A = 1` when it is present. A payment with C always has C's copy.

| `auditorMode` | State's copy | C | Entry |
|---|---|---|---|
| `NONE` | none | none | the built entries, unchanged |
| `NONE` | none | C | the entries of this spec, `A = 0`: C stands alone |
| `FULL` | required | none | the built entries, unchanged |
| `FULL` | required | C | this spec, `A = 1`; `A = 0` is refused as today's `FULL` rule refuses a missing copy |
| `OPTIONAL` | the payer's choice | none | the built entries, unchanged |
| `OPTIONAL` | present | C | this spec, `A = 1` |
| `OPTIONAL` | left out | C | this spec, `A = 0`: C stands alone, the opt-out visible as today |

- **C may stand alone.** C is the parties' matter and the state's copy the token's; neither implies the other. With
  `A = 1` every rule of the auditor-by-sender spec applies to the state's auditor unchanged (the list, the key
  version, the check flag, the record); with `A = 0` every auditor field of the state is 0.
- **An entry of this spec with `secondAuditorUA = 0` is refused** (`SecondAuditorRequired()`): a payment without C has
  one way in, the built entry.
- **On a pool payout** the state's copy follows the pool's own rule (the shared auditor of the recorded epoch whenever
  `auditorMode ≠ NONE`, [ABS-0009](2026-12-24-auditor-by-sender.md#ABS-0009)); C is added to that or stands alone on
  a `NONE` token.

<a id="SAU-0004"></a>**SAU-0004 — Who C may not be.** At the landing, before the proof is checked and before any state
change, from public state only, in this order after the built entry's own first step (on PQZ the pull of `shieldIn`):

1. `secondAuditorUA ≠ 0`, else `SecondAuditorRequired()`.
2. C holds a usable key of the token's scheme, class and scope: on Zether a registered Zether UA; on PQZ the checks a
   transfer makes on its state's auditor ([CTR-PQZ-0043](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0043): a key of
   the token's class and scope, on an opening token the opening KEM key of its record, `proven` where the registry has
   the `0x0142` verifier). Else `SecondAuditorKeyMissing(secondAuditorUA)`.
3. On PQZ, `secondAuditorKeyVersion` is the current version of that key, else `SecondAuditorKeyMoved(secondAuditorUA,
   signedVersion, currentVersion)`.
4. C is none of the payment's parties: the payer, any payee, the tax account, the fee payee, and with `A = 1` the state's auditor of this payment. Else `SecondAuditorAsParty(ua)`. On PQZ the key
   bytes are also pairwise distinct over all of these and C (`KeyReused(ua)`, the built `_distinct` rule widened by
   one key); on Zether the verifier compares the points themselves, so two UAs with one key are refused there
   ([SAU-0011](#SAU-0011)).

There is no check of C against the token's auditor list ([SAU-0006](#SAU-0006)). Then the state's auditor's checks of ABS-0001 when `A = 1`, then the proof. A refusal moves nothing, stores nothing,
holds nothing for later and decrypts nothing.

- **Why each equality is refused.** C equal to A or to B reads nothing they do not hold. C equal to the tax account,
  the fee payee or the state's auditor puts two ciphertexts under one key into one randomness group: on Zether under
  one `s` or one `t_j` their difference opens the difference of two amounts in public (review C0-1); on PQZ one key
  twice at one window cancels the mask (finding F-4,
  [CTR-PQZ-0004](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0004)). One rule for every party is simpler than the
  list of the pairs that are harmless.
- **This is a rule about keys in one payment, not about the list.** It names the state's auditor *of this payment*
  and the parties, nobody else.
- **Which refusal is final.** Steps 2 and 4 are not (the same bytes may land later while valid); only
  `SecondAuditorKeyMoved` with the signed version below the current one is, as ABS-0007 states for the state's
  auditor.

<a id="SAU-0006"></a>**SAU-0006 — An auditor on the token's list may be C; as C it is only C** (owner 2026-12-27).
No entry of this spec reads the token's auditor list for C, at the landing or in a pool's step A. The shared auditor
or an enrolled auditor may be named as C on any payment of which it is not the state's auditor: with the state's copy
left out (`OPTIONAL`), on a `NONE` token, or beside another listed auditor as the state's.

- **It receives C's copy as C.** The copy is found by C's own record word and C's own list
  ([SAU-0034](#SAU-0034)), in the role of second auditor, and never in the token's audit record: with `A = 0` the
  entry's audit words (`entryAuditorUA`, `entryAuditorMeta`) are not written, and with `A = 1` they name the state's
  auditor of the payment, which step 4 keeps distinct from C.
- **It counts for nothing of the token's audit.** C's copy is not the state's copy: `FULL` still refuses `A = 0`
  whoever C is; a check flag and an assignment are held against `auditorUA` alone; no list check, consent, delay or
  epoch applies to C; a disabled or replaced auditor may still be named as C.
- **The reader of the state's auditor is unchanged**, with its three required inputs (ABS-0008). An entry it is given
  with `A = 0` has no state's copy, as a payment that left the auditor out today.
- **One organisation in both roles reads through two readers,** and neither can take an entry for the other's:

| | Reader of the state's auditor | C's reader |
|---|---|---|
| Record it requires | the entry's audit words (ABS-0008) | `entrySecondAuditor[ref]` equal to its own UA, and `ref` in its own list (SAU-0040) |
| Copy it takes | the state's copy of the entry (PQZ `vAuditor`; Zether `C_aud_j`) | C's copy (PQZ `vSecondAuditor`; Zether `C_aud2_j`), at its own place in the stored form |
| Opening on an opening token | role 1, the built labels | role 2, the labels of SAU-0023 |
| Disclosure kind | `AUDITOR` | `SECOND_AUDITOR` (SAU-0050) |

  Each reader takes the role as part of what it is asked, reads only the copy of that role from the stored form by
  the entry's layout, and refuses an entry whose record of that role is absent or names another UA, before any
  secret is used. A copy cannot be moved from one place to the other: the proof binds each copy to its key at its
  place, and the two keys of one payment differ (step 4). So the same UA as the state's auditor of one payment and
  as C of another finds the first only through the audit record and the second only through C's list.

<a id="SAU-0005"></a>**SAU-0005 — Pool payouts: C is named in public, and the payer is told the cost.** A payout with
C publishes C's UA beside the public payee. This is a public mark on a payment whose payer is hidden:

- Against an observer who knows that A and B agreed on C (C itself, B, their counterparties, whoever reads the
  contract), the payout's anonymity set is no longer every admitted deposit but the payers known to use C with B,
  often one.
- Against every other observer the payouts split into two visible classes, with C and without, and the class with a
  given C is small.
- C learns the payee, the amount, the time and the payment reference when one is given. It does **not** learn the
  payer, and it gets no auditor link ([PQP-0029](2026-11-30-pqz-anonymity-contract.md#PQP-0029),
  [ZAP-0040](2026-11-30-zether-anonymity-core.md#ZAP-0040)): the link stays the state's auditor's alone. "A paid B"
  reaches C on a pool payout only through the reference ([SAU-0041](#SAU-0041)) or A's own word.

This departs from ABS-0009, which keeps every named auditor out of the pools for exactly this reason; the owner put
the payout with C in scope, so the cost is the payer's informed choice per payout and not a default. The wallet states
it before it proves and offers the private way: pay from the pool without C and hand C an opening
([§7](#7-disclosure--specified)). Hiding C would need a statement that keeps C's key secret; the contract could then
check nothing about C, C could find its payouts only by trying its key on ciphertexts made for others, which
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) forbids, and the PQZ relation would multiply two witnesses. It is
not designed.

## 3. Zether — SPECIFIED

<a id="SAU-0010"></a>**SAU-0010 — One relation, `Z_TX2`: the multi-recipient transfer with C's copy on every leg;
the payment to one payee is its `M = 1`.** `Z_TX2` is the multi-recipient relation of
[CTR-ZTH-0037](../../contracts/zether.md#CTR-ZTH-0037) (`…/v3/multi`) with, per leg `j`:

```text
C_out_j  = [v_j]G + [s]Y_tj                         (as built, the one shared s, D_out = [s]G)
C_aud_j  = [v_j]G + [t_j]Y_a      D_aud_j = [t_j]G   (as built; C_aud_j = O when A = 0)
C_aud2_j = [v_j]G + [t_j]Y_c                         (new: C's copy, the leg's own t_j, no second D)
```

- **Randomness.** C's copy of leg `j` reuses that leg's `t_j`, derived as built
  ([CTR-ZTH-0030](../../contracts/zether.md#CTR-ZTH-0030), tag `SCAAS-ZETHER-AUD-T-V1`, with the leg index). Within a
  leg the two copies are to two distinct keys under one randomness, the multi-recipient ElGamal setting; their
  difference is `[t_j](Y_a − Y_c)`, opened by nobody who lacks one of the two secrets. Across legs every `t_j`
  differs, so no two copies to one key share randomness and no pair cancels a mask. `D_aud_j` is published and
  non-zero in every form of `Z_TX2`, also with `A = 0`, where it is the randomness point of C's copy alone.
- **Statement.** The multi statement with `Y_c` after `Y_a` and `C_aud2_j` after `D_aud_j` in each leg, and one word
  `payId` ([SAU-0041](#SAU-0041)) after the header: `header(16 words) ‖ payId ‖ Y_f ‖ Y_a ‖ Y_c ‖ C_acc ‖ D_acc ‖
  D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j ‖ C_aud2_j)_j`. `Y_a = O` exactly when `A = 0`, and
  then every `C_aud_j = O`; a mix is refused.
- **Proof.** One more commitment `A_aud2_j = [k_vj]G + [k_tj]Y_c` per leg and one more verifier line
  `E6″_j: [z_vj]G + [z_tj]Y_c − [c]C_aud2_j − A_aud2_j`, sharing `z_vj` and `z_tj` with E6_j and E6′_j. No new
  response scalar. With `A = 0` the lines E6_j are skipped and E6′_j and E6″_j stay.
- **Why not the shared `s` for the one-payee form.** `C_aud2 = [v]G + [s]Y_c` under the single format's `s` is sound
  on the same grounds (distinct keys, each with a proof of possession) and one point cheaper. It is not built: it
  would be a second relation, verifier and entry for a saving of about 0.1 M regular and 0.4 M state gas
  ([§8](#8-gas-size-and-fit--specified)), on kinds with little size left. Recorded as the alternative.
- **Ids.** `proofSystemIdAud2 = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/aud2")`; op tag
  `keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1")`. The transcript absorbs the statement, so the tag and the id
  separate every challenge from the built forms'. The verifier of `Z_TX2` accepts no other id and no built verifier
  accepts this one.

<a id="SAU-0011"></a>**SAU-0011 — Keys: C by its UA, with a proof of possession, pairwise distinct.** `Y_c` is read
from the registry by `secondAuditorUA`, never passed as a key: a registered Zether UA has proved possession. Without
that, a key built from a party's (`Y_c = k·Y_tj`) lets whoever knows `k` read `v_j` from public points with no
secret. The verifier refuses, beside the built checks, `Y_c = O`, `Y_c = Y_f`, `Y_c = Y_tj` for any `j`, `Y_c = Y_a`,
`C_aud2_j = O`, `D_aud_j = O`, and two legs sharing `C_aud2` or `D_aud`. The token refuses the same on UAs first
([SAU-0004](#SAU-0004)).

<a id="SAU-0012"></a>**SAU-0012 — The taxed payment with C, `Z_TX_TAX2`.** `Z_TX_TAX`
([ZTX-0010](2026-12-22-zether-taxed-payment.md#ZTX-0010)) with `Y_c` in the statement and one copy `C_aud2_0 =
[N]G + [t_0]Y_c` on leg 0, the payee's. Legs 1 and 2 have none. The rule block, the range proofs and every other
line are unchanged; `payId` is already a block word. With `A = 0` leg 0 still publishes `D_aud_0`. Id
`keccak256("…/v3/tax/aud2")`, op tag `keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1")`. The key checks of SAU-0011
run over the payee, the tax account and the fee payee.

<a id="SAU-0013"></a>**SAU-0013 — The pool's hidden withdraw with C.** The credit of a hidden withdraw is proven by a
Σ link outside the pool's circuit ([ZAP-0065](2026-11-30-zether-anonymity-core.md#ZAP-0065)): `cW`, `dW` to the
payee, `cWa = [w]G + [t]Y_a`, `dWa = [t]G` to the auditor, tied to the circuit's value by the commitment `cCpW`. With
C the credit gains `cWa2 = [w]G + [t]Y_c` under the same `t`, the link one commitment and one line of the shape of
its auditor line, and the link's statement `Y_c`. The circuit, its public inputs' shape and its proving key do not
change. `dWa` is published and non-zero also with the state's copy absent. The link's challenge absorbs a new tag
`SCAAS-ZETHER-POOL-CREDIT-AUD2-V1`, `Y_c`, `cWa2` and `ctx`, and `ctx` is the hash of the withdraw struct that names
`secondAuditorUA` and `payId` ([SAU-0033](#SAU-0033)); so a credit link made for one C, or for none, verifies for no
other. Key checks as SAU-0011 over the payee and the state's auditor.

## 4. PQZ — SPECIFIED

<a id="SAU-0020"></a>**SAU-0020 — C's copy is one more `v` under the leg's `(r, e1)`.** For a leg `j` in randomness
group `g(j)` at place `w_j` in its group:

```text
v_{c,j}[i] = (pk_cᵀ r_{g(j)})[16·w_j + i] + e2_{c,j}[i] + Δ·d_{j,i},     i < 16
```

the row of the state's auditor's copy ([CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026), row 5) on
`pk_c`, with the same digits `d_j` as the payee's row 3, its own `e2_{c,j}` under the same norm, and the same window
rule. C's key and the state's auditor's are two keys, so the same window on both is no reuse; one key at two legs of a
group sits at two windows, as built. A group of its own for C is not used: one packed `u` is 13,248 B at
`n2304-kmax4096`, about 20 M state gas, against about 0.15 M for the copy.

<a id="SAU-0021"></a>**SAU-0021 — Hints: with both auditors a group holds `S_AUD2` legs, 1 / 2 / 2 / 2; no new
hint study.** Every key that receives a `v` under one `(r_g, e1_g)` adds 16 hints on it
([CTR-PQZ-0004](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0004)). The owner accepted, per set, `32·S_AUD` hints a
group: 64 / 96 / 128 / 128 at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536`.

| Form on a token without the opening | Reading keys per leg | Hints per group | Legs per group |
|---|---|---|---|
| transfer, C alone (`A = 0`) | payee, C | `32·s` | `S_AUD` = 2 / 3 / 4 / 4, as the built form with the auditor |
| transfer, both (`A = 1`) | payee, state's auditor, C | `48·s` | `S_AUD2` = 1 / 2 / 2 / 2: 48 / 96 / 96 / 96 hints |
| taxed, C alone | payee and tax account, C on the payee | 48 in the payment group | as built |
| taxed, both | payee and tax account, two state's copies, C on the payee | 80 in the payment group | inside 96 / 128 / 128; **over 64 at `n2048-kmax1024`** |
| pool payout, both | payee, state's auditor, C | 48 | one leg |

- Every count is at most a count already accepted for its set, and fewer hints are never weaker, so no row of
  `pqz-core/pqzl/params/anon/hints-s.txt` is added. A larger `S_AUD2` at the two large sets would need rows at 144
  and 192 hints, which do not exist; it is not asked for.
- `S_AUD2` is a generated constant of the set (`set.toml`, `gen_set.py`, `PqzSet.sol`, `pqz-stmt`), beside `S_AUD`.
  Adding it changes no existing constant, id or vector.
- **`n2048-kmax1024`, taxed with both auditors, is not generated**: 80 hints against the 64 accepted there. The
  prover, the statement decoder and the token refuse the form by name at that set (`OpUnsupported()` on chain); the
  taxed payment with C alone exists there. That set already lacks a pool form for the same reason
  ([PPX-0012](2026-12-22-pqz-pool-taxed-payment.md#PPX-0012)). Opening tokens are not concerned: they hand out the
  seed and do not rest on the hint assumption.
- The fee group of a taxed payment holds the fee payee and the state's copy only, as built.

<a id="SAU-0022"></a>**SAU-0022 — The transfer with C, `R_TXM2`, on a token without the opening.** `R_TXM`
([CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026)) with `M ∈ {1, 2, 4, 8}` legs, the row of
SAU-0020 for every leg, and groups of `s` legs with `s = S_AUD` when `A = 0` and `s = S_AUD2` when `A = 1`: `G = ⌈M /
s⌉`, `g(j) = ⌊j / s⌋`, `w_j = j mod s`, `v_f` in group 0. A form is `(M, A)`. The payment to one payee is `M = 1`.

- **Statement.** The op 7 statement with: its own op tag; the id of [SAU-0025](#SAU-0025); one word `payId` after
  the debit header; `pk_c` after `pk_a` (or after the legs' keys when `A = 0`); `v_{c,j}` after the state's copies.
  Header word 14 `auditorOn` is `A`. The decoder reads `(M, A)` from the words and then requires the exact length,
  as built.
- **Derivation.** `e2_{c,j}` is drawn from the group's stream after the state's auditor's copies, in leg order
  ([CTR-PQZ-0019](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)); nothing drawn before it moves, so the payee's
  and the state's ciphertexts of a build are the bytes they would be without C.
- **The equal-key guard.** `enc_multi` refuses any two equal keys of one statement, C's included, before any
  ciphertext leaves the wallet (the built KV-9 rule, widened by one key).

<a id="SAU-0023"></a>**SAU-0023 — On an opening token C is one more reader of the leg's seed.** Opening tokens run
split randomness ([CTR-PQZ-0038](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0038)): the sender's `v_f` under its
own `(r_f, e1_f)`, the leg under its own `(r, e1)` whose seed is sealed to each reader
([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)).

- **`R_TXS2`**, one payee only (`M = 1`; op 7 stays unsupported there): `R_TXS` with `pk_c` and `v_c` as SAU-0020 at
  window 0. Forms `(A)`.
- **A third sealed opening**, role 2, to C's opening KEM key: CTR-PQZ-0040's construction with `role = 2` in the
  coins and the `kek`, under new labels `SCAAS-PQZ-OPEN-AUD2-COINS-V1` and `SCAAS-PQZ-OPEN-AUD2-KEK-V1` for every
  opening of a payment with C, so no opening of a built payment is an opening here or the reverse. `memoHash` covers
  the three openings in blob order (payee, state's auditor when on, C).
- **The seal guard** is CTR-PQZ-0040's per credit with C added to the fingerprint (its UA, key hash, key version,
  opening KEM key hash and `P(v_c)`), in the same table as every other seed.
- **What C checks, without its PQZ secret:** it unseals the seed with its KEM key, re-derives the leg, re-encrypts
  and compares `u`, its own `v_c` and its own opening byte for byte; any failure is `unreadable` and for C the
  payment did not happen. With the seed it also checks the payee's part (the payee's `v` and the payee's opening are
  the seed's), which is what "B can spend it" means on such a token ([SAU-0042](#SAU-0042)).
- **What the others check.** The payee's holder check and the state's auditor's are unchanged in what decides them;
  neither depends on C's opening. A payer that seals junk to C makes a payment that B receives and C does not read:
  for C it is unpaid, and B, who sees C's entry in the list, cannot tell. B asks C, not the chain, whether C read it.

<a id="SAU-0024"></a>**SAU-0024 — The taxed payment with C, `R_TX_TAX2`.** `R_TX_TAX`
([PTX-0020](2026-12-22-pqz-taxed-payment.md#PTX-0020)) with `pk_c` and one copy `v_{c,N}` of the payee's leg at
window 0 of the payment group. Forms `(S, F, A)` as built, each with C. Nothing else of the relation changes: the
rule block, rows L, U, M and F, and the fee group.

- `S = 0`: the payment group gains one `v`; hints as SAU-0021.
- `S = 1`: C is a reader of the **payment group's** seed `seed_grp(1)`, by one more sealed opening under the labels
  of SAU-0023 with the leg index of [PTX-0022](2026-12-22-pqz-taxed-payment.md#PTX-0022). A holder of that seed
  reads both legs of the group, so C reads the tax too. C is no reader of the fee group.
- **The sealed reference** of an opening token ([PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016)) is under a key
  from `seed_grp(1)`, so C reads `payNo` there. Its `ctx` gains `secondAuditorUA` and its label becomes
  `SCAAS-PQZ-TAX-AUD2-PAYREF-V1`, so a reference of a built payment is none here.
- **The payment's seal guard** gains C in its fingerprint as in SAU-0023.
- No envelope is sealed to C on a token without the opening: C gets `payNo` and its salt off chain
  ([SAU-0041](#SAU-0041)).

<a id="SAU-0025"></a>**SAU-0025 — Ids, ops and domain separation.** Generated from `set.toml` by `gen_set.py`; no
hash is written by hand.

| Id | Label suffix | Serves | Refuses |
|---|---|---|---|
| `PQZL_AUD2_ID` | `…/aud2-v1` | `R_TXM2`; `R_TX_TAX2` with `S = 0`; C's disclosure ([SAU-0050](#SAU-0050)) | every built form |
| `PQZL_AUD2_SPLIT_ID` | `…/aud2-split-v1` | `R_TXS2`; `R_TX_TAX2` with `S = 1`; never on the precompile path, as `PQZL_SPLIT_ID` | every built form |
| `PQZH_POOL_AUD2_ID_MDS`, `…_P2` | `pqzh-pool-aud2/…/v1` | the pool payout with C ([SAU-0026](#SAU-0026)) | every built pool form |

- Ops: 18 the transfer with C (op tag `keccak256("SCAAS-PQZ-OP-TRANSFER-AUD2-V1")`), 19 the taxed payment with C
  (`…-TRANSFER-TAX-AUD2-V1`), 20 the pool's note-out with C (`…-POOL-NOTE-OUT-AUD2-V1`), 21 the pool's merged
  hidden withdraw with C (`…-POOL-WITHDRAW-HIDDEN-AUD2-V1`). Each has its own price row
  ([CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011)) and each form its own ABDLOP code, assigned by
  the generator and distinct from every existing code. `pqz-core/stmt`'s test that uses 18 as its unknown op moves
  to a free number.
- Every existing id refuses every form of this spec and each id above refuses every built form
  (`ProofSystemId`). The ids of a set are pairwise distinct. The built ids, statements, vectors and `id-digests.json`
  rows do not move ([CTR-PQZ-0009](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0009)).
- A token's `proofSystemId()` is unchanged. An entry of this spec uses the id of the token's opening flag, shown by
  the view `secondAuditorPsid()`; a pool entry `poolSecondAuditorPsid()`. On an `OFFCHAIN` token the verdict carries
  that id, passed to `requireVerdict` as the taxed entry passes the tax id
  ([PTX-0021](2026-12-22-pqz-taxed-payment.md#PTX-0021)).
- PQZL only for the payments from a balance, as the taxed payment; the pool's forms are PQZH, as the pool is.

<a id="SAU-0026"></a>**SAU-0026 — The pool's hidden payout with C.** The payout is a credit in the single transfer's
blob layout with `vAuditor`, proven inside the pool's circuit
([PQP-0027](2026-11-30-pqz-anonymity-contract.md#PQP-0027),
[PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028)). With C the note-out statement gains `pk_c` and `v_c`
(SAU-0020 at window 0 of the payout's `(r, e1)`) and the circuit the row that ties `v_c` to the payout's digits: a
new circuit form under the ids of SAU-0025, in both pool hashes. The merged withdraw (op 21) and step B (op 20) each
take it; step A's proof (op 9) is unchanged and only its `ctx` differs ([SAU-0033](#SAU-0033)). On an opening token
the payout gains C's sealed opening as SAU-0023. 48 hints with both auditors (SAU-0021).

<a id="SAU-0027"></a>**SAU-0027 — C's key: class, versions, rotation.** C's key is of the token's class and scope
([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)): the registry key on a `PRECOMPILE` token; the
shared `OFFCHAIN` key of the chain, with its opening KEM key, on a shared-key token; a key C registered for that one
token on an own-key token. A C without such a key cannot be named there (`SecondAuditorKeyMissing`); the payer's
wallet says which registration is missing. The payment binds the version it encrypted to and the record keeps it
([SAU-0034](#SAU-0034)); C rotates its key as any holder does, reads each entry with the secret of the recorded
version, and keeps old secrets for old entries. On Zether a key is a UA: a C that changes its key is another C.

## 5. Contracts (EVM) — SPECIFIED

<a id="SAU-0030"></a>**SAU-0030 — Entries: one per operation, named typed parameters, relayable.** On the Zether
kinds 2, 3, 10, 11 and the PQZ kinds 4, 5, 12, 13, each with its statement view. The names are controller calls.

| Operation | Zether | PQZ |
|---|---|---|
| transfer with C, `M ≥ 1` | `mtxConfidentialTransferSecondAuditor` | `mtxConfidentialTransferSecondAuditor` |
| taxed payment with C (kinds 10, 11; 12, 13) | `mtxConfidentialPayWithTaxSecondAuditor` | `mtxConfidentialPayWithTaxSecondAuditor` |
| pool, merged hidden payout with C | `mtxPoolWithdrawHiddenSecondAuditor` | `mtxPoolWithdrawHiddenSecondAuditor` |
| pool, step A and step B with C | — | `mtxPoolWithdrawStepASecondAuditor`, `mtxPoolWithdrawStepBSecondAuditor` |

- **Parameters.** Each entry takes the structs of its built twin's shape with the new named fields beside them, never
  inside a struct that another entry shares (`PqzTransferArgs`, `ZetherMulti` and the pool structs keep their
  typehashes): `bytes32 secondAuditorUA`; on PQZ `uint64 secondAuditorKeyVersion`; per leg C's copy (PQZ `bytes
  vSecondAuditor`; Zether `G1 cAud2`); on an opening token `PqzOpening openingSecondAuditor`; on the transfer and the
  pool payouts `bytes32 payId`; the state's auditor's three fields as on the built twin. A ciphertext, an opening, a
  key and a proof stay `bytes`; nothing else is packed.
- **The record mode** of the transfer (full record or commit-reveal) is a named field `uint8 recordMode` of the one
  entry, signed and folded into the binding as the built entries fold their mode, instead of a second entry per mode.
- **Relayable, fee 0 or more.** The transfer and the taxed entry have a UA-signed twin under the built fee rules of
  their one-auditor twins, and are on `mtxSelectors()` and `_uaAllowed` with their node rows
  ([SAU-0072](#SAU-0072)). The pool entries are as the built pool payouts: unsigned, bound by `ctx`, sent by anyone
  or by the named relayer.
- **Features.** No new feature bit and no setting: an entry exists on every token created from a release that has
  it, under the features its built twin needs (the taxed entry under bit 23, the pool entries under `pqzPool` or the
  Zether pool). Nothing deployed is upgraded; a token of an earlier release has no such entry.

<a id="SAU-0031"></a>**SAU-0031 — What the payer signs.**

- **PQZ.** A typed struct of its own per operation, `PqzSecondAuditorAuth` and `PqzTaxSecondAuditorAuth`: every word
  of `PqzAuth` (of `PqzTaxAuth`) in its order, then `bytes32 secondAuditorUA`, `uint64 secondAuditorKeyVersion`, and
  on the transfer `bytes32 payId` and `uint8 recordMode`. `PqzAuth` and `PqzTaxAuth` and their pins do not move. The
  statement binds `pk_c` and the copies through `bodyHash`, and `payId` as a statement word. A signature over one
  struct is none over another: the type strings differ, and `op`, `opTag` and `psid` are words of each.
- **Zether, relayed.** `secondAuditorUA` and `payId` are words of the typed envelope of the new entry
  (`UAZetherTransferSecondAuditor`, `UAZetherPayWithTaxSecondAuditor`), beside the state's `auditorUA` and
  `auditorCheck`. The proof binds `Y_c` and `payId` in the statement, so the envelope signer cannot swap them either;
  `auditorCheck` stays bound by the envelope alone, the limit ABS-0011 states.
- **Zether, direct.** `envelopeBinding` is ABS-0011's tagged digest of `(auditorUA, auditorCheck)` under a new tag
  `SCAAS-ZETHER-AUDITOR2-V1`, also with `A = 0` (both fields 0): a direct call of this entry never has binding 0, so
  no direct proof of a built entry is one here. `Y_c` and `payId` are bound by the statement.
- Every digest a client reproduces zeroes the unbound `relayer` and `feeRecipient` as `MetaTxLib.canon` does.

<a id="SAU-0032"></a>**SAU-0032 — Checks, in order.** The built twin's order with the steps of
[SAU-0004](#SAU-0004) placed where the state's auditor's checks stand today, before them; cheap first; every refusal
before the proof and before any state change. Named errors of this spec: `SecondAuditorRequired()`,
`SecondAuditorKeyMissing(bytes32)`, `SecondAuditorKeyMoved(bytes32, uint64, uint64)`, `SecondAuditorAsParty(bytes32)`,
`PoolStepForm()`; reused: `KeyReused`, `BadPayload` (a copy of the wrong length, a missing or surplus
opening), `OpUnsupported()` (several payees on an opening token; the form not generated at the set), and every
refusal of the built twin. On an `OFFCHAIN` token the verdict's checks are the built ones with the id of SAU-0025.

<a id="SAU-0033"></a>**SAU-0033 — Pool payouts bind C through `ctx`.** The structs of the new pool entries are the
built ones' fields plus `secondAuditorUA`, on PQZ `secondAuditorKeyVersion`, and `payId`; `ctx` is their
`hashStruct`, a public input of the pool's proof. So the spender fixed C when it proved, and nobody who sees the
pending payout can add, change or strip C.

- **Two steps (PQZ).** Step A with C runs the checks of SAU-0004 and records `secondAuditorUA` and the key version
  in the step-A record. Step B with C reads them from the record, loads C's key **at the recorded version**, as it
  loads the payee's, and repeats none of step A's checks: a change of C's key after step A
  cannot leave a spent note without its payout. Step B with C refuses a record made without C and the built step B
  refuses a record made with C (`PoolStepForm()`).
- The Zether link's challenge absorbs `ctx` ([SAU-0013](#SAU-0013)).

<a id="SAU-0034"></a>**SAU-0034 — Every ciphertext stays in contract state; the record names C.**

- **Ciphertexts.** C's copies and C's opening are stored in the entry's blob (PQZ) or record (Zether) in contract
  state, under the same storage mode as the state's auditor's copy of that entry, never as a hash with calldata or
  an event. The blob's `kv` tail gains C's key version (8 B).
- **Record.** One word per entry, `entrySecondAuditor[ref] = secondAuditorUA`, appended to the layout; written by
  every entry of this spec and by no other. `ref` is the entry reference of a payment from a balance and the
  payout's reference of the pool (on PQZ the payout credit's entry reference, on Zether the nullifier under which
  `poolCredit` answers).
- **The list per C, in state.** `secondAuditorEntries[secondAuditorUA]`: a count and one word per index holding
  `ref`, appended at each landing; a second list of the same shape for pool payouts. This is what lets C find its
  payments from state alone ([SAU-0035](#SAU-0035)). It costs one new slot and one count update per payment. A
  party that names C a million times pays for a million slots and C reads past them; the list is never trimmed.
- **Layout.** New words are appended after the last slot of each layout; the layout pins gain rows and no existing
  row moves.

<a id="SAU-0035"></a>**SAU-0035 — Views and events.**

- **Views** (state only, named fields): `secondAuditorOf(ref)` (the UA and, on PQZ, the key version);
  `secondAuditorEntryCount(secondAuditorUA)`, `secondAuditorEntryAt(secondAuditorUA, index)`, and the same pair for
  pool payouts; the copy itself through the built views of the entry (`pqzEntryBlob`, `transferEntry`, `poolCredit`
  and their twins for the new forms), which return C's copy and opening with the rest; `secondAuditorPsid()`,
  `poolSecondAuditorPsid()` on PQZ; one statement view per entry.
- **C finds its payments without an index:** read the count at a final block, read the new indexes, and for each
  `ref` the record and the copy, all by state reads under the node-list rule
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). No event and no indexer is needed or trusted.
- **Events** (an index aid; every value is also in state): the built twin's events, and `SecondAuditorNamed(bytes32
  indexed secondAuditorUA, bytes32 indexed ref, uint64 index, bool pool)`.

<a id="SAU-0036"></a>**SAU-0036 — Governance: a token cannot forbid C.** There is no switch, role or list for C.

- A payer can always prove one payment to anybody by an opening ([§7](#7-disclosure--specified)), so a ban would
  remove only the copy on chain, not the disclosure.
- A switch would give a role holder a say over a private agreement between A and B.
- The token's own audit is untouched: `FULL` still forces the state's copy on every payment, with or without C.
- The regulated layer's rules on the parties (frozen, listed, eligible, paused) apply to A and B as on the built
  twin. C is no party to the money and is not checked against them.

<a id="SAU-0037"></a>**SAU-0037 — Size.** The entries are declared in each kind's ABI and their bodies run in linked
external libraries, never behind a `fallback()` ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)). Measured today:
the pool modules of the regulated PQZ kinds have 65 and 51 B before their deploy line, and a declared forwarder costs
about 170 to 260 B, so no entry of this spec fits a pool module as it stands. The plan's first contract task measures
a probe (faces and modules with the entries as forwarders, library bodies as placeholders) and brings the numbers to
the owner with the levers that fit: bodies and checks moved into the linked libraries, or a body module of its own for
the entries of this spec, which is the owner's call
([CTR-TOK-0030](../../decisions/CTR-TOK-0030.md)). No `size-baseline/` row moves without its reason.

## 6. C's reader, ARCH-POS-0013 and what C may conclude — SPECIFIED

<a id="SAU-0040"></a>**SAU-0040 — C's reader acts only on a ciphertext that cannot ask a question about its key.**
C's action (a ship leaves port) is a public reaction to a decryption, exactly what
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) guards. For every scheme and class, C's reader (`ua-rs` and its
equals) takes as required inputs the token, `ref`, the record word and the copy, read from chain state at a **final**
block under the node-list rule for a read that feeds a decryption (a discovered node only under the majority option
with at least three nodes). It refuses, before any secret is used: an input not supplied; a record word that is
absent or not the reader's own UA; on PQZ a recorded key version it holds no secret for; an entry whose `ref` is not
in C's list in state. Nothing about the result is returned or signalled to the source of the bytes. There is no
bare-ciphertext entry.

| Scheme and key class | Why C may decrypt and act | The check that carries it |
|---|---|---|
| Zether | the proof verified on chain binds C's copy to the payee's amount; ElGamal has no key recovery by queries, and one rule holds for every scheme | the record and the list; the decryption bound of the amount as built |
| PQZ `registry` (`PRECOMPILE`) | the proof verified on chain shows `v_c` is a well-formed encryption, under C's recorded key version, of digits the payer knows; C's reaction tells the payer nothing it does not know | the record, the list and the key version |
| PQZ opening token (`offchain-shared`; `offchain-token` with the opening) | C never applies its PQZ secret: it decapsulates with its KEM key, outside the rule, re-encrypts from the seed and compares bytes ([SAU-0023](#SAU-0023)) | the holder check; `unreadable` is "not paid" |
| PQZ `offchain-token` without the opening | **not inside the rule; the rule's one excepted class.** The token's verifier, not a proof on chain, admitted `v_c`. A verifier that cheats can plant crafted copies, and C's public action answers each; 288 answers recover C's key of that token at `n2304-kmax4096` | C accepted it by registering a key for that token ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)); the loss is confined to that key: every amount encrypted to C in that token |

- **On the excepted class** the payer's wallet and C's tool both say so before use, and C's tool there acts only on
  an entry whose proof it has itself verified with `pqz-ffi` against the statement view: then the ciphertext is well
  formed whatever the verifier signed, and the exposure closes for that entry. This check is mandatory for an action
  and is the difference from a plain holder, who has no public reaction.
- **An `msig` as C.** Zether: C's key is a threshold key split off chain
  ([CTR-ZTH-0041](../../decisions/CTR-ZTH-0041.md)); a quorum decrypts only an entry that passed the reader's
  checks, and no member is given a decryption of anything else. PQZ: where an `msig` may hold a key of the token's
  class, the operator's wallet reads, as for any `msig` holder
  ([MOK-0011](2026-12-23-pqz-msig-opening-keys.md#MOK-0011)); a member that wants more than the operator's word asks
  for C's disclosure proof ([SAU-0050](#SAU-0050)). An `msig` is refused as a key holder on a shared-key token by
  the registry today, so it cannot be C there.
- **The payer is told, before it proves** (SDK and wallet): who C is and under which key version; that C's UA is
  public on the payment; on several payees that C reads every leg; on an opening token that C reads the tax leg; on a
  pool payout the cost of SAU-0005; on the excepted class the line above.

<a id="SAU-0041"></a>**SAU-0041 — The payment reference stays optional.** `payId` is the commitment of
[PTX-0010](2026-12-22-pqz-taxed-payment.md#PTX-0010) (`metaPayId` with a fresh salt, `save = false`), 0 when no
reference is given; no entry of this spec takes a clear `payNo`. It is a word of the statement and of what the payer
signs (of `ctx` on a pool payout), so nobody swaps or strips it. C learns `payNo` and the salt from the agreement or
from a party and checks them against the word; on an opening token's taxed payment C reads the sealed reference
(SAU-0024). The token does not require `payId` to be unique.

<a id="SAU-0042"></a>**SAU-0042 — What C can conclude, and what not.**

| C can conclude, from an entry in its list at a final block | On what it rests |
|---|---|
| the token, the payee, the amount, the block; the payer on a payment from a balance | the proof verified on chain (Zether, `PRECOMPILE`); the seed check (opening tokens); the token's verifier, or C's own verification of the proof (own-key token without the opening) |
| that the payee can spend the credit | the same proof; on an opening token C's check of the payee's part from the seed; the public state of the regulated layer at that block |
| the reference, when `payId ≠ 0` and C was given `payNo` and the salt | the commitment |

| C cannot conclude | Why, and what to do |
|---|---|
| that the payment belongs to a given deal, without a reference | two equal payments from A to B are the same to C. C counts each `ref` once; a deal that must be told apart carries a `payId` |
| that it is the C the parties agreed on | the token does not know the agreement. A payment that names another C, or none, is not in C's list; B sees in state which C a payment named, before it delivers |
| that it consented | anybody can name C. An entry obliges C to nothing |
| anything before finality | a payment in a block that is later replaced never happened. C acts on a final block of the chain, by that chain's own finality |
| who paid, on a pool payout | SAU-0005 |
| that nothing happened afterwards | a forced transfer, a freeze or a pause after the payment is public state C reads itself; an amount moved by force is not shown to C |
| that B was not paid, from an `unreadable` entry on an opening token | the payer may have sealed junk to C alone (SAU-0023). For C it is unpaid; the payer repeats nothing and opens it to C by a disclosure, or pays again |

## 7. Disclosure — SPECIFIED

<a id="SAU-0050"></a>**SAU-0050 — C can prove the amount of its own copy; every built opening stays.**

- **Zether.** A fifth opening kind, `SECOND_AUDITOR` (4): the equality proof of the `AUDITOR` kind with `K = Y_c`,
  `B = D_aud_j`, `M = C_aud2_j − [v]G` ([CTR-ZTH-0040](../../contracts/zether.md#CTR-ZTH-0040)); for a pool credit
  `B = dWa`, `M = cWa2 − [v]G`. The challenge already holds the kind byte, the leg and the statement points, so an
  opening of one kind verifies for no other. It is served by a new stateless `ZetherDisclosure` deployment named by
  each new release's `disclosure()`, which reads `secondAuditorOf(ref)` and C's key from the registry; the four built
  kinds answer byte for byte as today.
- **PQZ, a token without the opening.** A fourth kind, `SECOND_AUDITOR` (3): the `AUDITOR` relation `R_DR` on `pk_c`
  and `v_{c,j}` at the copy's window ([CTR-PQZ-0014](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0014)), under its
  own op tag `keccak256("SCAAS-PQZ-OP-DISCLOSE-AUDITOR2-V1")` and the id of SAU-0025; the contract loads `pk_c` at
  the recorded version from the registry, never from the opening.
- **PQZ, an opening token.** One kind as built, `SENDER_S`, proven by any holder of the leg's seed; C is one. It
  proves the encrypted amount, not receipt, as built.
- **Openings to C that need no second copy** stay as they are and are the cheap way where a party delivers the
  proof itself: the sender's `SENDER_CP` or `SENDER_S`, the recipient's `RECEIVER_X`, on any built payment.
- **The threshold key stays** the way to share the *state's* auditor among several organisations
  ([CTR-ZTH-0041](../../decisions/CTR-ZTH-0041.md)); it is no substitute for C, who must act alone and must not read
  the whole token, and C's own key may itself be a threshold key.

## 8. Gas, size and fit — SPECIFIED

<a id="SAU-0060"></a>**SAU-0060 — Estimates from the built tables; nothing is measured.** A transaction is included
only if its regular gas is at most 2^24 = 16,777,216 and regular plus state gas is at most the block limit
([ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)); 60 M is the reference block. State gas is 1,530 per stored byte
and 97,920 per new slot. Every payment with C adds the record word and the list word (two slots, about 0.2 M) and
one count update. Sources of the "today" column: the pins in `smartcontracts/evm/test/as/confidential/PqzTaxGas.t.sol`,
`test/vectors/sdk_gas/`, `test/vectors/pqz-pool-gas/`, `runs/2026-12-26-zether-gas-probe.txt`, and
[pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md) §9.3 and §9.6.

| Form with C | Today (its one-auditor twin), regular + state | C adds, about | Fit at 60 M |
|---|---|---|---|
| Zether, one payee (`M = 1`, full record) | 2.80 M + 3.82 M | one point (128 B), 3 MSM points, two slots: 0.05 M + 0.4 M | fits |
| Zether, eight payees, full record | 9.47 M + 25.07 M | eight points: 0.2 M + 1.8 M | fits; the built largest `M` per record mode to be measured again |
| Zether, taxed, dearest form | 7.48 M + 13.30 M | one point: 0.05 M + 0.4 M | fits |
| Zether, pool payout, dearest | 4.46 M + 7.44 M | one point and one link line: 0.05 M + 0.4 M | fits |
| PQZ `n2304-kmax4096`, one payee, `PRECOMPILE` | 9.17 M + 21.44 M | 100 B stored, two slots: 0.3 to 0.7 M + 0.35 M | fits |
| PQZ, one payee, opening token, both | 7.12 M + 47.22 M = 54.34 M | 1,748 B stored, two slots: 0.15 M + 2.87 M | about 57.4 M: fits, about 2.6 M left |
| PQZ, one payee, opening token, C alone | 51.54 M with no auditor | the same | about 54.6 M: fits |
| PQZ, taxed, no opening, no hidden fee, both | 7.70 M + 22.49 M | 0.3 M + 0.35 M | fits |
| PQZ, taxed, no opening, hidden fee, two envelopes, both | 10.32 M + 48.76 M = 59.09 M | 0.1 M + 0.35 M | about 59.5 M: fits by about 0.5 M |
| PQZ, taxed, opening token, no hidden fee, both | 7.41 M + 50.33 M = 57.74 M | 0.15 M + 2.87 M | **about 60.8 M: over 60 M** |
| PQZ, taxed, opening token, no hidden fee, C alone | 54.75 M with no auditor | the same | about 57.8 M: fits |
| PQZ, four payees, both | 8.70 M + 43.29 M (two groups) | four copies, still two groups: 0.4 M + 0.8 M | about 53.2 M: fits |
| PQZ, eight payees, both | 12.73 M + 65.66 M (three groups): over 60 M today | a fourth group, about 20.3 M, and eight copies | does not fit 60 M; the proof nears `MAX_PROOF` 98,304 B (80,289 B today, about 15,266 B more per group) |
| PQZ pool, step B, `PRECOMPILE` | 14,046,104 regular (the calldata floor), 21.5 M state | 128 B of calldata, the proof's growth, 0.35 M state | to measure; 2.7 M regular left |
| PQZ pool, merged hidden payout | 16,325,528 regular: 451,688 under 2^24 | the same; the room is about 7,000 B of calldata in all | **to measure; may not fit 2^24** |
| PQZ `n2560-kmax16384`, `n2816-kmax65536`, opening token | 63.40 M and 73.32 M today | the same bytes | over 60 M today; those sets are for larger blocks |

<a id="SAU-0061"></a>**SAU-0061 — A form that does not fit the connected chain is refused by name at send time,
never dropped from the build.** The fit is decided from the connected chain's own limits before proving
([PTX-0041](2026-12-22-pqz-taxed-payment.md#PTX-0041)); the node refuses what the chain cannot include
(`TX_EXCEEDS_CHAIN_LIMIT`). No form is disabled on a chain by this spec
([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). Two cases go to the owner with their measured numbers, as that
rule asks: the taxed payment on an opening token with both auditors at 60 M, and the merged pool payout against 2^24
([§14](#14-open-questions-for-the-owner)).

**What must be measured** (the plan's tasks; every pin old → new in its commit): each row above at the default set
through the isolated gas tests, relayed and direct; op 18 to 21 prices by calibration, which is asked for first (no
timing run beside other heavy work); the proofs' sizes of `R_TXM2` at `M = 8` and of the pool forms against
`MAX_PROOF` and `MAX_INPUT`; Zether's largest `M` per record mode with C; the size probe of SAU-0037; the deploy gas
of every changed or new module and library against 60 M.

## 9. The layers — SPECIFIED where a rule is given; L5 to L7 PLANNED

By [architecture.md §3.1](../../architecture.md#31-layers). EVM first.

| Layer | PQZ | Zether |
|---|---|---|
| L0 core | `pqz-core`: `S_AUD2` and the ids in `set.toml` and the generator; `pqz-stmt` encoders and decoders of `R_TXM2`, `R_TXS2`, `R_TX_TAX2`, the pool forms and C's disclosure; `pqzl` relation rows, prover, generic and specialised verifiers, the C oracle, wasm32; `pqzh` the pool circuit form; `pqz-ffi` encryption with C (the equal-key guard, the seal guard, the role-2 opening); vectors and negatives; the gate's relation counts | `zether-prover`: `Z_TX2`, `Z_TX_TAX2`, the pool's credit link with C, the opening kind, `t_j` reuse, request and reading layers; vectors |
| L1 verification | ops 18 to 21 in the precompile's decoder and price table; the Nethermind plugin's rows; the software path as for every op | the Solidity verifiers of the three forms on EIP-2537 |
| L2 contracts | §5: entries, checks, records, list, views, events, disclosure kind, pins | the same, and a new `ZetherDisclosure` |
| L3 signers | `ua-rs` signs the new structs, builds the payments, holds C's reader (SAU-0040) and C's disclosure; `clientkeys` reproduces every digest and vector; the other `ua-*` follow the vectors | the same |
| L4 SDK | [SAU-0070](#SAU-0070) | the same |
| L5 to L7 | PLANNED: [SAU-0071](#SAU-0071) | the same |
| Node | [SAU-0072](#SAU-0072) | the same |
| Verifier service | [SAU-0073](#SAU-0073) | none: Zether has no verifier service |
| Vectors, deploy, gas rows | [SAU-0074](#SAU-0074) | the same |

<a id="SAU-0070"></a>**SAU-0070 — SDK (L4).** One named option on the four payments: the second auditor's UA, absent
by default. With it the SDK calls the entry of this spec, takes C's key and its version in the
build read with the other keys (ARCH-POS-0015), refuses before proving what the contract would refuse (the steps of
SAU-0004, the form not generated at the set, several payees on an opening token) and what does not fit the chain
(SAU-0061), and returns the statements the payer must see (SAU-0040). After a refusal at the landing it reads and
builds again on the same nonce, zero sends in between, as OPL-0005 states for the state's auditor. For C: `list` (the
count and the new entries from state, from a given index) and `read` (one entry through the reader), and `disclose`.
No gas figure in code: the rows are data (SAU-0074).

<a id="SAU-0071"></a>**SAU-0071 — The payment request, the app cores, the CLI and the clients (PLANNED).** A payee
may name C in its payment request: an optional field `second_auditor` (a UA). A request without it signs today's
`PaymentRequest` type unchanged; a request with it signs a type of its own with the one further word, so no built
request vector moves. A wallet that pays such a request pre-selects that C and shows it; the payer may still decline,
and then pays without C or not at all, never with a C it did not see. A request that names no C leaves the choice to
the payer. One CLI command per SDK call and the binding rows; the screens of the app and the TUI. Each follows its
own spec once this one is ruled; nothing here depends on them.

<a id="SAU-0072"></a>**SAU-0072 — Node.** One `typed.rs` row per relayable entry and kind, with the same rows in
`guard.rs`, `mtxSelectors`, `_uaAllowed` and `selector_audit/`, both directions; the taxed row priced as its twin.
Job JSON in named fields, `secondAuditorUA`, `secondAuditorKeyVersion`, `payId` and `recordMode` among them; an
unknown field or an old hex form is refused by name. The refusals of SAU-0032 are reported by name; none but
`SecondAuditorKeyMoved` below the current version is final, so the node reports no such job `dead` while it is
valid. The pool entries follow the pool's rows
([NODE-JOB-0030](../../decisions/NODE-JOB-0030.md)). The index (NODE-IDX-0010) gains "entries of a second auditor"
as an aid; C needs no index (SAU-0035). The node never chooses C and never decrypts.

<a id="SAU-0073"></a>**SAU-0073 — Verifier service (PQZ, `OFFCHAIN` tokens).** One request-map row per entry
([VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003)): ops 18 and 19 in class `transfer` with `pqzAuth` as the new
auth structs and the id of `secondAuditorPsid()`; ops 20 and 21 in class `poolNoteOut` with `poolSecondAuditorPsid()`;
C's disclosure in class `disclose`. The accepted statement lengths gain the new forms (VS-0005). The key check of
every key a statement names covers C's (VS-0018), read with its version; `secondAuditorUA` and the version are named
inputs. It refuses what the contract refuses, by the same names. A verdict under one id is none under another.

<a id="SAU-0074"></a>**SAU-0074 — Vectors, deployment and gas rows.** Known answers are generated, then checked, and
read by every language: `smartcontracts/vectors/pqz/<set>/` and `pqz-pool/<set>/` (statements, proofs, openings with
role 2, the seal guard's fingerprints, `id-digests.json` rows of the new ids), `zether/` and `zether-pool/`,
`typed/typed_ops.json` (the new structs, with a non-zero unbound `relayer` and `feeRecipient`). No existing row
changes; a check proves the existing files byte-identical. Deployment: the new libraries and any new module enter the
link closure, the env pins and the catalogue as a new release of each kind; every deployed contract is verified on
the chain's explorer. Gas rows: one measured row per entry and form in `test/vectors/sdk_gas/`, the SDK's reference
table and the per-chain fit table; the deploy's fit rows for the pool forms.

## 10. The other families — PLANNED

Confidential kinds are built on EVM only. The rule is one on every chain: a family that takes Zether or PQZ takes
this spec in the same round as its confidential kinds, bottom-up (its L0 and L1 means first: the curve or lattice
host functions or the software path, then its contract, then its signer rows, then the SDK; no node work for a
family whose lower layers are missing), with the same checks, refusals, records, list and reader conditions, and its
own entry and storage names. Soroban's Zether is specified and not built; it gains `Z_TX2` when it is. No family is
split off by chain kind, and none has a second-auditor rule of its own.

## 11. Tests by property — SPECIFIED

<a id="SAU-0080"></a>**SAU-0080 — Tests a plan must name.** Each negative beside its positive control, one change
at a time; PQZ and Zether each have their own; mutants through `scripts/mutant_guard.py`.

1. **Nothing built moves.** Every existing typehash, selector, statement, proof, vector file, id digest, storage row
   and gas pin is byte-identical before and after; the generators' `--check` on the existing files; a built entry on
   a token of the new release behaves as on the old.
2. **Separation, both directions.** Each form of this spec under each built id and each built form under each new
   id: refused. A signature over `PqzAuth` at the new entry and one over the new struct at the built entry: refused.
   A Zether direct proof of a built entry at the new entry, and the reverse: refused. A verdict, an opening, a sealed
   reference, a pool credit link and a disclosure of one kind presented as the other: refused. Mutant: a decoder
   that accepts a new form under a built id turns a case red.
3. **Equality of amounts.** For every form and set: a valid proof; a witness whose C copy holds another amount than
   the payee's has no accepting proof, through the honest prover's refusal and through a test-hook prover that skips
   the witness check; the same through the C oracle, wasm32, the generic and the specialised verifier. Zether:
   `C_aud2_j` of another amount fails E6″_j alone. Mutants: E6″ dropped; row SAU-0020 bound to another leg's digits;
   the window constant changed.
4. **Randomness.** Zether: no two copies to one key under one randomness in any form (a structural test over the
   built statement); `D_aud_j` non-zero with `A = 0`. PQZ: groups of `S_AUD2` with both and `S_AUD` with C alone at
   each set; the hint count of every generated form at most `32·S_AUD` (a test over the generator's forms, which
   fails if a form is added past it); the taxed form with both not generated at `n2048-kmax1024`; `enc_multi`
   refuses C's key equal to any other key.
5. **Who C may not be.** C equal to the payer, each payee, the tax account, the fee payee, the state's auditor of the payment: one case each, refused by its name with
   zero state written (a storage diff), the control being the same payment with a fresh C. The same key bytes under
   another UA (PQZ): `KeyReused`. **A listed auditor as C** (the shared one and an enrolled one, also a disabled one): lands with `A = 0` and beside another state's auditor; writes C's record and list and no audit word; on a `FULL` token `A = 0` is still refused; under check flag 1 or 2 only `auditorUA` is held against the assignment; no list word is read for C (a storage-access check). One UA as the state's auditor of one entry and C of another: each reader reads its own and refuses the other's before its secret is used, the copies swapped by a harness included. The Zether verifier's point checks each alone, with the token's check removed by a
   harness. Mutants: each check dropped lands its case.
6. **C's key.** No key of the class; a key of another class or scope; no opening KEM key on an opening token; an
   unproven key where the registry has the verifier; a key rotated between signing and landing
   (`SecondAuditorKeyMoved`, final below the current version, landable above it); the control accepted.
7. **The signed fields.** Relayed and direct: a relayer, and a third party copying a pending direct call, changing
   or stripping `secondAuditorUA`, the key version, `payId` or `recordMode`: each refused; `secondAuditorUA = 0`
   refused; with a non-zero unbound `relayer` and `feeRecipient` every client reproduces the digest. Pool: the same
   fields changed in a pending payout fail the proof; step B without C on a step-A record with C and the reverse
   refused. Mutant: `ctx` built without `secondAuditorUA` lands a swapped C.
8. **Modes.** Every row of SAU-0003 on a token of each mode, lands or is refused as the table says; `FULL` with
   `A = 0` refused; with `A = 1` every test of the auditor-by-sender spec's list, version and flag still passes at
   the new entry.
9. **Record, list and views.** Every landing writes the record word and appends to C's list exactly once; no built
   entry writes either; the count and the indexes are dense and in landing order; C's copy and opening are read
   back from state alone after the transaction's calldata and logs are discarded (never lose ciphertext); the
   layout pins.
10. **C's reader.** It decrypts the entries recorded to it; it refuses, before its secret is used (a spy on the key
    object): an entry of another C, an absent record, a `ref` not in its list, an unknown key version, an input not
    supplied; on an opening token it uses no PQZ secret at all, returns `unreadable` alike for a junk opening, a
    seed that does not give `u` and an opening that does not re-seal, and reports the payee's part separately; on an
    own-key token without the opening it refuses to return a result for an action until the proof verified locally.
    A reader that takes a ciphertext from the caller, or the current key in place of the recorded version, turns a
    case red.
11. **Disclosure.** C's proof verifies for its amount and no other, for its leg and no other, under its kind and no
    other; the built kinds unchanged; on an opening token `SENDER_S` by C from its seed.
12. **Finality of refusals and the node.** After each non-final refusal, state flipped back, the signed bytes land;
    after the rebuilt payment landed on the same nonce they do not; the node reports none of them `dead` while
    valid; allow-lists equal on both sides, both directions.
13. **Fit.** Each form at each chain profile: fits and lands, or is refused by name before proving and by the node;
    no form is silently absent.
14. **Verifier service.** A payment with C passes with C's key at its version; refused with another key or version;
    a verdict of a built id refused at the new entry.
15. **Pins.** Typehashes, selectors, storage layout, link closure, size gate, op prices, vectors read by every
    client.

## 12. Threats

| Threat | Answer |
|---|---|
| A relayer or a copier swaps, adds or strips C | the payer's signature and the statement (SAU-0031); `ctx` on a pool payout (SAU-0033) |
| A payment of one kind is replayed as another | ids, op tags, type strings, binding tags, labels, each new and each refused by the other side (SAU-0025, SAU-0031, test 2) |
| Two copies cancel a mask | distinct keys, per-leg `t_j`, windows, the hint bound (SAU-0010, SAU-0011, SAU-0020, SAU-0021) |
| A rogue key for C built from a party's key | C by UA with a proof of possession (SAU-0011); on PQZ `proven` where the registry has the verifier |
| C's action used as a decryption oracle | SAU-0040; the excepted class stated, with C's own verification of the proof before an action |
| The payer names a C that B did not agree to, or none | public state: B reads which C a payment named before it delivers (SAU-0042) |
| The payer makes C's copy unreadable on an opening token | for C the payment is unpaid; nothing else is harmed (SAU-0023) |
| One payment shown to C for two deals | C counts each `ref` once; a `payId` tells deals apart (SAU-0042) |
| C is flooded with entries it never agreed to | the sender pays a slot each; C reads past them; an entry obliges C to nothing (SAU-0034) |
| A named C breaks a pool payer's anonymity | stated to the payer before it proves; the private way offered (SAU-0005) |
| C reads more than its payment | one C per payment and only its copies; never the list, the balance or another entry. On several payees it reads the decoys, on an opening token's taxed payment the tax: stated (SAU-0002) |
| A reorganisation takes the payment back after C acted | C acts on a final block only (SAU-0042) |
| A forced transfer after the payment | public state C reads itself; not shown as an amount to C (SAU-0042) |

Accepted risks, named: C's UA is public on every payment that names it; on the excepted key class a cheating
verifier recovers C's key of that token if C acts without verifying the proof itself; a role holder's forced transfer
is outside C's view.

## 13. What is ruled and what is a controller call — SPECIFIED

**Owner 2026-12-27:** a payment with one auditor stays exactly as built; the second auditor is an optional addition;
the first is the state's auditor and the second a third party that acts as an arbiter between payer and payee; C has
its own ciphertext on chain and reads its payment by itself; naming C in the payee's request is optional and who C is
may be agreed off chain; `payNo` stays optional; the payment to one payee, the taxed payment, the payment to several
payees and the pool payout are in scope, on Zether and on PQZ.

**Owner 2026-12-27, on this spec's first revision:** an auditor on the token's list may be named as C; no entry
checks C against the list. What stays is the key rule of one payment: C is not the state's auditor of that payment
and not one of its parties (SAU-0004 step 4, SAU-0006).

**Controller calls, the owner may override:**

- Taken from the controller's proposals: a payment kind of its own with its own entries, forms and ids; the state's
  auditor from the token's list as today; C chosen and signed by the payer per payment, needing no place on the list, not checked
  against the agreement; C only reads.
- **Departures from those proposals and from the brief's expected shapes, with reasons:**
  1. The payment to one payee is the one-leg case of the payment to several, on both schemes: one relation, verifier
     and entry less on kinds with almost no size left. On Zether the shared-`s` single form is sound and recorded as
     the alternative (SAU-0010).
  2. The taxed payment gives C the payee's leg only (SAU-0002); on an opening token C still reads the tax, because
     it holds the group's seed (SAU-0024).
  3. A list per C in state, one slot a payment (SAU-0034).
  4. The record mode as a signed named field of one entry (SAU-0030).
- One C per payment with a copy of every leg on several payees; C may stand alone; no token switch against C
  (SAU-0036); `S_AUD2` = 1 / 2 / 2 / 2 from the accepted hint counts, and no taxed form with both auditors at
  `n2048-kmax1024` (SAU-0021); no auditor link and no payer for C on a pool payout (SAU-0005); no envelope to C; the
  names and widths of every field, entry, error, view, event, id label, op number, tag and label; the reader's
  conditions (SAU-0040), the mandatory proof check on the excepted class among them; the request field with a type
  of its own (SAU-0071).

## 14. Open questions for the owner

1. **The taxed payment on an opening token with both auditors is about 60.8 M at the default set, over a 60 M block**
   (SAU-0060); with C alone it fits. Recommended: build it and refuse it by name where the chain's block is too
   small, as the form with a hidden fee is today; the measured figure comes back before the freeze.
2. **The merged pool payout has 451,688 gas under 2^24 today.** Recommended: measure with C first; if it does not
   fit, C is offered only on tokens with the two-step payout, and the merged form with C is left out with the
   owner's word, the numbers attached.
3. **Size: the entries need room** (SAU-0037). Recommended: after the probe, a body module of their own per kind if
   the library moves alone do not fit; the owner decides on the measured numbers.
4. **The taxed payout from a pool with C** is not in the first build. Recommended: its own step after the four
   forms, refused by name until then.
5. **`S_AUD2` is a new constant in `set.toml`**, and a set's parameters are the owner's. Recommended: accept 1 / 2 /
   2 / 2, since it adds no hint count beyond those accepted.
6. **A token cannot forbid C** (SAU-0036). Recommended as specified; a regulator's wish for a switch would be a
   feature bit at creation, added later without touching these forms.
