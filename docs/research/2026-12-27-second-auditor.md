> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# A second auditor on a confidential payment: a third party that reads one payment by itself (2026-12-27)

The owner's direction of 2026-12-27, what exists today, the ways to serve it compared, and what a spec must settle.
Status: **research**; no rule, no code, nothing measured for this note. Zether and PQZ are two schemes and are kept apart
throughout. Tags: [owner] = the owner's direction; [docs] = stated by the linked doc; [code] = read in the tree at `dev`
`2ffbfc8ca`; [derived] = this note's arithmetic from cited figures, to be measured; [proposal] = open, the controller's
(marked so) or this note's.

Names used here: **A** the payer, **B** the payee, **the state's auditor** the one auditor a payment has today, **C** the
second auditor.

## 1. The direction [owner]

- A payment with one auditor stays exactly as built: entries, bytes, proof ids, vectors.
- A second auditor is an **optional addition**. The first is the state's auditor. The second, C, is a third party (a bank,
  a law firm, another organisation): A and B sometimes need an arbiter in the legal sense.
- C has **its own ciphertext on chain**. C sees by itself that A paid B and can act at once, for example let a ship leave
  port.
- Naming C in B's payment request is optional. Who C is may be agreed in a contract off chain.
- `payNo` stays optional, as before (0 = none).
- In scope: the payment to one payee, the taxed payment, the payment to several payees and the payout from an anonymity
  pool; on Zether and on PQZ.

**Controller proposals, not rulings** [proposal]: a payment kind of its own, as the taxed payment is (own entry, own
relation or form; the built kinds unchanged); the state's auditor taken from the token's list as today; C chosen by the
sender per payment and signed by the sender, not on the token's list, and not checked by the contract against what A and B
agreed; C only reads, and neither holds nor moves money (an escrow is another feature).

## 2. Today

- **One auditor, one copy** [docs]. A token's `auditorMode` is `NONE`, `FULL` or `OPTIONAL`, fixed at creation. Every
  payment names one auditor from the token's list, signed by the sender, and carries one auditor copy
  ([CTR-GOV-0037](../decisions/CTR-GOV-0037.md), [the spec](../superpowers/specs/2026-12-24-auditor-by-sender.md)).
- **What this reopens** [docs]. That ruling rejected "a copy for the auditor of each side", because it adds a ciphertext
  and changes the statement, and its rule ABS-0001 says there is no payment with two auditors and no second copy. The
  direction above reopens exactly that sentence. Everything else of the ruling can stay: the list, the assignments, the
  check flag, the record and the readers of the state's auditor.
- **Pools** [docs]. Every pool operation uses the token's shared auditor only and names none
  ([ABS-0009](../superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0009)): a named auditor is a public mark on a
  hidden payment. §7 returns to this.
- **The threshold key** [docs]. The auditor key should be a k-of-n key split off chain, with one public key on chain
  ([CTR-ZTH-0041](../decisions/CTR-ZTH-0041.md)); for PQZ the quorum is not built while the oracle inside a quorum is
  open ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)), and an `msig` holder uses one operator's wallet meanwhile.
- **Openings that already prove an amount to anybody** [docs]:

| Scheme and key class | Who can prove the amount of one leg | How a third party checks |
|---|---|---|
| Zether | the sender (`SENDER_S`: every leg; `SENDER_CP`: one leg), the recipient (`RECEIVER_X`), the auditor (`AUDITOR`) | the free view `verifyTransferAmount` of `ZetherDisclosure` ([zether.md](../contracts/zether.md#disclosure)) |
| PQZ, `registry` key | the sender, the recipient, the auditor, each by a zero-knowledge proof | the view `verifyTransferAmount` on the token ([pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#disclosure)) |
| PQZ, opening token (`offchain-shared`, `offchain-token` with the opening) | whoever holds the leg's seed: the sender, and the recipient or the auditor from its sealed opening; one kind, `SENDER_S` | the same view with a verdict of the token's verifier, or the proof checked locally |
| PQZ, `offchain-token` without the opening | as `registry` | the view with a verdict |

  On an opening token a disclosure proves the encrypted amount, not receipt
  ([CTR-PQZ-0037](../decisions/CTR-PQZ-0037.md)).

## 3. The ways compared

The need: **C acts by itself**, that is, from chain state and its own key, without waiting for A, B or the state's
auditor.

| Way | C acts by itself | What else C reads | Cost on chain | Verdict |
|---|---|---|---|---|
| C is given the auditor's secret | yes | every audited payment of the token | none | no: a private arbiter reads the whole token |
| C is one party of a threshold auditor key | no, it needs k parties | with the quorum, every audited payment | none | no: fails the need, and widens the quorum's view |
| An opening after the fact (A or B proves the amount to C) | no, it waits for A or B | nothing | none | works today; fails "by itself" |
| An opening handed to C at the payment (A sends C the entry and its proof off chain) | only if A delivers; C cannot tell "not paid" from "not told" | nothing | none | works today; the party that wants C to act has the motive to deliver |
| A second copy on chain, encrypted to C, proven equal to the payee's amount | yes | nothing but the payments that name it | a ciphertext and proof rows per payment; new forms | the owner's choice |

The second copy is the only way in which silence means "not paid": C reads chain state at a final block and finds the
entry or does not. The fourth way stays the cheap answer where a party is content to deliver the proof itself, and needs
no build. [proposal] The spec should say so in one place, so nobody builds the second copy into a flow that the opening
already serves.

## 4. Who C is on each form [proposal]

- **One payee.** One C, one copy of the payee's amount.
- **Taxed payment.** One C, with a copy of the **payee's leg only** (the net amount). The tax and a hidden fee are not
  the arbiter's matter, and under a public rate the tax follows from the net amount anyway. Fewer copies also keep the
  PQZ hint count inside what is already accepted (§6).
- **Several payees.** **One C for the payment, with a copy of every leg.** Reasons: a copy on some legs only would mark,
  in public, which legs are real and which are decoys; one C per leg needs a key and a record per leg and a separate
  hint budget for each; and a payer with two arbiters can send two payments, as a transfer under check flag 2 is split
  today. C therefore reads every leg, decoys included, which is what an arbiter of the whole payment may see.
- **Pool payout.** One C, with a copy of the payout's credit. C learns the payee and the amount, **not the payer**: the
  pool hides the payer from C as from everybody (§7).

## 5. Zether [docs, proposal]

Zether's ElGamal copies cost one or two curve points each, and the proof is a Σ-protocol folded into one multi-scalar
multiplication, so a further copy is cheap. The known trap is review C0-1
([CTR-ZTH-0037](../decisions/CTR-ZTH-0037.md)): two copies **to one key under one randomness** differ by the
difference of their amounts, in public.

- **One payee.** Today `C_out = [v]G + [s]Y_t`, `C_deb = [v]G + [s]Y_f`, `C_aud = [v]G + [s]Y_a`, `D_out = [s]G`, one
  shared `s`. A copy to C can stand under the same `s`: `C_c = [v]G + [s]Y_c`, one more point, one more verifier line of
  the shape of E6. Shared randomness over **distinct** keys whose holders proved possession is the multi-recipient
  ElGamal setting; the difference of two copies is `[s](Y_a − Y_c)`, which nobody opens without one of the secrets.
- **Several payees.** Each audited leg already has its own `t_j` (`C_aud_j = [v_j]G + [t_j]Y_a`, `D_aud_j = [t_j]G`).
  C's copy of leg `j` can reuse that leg's `t_j`: `C_c_j = [v_j]G + [t_j]Y_c`, one point per leg and no second `D`. Across
  legs the `t_j` differ, so no two copies to one key share randomness. When the state's copy is left out and C's is
  present, `D_aud_j` is still published, as the randomness point of C's copy.
- **Taxed.** The taxed payment is the multi-recipient relation with a fixed layout
  ([zether-taxed-payment](../superpowers/specs/2026-12-22-zether-taxed-payment.md)); C's copy sits on leg 0.
- **Pool payout.** The credit of a hidden withdraw carries `cWa`, `dWa` for the auditor, proven by a Σ link outside the
  pool's circuit [code: `ZetherPoolTypes.sol`]. C's copy is one more point under the same randomness and one more line
  of that link; the circuit and its proving key do not change [derived].
- **Keys must be pairwise distinct**: C's key against the sender's, each payee's, the tax account's, the fee payee's and
  the state's auditor's. An equal key is refused as `AuditorKeyAsParty` is today; with an equal key the copy is either a
  duplicate or, under one `s`, a pair that opens a difference.
- **C's key needs a proof of possession.** With a key built from another party's (`Y_c = k·Y_t`) a holder that knows `k`
  but no secret reads the amount from public points. A registered Zether UA has proved possession, so C is named by its
  UA and its key is read from the registry, never passed.
- **Disclosure.** An opening by C over its own copy is the `AUDITOR` equality proof with `K = Y_c`; it needs its own
  kind number so that the challenge separates it from the state's auditor's.

## 6. PQZ [docs, derived, proposal]

PQZ is costlier in three ways: a randomness group's `u` is 13,248 B packed at the default set `n2304-kmax4096` (about
20.3 M state gas [derived]), every key that receives a `v` under one `(r, e1)` adds 16 linear hints on that randomness
([CTR-PQZ-0004](../decisions/CTR-PQZ-0004.md)), and an opening token stores a sealed opening of 1,648 B per reader.

- **A further `v` under the shared `(r, e1)`**, not a group of its own: a `v` is 92 B packed plus an 8 B key version
  (about 0.15 M state gas [derived]); a group of its own would double the state gas of a transfer.
- **Hints.** With the state's auditor on, a group of `s` legs has `32·s` hints today, and `s_aud` is 2 / 3 / 4 / 4 at the
  four sets, so the accepted counts are 64 / 96 / 128 / 128. With C a leg has three reading keys: `48·s` hints. Keeping
  to counts **already studied and accepted** gives `s = 1 / 2 / 2 / 2` legs a group with both auditors on, and no new
  hint study [derived: 48, 96, 96, 96 hints; `hints-s.txt` has the rows 32, 48, 64, 96, 128]. With C alone (the state's
  copy left out) a leg has two reading keys, as today, and `s_aud` holds. A larger `s` at `n2560-kmax16384` and
  `n2816-kmax65536` would need rows at 144 and 192 hints that do not exist.
- **Windows.** C's copy of leg `j` takes coefficients `[16·w, 16·w + 16)` of `pk_cᵀ r_g` with `w` the leg's place in its
  group, as the state's auditor's copies do on `pk_a`; two keys, so the same window on both is no reuse.
- **Taxed** [derived]. On a token without the opening the payment group holds the payee, the tax account, the state's
  auditor's two copies and C's one: 80 hints. That is inside 96 and 128 at three sets and **over 64 at
  `n2048-kmax1024`**: there the form with both auditors cannot stand in one group. That set already lacks one pool
  form for the same reason; the same answer (the form is not generated at that set) is the simplest.
- **Opening tokens.** They run split randomness: the sender's own group, and one group per leg whose seed is sealed to
  each reader. C becomes one more reader of the leg's seed: one more `v` and one more sealed opening to C's opening KEM
  key. A seed reader can also check the recipient's part of the leg (its `v` and its opening re-derived from the seed),
  as the auditor does in the taxed payment ([PTX-0022](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0022)),
  so on these tokens C can tell "paid and readable by B" from "encrypted but sealed to junk".
- **Several payees** are op 7, which opening tokens do not support today; with C that stays.
- **Pool payout.** The payout is a credit in the single transfer's layout with `vAuditor` [code: `PqzPoolTypes.sol`
  `PqzPoolOutput`], proven inside the pool's PQZH circuit. C's copy must be proven there too, so this is a new circuit
  form, unlike Zether.
- **Keys pairwise distinct**, as `KeyReused` and `AuditorAsParty` are today, and for a stronger reason than on Zether:
  one key twice at one window under one `(r, e1)` cancels the mask (finding F-4).
- **Key class.** C needs a PQZ key of the token's class and scope: the registry key on a `PRECOMPILE` token; the shared
  `OFFCHAIN` key with its opening KEM key on a shared-key token; a key registered for that one token on an own-key
  token. The payment binds the key version it encrypted to, and a moved key is a named refusal, as for the state's
  auditor.
- **Ids.** Every form with C is new, so it takes new proof ids and op numbers and the built ones refuse it; op 18 is the
  next free number [code: `pqz-core/stmt`].
- **Disclosure.** C's proof over its own copy is the `AUDITOR` relation on `pk_c` and `v_c`, under its own op tag and
  kind number; on an opening token there is one kind for every seed holder, and C is one.

## 7. The pools and privacy

- **On a payment from a balance** A and B are public already. Naming C adds, in public, that this payment has an arbiter
  and who it is. That can be sensitive (which bank, which law firm), and it is the payer's choice per payment.
- **On a pool payout** the payee and the payout are public and the payer is hidden. Naming C in public:
  - marks the payout as one of C's. Payouts with a C will be rare, so the mark is strong: whoever knows that A and B
    agreed on C (C itself, B, their counterparties, a leaked contract) links the payout to A. Against those observers
    the anonymity set of that payout is no longer "every admitted deposit" but "the payers known to use C with B",
    often one.
  - does not help an observer who knows nothing of the agreement beyond the split itself: payouts with a C and without
    are two visible classes.
- **What C learns from a pool payout:** the payee, the amount, the time, and a payment reference when one is given. Not
  the payer. "C sees that A paid B" therefore holds on a pool payout only through the reference or through A's own
  word. The pool's auditor link, which ties a spend to its deposit for the state's auditor, is not given to C
  [proposal]: it would be a second link circuit for a reader that does not need it.
- **Hiding C** would mean a statement that keeps C's key secret. Then the contract checks nothing about C, C cannot find
  its payouts without trying its key on ciphertexts made for others, which is the reaction
  [ARCH-POS-0013](../decisions/ARCH-POS-0013.md) forbids, and the PQZ relation would multiply two witnesses. Not
  proposed.
- [proposal] A pool payout with C is offered, the wallet states the cost above before it proves, and the private way
  stays open: pay from the pool without C and hand C the opening (§3, fourth way).

## 8. ARCH-POS-0013 and C's action

C's action is a public reaction to a decryption. It stays inside the rule when the decrypted ciphertext cannot have been
chosen to ask a question about C's key:

| Key class | Why C may decrypt and act | Condition on C's reader |
|---|---|---|
| Zether | the proof checked on chain binds C's copy to the payee's amount; ElGamal has no key recovery by queries | the entry is read from chain state at a final block and its record names C |
| PQZ `registry` (`PRECOMPILE`) | the proof checked on chain shows the copy is a well-formed encryption, to C's recorded key version, of an amount the sender knows | the same, and the record's key version is C's own |
| PQZ opening token | C never applies its PQZ secret: it unseals the leg's seed with its KEM key (outside the rule), re-encrypts and compares bytes | the holder check; an unreadable opening is "not paid" for C |
| PQZ `offchain-token` without the opening | **not safe in general**: the token's verifier, not a proof on chain, admitted the copy; C's public action answers a crafted ciphertext, and 288 answers recover the key at the default set | the excepted class of the rule: C accepts it by registering a key for that token, and loses that key's amounts if the verifier cheats; a wallet warns, and C should prefer a token with the opening |

In every class: the record is read under the node-list rule for a read that feeds a decryption
([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)); C's tool refuses an entry not recorded to C before any secret is
used; nothing about the result goes back to the node that served the bytes; and C acts on a final block only. An `msig`
as C follows the rules an `msig` holder has today: on Zether a threshold key, on PQZ the operator's wallet.

## 9. What C can and cannot conclude

- **Can:** at a final block, an entry recorded to C says that the payer (public on a payment from a balance) moved the
  decrypted amount of this token to B, when, and under which reference if one was given.
- **Not which deal.** Without a reference two equal payments from A to B are the same to C. C counts each entry once,
  by its entry reference, and a deal that must be told apart carries a reference: the `payId` commitment of
  [PTX-0010](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0010), 0 when none. C learns `payNo` and its salt
  from the agreement or from a party, or, on an opening token, from a reference sealed under the leg's seed.
- **Not that it is the C that was agreed.** The contract does not know the agreement. A payment that names another C,
  or none, is simply not in C's list; B sees in public which C a payment named before it delivers.
- **Not consent.** Anybody can name C. An entry obliges C to nothing; C acts only under its own agreement.
- **Not later events.** A regulated token's forced transfer or freeze after the payment is public state C must read
  for itself.
- **Receipt:** proven by the proof on chain on Zether and on a `PRECOMPILE` token; checked by C from the seed on an
  opening token; resting on the token's verifier on an own-key token without the opening.

## 10. Costs and fits [derived, to be measured]

Figures are from the built tables: the gas pins under `smartcontracts/evm/test/`, `runs/` and
[pq-zero-knowledge.md §9.3, §9.6](../contracts/pq-zero-knowledge.md). A transaction fits when its regular gas is at most
2^24 and regular plus state gas is at most the block limit; 60 M is the reference block.

| Form with C, `n2304-kmax4096` unless said | Today, regular + state | Adds | Fit |
|---|---|---|---|
| PQZ one payee, `PRECOMPILE` | about 30.6 M | about 0.15 M state, 0.3 to 0.7 M regular | fits |
| PQZ one payee, opening token, both auditors | 54.34 M | 1,748 B stored, about 2.7 M | about 57.0 M: fits, 3 M left |
| PQZ one payee, opening token, `n2560-kmax16384` | 63.40 M | the same bytes | over 60 M already; that set is for larger blocks |
| PQZ taxed, no opening, no hidden fee | about 30.2 M | about 0.3 M | fits |
| PQZ taxed, opening token, no hidden fee, both auditors | 57.74 M | 1,748 B stored, the proof's rows and the record's slots, about 3.1 M | **about 60.9 M: over a 60 M block** |
| PQZ four payees, both auditors | about 52.0 M (two groups) | four copies, still two groups: about 1 M | fits |
| PQZ eight payees, both auditors | about 78.4 M (three groups), over 60 M already | a fourth group, about 20 M | does not fit 60 M; proof near the 98,304 B bound |
| PQZ pool payout, two steps | 14.05 M regular (calldata floor) | 128 B of calldata and the proof's growth | to measure |
| PQZ pool payout, merged | 16,325,528 regular, 451,688 under 2^24 | the same; about 7 KB of calldata is all the room | **to measure; may not fit** |
| Zether one payee | 2.70 M + 3.43 M | one point, about 0.2 M state | fits |
| Zether eight payees, full record | 9.47 M + 25.07 M | eight points, about 1.6 M state | fits |
| Zether taxed, pool payout | at most 10.5 M + 16.8 M | one point each | fits |

- **The opening token's taxed form is the one hard case at the default set**: with both auditors and C it passes a 60 M
  block by about 0.9 M, with C alone it costs what it costs today. The built answer for a form that passes the
  connected chain's block is a refusal by name at send time
  ([PTX-0041](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0041)); the form with a hidden fee is already
  beyond 60 M. Under [ARCH-POS-0018](../decisions/ARCH-POS-0018.md) the measured figure goes to the owner.
- **Contract size.** The regulated PQZ pool modules have 51 and 65 B left before their deploy line, and a declared entry
  costs about 170 to 260 B in a face [code: `size-baseline/`]. New entries need room made by moving bodies into linked
  libraries, or a module of their own, which is the owner's call
  ([CTR-TOK-0030](../decisions/CTR-TOK-0030.md)). Fewer entries is the first lever: the payment to one payee can be the
  payment to several with one leg.
- **Finding the payments.** A list of entries per C in state (a count and an entry per index) costs about one slot,
  97,920 state gas, per payment, and lets C read its payments from state alone.

## 11. The layers

| Layer | What it owes |
|---|---|
| L0 | PQZ: the forms with C in `pqz-core` (statement, relation, prover, both verifiers, C oracle), new ids from `set.toml`, vectors; the pool's circuit form. Zether: the forms in `zether-prover`, the pool's link |
| L1 | PQZ: op numbers and price rows in the precompile; Zether: the Solidity verifiers |
| L2 | entries, typed structs, checks on C, records, the per-C list, views, events, disclosure kinds; size and layout pins |
| L3 | `ua-rs` signs the new structs, builds the copies and holds C's reader with the conditions of §8; `clientkeys` and the other signers follow the vectors |
| L4 | the SDK's option "second auditor" on the four payments, the fit check, the warning on a pool payout, C's list and read |
| L5 to L7 | the request field, the screens, the CLI rows and bindings: frames |
| Node | `typed.rs` and `guard.rs` rows equal to the contract's lists, named JSON fields, the index of entries per C; it never chooses C |
| Verifier service | request rows for the new ops, C's key among the keys it checks, the same refusals by name |
| Families | confidential kinds exist on EVM only today; a family takes the rule with its own confidential round |

## 12. Order before the freeze [proposal]

The contract freeze fixes entries, typehashes and storage, so the contract part must land before it. Bottom-up: the
cores first (the PQZ full gate once, on the final core tree), then the contracts of each scheme on their own branches,
then signers, SDK and node. It cuts across work in flight: the PQZ pool's SDK part and its verifier changes, and the
Zether pool's CLI layer, which holds the only Zether auditor reader. The second auditor's reader is built on those once
they are in `dev`, not beside them.

## 13. Questions for the spec, with this note's recommendation

1. **May a token forbid C?** Recommended: no switch. A sender can always prove a payment to anybody by an opening, so a
   ban stops nothing but the convenience, and it would give a role holder a say over private agreements.
2. **May C stand alone**, on a `NONE` token or when the state's copy is left out under `OPTIONAL`? Recommended: yes. C
   is the parties' matter and the state's copy is the token's; on `FULL` the state's copy stays mandatory.
3. **The opening token's taxed form over 60 M** (§10). Recommended: build it, refuse it by name where the chain's block
   is too small, as the form with a hidden fee is today.
4. **The merged pool payout** if it does not fit 2^24 with C. Recommended: measure first; if it does not fit, C is
   offered on tokens with the two-step payout only, with the owner's word.
5. **The taxed pool payout with C.** Recommended: after the four forms, as its own step; until then refused by name.
6. **A list of entries per C in state**, one slot a payment. Recommended: yes; it is what lets C act without an index.
7. **`n2048-kmax1024`, taxed with both auditors** cannot keep its hint count. Recommended: not generated at that set.
