# A second auditor on a confidential payment: an optional third party with its own copy on chain

**Status:** SPECIFIED; nothing is built. **UNAUDITED**. Date 2026-12-27. The rules SAU-0001 to SAU-0080 are defined
here. Code starts after the PQZ pool's L6 is in `dev` (owner 2026-12-27): it is, since pull request 226
(`79bb4c000`). Ruling:
[CTR-GOV-0039](../../decisions/CTR-GOV-0039.md) (owner 2026-12-27). What the owner ruled and what is a controller call
the owner may override is listed in [§13](#13-what-is-ruled-and-what-is-a-controller-call--specified). Background, the
alternatives and the figures' sources: the research note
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
built form, but for the three built proofs SAU-0025 names, which an entry with C takes unchanged.

**What this reopens.** CTR-GOV-0037 rejected "a copy for the auditor of each side", and its rule ABS-0001 says there is
no payment with two auditors and no second copy. That sentence now holds for the built entries only. Still in force
from that ruling: one **state's** auditor per payment, taken from the token's list and checked as specified; C is not a
second auditor of the token, needs no place on its list, takes no assignment and no check flag, and gives the token no
coverage. The reason of the rejection (a ciphertext more and a changed statement) is met by new forms under new ids,
paid only by the payments that use them.

## 1. Scope and forms — SPECIFIED

| Form | Zether | PQZ |
|---|---|---|
| Payment to one payee | the transfer with C, one leg (§3) | the transfer with C, one leg; on an opening token the split form (§4) |
| Payment to several payees | the transfer with C, `M` legs | the transfer with C, `M` legs; not on an opening token, as op 7 today |
| Taxed payment to one payee | the taxed payment with C | the taxed payment with C |
| Payout from the anonymity pool | the hidden withdraw with C | the hidden payout with C, merged or in two steps, by the token's `poolWithdrawForm()` |
| Taxed payout from the anonymity pool | the pool's taxed payment with C, one direct entry ([SAU-0014](#SAU-0014)) | the taxed step B with C, after a step A with C ([SAU-0028](#SAU-0028)) |

No form with C, each refused by name: a pool deposit, a burn, an unshield or a public withdraw with C (they pay nobody
confidentially). The taxed payout from a pool with C was out of the first build until the owner put it in (2026-12-27,
[§13](#13-what-is-ruled-and-what-is-a-controller-call--specified)). Families other than EVM:
[§10](#10-the-other-families--planned).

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
| Taxed pool payout | one, of the **payee's leg** (`N`) | as the taxed payment; C learns the payee and `N`, not the payer ([SAU-0005](#SAU-0005)) |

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
- **A payment with `A = 0` is an opt-out, whoever C is** (also when C is the shared auditor or a listed one,
  [SAU-0006](#SAU-0006)): it is marked as the built entry marks a payment that left the auditor out, every auditor
  field of the state is 0, and `auditorCheck` must be 0 (`AuditorForbidden` otherwise, the built twin's own refusal of
  a named auditor without a copy, on both schemes). A sender under an assignment that names its assigned auditor as C
  with `A = 0` has opted out of the state's copy in public; nothing records that payment as audited.
- **A payment to one payee has no decoys.** At `M = 1` `decoyFee` must be 0 (`DecoyFeeOutOfRange` otherwise) and
  `minDecoyFee` does not apply, so the one-payee payment with C pays no public amount the single transfer does not;
  from `M = 2` the built rule holds.
- **An entry of this spec with `secondAuditorUA = 0` is refused** (`SecondAuditorRequired()`): a payment without C has
  one way in, the built entry.
- **On a pool payout** the state's copy follows the pool's own built rule, each scheme's apart, and its auditor is
  the shared one of the recorded epoch ([ABS-0009](2026-12-24-auditor-by-sender.md#ABS-0009)); C is added to that
  copy or stands alone where it is absent.
  - **PQZ pool:** carried exactly when `auditorMode ≠ NONE`, on `OPTIONAL` always
    ([PQP-0035](2026-11-30-pqz-anonymity-contract.md#PQP-0035)). C stands alone on a `NONE` token only.
  - **Zether pool:** by `auditorMode`, as step 7 of [ZAP-0062](2026-11-30-zether-anonymity-contract.md#ZAP-0062):
    `FULL` requires it, `NONE` excludes it, `OPTIONAL` takes it or not, the spender's choice (`PoolAuditorCopy`
    otherwise). In the entry with C its presence is read from `cWa` alone, since `dWa` is never `O` there
    ([SAU-0013](#SAU-0013)): `cWa ≠ O` on `FULL`, `cWa = O` on `NONE`, either on `OPTIONAL`. C stands alone on a
    `NONE` token and on an `OPTIONAL` one whose spender left the copy out. The taxed payout keeps its twin's rule, all
    copies or none ([ZPX-0004](2026-12-22-zether-pool-taxed-payment.md#ZPX-0004)), read from `cA_0`
    ([SAU-0014](#SAU-0014)).

<a id="SAU-0004"></a>**SAU-0004 — Who C may not be.** At the landing, before the proof is checked and before any state
change, from public state only, in this order after the built entry's own first step (on PQZ the pull of `shieldIn`):

1. `secondAuditorUA ≠ 0`, else `SecondAuditorRequired()`.
2. C holds a usable key of the token's scheme, class and scope: on Zether a key found in this order: the registry's Zether key of that UA; else the key of the token's auditor-list entry of that UA,
   whose enrolment proved possession (ABS-0011), also when the entry is disabled or waiting; else the shared line's key when the UA is `toUA` of it. Every source gives `toUA(key)`, so the
   three never give two keys for one UA. The first two rest on a proof of possession; the shared key does only
   when it came by `setAuditorKey`, not when it was set at `initialize` ([SAU-0011](#SAU-0011)). This read finds a
   key and checks no listing. On PQZ the checks a
   transfer makes on its state's auditor ([CTR-PQZ-0043](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0043): a key of
   the token's class and scope, on an opening token the opening KEM key of its record, `proven` where the registry has
   the `0x0142` verifier). Else `SecondAuditorKeyMissing(secondAuditorUA)`.
3. On PQZ, `secondAuditorKeyVersion` is the current version of that key, else `SecondAuditorKeyMoved(secondAuditorUA,
   signedVersion, currentVersion)`.
4. C is none of the payment's parties: the payer, any payee, the tax account, the fee payee, and with `A = 1` the
   state's auditor of this payment. Else `SecondAuditorAsParty(ua)`. **On a pool payout**, the Zether pool's and the
   PQZ pool's alike, the payer is hidden (SAU-0005) and no entry holds its UA, so it is not compared and the rule that
   C is not the payer is not claimed there: the parties are the payout's payee and, with the state's copy, the shared
   auditor of the payout's epoch; a relayer or fee recipient takes a public fee and is no party; on a taxed payout the
   tax account and the payee of a hidden fee are parties too. A spender that names itself reads only what it made. On
   PQZ the key bytes are also pairwise distinct over all of these and C (`KeyReused(ua)`, the built `_distinct` rule
   widened by one key); on Zether the verifier compares the points themselves, so two UAs with one key are refused
   there ([SAU-0011](#SAU-0011)).

There is no check of C against the token's auditor list ([SAU-0006](#SAU-0006)). Then the state's auditor's checks of ABS-0001 when `A = 1`, then the proof. A refusal moves nothing, stores nothing,
holds nothing for later and decrypts nothing.

- **Why each equality is refused.** C equal to A or to B reads nothing they do not hold. On PQZ, C equal to
  the tax account, the fee payee or the state's auditor puts one key twice into one randomness group, and one key
  twice at one window cancels the mask (finding F-4,
  [CTR-PQZ-0004](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0004)). On Zether only the state's auditor shares
  `t_j` with C, and with equal keys the two copies are the same bytes; C equal to another party shares no
  randomness with that party's ciphertext, and is refused there for one rule on both schemes and every party.
- **This is a rule about keys in one payment, not about the list.** It names the state's auditor *of this payment*
  and the parties, nobody else.
- **Which refusals are final**, that is, can never land with the same signed bytes: `SecondAuditorRequired`;
  `SecondAuditorAsParty` (every party and C are signed); `BadPayload`, `OpUnsupported`, `RecordModeUnsupported` and
  `DecoyFeeOutOfRange` at `M = 1`; `SecondAuditorKeyMoved` with the signed version below the current one;
  `SecondAuditorPayeesOverCap` ([SAU-0022](#SAU-0022-cap): the cap is fixed in the deployed release, so a job over it can
  never land and ends `dead`). Not final,
  the same bytes may land later while valid: `SecondAuditorKeyMissing`, `KeyReused` where it names the second
  auditor's UA, and `SecondAuditorKeyMoved` with the signed version above the current one. `KeyReused` of any other
  party is final, as on a payment without a second auditor. A pool's second step names no second auditor: there the UA
  is the one the record of step A holds (`poolStepASecondAuditor`), read at the latest block, and a record that
  cannot be read leaves the job in the queue (controller call; owner: no, the owner may override). BUILT, UNAUDITED:
  `scaas-node/src/guard.rs` `second_auditor_refusal`, the verifier service the same
  ([job-api.md](../../node/job-api.md), "What ends a job").

<a id="SAU-0006"></a>**SAU-0006 — An auditor on the token's list may be C; as C it is only C** (owner 2026-12-27).
No entry of this spec checks C against the token's auditor list, at the landing or in a pool's step A; on Zether the
list is read only as one source of C's key (SAU-0004 step 2). The shared auditor
or an enrolled auditor may be named as C on any payment of which it is not the state's auditor: with the state's copy
left out (`OPTIONAL`), on a `NONE` token, or beside another listed auditor as the state's.

- **It receives C's copy as C.** The copy is found by C's own record word and C's own list
  ([SAU-0034](#SAU-0034)), in the role of second auditor, and never in the token's audit record: with `A = 0` the
  entry's audit words (`entryAuditorUA`, `entryAuditorMeta`) are not written, and with `A = 1` they name the state's
  auditor of the payment, which step 4 keeps distinct from C.
- **It counts for nothing of the token's audit.** C's copy is not the state's copy: `FULL` still refuses `A = 0`
  whoever C is; a check flag and an assignment are held against `auditorUA` alone; no list check, consent, delay or
  epoch applies to C; a disabled auditor may still be named as C, and so
  may a replaced one that has a key by SAU-0004 step 2; a replaced shared auditor with no list entry and no
  registration has none (only the current shared key is read) and is refused `SecondAuditorKeyMissing`. That is
  about naming it again: its copies of earlier payments stay readable with its secret and provable, the
  disclosure taking the key with the opening ([SAU-0050](#SAU-0050)).
- **The reader of the state's auditor keeps its rule and its three inputs (ABS-0008) and gains the fourth every
  reader gains**, the entry's second-auditor words ([SAU-0038](#SAU-0038)). An entry with `A = 0` has no state's
  copy and it refuses it before its secret is used, as a payment that left the auditor out.
- **Pools.** A listed auditor named as C on a pool payout is the public mark of SAU-0005 like any C. The SDK and the
  wallet never fill C by themselves, from an assignment, a list or a default: C is what the payer chose or what a
  request named and the payer saw.
- **One organisation in both roles reads through two readers,** and neither can take an entry for the other's:

| | Reader of the state's auditor | C's reader |
|---|---|---|
| Record it requires | the entry's audit words (ABS-0008) | `entrySecondAuditor[ref]` equal to its own UA, and `ref` in its own list (SAU-0040) |
| Copy it takes | the state's copy of the entry (PQZ `vAuditor`; Zether `C_aud_j`) | C's copy (PQZ `vSecondAuditor`; Zether `C_aud2_j`), at its own place in the stored form |
| Opening on an opening token | role 1, under the labels of SAU-0023 (SAU-0024 on a taxed payment) on an entry with C; the built labels open built entries only | role 2, the same labels |
| Disclosure kind | `AUDITOR` | `SECOND_AUDITOR` (SAU-0050) |

  Each reader takes the role as part of what it is asked, reads only the copy of that role from the stored form by
  the entry's layout, and refuses an entry whose record of that role is absent or names another UA, before any secret is used. A reader
  asked for a role that both records, or neither, give to its UA on one entry refuses: step 4 makes "both"
  impossible on chain, so it is a fault of the source. A copy cannot be moved from one place to the other: the proof binds each copy to its key at its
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
  D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j ‖ C_aud2_j)_j`. `Y_a = O` exactly when `A = 0`, and then every `C_aud_j = O` and every `A_aud_j = O`, so that no proof byte is
  free; a mix, and `Y_a = O` with a non-zero `C_aud_j`, is refused by the verifier.
- **Proof.** One more commitment `A_aud2_j = [k_vj]G + [k_tj]Y_c` per leg and one more verifier line
  `E6″_j: [z_vj]G + [z_tj]Y_c − [c]C_aud2_j − A_aud2_j`, sharing `z_vj` and `z_tj` with E6_j and E6′_j. No new
  response scalar. With `A = 0` the lines E6_j are skipped and E6′_j and E6″_j stay.
- **The place of E6″ in the merged check** (the core's reading, confirmed 2026-12-29). In every relation of this
  spec that has it (`Z_TX2` per leg, `Z_TX_TAX2` on leg 0) E6″_j stands right after E6′_j and before E7_j. The lines
  that are present take consecutive powers of the fold's `ρ` in that order, as built: a skipped E6_j leaves no gap.
  This is sound because `ρ` is drawn after the statement, every commitment and every response are absorbed, and
  which lines are present is a function of the statement alone (`Y_a = O`), which the same transcript holds: a
  prover cannot choose the set of lines after seeing `ρ`, and no two present lines share a power. Tests: the
  vectors' fold weights in both forms; a verifier that gives E6″_j the power of E6′_j, or that leaves a gap, fails
  the vector (mutants).
- **Proof layout and transcript.** The built multi proof with `A_aud2_j` after `A_Daud_j` in each leg:
  `V_b A_y A_D A_deb A_bal A_Vb (V_vj A_out_j A_aud_j A_Daud_j A_aud2_j A_Vvj)_j z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j
  BP…`. `T.absorb("statement", statement)`; `T.absorb("sigma.commit", V_b ‖ A_y ‖ A_D ‖ A_deb ‖ A_bal ‖ A_Vb ‖ (V_vj
  ‖ A_out_j ‖ A_aud_j ‖ A_Daud_j ‖ A_aud2_j ‖ A_Vvj)_j)`; `c = T.challenge("sigma.c")`; the range proofs as built.
  Every new commitment is absorbed before `c`; a commitment left out of the absorb lets a copy of any amount verify
  (the class of review C0-4).
- **The hedged salt.** The prover's `salt_context` ([CTR-ZTH-0030](../../contracts/zether.md#CTR-ZTH-0030)) gains
  the op tag first, `Y_c` after `Y_a` and `payId` after the legs, so a stuck or repeated RNG still repeats a salt
  only for a byte-identical build. The op tag is there for the record mode: the built context holds no mode, and
  one payment built in the two modes would otherwise share a salt under two statements.
- **Why not the shared `s` for the one-payee form.** `C_aud2 = [v]G + [s]Y_c` under the single format's `s` is sound
  on the same grounds (distinct keys, each with a proof of possession) and one point cheaper. It is not built: it
  would be a second relation, verifier and entry for a saving of about 0.1 M regular and 0.4 M state gas
  ([§8](#8-gas-size-and-fit--specified)), on kinds with little size left. Recorded as the alternative.
- **Ids.** `proofSystemIdAud2 = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/aud2")`; op tags
  `keccak256("SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH")` and `keccak256("…-AUD2-V1/BUNDLE")`, by the record mode, as
  the built multi-recipient tags carry it: the proof binds the mode, relayed and direct. The transcript absorbs the statement, so the tag and the id
  separate every challenge from the built forms'. The verifier of `Z_TX2` accepts no other id and no built verifier
  accepts this one.

<a id="SAU-0011"></a>**SAU-0011 — Keys: C by its UA, pairwise distinct; possession, and its one limit.** `Y_c` is
found by `secondAuditorUA` from the sources of SAU-0004 step 2, never passed as a key. A registered Zether UA and an
enrolled auditor key have proved possession; so has a shared key set by `setAuditorKey`. Possession matters because
both copies of a leg share `t_j`: of two related keys `Y_1 = k·Y_2`, whoever knows `k` reads `v_j` from `C_1 −
k·C_2 = (1 − k)[v_j]G` with no secret.

- **The limit, accepted.** The shared key a token's creator sets at `initialize` is only checked as a valid non-zero
  point, with no proof of possession. A creator that sets it as `k·Y_L` for a known arbiter `L` reads every payment
  that has the shared auditor as the state's and `L` as C, or the reverse; with `k` published, anyone does. This is
  accepted, written here, and changes no built code (no change of `initialize`, no second `D`): the creator of such
  a token could as well set a shared key whose secret it holds or publishes, and would then read every audited
  payment of the token, so the related key gives it nothing it could not have. It concerns `Y_a` as much as `Y_c`.
  A payer that does not trust a token's creator with the state's copy has no reason to trust it with C's.
- **The verifier refuses**, beside the built checks, `Y_c = O`, `Y_c = Y_f`, `Y_c = Y_tj` for any `j`, `Y_c = Y_a`,
  `C_aud2_j = O`, `D_aud_j = O`, and two legs sharing `C_aud2` or `D_aud`. The token refuses the same on UAs first
  ([SAU-0004](#SAU-0004)).
- **With the state's copy absent the token's shared auditor may be the one named as C** (the core's reading,
  confirmed 2026-12-29; it is [SAU-0006](#SAU-0006)'s rule and SAU-0004 step 4's "with `A = 1`"). With `A = 0` the
  statement's `Y_a` is `O`, so `Y_c = Y_a` compares against `O` and is covered by `Y_c = O`; the token's shared key
  is not read for the comparison and `Y_c` may equal it. Nothing is lost: the refusal guards two copies under one
  `t_j`, and with `A = 0` a leg has one copy under `t_j`, C's. The verifier takes `A` from the statement's `Y_a`
  alone, never from a flag beside it, so a statement with `Y_a ≠ O` always runs the comparison. Tests: on an
  `OPTIONAL` token with the copy left out and on a `NONE` token, the shared auditor's UA as C lands; the same UA as
  C with `A = 1` and the shared auditor as the state's is `SecondAuditorAsParty` (the control).

<a id="SAU-0012"></a>**SAU-0012 — The taxed payment with C, `Z_TX_TAX2`.** `Z_TX_TAX`
([ZTX-0010](2026-12-22-zether-taxed-payment.md#ZTX-0010)) with `Y_c` in the statement and one copy `C_aud2_0 =
[N]G + [t_0]Y_c` on leg 0, the payee's. Legs 1 and 2 have none. `payId` is already a block word.

- **Statement.** [ZTX-0011](2026-12-22-zether-taxed-payment.md#ZTX-0011)'s with `Y_c` right after `Y_a` and
  `C_aud2_0` right after `D_aud_0`, so leg 0 has five points and legs 1 and 2 four; `M` still follows from
  `feePayee`. Length `928 + 8P + 4P·M`: 2,976 B at `M = 2`, 3,488 B at `M = 3`.
- **Proof.** `A_aud2_0` sits after `A_Daud_0` in the proof and in `sigma.commit`. The rule block, the range
  statements (their predicates, widths, order and encoded lengths) and every other line are unchanged. The range
  proofs' bytes are new: they run on the transcript after the new statement and commitments.
- **With `A = 0`:** leg 0 has `C_aud_0 = O` and `A_aud_0 = O` while `D_aud_0`, `A_Daud_0`, `z_t0` and the lines
  E6′_0 and E6″_0 stay; legs 1 and 2 are all zero in their auditor fields, as built.
- **Ids.** Id `keccak256("…/v3/tax/aud2")`, op tag `keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1/HASH")` (one
  record mode, as the built taxed payment). The prover's salt context gains the op tag first and `Y_c` after `Y_a`.
- The key checks of SAU-0011 run over the payee, the tax account and the fee payee.

<a id="SAU-0013"></a>**SAU-0013 — The pool's hidden withdraw with C.** The credit of a hidden withdraw is proven by a
Σ link outside the pool's circuit ([ZAP-0065](2026-11-30-zether-anonymity-core.md#ZAP-0065)): `cW`, `dW` to the
payee, `cWa = [w]G + [t_w]Y_a`, `dWa = [t_w]G` to the auditor, tied to the circuit's value by the commitment `cCpW`.

- **The credit** gains `cWa2 = [w]G + [t_w]Y_c` under the same `t_w`. `dWa` is published and non-zero also with the
  state's copy absent, so the token reads that copy's presence from `cWa` ([SAU-0003](#SAU-0003)).
- **The link** gains `a6 = k_w·G + k_t·Y_c` and the line `zW·G + zT·Y_c == a6 + e·cWa2`; no new response. With the
  state's copy absent `cWa = O` and `a4 = O` and its line is skipped, while `a3`, `dWa`, `zT` and the line `zT·G ==
  a3 + e·dWa` stay.
- **Transcript.** Initialised with `"SCAAS-ZETHER-POOL-CREDIT-AUD2-V1"`, absorbing ZAP-0065's list with `Y_c` and
  `secondAuditorUA` after `keyEpoch` and `cWa2` after `dWa`, then `a1..a6`: `chainUid`, `chainid`, the token, the
  statement digest, `G`, `Y_rcpt`, the recipient UA, `Y_a` (or `O`), `keyEpoch`, `Y_c`, `secondAuditorUA`, `B_1^w`,
  `B_2`, `B_3`, `cW`, `dW`, `cWa`, `dWa`, `cWa2`, `cCpW`, `a1 … a6`. The statement digest is the entry's
  own ([SAU-0033](#SAU-0033)), absorbed whole as built and not reduced. So a link made for one C, or for none,
  verifies for no other.
- The circuit, its public inputs' shape and its proving key do not change. Key checks as SAU-0011 over the payee and
  the state's auditor.

<a id="SAU-0014"></a>**SAU-0014 — The pool's taxed payment with C, `Z_POOL_OUT_TAX2`.** `Z_POOL_OUT_TAX`
([ZPX-0002](2026-12-22-zether-pool-taxed-payment.md#ZPX-0002) to
[ZPX-0007](2026-12-22-zether-pool-taxed-payment.md#ZPX-0007)) with one copy for C on leg 0, the payee's. One step, as
its twin. The circuit, its public inputs' shape, the eight hidden-withdraw circuits and their keys do not change.

- **The credit** gains `cA2_0 = [N]G + [t_0]Y_c` under leg 0's own `t_0`. Legs 1 and 2 have no copy for C. `dA_0` is
  published and non-zero also without the state's copies; then `cA_0 = O`, `a4_0 = O` and L4_0 is skipped, while
  `a3_0`, `dA_0`, `zT_0` and L3_0 stay, and legs 1 and 2 are all `O` in their auditor fields, as built. L3_0 is then
  the one line that holds `dA_0` to the `t_0` of C's copy: the twin's verifier skips L3 with the copies, and a
  verifier that keeps that skip here lands a payment whose copy C cannot open (test 26). The token reads the copies'
  presence from `cA_0`: all three legs or none, by `auditorMode`, as the twin.
- **The link** gains `a7 = k_v0·G + k_t0·Y_c` and the line `L7: zV_0·G + zT_0·Y_c == a7 + e·cA2_0`. No new response;
  `zV_0` is the response L2_0, L5 and L6_0 use, so C's copy holds the `N` that enters the sum and the range proofs.
- **Transcript.** Init string `"SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1"`; ZPX-0004's absorbs in their order with `Y_c`
  (G1) and `secondAuditorUA` (bytes32) after `keyEpoch`, `cA2_0` after `dA0`, and `a7` after `a4_0`; `a5` stays last.
  `a4_0` is absorbed also when it is `O`, so the list has one length in both forms. In the merged check L7 stands
  right after L4_0, and right after L3_0 when L4_0 is skipped. The lines that are present take consecutive powers of
  `ρ` in their order, as the built `_link` gives them: a skipped L4_0 leaves no gap, and L7 then has the power L4_0
  would have had (the core's reading, confirmed 2026-12-29). That is sound for the reason SAU-0010 gives for E6″:
  `ρ` comes from the transcript after `e`, the responses and the range proofs, and whether L4_0 is present follows
  from `cA_0`, which is absorbed. The fork that
  weights the equations absorbs the same responses. One transcript row of the vectors is the form without the state's
  copies, its fold weights included. The range proofs' list, predicates and widths are ZPX-0005's; their bytes are
  new, since they run on this transcript.
- **`ctx`** is ZPX-0003's construction over `ZetherPoolPayWithTaxSecondAuditorCtx`: the twin's members with the
  entry's struct, which holds the twin's fields and `secondAuditorUA`, and `creditHash` over the credit with `cA2_0`.
  **The credit's order** (the core's reading, confirmed 2026-12-29): `creditHash = keccak256(abi.encode(credit))` as
  built, the credit being the twin's struct whose leg 0 is a leg type of its own with `cA2` right after `dA` and
  before `v` (`c`, `cA`, `dA`, `cA2`, `v`), the order the transcript absorbs them in; legs 1 and 2 keep the built
  leg type. Every member is a point of fixed length, so the encoding is injective and 128 B longer than the twin's,
  and it enters a `ctx` of another type string: no credit of the twin hashes to a `ctx` of this entry.
  `payId` is the twin's word. The auditor link and the opening proof of `cCpW` take this digest, so neither is copied
  from a plain or a taxed withdraw of the same note.
- **Keys.** The verifier refuses, beside the twin's checks, `Y_c = O`, `Y_c` equal to `Y_0`, `Y_1`, `Y_2` or `Y_a`,
  `cA2_0 = O`, `dA_0 = O`, `a3_0 = O` and `a7 = O`. The token refuses the same on UAs first ([SAU-0004](#SAU-0004)): C
  is none of the payee, the tax account, the fee payee and, with the copies, the shared auditor of the epoch.
- **What C reads:** `N`, the payee and `payId`. Not `T`, not `F`, not the payer, and no envelope
  ([SAU-0041](#SAU-0041)). Bytes [derived]: the credit and the link 128 B more each.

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
| taxed, both | payee and tax account, two state's copies, C on the payee | 80 in the payment group; at `n2048-kmax1024` 48 and 32 (64 with the fee leg) | one group inside 96 / 128 / 128; **two groups at `n2048-kmax1024`**, the payee's leg alone |
| pool payout, both | payee, state's auditor, C | 48 | one leg |
| pool payout, C alone (a `NONE` token) | payee, C | 32 | one leg |
| taxed pool payout | [SAU-0028](#SAU-0028)'s table | at most 64 with C alone; with both 80, 112 at `n2560-kmax16384`, 48 and 32 or 64 at `n2048-kmax1024` | per shape |

- Outside the opening-only forms below, every count is at most a count already accepted for its set, and fewer hints
  are never weaker, so no row of `pqz-core/pqzl/params/anon/hints-s.txt` is added. A larger `S_AUD2` at the two large
  sets would need rows at 144 and 192 hints, which do not exist; it is not asked for.
- `S_AUD2` is a generated constant of the set (`set.toml`, `gen_set.py`, `PqzSet.sol`, `pqz-stmt`), beside `S_AUD`.
  Adding it changes no existing constant, id or vector.
- **`n2048-kmax1024`, taxed with both auditors: every form exists.** One payment group would hold 80 hints against the
  64 accepted there. The count regroups a payment, it drops none: that set already keeps a pool payout's fee leg in a
  group of its own for the same count ([PPX-0012](2026-12-22-pqz-pool-taxed-payment.md#PPX-0012)).
  - **`S = 0`, a token without the opening: two groups** ([SAU-0024](#SAU-0024)). The payee's leg, the one that
    carries C's copy, is a group alone with the sender's `v_f` (`S_AUD2` = 1 there): the payee, the state's copy and
    C, 48 hints. The legs without a copy for C keep the built group size `S_AUD` = 2: the tax leg, with the fee leg
    when there is one, and their state's copies, 32 or 64 hints. Each group is inside 64, and `v_f` stands behind
    fewer hints than in the one group of the larger sets.
  - **`S = 1`, an opening token: the one payment group of 80 hints, by a named exemption.** The count protects a
    group's `(r, e1)` against the holders of the keys that received a `v` under it. On an opening token each such
    key's UA is sealed that group's seed and holds `r` itself, and the sender's `v_f` is in a group of its own: the
    hints add nothing to what the readers hold. Where a UA keeps its PQZ secret and its KEM secret apart, the largest
    coalition with something left to learn is the payee's and C's PQZ keys against the tax leg: 32 hints. The
    exemption is a list in the generator, the **opening-only forms**: the two `S = 1`, `A = 1` forms of `R_TX_TAX2` at
    this set and two tags of the pool's taxed payout there ([SAU-0028](#SAU-0028)). The generator's count test holds
    every other form and tag to its set's count and names the list entry by entry; a form on it is refused wherever
    the token's opening flag is off, and the precompile serves none of the list ([SAU-0028](#SAU-0028)). From a
    balance the proof id does that: the `S = 1` forms verify under `PQZL_AUD2_SPLIT_ID` alone, which a token without
    the opening never takes ([SAU-0025](#SAU-0025)).
- In a taxed payment's one-group forms the fee group holds the fee payee and the state's copy only, as built.
- **The count a form is held to** (the core's reading, confirmed 2026-12-29). A PQZL form of this spec, the transfer
  and the taxed payment from a balance, is held to its set's accepted count `32·S_AUD` a group, with the state's
  copy and without it: a transfer with C alone fills it (`32·s`, `s = S_AUD`, the table's first row), which is 96 or
  128 hints at the three larger sets, as the built transfer with the auditor. A tag of the pool is held to
  `32·S_AUD` with the state's copy and to 64 without it, the built pool rule ([SAU-0028](#SAU-0028)). "64 without
  the state's copy" is so the pool's rule alone; for a transfer with C alone it would refuse the groups of `S_AUD`
  legs this rule and SAU-0022 give. Sound, because the accepted count is of hints on one `(r_g, e1_g)` whoever the
  reading keys belong to: C's 16 a leg are counted as the state's auditor's are, and no group passes a count its set
  accepted. The opening-only forms are the only exemption.

<a id="SAU-0022"></a>**SAU-0022 — The transfer with C, `R_TXM2`, on a token without the opening.** `R_TXM`
([CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026)) with `M ∈ {1, 2, 4, 8}` legs, the row of
SAU-0020 for every leg, and groups of `s` legs with `s = S_AUD` when `A = 0` and `s = S_AUD2` when `A = 1`: `G = ⌈M /
s⌉`, `g(j) = ⌊j / s⌋`, `w_j = j mod s`, `v_f` in group 0. A form is `(M, A)`. The payment to one payee is `M = 1`.
The core builds every form, `M ∈ {1, 2, 4, 8}` with `A` 0 and 1, at every set: one core for every chain, and no
payee limit in `set.toml`.

- <a id="SAU-0022-cap"></a>**The payee cap with both auditors is the deployment's value, default 4 (owner
  2026-12-29; its form a controller call the owner may override).** A transfer with both auditors (`A = 1`) takes at
  most as many payees as the release was deployed with: 1, 2, 4 or 8, the most the core builds. Any deployment may
  set it; no kind of chain is tied to a value, and which chain's figures carry eight stands only in
  [SAU-0060](#SAU-0060)'s tables. The rule is one on every chain: the token's own value decides.
  - **Where it is held.** An immutable of the implementation, given when the release is deployed (the deploy
    script's variable, default 4) and checked there to be 1, 2, 4 or 8, else the deployment reverts by name. It is no
    source constant and no value of `set.toml` or `PqzSet.sol`, so no rebuild is needed for another value. This fits
    how releases are pinned: the verifier's precompile and proof system are implementation immutables given at the
    deployment already ([CTR-PQZ-0010](../../decisions/CTR-PQZ-0010.md)), and a catalogue entry records the code
    hashes of what was deployed. The value is held by the implementation and handed to the entry's body as an
    argument, so that no linked library's and no body module's code hash depends on it and the link closure of a
    release is the same for every value.
  - **The view** `secondAuditorBothMaxPayees()` gives it. **The entry** refuses `M` above it when `A = 1` with
    `SecondAuditorPayeesOverCap(uint256 m, uint256 cap)`, before any key is loaded and any proof is verified; `M`
    is the statement's. On an opening token several payees are `OpUnsupported()` first, as built.
  - **The SDK, the node and the CLI read the cap from the token's view**, never from a list of chains, a chain
    profile or a configuration of their own, and refuse a larger `M` by the entry's name before a proof is made and
    before anything is signed; the SDK's refusal carries the cap and says that a larger payment is several payments,
    which it does not split by itself. The verifier service refuses what the contract refuses, by the same name.
  - **Raising it is a new release.** A release with a larger value is a new version in the factory's catalogue, with
    its own implementation address and code hash; its deploy record names the value, and the view tells two
    releases apart on chain. Tokens already created keep the value of their release: nothing deployed is upgraded.
  - **Not capped:** `A = 0` (C alone, to `M = 8`), Zether's transfer, the taxed forms and the pool forms.
  - **Why the default is 4.** With eight payees and both auditors the calldata at `n2048-kmax1024` is derived at
    about 274,000 B, over the about 261,909 B that a cap of 2^24 regular gas a transaction allows, and the default
    set needs about 100 M gas in one block ([SAU-0060](#SAU-0060)). A deployment with the value 8 at
    `n2048-kmax1024` therefore needs a chain whose per-transaction cap is above 2^24 regular gas; whether the other
    sets need that is shown by the probes, and for the default set by the measurement of 2026-12-31: eight payees
    with both auditors take 16,802,042 regular gas direct at `n2304-kmax4096`, over 2^24 by 24,826, so a release
    with the value 8 needs such a chain there too ([SAU-0060](#SAU-0060-after-calibration)). On a chain whose own figures do not hold a form its token's cap admits,
    the run-time refusal of [SAU-0061](#SAU-0061) stands as for every form.
  - <a id="SAU-0022-testnet"></a>**Change (owner 2026-12-31; owner: yes; SPECIFIED, nothing deployed, UNAUDITED): the
    SCaaS testnet's release is deployed with the payee cap 4.** Old (owner 2026-12-30): 8 at the testnet's next
    reset, on the condition that eight payees with both auditors stay under 2^24 regular gas after the calibration.
    New: 4, the default; the 8 is withdrawn. Why, as measured on the built entry at `n2304-kmax4096`
    ([SAU-0060](#SAU-0060-after-calibration)): eight payees with both auditors relayed with a fee take 17,849,089
    regular gas, over 2^24 = 16,777,216 (direct 16,802,042, over too); four take 10,529,918. (The ruling was made on the
    figures before the one-buffer change of the same day, 18,757,934 relayed with a fee and 17,134,263 direct; these
    are the figures since. The direct row is over by 24,826, the relayed rows by more than 1.0 M: the reason stands.) Nothing else moves:
    the default is 4, and the value a release is deployed with (1, 2, 4 or 8) stays the deployer's, for a chain
    whose transaction cap holds it. **More payees than the cap:** a client makes two payments (or more) of at most
    the cap each, each with its own proof, fee and reference, and tells the user so before anything is proved; the
    payees see no difference (way W3 of [SAU-0061](#SAU-0061)). The SDK never splits by itself and never drops the
    state's auditor's copy to fit. A payment with C alone (`A = 0`) is not capped, and eight in one
    transaction stay under 2^24 as measured at `n2304-kmax4096`: 13,194,585 regular gas direct, 14,037,446 relayed
    with a fee ([SAU-0060](#SAU-0060-after-calibration)). That transaction is about 80 to 81 M of gas in all and about
    146,000 to 150,000 B, so it needs a block and a node's pool that hold those.
  - Tests: on a release deployed with 4, `M = 8`, `A = 1` refused by the name with `(8, 4)` and nothing written,
    `M = 4`, `A = 1` and `M = 8`, `A = 0` landing (the controls); the same statement landing on a release deployed
    with 8; the view equal to the deployed value for each of 1, 2, 4 and 8; a deployment with 0, 3 or 16 reverting;
    the libraries' and modules' code hashes equal between a release with 4 and one with 8; the SDK, the node and the
    CLI refusing on a token whose view says 4 with zero proofs and zero sends, and passing on one whose view says 8
    with no other input changed. Mutants: the entry's check dropped; the check applied with `A = 0`; the deploy
    check dropped; a reader taking the cap from the chain profile or a constant of its own.
- **Statement.** The op 7 statement with: its own op tag; the id of [SAU-0025](#SAU-0025); one word `payId` after
  the debit header; `pk_c` after `pk_a` (or after the legs' keys when `A = 0`); `v_{c,j}` after the state's copies.
  Header word 14 `auditorOn` is `A`. The decoder reads `(M, A)` from the words and then requires the exact length,
  as built.
- **Derivation.** `e2_{c,j}` is drawn from the group's stream after the state's auditor's copies, in leg order
  ([CTR-PQZ-0019](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)); nothing drawn before it in a group moves.
  The payee's and the state's ciphertexts are the bytes they would be without C only where three things agree: the
  group membership, the draw order and the accepted sampling counter. With `A = 1` the membership is the built one
  for `M ≤ S_AUD2`. With `A = 0` the built form groups by four and this one by `S_AUD`: the same at the two larger
  sets, and at the two smaller only for `M ≤ S_AUD`, so `M = 4` regroups there. Past that the later legs'
  ciphertexts differ. The counter can differ in any form: a draw is accepted on the norm of every `e2` of the group,
  C's included, so a draw the built form accepts can be drawn again here. No rule of this spec rests on the
  equality.
- **The equal-key guard.** `enc_multi` refuses any two equal keys of one statement, C's included, before any
  ciphertext leaves the wallet (the built KV-9 rule, widened by one key).

<a id="SAU-0023"></a>**SAU-0023 — On an opening token C is one more reader of the leg's seed.** Opening tokens run
split randomness ([CTR-PQZ-0038](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0038)): the sender's `v_f` under its
own `(r_f, e1_f)`, the leg under its own `(r, e1)` whose seed is sealed to each reader
([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)).

- **`R_TXS2`**, one payee only (`M = 1`; op 7 stays unsupported there): `R_TXS` with `pk_c` and `v_c` as SAU-0020 at
  window 0. Forms `(A)`.
- **Statement.** Op 18 under `PQZL_AUD2_SPLIT_ID` with the transfer's op tag of SAU-0025; the decoder takes the
  split grammar from the id, as the built op 1 does. It is the built split statement
  ([CTR-PQZ-0038](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0038)) with one word `payId` after the header,
  `pk_c` after `pk_a` (after `pk_t` when `A = 0`) and `v_c` after `v_a` (after `v_f` when `A = 0`), `u_f` staying
  last: `header ‖ payId ‖ pk_f ‖ pk_t ‖ [pk_a] ‖ pk_c ‖ T ‖ u ‖ v_t ‖ v_f ‖ [v_a] ‖ v_c ‖ u_f`. `A` is read from
  the header's `auditorOn` word and the length is then required exact, as in SAU-0022.
- **Derivation.** `seed_leg` gives `r`, `e1`, then `e2_t`, then `e2_a` when `A = 1`, then `e2_c`, last. Every
  reader of the seed expands it with the payment's whole key list, C's key included: a draw is accepted on the
  norm of every `e2`, C's too. `seed_leg` keeps its built inputs
  ([CTR-PQZ-0019](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)), which name no auditor, as SAU-0022 keeps the
  built group streams. Under the fault that rule guards (a salt repeated for a retry at one counter) C would hold
  the seed of the other attempt to the same payee, as the state's auditor does today; the seal guard is the guard
  there, for C as for it. Accepted, and written here.
- **A third sealed opening**, to C's opening KEM key. **Every** opening of a payment with C (roles 0 the payee, 1
  the state's auditor, 2 C) is CTR-PQZ-0040's with these two preimages, the rest unchanged, so no opening of a
  built payment is an opening here or the reverse:

  ```text
  coins = SHAKE256("SCAAS-PQZ-OPEN-AUD2-COINS-V1" ‖ seed_leg ‖ u8(role) ‖ keccak256(kemPk))[0..64)
  kek   = HKDF-SHA256(ikm = ss, salt = ∅, info = "SCAAS-PQZ-OPEN-AUD2-KEK-V1" ‖ u8(role))
  aad   = chainUid ‖ token(20) ‖ ua ‖ be8(keyVersion) ‖ keccak256(P(u) ‖ P(v))     the reader's ua, version and v
  ```

  For C: `ua = secondAuditorUA`, `keyVersion = secondAuditorKeyVersion`, `v = v_c`, `kemPk` the opening KEM key of
  C's scoped record at that version. The role is in the `kek` here, which the built label does not have, because
  three readers share one seed. `memoHash` covers the openings in blob order (payee, state's auditor when on, C).
- **The seal guard** is CTR-PQZ-0040's per credit with C added to the fingerprint (its UA, key hash, key version,
  opening KEM key hash and `P(v_c)`), under a label of its own, `SCAAS-PQZ-SEAL-GUARD-AUD2-V1`: the built
  fingerprint of a payee and an auditor and this one of a payee and C alone would otherwise be one encoding. It
  sits in the same table as every other seed.
- **What C checks, without its PQZ secret: its own part, then the payee's whole holder check.** It unseals the
  seed with its KEM key and expands it. Its own part: `u`, `v_c` and its own opening `O_c`, byte for byte. Then
  the check the payee's wallet will run
  ([CLI-SGN-0051](../../clients/signers-clientkeys.md#CLI-SGN-0051), steps 5 to 9), every comparison of which
  needs the seed and public keys only: the norm bounds, `u`, `v_t` on the payee's registered key of the recorded
  version with the same digits, `O_t` recomputed, and with `A = 1` `v_a` and `O_a` on the state's auditor's keys.
  C reads the payment only when both pass. Anything else is the one outcome `unreadable`, whichever part failed:
  for C the payment did not happen, and C does not act. This is what "B can spend it" means on such a token
  ([SAU-0042](#SAU-0042)). The case it closes: a payer that seals a junk `O_a` makes a credit B's wallet skips
  (step 9), and a C that checked only the payee's `v` and opening would act on it.
- **What the others check.** The payee's holder check and the state's auditor's are unchanged in what decides them;
  neither depends on C's copy or opening. A payer that seals junk to C makes a payment that B receives and C does
  not read: for C it is unpaid. B can tell: from its seed it recomputes `v_c` and `O_c` on C's public keys and
  compares them with state, and the payee's read reports the result ([SAU-0070](#SAU-0070)); so can the state's
  auditor.

<a id="SAU-0024"></a>**SAU-0024 — The taxed payment with C, `R_TX_TAX2`.** `R_TX_TAX`
([PTX-0020](2026-12-22-pqz-taxed-payment.md#PTX-0020)) with `pk_c` and one copy `v_{c,N}` of the payee's leg at window
0 of the payment group. Forms `(S, F, A)` as built, each with C, at every set; at `n2048-kmax1024` the two with `S =
0`, `A = 1` are in two groups and the two with `S = 1`, `A = 1` are opening-only ([SAU-0021](#SAU-0021)). Nothing else
of the relation changes: the rule block, rows L, U, M and F, and, outside the two-group form, the fee group.

- `S = 0`: the payment group gains one `v`; hints as SAU-0021; `e2_{c,N}` is drawn after the group's state
  copies, as in SAU-0022.
- **`S = 0`, `A = 1` at `n2048-kmax1024`: two groups.** Group 0 is the payment group with the payee's leg alone:
  `v_f`, `v_N`, `v_{a,N}` and `v_{c,N}` under `(r_0, e1_0)` and `u_pay`, from `seed_enc` as built, `e2_{c,N}` last.
  Group 1 holds the tax leg and, with `F = 1`, the fee leg, with their state's copies, under its own `(r_1, e1_1)` and
  `u_tax`, from `seed_enc_1` by the built group rule
  ([CTR-PQZ-0019](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0019): `e2` of each leg in leg order, then each
  copy's). With `F = 1` it is the built fee group with the tax leg before the fee leg; with `F = 0` it is one `u` and
  one proof group more than the built form (about 15 KB of proof [estimate]). A copy sits at the window of its leg's
  index in its group: the payee 0 in group 0, the tax account 0 and the fee payee 1 in group 1. The statement carries
  `u_pay`, then `u_tax` where the built one has `u_fee`, and the legs in their order; the decoder takes the grouping
  from the set's generated form, never from a length. In the entry the second `u` is a named field of its own, `uTax`,
  and `uFee` is empty in this form (`BadPayload` otherwise). The envelopes take their coins from the payment's seed,
  as built ([PTX-0011](2026-12-22-pqz-taxed-payment.md#PTX-0011)), so none rests on one group; the seal guard's
  fingerprint takes `P(u_tax)` where the built one takes `P(u_fee)`. Stored form: [SAU-0038](#SAU-0038).
- **One seed under two forms: accepted, and guarded.** `seed_enc` and the group seeds bind no form and no leg list
  ([CTR-PQZ-0019](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)). Under the fault the seal guard exists for (one
  counter and salt, two builds), a built taxed build with a fee leg and a two-group build with C draw their second
  group from one `seed_enc_1`: the built `v_{a,F}` and this form's `v_{a,T}` then sit at window 0 of `pk_a` under one
  `r_1`, and their difference shows `T − F`, where two one-group forms gave hints only. Accepted beside
  [SAU-0023](#SAU-0023)'s case, and guarded as it: the payment guard runs once per build in every form and keeps one
  table ([PTX-0022](2026-12-22-pqz-taxed-payment.md#PTX-0022)), so a two-group build under a seed a built taxed build
  recorded, and the reverse, is `SeedReused` and returns no ciphertext.
- `S = 1`: C is a reader of the **payment group's** seed `seed_grp(1)`, by one more sealed opening. Every opening of a
  taxed payment with C is [PTX-0022](2026-12-22-pqz-taxed-payment.md#PTX-0022)'s with the labels
  `SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1` and `SCAAS-PQZ-OPEN-TAX-AUD2-KEK-V1`: `coins = SHAKE256(label ‖ seed_grp(g) ‖
  u8(role) ‖ u8(leg) ‖ keccak256(kemPk))[0..64)`, `kek = HKDF-SHA256(ikm = ss, salt = ∅, info = label ‖ u8(role) ‖
  u8(leg))`. For C `role = 2` and `leg = 1`, the payment group's number, as the auditor's `leg` is its group's number;
  its `aad` is PTX-0022's with C's UA and key version and the ciphertext hash over `P(u_pay)` and `P(v_{c,N})`. A
  holder of that seed reads both legs of the group, so C reads the tax too. C is no reader of the fee group. `Enc` of
  the payment group draws as built, then `e2_c` last, and every reader expands with the whole key list. **C's check**
  is SAU-0023's on the payment group: its own part (`u_pay`, `v_{c,N}`, `O_c`), then the recipient's check of PTX-0022
  for the payee's leg and for the tax account's (both `v`, both openings, and with `A = 1` the state's two copies and
  its opening of the group); one outcome `unreadable` otherwise.
- **Equal opening keys.** With a fee leg on an opening token the builder also refuses a C whose opening KEM key has
  the bytes of the fee payee's (`EQUAL_OPENING_KEYS`,
  [PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016)): equal bytes are one secret, so C would read the fee group
  and the fee payee the payment group. The token does not check it, as built.
- **The sealed reference** of an opening token ([PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016)) is under a key
  from `seed_grp(1)`, so C reads `payNo` there. Its `ctx` is `chainUid ‖ token(20) ‖ payee ‖ taxAccount ‖
  auditorUA` (0 when off) `‖ secondAuditorUA ‖ payId` and its label `SCAAS-PQZ-TAX-AUD2-PAYREF-V1`, so a reference
  of a built payment is none here.
- **The payment's seal guard** gains C in its fingerprint as in SAU-0023, under the label
  `SCAAS-PQZ-SEAL-GUARD-TAX-AUD2-V1`.
- No envelope is sealed to C on a token without the opening: C gets `payNo` and its salt off chain
  ([SAU-0041](#SAU-0041)).

<a id="SAU-0025"></a>**SAU-0025 — Ids, ops and domain separation.** Generated from `set.toml` by `gen_set.py`; no
hash is written by hand.

| Id | Label suffix | Serves | Refuses |
|---|---|---|---|
| `PQZL_AUD2_ID` | `…/aud2-v1` | `R_TXM2`; `R_TX_TAX2` with `S = 0`; C's disclosure ([SAU-0050](#SAU-0050)) | every built form |
| `PQZL_AUD2_SPLIT_ID` | `…/aud2-split-v1` | `R_TXS2`; `R_TX_TAX2` with `S = 1`; never on the precompile path, as `PQZL_SPLIT_ID` | every built form |
| `PQZH_POOL_AUD2_ID_MDS`, `…_P2` | `pqzh-pool-aud2/…/v1` | ops 20 and 21, at the sets that have a pool ([SAU-0026](#SAU-0026)) | every built pool form |
| `PQZH_POOL_TAX_AUD2_ID_MDS`, `…_P2` | `pqzh-pool-tax-aud2/…/v1` | op 22, at the sets that have a pool ([SAU-0028](#SAU-0028)) | every built pool form and ops 20 and 21 |

- **Ops.** 18 the transfer with C (op tag `keccak256("SCAAS-PQZ-OP-TRANSFER-AUD2-V1")`), 19 the taxed payment with C
  (`…-TRANSFER-TAX-AUD2-V1`), 20 the pool's note-out with C, 21 the pool's merged hidden withdraw with C, 22 the
  pool's taxed note-out with C. Ops 1 to 17 are the built ones; 18 to 22 are free. Two built tests take 18 as their
  unknown op (`pqz-core/stmt/src/pool.rs`, `pqz-core/ffi/tests/common/mod.rs`): both move to a number that stays
  unknown.
- **The pool's op tags are one per variant, as built** ([PQP-0041](2026-11-30-pqz-anonymity-core.md#PQP-0041)):
  `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")`, `<flags>` the four letters `A<0|1>C<0|1>L<0|1>U<0|1>`, a letter
  an op does not vary on being 0. Op 20 is `NOTE-OUT-AUD2` and varies on `U`, the state's copy: two tags. Op 21 is
  `WITHDRAW-HIDDEN-AUD2` and varies on `C` and `U`: four. One layout per `(op, opTag)`, and the decoder takes the
  variant from that pair; the six tags are made by the generator, in the closed list with the built ones. A layout's
  length is no mark of its form (a payout with C alone can be as long as a built one with the state's copy): the pair
  and the id are, and each is a word of the statement. Op 22's tags
  are [SAU-0028](#SAU-0028)'s closed list: of ten possible names a set generates seven, five or six.
- **The id word decides the grammar of ops 18 and 19, in the core too** (the core's reading, confirmed
  2026-12-29). For a built op the PQZL core only hashes the statement's id word; for ops 18 and 19 it reads it:
  `PQZL_AUD2_ID` is `S = 0`, `PQZL_AUD2_SPLIT_ID` is `S = 1`, any other word is refused by the codec's own name
  before anything else is read. The form is then `(op, S, the header's words)`, `A` from `auditorOn`, `M` or `F`
  from their words, and the length is required exact for that form; the proof limit is read from the same word.
  The length cannot say `S`: at `n2048-kmax1024` the taxed forms `S = 0` and `S = 1` with `F = 0`, `A = 1` have one
  statement length. Sound: the id word is a word of the statement, the transcript absorbs the statement whole, and
  the two ids differ, so no statement is of two forms and a proof made under one grammar meets another challenge
  and another relation under the other. The word is the token's, by its opening flag: the contract builds the
  statement and a caller passes none. Every reader of a statement (the stmt codec, both cores, the precompile, the
  software verifier) takes `S` from this word and from nothing else. Tests: at `n2048-kmax1024` a valid statement
  and proof of the form `S = 0`, `F = 0`, `A = 1` with its id word replaced by the split id decodes as the split
  form and its proof is refused, and the reverse; an id word that is neither is refused by name with no relation
  chosen; the two lengths equal there (the test's premise, asserted). Mutants: `S` taken from the length; the id
  compared after the form is chosen.
- **Prices and codes.** Each op has its own price row
  ([CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011)) and each PQZL form its own ABDLOP code, assigned
  by the generator and distinct from every existing code. C's disclosure has no op of its own: it is the built
  disclosure op of `R_DR`, op 5, with its own op tag, under `PQZL_AUD2_ID` ([SAU-0050](#SAU-0050)). A price row is
  keyed by op, id and length, so op 5 under that id is a row of its own, calibrated with ops 18 to 22.
- **Proof limit of the PQZL forms with C: 147,456 B (owner 2026-12-29).** A proof under `PQZL_AUD2_ID` or
  `PQZL_AUD2_SPLIT_ID` is at most 147,456 B (144 KiB), at every set, C's disclosure under `PQZL_AUD2_ID` included
  (the limit is the id's, not the op's); the built PQZL ids keep `MAX_PROOF` 98,304 B and
  the pool ids `MAX_PROOF_PQZH`, so no built bound, vector or refusal moves. The limit is the id's, read after the
  id as the built per-id limits are ([CTR-PQZ-0010](../../decisions/CTR-PQZ-0010.md)), in the cores, the precompile,
  the software verifier and the contracts alike. Why: `R_TXM2` with `M = 8`, `A = 1` is computed by the codegen at up
  to 140,460 B at `n2048-kmax1024` (about 134,300 B expected), about 104,500 B at `n2560-kmax16384` and about
  113,600 B at `n2816-kmax65536`, and about 96,200 B at `n2304-kmax4096`: over or at 98,304 B. These figures are
  **computed, not measured** (the Task 0 sizes summary of the plan); the core task's measured proofs replace them.
  `MAX_INPUT` 524,288 B stays: the largest input at the new limit is 5 + 364,448 + 147,456 = 511,909 B (`R_TXM2`,
  `M = 8`, `A = 1`, `n2816-kmax65536`). The limit holds the eight-payee form with both auditors, which the core builds
  at every set and a token admits only where its release was deployed with the value 8 ([SAU-0022](#SAU-0022-cap)). Tests: under each of the two ids a proof of 147,456 B is inside the bound and
  one of 147,457 B is refused by the bound's own name; a proof over 98,304 B is still refused under every built PQZL
  id (the control: the same bytes under the new id pass the bound); the largest input of every generated form at
  the limit is inside `MAX_INPUT`, per set.
- **Separation.** Every existing id refuses every form of this spec and each id above refuses every built form,
  by the codec's own refusal as built (`ProofSystemId` in the transfer codec, the pool codec's `Id`). The ids a
  set generates are pairwise distinct. `n2816-kmax65536` has no pool: its two pool ids of this spec are the zero
  constant, as its built pool ids are, with no digest row, no price row and no form; a token of
  that set has no pool, built or with C. The built ids, statements, vectors and `id-digests.json` rows do not move
  ([CTR-PQZ-0009](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0009)).
- **Three built proofs on an entry with C, the exceptions to that separation.** Step A of a PQZ pool payout with
  C is the built op 9 proof under the built pool id and tag. The Zether pool's circuit proof of a hidden withdraw
  with C is the built circuit under the built key ([SAU-0013](#SAU-0013)). Each is told from its built twin by
  `ctx` alone, which is the hash of another struct ([SAU-0033](#SAU-0033)), so a proof made for one entry fails at
  the other. And the built disclosure kinds on an entry with C are the built statements under the built ids
  ([SAU-0050](#SAU-0050)): they open a stored ciphertext and name no form.
- A token's `proofSystemId()` is unchanged. An entry of this spec uses the id of the token's opening flag, shown by
  the view `secondAuditorPsid()`; the merged payout and step B with C use `poolSecondAuditorPsid()`, the taxed step B
  with C `poolTaxSecondAuditorPsid()`. Step A with C keeps the built pool id: its proof is op 9, unchanged, and only
  its `ctx` struct is new (SAU-0026). On an `OFFCHAIN` token the verdict carries the entry's id, passed to
  `requireVerdict` as the taxed entry passes the tax id ([PTX-0021](2026-12-22-pqz-taxed-payment.md#PTX-0021)).
- PQZL only for the payments from a balance, as the taxed payment; the pool's forms are PQZH, as the pool is.

<a id="SAU-0026"></a>**SAU-0026 — The pool's hidden payout with C.** The payout is a credit in the single transfer's
blob layout with `vAuditor`, proven inside the pool's circuit
([PQP-0027](2026-11-30-pqz-anonymity-contract.md#PQP-0027),
[PQP-0028](2026-11-30-pqz-anonymity-contract.md#PQP-0028)). With C the note-out statement gains `pk_c` and `v_c`
(SAU-0020 at window 0 of the payout's `(r, e1)`) and the circuit the row that ties `v_c` to the payout's digits: a new
circuit form under the ids of SAU-0025, in both pool hashes. The merged withdraw (op 21) and step B (op 20) each take
it; step A's proof (op 9) is unchanged and only its `ctx` differs ([SAU-0033](#SAU-0033)). **Where the two
stand** (the core's reading, confirmed 2026-12-29): `pk_c` after `pk_a`, or after `pk_R` without the state's copy, and
before `u`; `v_c` after `v_a`, or after `v_R`, and last: `… ‖ pk_R ‖ [pk_a] ‖ pk_c ‖ u ‖ v_R ‖ [v_a] ‖ v_c`, the order
of SAU-0022 and SAU-0023. The tag says whether `pk_a` and `v_a` are there, so each `(op, opTag)` has one layout of
one length and no field's place depends on a byte read before it. On an opening token the
payout gains C's sealed opening as SAU-0023, and C's check there is SAU-0023's whole. 48 hints with both auditors, 32
with C alone (SAU-0021). The payout's parent seed ([PQP-0064](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)) of a payout
with C is, in full:

```text
seed_out = HKDF(fvkSeed, "SCAAS-PQZ-POOL-OUT-AUD2-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖ keccak256(pk_R) ‖
           be64(kv_R) ‖ keccak256(pk_a) ‖ be64(kv_a) ‖ auditorUA ‖ secondAuditorUA ‖ keccak256(pk_c) ‖ be64(kv_c) ‖
           keccak256(kem_R) ‖ [keccak256(kem_a)] ‖ keccak256(kem_c))
```

for the merged payout and for step B alike: `pk_a` empty, `kv_a` 0 and `auditorUA` 0 without the state's copy; the
three KEM key hashes only on an opening token, the state's auditor's only when its copy is on. So the seed is over
every key and version the payout encrypts to, and a step B proved again after any of them moved gets fresh
randomness. A ragequit has no payout with C.

<a id="SAU-0028"></a>**SAU-0028 — The pool's taxed payout with C, `R_NOTE_OUT_TAX2`.** `R_NOTE_OUT_TAX`
([PPX-0010](2026-12-22-pqz-pool-taxed-payment.md#PPX-0010) to
[PPX-0016](2026-12-22-pqz-pool-taxed-payment.md#PPX-0016)) with `pk_c` and one copy `v_{c,N}` of the payee's leg
(SAU-0020, at window 0 of the payee's group) and the circuit row that ties it to the digits `d_N`. Always two steps,
as its twin: a step A with C ([SAU-0033](#SAU-0033)), then this step B. The rule block, rows L, U, M and F and the
sum `N + T + F = w` do not change.

- **Shapes.** The circuit depends on the legs, the groups and the copies, never on the opening. Outside the
  opening-only list a group never holds more hints than its set accepts ([SAU-0021](#SAU-0021); without the state's
  copy 64, as the built rule): where the payee's group cannot take C's 16, a leg leaves it.

  | `<NAME>` | Group 1 | Group 2 | Hints, C alone | Hints, both |
  |---|---|---|---|---|
  | `NOTE-OUT-TAX-AUD2` | `N`, `T` | none | 48 | 80 |
  | `NOTE-OUT-TAX-FEE-AUD2` | `N`, `T`, `F` | none | 64 | 112 |
  | `NOTE-OUT-TAX-FEE2-AUD2` | `N`, `T` | `F` | 48 and 16 | 80 and 32 |
  | `NOTE-OUT-TAX-SPLIT-AUD2` | `N` | `T` | not generated | 48 and 32 |
  | `NOTE-OUT-TAX-FEE-SPLIT-AUD2` | `N` | `T`, `F` | not generated | 48 and 64 |

- **Which shape a payment has** (`A` the state's copy, `F` the hidden fee leg; the generated tags are the closed list
  under **Ids, op and tags**, and a token takes the shape its row names for its set):

  | Token | `F = 0` | `F = 1` |
  |---|---|---|
  | without the opening (`S = 0`), C alone | `…-TAX-AUD2` | `…-TAX-FEE-AUD2` |
  | without the opening (`S = 0`), both | `…-TAX-AUD2`; at `n2048-kmax1024` `…-TAX-SPLIT-AUD2` | `…-TAX-FEE-AUD2` (`n2560-kmax16384` alone); else `…-TAX-FEE2-AUD2` (`n2304-kmax4096`); else `…-TAX-FEE-SPLIT-AUD2` (`n2048-kmax1024`) |
  | opening (`S = 1`), C alone or both | `…-TAX-AUD2` at every set | `…-TAX-FEE2-AUD2` at every set, the fee leg's own group always, as built |

- **`n2048-kmax1024` with both auditors.** One group would hold 80 hints against 64. On a token without the opening,
  whatever its key class, the payee's group is split and every group is inside the count (the payee's leg with its two
  copies 48; the tax leg, with the fee leg when there is one, 32 or 64): the two split shapes. **An opening token
  keeps the unsplit shapes there, `…-TAX-AUD2` and `…-TAX-FEE2-AUD2` with `U1`, on the opening-only list**
  ([SAU-0021](#SAU-0021)): its payee, tax account, state's auditor and C are each sealed the payee's group's seed, so
  the count protects nothing they do not hold, and its sealed reference and its readers stay on one group seed
  ([PTX-0016](2026-12-22-pqz-taxed-payment.md#PTX-0016)), which a split would end. A tag's circuit does not know the
  token's class, so the class is held outside it: the token takes those two tags only with its opening flag on, which
  is immutable (a token without the opening takes the split shapes there, from its own state and never from the call),
  and the SDK and the verifier service refuse them for a token without the opening, by `OpUnsupported()`'s name. **The
  precompile serves neither.** An opening token is `OFFCHAIN` by construction: `PRECOMPILE` with the opening flag is
  `PqzVerifyConfigInvalid` at initialisation ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)), and
  an `OFFCHAIN` token's pool proof goes to its verifier's verdict and never to the precompile
  ([PQP-0060](2026-11-30-pqz-anonymity-contract.md#PQP-0060)). So the core's precompile path answers the zero word for
  an op 22 statement under either opening-only tag, as it does for the taxed payment's split id
  ([PTX-0021](2026-12-22-pqz-taxed-payment.md#PTX-0021)), and its `OFFCHAIN` path alone verifies them: a `PRECOMPILE`
  token is held by the core, not by its own flag alone. The refusal is by the tag: `…-TAX-FEE2-AUD2` with `U1` has the
  statement length of `…-TAX-FEE-SPLIT-AUD2` there, so no length tells them apart.
- **Who holds the hints, named for the cryptography review of the round.** The twin's derived line, "a coalition that
  still has something to learn holds at most 32 hints" ([PPX-0012](2026-12-22-pqz-pool-taxed-payment.md#PPX-0012)),
  does not hold with C. In `…-TAX-FEE-AUD2` the payee, the fee payee and C know `N` and `F`, not `T`, and hold 48
  hints on the group (every set with `U0`; `n2560-kmax16384` with `U1`). At `n2048-kmax1024` that group is 64 hints in
  all, the set's maximum, where the twin's largest was 48. Every count is inside the accepted one. What the review
  checks: the estimate at 48 hints held by a coalition with one amount left to learn, and a pool group at its set's
  maximum.
- **Ids, op and tags.** Op 22 under `PQZH_POOL_TAX_AUD2_ID_MDS` or `…_P2` ([SAU-0025](#SAU-0025)); `opTag =
  keccak256("SCAAS-PQZ-OP-POOL-<NAME>-A0C0L0U<0|1>-V1")`, `U` the state's copy. **The list is closed**, generated per
  set: with `U0` the first three names at every set with a pool; with `U1` at `n2048-kmax1024` the two split names
  and, opening-only, `…-TAX-AUD2` and `…-TAX-FEE2-AUD2`; at `n2304-kmax4096` `…-TAX-AUD2` and `…-TAX-FEE2-AUD2`; at
  `n2560-kmax16384` those two with `…-TAX-FEE-AUD2`: seven, five and six tags. Every tag outside the opening-only list
  is inside its set's count. A tag that would fit and is not listed (a split tag at a larger set) is not generated,
  and the generator's test compares the set of tags with this list. The transcript is the pool's, with op byte 22. A
  tag is never left out for gas ([SAU-0061](#SAU-0061)).
- **Statement.** [PPX-0014](2026-12-22-pqz-pool-taxed-payment.md#PPX-0014)'s, every word supplied by the token, with
  `pk_c` after `[pk_a]` and `v_cN` after `[v_aN]`; block word 0 `payee`, `cw` and block word 10 `payId` come from the
  step-A record made with C. Length `688 + 8n·(3 + F + A + G) + 128·((2 + F)·(1 + A) + 1)`, `G` the number of groups.
  In a split shape `u_1` is the payee's group and `u_2` the other; the legs keep their order. Lengths in bytes
  [derived from the formula], C alone / both, "—" a tag the set does not generate:

  | Set | `…-TAX-AUD2` | `…-TAX-FEE-AUD2` | `…-TAX-FEE2-AUD2` | `…-TAX-SPLIT-AUD2` | `…-TAX-FEE-SPLIT-AUD2` |
  |---|---|---|---|---|---|
  | `n2048-kmax1024` | 66,608 / 83,248 (opening-only) | 83,120 / — | 99,504 / 116,272 (opening-only) | — / 99,632 | — / 116,272 |
  | `n2304-kmax4096` | 74,800 / 93,488 | 93,360 / — | 111,792 / 130,608 | — | — |
  | `n2560-kmax16384` | 82,992 / 103,728 | 103,600 / 124,464 | 124,080 / 144,944 | — | — |

  The largest, 144,944 B, is under the built bound of a pool statement, `MAX_INPUT − 5 − MAX_PROOF_PQZH` = 196,603 B;
  op 22's tags join the built test of that bound (`max_input_fits`, `pqz-core/stmt/src/pool.rs`). The proof of the
  largest shapes against `MAX_PROOF_PQZH` (327,680 B) is settled by the core task's measurement, not by this table.
- **Seeds.** `seed_pay` is [PPX-0013](2026-12-22-pqz-pool-taxed-payment.md#PPX-0013)'s under the label
  `"SCAAS-PQZ-POOL-TAX-OUT-AUD2-V1"`, its inputs followed by `secondAuditorUA ‖ keccak256(pk_c) ‖ be64(kv_c)` and, on
  an opening token, `keccak256(kem_c)`; the `salt` is this step's own, fresh per build. The group seeds keep their
  built function and inputs, over the legs of each group as the shape has them. `Enc` of the payee's group draws as
  built, then `e2_c` last.
- **Auditor windows.** A copy sits at the window of its leg's index in its group, as built: in a split shape the payee
  0 in group 1, the tax account 0 and the fee payee 1 in group 2.
- **On an opening token** C is one more reader of the payee's group seed, by one more sealed opening under SAU-0024's
  labels (`role = 2`, `leg = 1`), and so reads the tax leg too; C's check is SAU-0024's on that group. The seal guard
  is SAU-0024's label over the twin's fingerprint ([PPX-0013](2026-12-22-pqz-pool-taxed-payment.md#PPX-0013)) with C.
  The sealed reference is SAU-0024's, with `auditorUA` the auditor of the step-A record's epoch. The builder refuses a
  C whose opening KEM key has the fee payee's bytes (`EQUAL_OPENING_KEYS`).
- **Every key carries a verified `R_REG` proof**, C's too, as
  [PPX-0012](2026-12-22-pqz-pool-taxed-payment.md#PPX-0012) asks of the twin's four keys: a related key in a shared
  group opens another leg.

<a id="SAU-0027"></a>**SAU-0027 — C's key: class, versions, rotation.** C's key is of the token's class and scope
([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)): the registry key on a `PRECOMPILE` token; the
shared `OFFCHAIN` key of the chain, with its opening KEM key, on a shared-key token; a key C registered for that one
token on an own-key token. A C without such a key cannot be named there (`SecondAuditorKeyMissing`); the payer's
wallet says which registration is missing. The payment binds the version it encrypted to and the entry keeps it: the
last key version of the op blob's tail ([SAU-0038](#SAU-0038)), which `secondAuditorOf` returns; C rotates its key as
any holder does, reads each entry with the secret of the recorded version, and keeps old secrets for old entries. On
Zether a key is a UA: a C that changes its key is another C.

## 5. Contracts (EVM) — SPECIFIED

<a id="SAU-0030"></a>**SAU-0030 — Entries: one per operation, named typed parameters, relayable.** On the Zether
kinds 2, 3, 10, 11 and the PQZ kinds 4, 5, 12, 13, each with its statement view. The names are controller calls.

| Operation | Zether | PQZ |
|---|---|---|
| transfer with C, `M ≥ 1` | `mtxConfidentialTransferSecondAuditor` | `mtxConfidentialTransferSecondAuditor` |
| taxed payment with C (kinds 10, 11; 12, 13) | `mtxConfidentialPayWithTaxSecondAuditor` | `mtxConfidentialPayWithTaxSecondAuditor` |
| pool, merged hidden payout with C | `mtxPoolWithdrawHiddenSecondAuditor` | `mtxPoolWithdrawHiddenSecondAuditor` |
| pool, step A and step B with C | — | `mtxPoolWithdrawStepASecondAuditor`, `mtxPoolWithdrawStepBSecondAuditor` |
| pool, taxed payout with C (kinds 10, 11; 12, 13) | `mtxPoolPayWithTaxSecondAuditor`, one step | `mtxPoolPayWithTaxSecondAuditor`, a step B after a step A with C |

- **The new fields enter as one named, typed struct** (controller call 2026-12-29, the owner may override; it
  replaces "beside them as named parameters" where this rule said it). Each entry takes the structs of its built
  twin and, beside them, one struct of its own that holds every field this spec adds to that entry, each named and
  typed, and with them the state's auditor's fields where the twin takes those as flat parameters. Flat parameters
  do not compile: the PQZ transfer in that form is "stack too deep" under solc 0.8.38's legacy code generation (the
  size probe of the plan's Task 0), and one shape serves every entry. The struct is an argument's shape only: its
  members are the fields listed below, nothing is packed into `bytes` beyond a ciphertext, an opening, a key and a
  proof, so the explicit-parameters rule holds; what the payer signs is SAU-0031's and does not change with it, and
  the statement view takes the same struct. No struct that another entry shares gains a member. The structs' names
  are controller calls, made with the contract task. Tests: each entry's ABI holds the twin's structs unchanged
  (their typehashes pinned as built) and one struct more; a field of this spec passed outside it has no entry.
- **The pool's taxed payout is the one exception: both its structs are its own** (controller call 2026-12-31; owner: no, the owner may override;
  [SAU-0039](#SAU-0039) said so already and this rule did not). On PQZ its signed struct is the twin's without the
  Reference group, so the twin's cannot stand unchanged, and its output struct is a type of its own; on Zether the
  struct, the credit and the link are each a type of its own. The twin's structs are in no parameter of that entry
  and are not edited. Test: its ABI holds no struct of the twin, and the twin's typehashes stay pinned as built.
- **A flat parameter of the twin may stand in that struct** (controller call 2026-12-29, the owner may override;
  a general allowance, of which the state's auditor's fields above are one case). Found by the size probe: every
  entry compiles in the one-struct shape except Zether's `mtxPoolPayWithTaxSecondAuditor`, which is one stack slot
  too deep beside the twin's flat parameters, and compiles once `envelopePayee`, `envelopeTax` and `splitMemo`
  stand inside its struct. So: an entry of this spec keeps its twin's flat parameters flat where it compiles so;
  where it does not, the fewest of them that make it compile move into the entry's own struct, each under the
  twin's name and type, and the commit names them with the compiler's message. Nothing else changes by it: a
  moved field is still named and typed and nothing is packed (a field that is `bytes` on the twin is the same one
  crypto object here); the twin's entry, its structs and their typehashes are untouched, and no shared struct
  gains a member; what the payer signs is SAU-0031's and holds the same fields whichever side of the struct they
  are passed on; the statement view takes the same shape as its entry; the node builds the call from named
  fields as for any entry, and its row names the moved fields as members. Not for one entry alone: one rule for
  every entry and family. **The shape is fixed once**: at the commit that names the moved fields an entry's shape is
  settled and pinned by its selector and by the type string of its arguments; a later compiler, set or field never
  derives it again, and a change of a pinned shape is a change of the interface with its own ruling, new vectors in
  every client and the node's row. Tests: for each
  entry, every parameter of its twin is present exactly once, flat or as a member, with the twin's name and
  type; the type string of what is signed (SAU-0031) is pinned and does not name the argument's struct; a value
  given both flat and as a member has no entry.
- **Parameters.** The fields named here are members of that struct; "beside" below means beside the twin's
  structs, in it. Each entry takes the structs of its built twin's shape with the new named fields beside them, never
  inside a struct that another entry shares (`PqzTransferArgs`, `ZetherMulti` and the pool structs keep their
  typehashes): `bytes32 secondAuditorUA`; on PQZ `uint64 secondAuditorKeyVersion`; per leg C's copy (PQZ `bytes
  vSecondAuditor`; Zether `G1 cAud2`); on an opening token `PqzOpening openingSecondAuditor`; on the transfer and the
  pool payouts `bytes32 payId`; the state's auditor's three fields as on the built twin. A ciphertext, an opening, a
  key and a proof stay `bytes`; nothing else is packed.
- **The PQZ transfer entry, in full** (D-4). One entry serves `R_TXM2` and, on an opening token, `R_TXS2`. It takes
  the built multi arguments (`PqzMultiArgs`, its legs unchanged), and beside them, as the members of its one struct: `bytes[]
  vSecondAuditor`, one per leg in leg order, its length `M`; and the split fields `bytes uFrom`, `PqzOpening
  openingTo`, `PqzOpening openingAuditor`, `PqzOpening openingSecondAuditor`. On an opening token `M = 1`: several
  payees there are `OpUnsupported()`, tested first, whatever the other fields hold. Then the split fields are
  required on an opening token (`openingAuditor` exactly when `A = 1`) and each must be empty on any other token,
  `BadPayload` otherwise. `OpUnsupported` answers a form the token does not have, `BadPayload` a malformed field of
  one it has. Its statement view takes the same parameters. One entry and not two, because a
  declared entry costs about 170 to 260 B on kinds with 51 to 65 B left ([SAU-0037](#SAU-0037)), and every field is
  still named and typed, so the explicit-parameters rule holds. `openingsHash` in `memoHash` binds the three
  openings into what the payer signs.
- **The record mode** of the transfer (0 commit-reveal, 1 full record) is a named field `uint8 recordMode` of the
  one entry instead of a second entry per mode. It is bound by the proof on both schemes: on PQZ folded into the
  statement's binding word as the built entries fold their mode and a word of the auth struct; on Zether by the op
  tag (SAU-0010). A value above 1, and the full record on a `COMPACT` token, are refused
  `RecordModeUnsupported(recordMode)`: the new entry aliases nothing.
- **Relayable, fee 0 or more.** The transfer and the taxed entry have a UA-signed twin under the built fee rules of
  their one-auditor twins, and are on `mtxSelectors()` and `_uaAllowed` with their node rows
  ([SAU-0072](#SAU-0072)). The pool entries are as the built pool payouts: unsigned, bound by `ctx`, sent by anyone
  or by the named relayer.
- **Features.** No new feature bit and no setting: an entry exists on every token created from a release that has it,
  under the features its built twin needs (the taxed entry under bit 23, the pool entries under `pqzPool` or the
  Zether pool, the taxed pool payout as its twin, [SAU-0039](#SAU-0039)). Nothing deployed is upgraded; a token of an
  earlier release has no such entry.

<a id="SAU-0031"></a>**SAU-0031 — What the payer signs.**

- **PQZ.** A typed struct of its own per operation, `PqzSecondAuditorAuth` and `PqzTaxSecondAuditorAuth`: every word
  of `PqzAuth` (of `PqzTaxAuth`) in its order, then `bytes32 secondAuditorUA`, `uint64 secondAuditorKeyVersion`, and
  on the transfer `bytes32 payId` and `uint8 recordMode`. `PqzAuth` and `PqzTaxAuth` and their pins do not move. The
  statement binds `pk_c` and the copies through `bodyHash`, and `payId` as a statement word. A signature over one
  struct is none over another: the type strings differ, and `op`, `opTag` and `psid` are words of each.
- **Zether, relayed.** The transfer's envelope `UAZetherTransferSecondAuditor` holds `secondAuditorUA`, `payId` and
  `recordMode` beside the state's `auditorUA` and `auditorCheck`. The taxed envelope `UAZetherPayWithTaxSecondAuditor`
  holds its twin's words and `secondAuditorUA`: the taxed payment has one record mode, so no `recordMode`, and its
  `payId` stays the twin's word. The proof binds `Y_c` and `payId` in the statement, so the envelope signer cannot
  swap them either; `auditorCheck` stays bound by the envelope alone, the limit ABS-0011 states.
- **Zether, direct.** `envelopeBinding` is ABS-0011's tagged digest of `(auditorUA, auditorCheck)` under a new tag
  `SCAAS-ZETHER-AUDITOR2-V1`, also with `A = 0` (both fields 0): a direct call of this entry never has binding 0, so
  no direct proof of a built entry is one here. `Y_c` and `payId` are bound by the
  statement and the transfer's `recordMode` by the op tag.

- Every digest a client reproduces zeroes the unbound `relayer` and `feeRecipient` as `MetaTxLib.canon` does.

<a id="SAU-0032"></a>**SAU-0032 — Checks, in order.** The built twin's order with the steps of [SAU-0004](#SAU-0004)
placed where the state's auditor's checks stand today, before them; cheap first; every refusal before the proof and
before any state change. Named errors of this spec: `SecondAuditorRequired()`, `SecondAuditorKeyMissing(bytes32)`,
`SecondAuditorKeyMoved(bytes32, uint64, uint64)`, `SecondAuditorAsParty(bytes32)`, `RecordModeUnsupported(uint8)`,
`NoSecondAuditorCopy(uint8)`, `SecondAuditorPayeesOverCap(uint256, uint256)` (more payees with both auditors than
the token's deployed value, [SAU-0022](#SAU-0022-cap)); reused: `KeyReused`, `BadPayload` (a copy of the wrong length, a missing or surplus
opening), `OpUnsupported()` (several payees on an opening token; a form or tag the set does not generate; an
opening-only one on a token without the opening, [SAU-0021](#SAU-0021)), and every refusal of the built twin. On an
`OFFCHAIN` token the verdict's checks are the built ones with the id of SAU-0025 (step A with C: the built pool id and
op 9).

- **Where two names could answer, one wins.** Several payees on an opening token: `OpUnsupported()`, before any
  field is looked at (SAU-0030). A named state's auditor or a check flag with `A = 0`: the twin's `AuditorForbidden`
  (SAU-0003), where the twin tests it, never `BadPayload`.

<a id="SAU-0033"></a>**SAU-0033 — Pool payouts bind C through `ctx`.** The structs of the new pool entries are the
built ones' fields plus `secondAuditorUA` and `payId` (the Zether withdraw, the PQZ merged payout and step A) and,
where the built struct names the payee's key version (the merged payout and step B), `secondAuditorKeyVersion` on
PQZ. Each pool builds `ctx` over its extended struct as it
builds it today, computed by the token and never taken from calldata. The two constructions differ and stay apart:

- **Zether pool** ([ZAP-0061](2026-11-30-zether-anonymity-contract.md#ZAP-0061)). The statement digest is the
  EIP-712 digest, under the token's domain, of `ZetherPoolWithdrawHiddenSecondAuditorCtx`: every field of
  `ZetherPoolWithdrawHiddenSecondAuditor` (the built withdraw's fields, `secondAuditorUA`, `payId`), the credit's
  five points and `cWa2`, the delivery hash and the auditor link's points. The proof and the Σ links' `a_i`, `z*`
  are outside it. `ctx = uint256(statementDigest) mod r` is the public input of the circuit, whose shape does not
  change, and the credit link's transcript absorbs the digest whole ([SAU-0013](#SAU-0013)).
- **PQZ pool** ([the context word, §6 of the pool's contract spec](2026-11-30-pqz-anonymity-contract.md)). `ctx` is
  the EIP-712 `hashStruct` of the entry's own struct, with no domain and no reduction (`chainUid` and the token are
  its fields): `PqzPoolWithdrawHiddenSecondAuditor`, `PqzPoolWithdrawStepASecondAuditor`,
  `PqzPoolWithdrawStepBSecondAuditor`. It is a word of the statement, which the transcript binds; no circuit row
  reads it.

So the spender fixed C when it proved, and nobody who sees the pending payout can add, change or strip C. The struct
names are controller calls.

- **The openings.** On an opening token `openingsHash`, a word of `ctx` in every new pool entry that carries
  openings, is over the three openings in blob order: the payee's, the state's auditor's when on, C's. So nobody
  who sees a pending payout can replace C's opening, which would pay the payee and leave C `unreadable`.
- **Step A with C (PQZ)** runs steps 1, 2 and 4 of SAU-0004 on UAs (the state's auditor is the shared one of the
  epoch the record keeps) and writes its step-A record, the built record's fields and `secondAuditorUA`, **into a
  mapping of its own**, and the nullifier record with kind 4 (below). A `payId` that is not 0 it writes once, as the
  reference's word under the payout's `ref`, which the nullifier already fixes
  ([SAU-0034](#SAU-0034)); the step-A view returns it. With a reference the step-A record also keeps that `ref`
  (one word more, never for 0): the page of [SAU-0038](#SAU-0038) owes the reference at a spend's position, where it
  has the nullifier's hash and no way to `ref`. It writes no record word, no entry of C's list and no
  `SecondAuditorNamed`: between the steps C has no credit and no entry in its list. The step is public all the
  same: the step-A record, its view and spend event 7 name C. A step A without its step B is no payment for C.
- **Step B with C** reads that mapping only. Its own struct names `recipientKeyVersion`, as built, and
  `secondAuditorKeyVersion`; it names neither C nor `payId` again, as the built step B names no recipient: both are
  what step A fixed, reached by the nullifier, so a step B cannot change them. Both versions must be current at
  step B (the built `StaleKeyVersion`; `SecondAuditorKeyMoved`), and the byte distinctness over the keys it loads,
  the payee's, the state's auditor's and C's, runs at step B as built (`KeyReused`). It then writes the two record
  words, the list entry and the event ([SAU-0034](#SAU-0034)); the reference's word is already there.
- **The way out.** A step B refused for a moved version or for `KeyReused` consumes nothing: the step-A record
  stays, and the spender proves step B again for the versions then current, as it does today when the payee's
  version moved. A change of C's key therefore delays a payout and cannot strand a spent note; a case that could
  (C and the payee holding equal key bytes for good) is the built case of the payee and the auditor, with one key
  more in the comparison.
  **C can hold the payout back** (controller call 2027-01-01, the review's P-2; owner: no, the owner may override;
  as BUILT, UNAUDITED). After a step A with C the only exits are the two steps B with C, and C is a third party the
  payer chose, not the token's auditor. C delays a step B by moving its key before it lands
  (`SecondAuditorKeyMoved`; the spender proves again, each time), and on an own-key `OFFCHAIN` token whose registry
  has no verifier for the key's proof, where one-owner-per-key is not checked, by registering the payee's public
  key bytes as its own scoped key (`KeyReused` until the payee moves its key; C can repeat it). C gains no value
  and learns nothing by either; it costs C a registry write each time and the spender a proof. No rule closes it;
  the payer is told before step A ([SAU-0040](#SAU-0040)).
- **The shared nullifier record, and what the built consumers do** (PQZ). The built step B and taxed step B do
  not look for a step-A record: they test the nullifier record's `kind` (1 withdraw, 2 ragequit, 3 step A) and
  refuse anything but 3. So a payout with C writes kinds of its own in that record, unused today: **4** for a step
  A with C and **5** for a merged hidden payout with C.
  - The built step B and the built taxed step B (`mtxPoolPayWithTax`) on a kind 4 answer `PoolStepAUnknown` with no
    change of code or gas; step B with C and the taxed step B with C ([SAU-0039](#SAU-0039)) refuse any kind but 4 by
    the same error. Every spend test (`kind != 0`: `NullifierSpent`) holds for both forms: the nullifier set is one.
  - The state's auditor's link (`mtxPoolLink`), which must land before step B where the token has the link, is the
    one built consumer that serves a payout with C, unchanged: step A with C writes the link record as built
    (`linkCommit`, `feeL`, the epoch) and writes the payout's recipient into the nullifier record's own `recipient`
    field, which the built link reads for every kind but 3. The nullifier record's other fields are written as
    the built step A writes them, `feeRecipient` with the link included, so the link pays the fee where the
    spender said. **`recipient` is written there only where the token has the link** (controller call 2026-12-31; owner: no, the owner may override): the link is its one reader, step B with C and the taxed step B with C take the payee
    from the step-A record, and without the link the word would be a slot (97,920 state gas) nothing reads; it stays
    0 there, as `feeRecipient` does. Its `PoolLinkPending` test before step B is repeated by
    step B with C.
  - The spend log: event **7** a step A with C, **8** a step B with C landed, **9** a merged payout with C, **10** a
    taxed step B with C landed; the built link's event 4 as built. Events 1 to 6 keep their meaning.
  - `outBlob` and its `auditorEpoch` are written by step B with C and by the merged payout with C, as built, and point
    at the payout's blob in the layout of SAU-0038 form 4; the state's auditor finds its copy there. Its reader holds
    the nullifier key and no `ref`, and the nullifier record names none: it takes `outBlob` from that record, takes
    `ref` from the origin in the blob's tail and then the two words, as every reader that starts from a blob
    ([SAU-0038](#SAU-0038)). One mechanism serves it and the payee; no event and no second mapping. The ciphertext is
    in state on both paths.
  - **Other readers of `kind` and of the spend event.** The view `poolSpends` returns both as numbers and takes
    any value. Two built clients do not: `ua-rs`'s pool recovery refuses a page that holds a kind outside 1 to 3,
    and the SDK's scan stops at an event it does not know (`PoolSpendEventUnknown`). So a build of before the release cannot scan a pool past its first payout
    with C: it fails closed and loses nothing. Nothing is live, and the clients learn the kinds and events in the
    same release. A value the old scan accepts is not used: it would make that scan misread the payout.
  - **Zether.** The nullifier word of a hidden withdraw with C carries kind **5**, the first free one
    (`ZetherPoolTypes`: 1 withdraw, 2 ragequit, 3 hidden-amount withdraw, 4 the taxed hidden withdraw of
    [ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)). Kind 4 is not taken: the built recovery reads a
    kind 4 as a taxed payout and would ask for its taxed record. The taxed payout with C carries kind **6**. A build
    of before the release knows neither. Its pool read fails closed for every reader of the pages: `ua-rs`'s recovery
    refuses a note whose spend record has a kind other than 1, 3 or 4 and a credit of a kind other than 3 or 4, and
    the SDK's read refuses a page that holds a kind outside 1 to 4 and a token of a release it does not follow. A
    reader that walks the built `poolTaxedSpends` page alone gets an empty element at a kind 6 position and no error:
    such a reader of a tax account would miss a tax receipt of a payout with C, its balance unaffected (the credit is
    in its pending queue all the same). No built client reads so. No contract path reads the kind or a credit after
    the landing, and the clients learn both kinds in the same release.
- The Zether link's transcript absorbs the statement digest (SAU-0013).

<a id="SAU-0034"></a>**SAU-0034 — Every ciphertext stays in contract state; two words record C.**

- **Ciphertexts.** C's copies and C's opening are stored in the entry's blob (PQZ) or record (Zether) in contract
  state, under the same storage mode as the state's auditor's copy of that entry, never as a hash with calldata or
  an event. The stored layouts are in [SAU-0038](#SAU-0038).
- **Record, two words per entry,** appended to the layout, written by every entry of this spec at its landing (a
  two-step payout: at step B) and by no other:
  - `entrySecondAuditor[ref] = secondAuditorUA`, never 0 for an entry of this spec and 0 for every other entry;
  - `entrySecondAuditorMeta[ref]`: `index` (the entry's place in C's list, 64 bits), `stateCopy` (`A`, 1 bit), `pool`
    (1 bit), `legs` (`M`, 8 bits; on a taxed form `2 + F`, the hidden fee leg counted), `form` (8 bits: 1 transfer, 2
    transfer on an opening token, 3 taxed, 4 pool payout, 5 taxed pool payout) and `landedBlock` (the block of the
    landing, 64 bits): 146 of the word's 256 bits.

  `ref` is the entry reference of a payment from a balance and the payout's reference of the pool (on PQZ the
  payout credit's entry reference, on Zether the nullifier under which the credit answers).
- **The block, and the payer.** A later final snapshot shows that an entry exists, not when it landed: `landedBlock`
  rides in the meta word and costs no slot. The payer of a payment from a balance and its counter are in state once,
  by the payment-from-state rule: on Zether in the entry's origin record (`entryOrigin(ref)`,
  [PFS-0002](2026-12-27-payment-from-state.md#PFS-0002)), on PQZ in the op blob's origin
  ([PFS-0003](2026-12-27-payment-from-state.md#PFS-0003)). `ref` is the scheme's `entryRef` over the two (zether.md
  §12; pq-zero-knowledge.md §7.4), which C recomputes ([SAU-0042](#SAU-0042)). No word of this spec repeats either.
- **The reference, one word, only when given.** `entrySecondAuditorPayId[ref] = payId`, written when `payId ≠ 0` and
  never for 0, by the transfer and by the pool payout (a two-step payout: at step A, SAU-0033). The taxed payment
  keeps `payId` where its twin keeps it (the record's field on Zether, the block in `R` on PQZ) and writes no word
  here; so does the Zether pool's taxed payout. The PQZ pool's taxed payout has the word its step A wrote and the same
  value in `R` ([SAU-0039](#SAU-0039)). One rule over the five forms and both schemes: `payId` is in state under
  `ref`, and `secondAuditorOf(ref)` returns it, 0 when none was given.
- **The list per C, in state.** `secondAuditorEntries[secondAuditorUA]`: a count and one word per index holding
  `ref`, appended at each landing; payments from a balance and pool payouts in the one list, told apart by `pool`.
  This is what lets C find its payments from state alone ([SAU-0035](#SAU-0035)). A party that names C a million
  times pays for a million slots and C reads past them; the list is never trimmed.
- **The credit index (Zether) is the token's one index** ([PFS-0001](2026-12-27-payment-from-state.md#PFS-0001), owner
  2026-12-27): every leg a payment with C credits writes `creditAt(ua, pendingSeq)` as every transfer entry does, with
  the payment's `ref`; a pool payout with C writes the spend's nullifier there, each leg of a taxed one too
  ([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007)). This spec has no index of its own. A word that is an
  `entryRef` leads through `entryOrigin` to the sender and the counter
  ([PFS-0002](2026-12-27-payment-from-state.md#PFS-0002)), which a transfer and a taxed payment with C write as every
  transfer does; a word that is a nullifier leads to the spend's kind, 5 or 6 for a payout with C. On PQZ a payee has
  its pending slot, and the blob's origin gives the reference ([SAU-0038](#SAU-0038)).
- **Cost.** Three new slots and one count update per payment: the two record words and the list word. A fourth slot,
  the reference's word, only for a `payId` that is not 0 on a transfer or a pool payout. A two-step payout's step A
  adds its own words to these (one to four: [SAU-0080](#SAU-0080) row 9 counts them by step). Zether: the credit index's
  word per leg and the origin's record are the token's, written by every transfer entry and no cost of C. PQZ: the
  origin in each op blob is every blob's ([PFS-0003](2026-12-27-payment-from-state.md#PFS-0003)), and no slot. No
  built word, layout or gas moves.
- **Layout.** New words are appended after the last slot of each layout; the layout pins gain rows and no existing
  row moves.

<a id="SAU-0035"></a>**SAU-0035 — Views and events.**

- **Views** (state only, named fields): `secondAuditorOf(ref)` (the UA, the meta word's named fields `index`,
  `stateCopy`, `pool`, `legs`, `form` and `landedBlock`, `payId`, and on PQZ C's key version, read from the blob's
  tail, and the op blob's address; all zero for an entry without C, but `payId` between the two steps of a pool
  payout, SAU-0033); on Zether the token's `creditAt(ua, pendingSeq)` and `entryOrigin(ref)` (SAU-0034);
  `secondAuditorEntryCount(secondAuditorUA)`, `secondAuditorEntryAt(secondAuditorUA, index)`, and the paged
  `secondAuditorEntries(secondAuditorUA, offset, limit)` (at most 100 a call); on PQZ the page
  `poolSecondAuditorSpends(from, n)` and the keyed `poolStepASecondAuditor(nullifier)` (SAU-0038); the stored entry
  and its named fields, C's copy and opening among them, through the views of [SAU-0038](#SAU-0038), which differ by
  scheme, never through a built view; the disclosure entries of [SAU-0050](#SAU-0050); `secondAuditorPsid()`,
  `poolSecondAuditorPsid()` and `poolTaxSecondAuditorPsid()` on PQZ; the views of [SAU-0039](#SAU-0039); one statement
  view per entry.
- **C finds its payments without an index:** read the count at a final block, read the new indexes, and for each
  `ref` the record and the copy, all by state reads under the node-list rule
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). No event and no indexer is needed or trusted, with one exception stated
  in SAU-0040: on the excepted key class C also needs the payment's proof, which is never in state.
- **A payee finds a payment with C from state too:** on PQZ from its pending slot, whose blob's origin gives `ref`
  (SAU-0038); on Zether from the credit index, a pool payout's by the nullifier the index holds (SAU-0034). From `ref`
  it reads which C the payment named and its `payId`.
- **Events** (an index aid; every value is also in state): the built twin's events, and `SecondAuditorNamed(bytes32
  indexed secondAuditorUA, bytes32 indexed ref, uint64 index, bool pool)`.

<a id="SAU-0038"></a>**SAU-0038 — Stored layouts per form; no reader tells a layout from a length.** The built readers
take a blob's or a record's shape from its length, and a payment with C can have the length of a built entry (PQZ: one
payee with C alone has two `v` and two key versions, the objects of a built audited transfer; Zether: five legs with C
are as long as six built legs). Read as a built entry, C's copy would be handed to the state's auditor's reader, which
would apply its secret to a ciphertext made for another key ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).

- **First guard: the second-auditor words are a required input of every reader of an entry**, built ones too: the
  state's auditor's reader, the payee's, the sender's recovery, C's reader, the disclosure views and contracts
  (every kind of the new `ZetherDisclosure`, the PQZ disclosure), the node's index and the verifier service. A
  reader takes `entrySecondAuditor[ref]` and `entrySecondAuditorMeta[ref]` beside ABS-0008's inputs, read with the
  entry under the same node-list rule; it refuses, before any secret is used, when they were not supplied. With the
  UA word 0 it reads the built layout; with it non-zero it reads the layout below that `form`, `legs`, `stateCopy`
  and the token's opening flag name, on a taxed entry with the flags of its taxed record too (the fee leg, each
  envelope, the sealed reference: `secondAuditorTaxedEntry(ref)`, as the built taxed reader takes them from
  `taxedBlob`), and requires the stored length to be exactly that layout's. No reader
  derives `form`, `M`, `A` or the presence of C from a length. A reader of the state's auditor refuses an entry
  with the UA word non-zero and `stateCopy = 0`: it has no copy there.
- **A reader that starts from a blob (PQZ)** has no `ref`. A holder has a pending slot: a blob, two offsets and a
  block, and no state path leads from a slot to `ref` ([PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034)). The
  state's auditor of a pool payout has the nullifier record's `outBlob` ([SAU-0033](#SAU-0033)). Every op blob with a
  reader carries its **origin** before the count byte, a fee blob too
  ([PFS-0003](2026-12-27-payment-from-state.md#PFS-0003): the sender and its counter, or a pool payout's nullifier,
  and a kind byte; 41 or 65 B), and a blob of this spec carries the same: `ref` is recomputed from it by the built
  rule. The reader takes the blob's last byte. Top bit clear: the token wrote the blob for a built entry (it sets the
  bit on every blob of this spec and on no other) and the built path applies, the words being zero. Top bit set: it
  takes `ref` from the origin, then the two words and the entry by `ref`, and requires that the entry of that `ref`
  names this blob's address (`secondAuditorOf` the op blob's, `secondAuditorTaxedEntry` a fee blob's); a blob its
  `ref`'s entry does not name is refused, before any secret. This is the one place where a stored byte and not a word
  says "built": blob and words are one state, read from the same nodes under one rule. The payee, the tax account's
  holder, the fee payee, a pool payout's payee and the state's auditor of a pool payout read so, with no event.
- **PQZ layouts** (`P(·)` the packed form, `n` the number of key versions):

| `form` | Op blob |
|---|---|
| 1 transfer (in two blobs where it does not fit one, [SAU-0078](#SAU-0078)) | `R2 ‖ P(v_f) ‖ ownTag(32) ‖ kv(8·n) ‖ origin ‖ u8(0x80 ∣ n)`, `R2 = salt(16) ‖ P(u_0 … u_{G−1}) ‖ (P(v_j) ‖ [P(v_{a,j})] ‖ P(v_{c,j}) ‖ toUA_j)_{j<M}`, `n = M + A + 1`: the payees' versions in leg order, the state's auditor's when `A = 1`, C's last |
| 2 transfer, opening token | `R2 ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖ O_c ‖ ownTag(32) ‖ kv(8·n) ‖ origin ‖ u8(0x80 ∣ n)`, `M = 1` |
| 3 taxed | the main blob and the fee blob below the table |
| 4 pool payout | form 1 or 2 with `M = 1` and the pool payout's zero `u_f`, `v_f`, as the built payout uses the single transfer's layout |
| 5 taxed pool payout | the blobs of [SAU-0039](#SAU-0039) |

  Form 3 is the built taxed layout ([PTX-0034](2026-12-22-pqz-taxed-payment.md#PTX-0034)) with three objects more in
  the main blob, and the origin (41 B here, written `origin`): `P(v_{c,N})` after the payee's leg's state copy, `O_c`
  after the payment group's openings, C's key version last in `kv`. `[x]_A`, `[x]_S` only in the form named:

  ```text
  R    = salt(16) ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)]_A ‖ P(v_cN) ‖ payee(32) ‖ P(v_T) ‖ [P(v_aT)]_A ‖ taxAccount(32)
           ‖ payId(32) ‖ the envelopes (S = 0) or the sealed reference (S = 1), as built
    main = R ‖ [P(u_f)]_S ‖ P(v_f) ‖ [O_payee ‖ O_tax ‖ [O_aud]_A ‖ O_c]_S ‖ ownTag(32) ‖ kv(8·n) ‖ origin
           ‖ u8(0x80 ∣ n),                                                          n = 3 + A
    fee  = P(u_fee) ‖ P(v_F) ‖ [P(v_aF)]_A ‖ feePayee(32) ‖ [O_fee ‖ [O_audF]_A]_S ‖ kv(8·m) ‖ origin
           ‖ u8(0x80 ∣ m),                                                          m = 1 + A
  ```

  Lengths, with PTX-0034's `U`, `V`, `a = A` and `E` the bytes of the envelopes or the reference present (0, 1,688,
  3,376 or 80): main `194 + U + (4 + 2a)·V + 8·(2 + a) + E + S·(U + 1,648·(3 + a))`, fee `74 + U + (1 + a)·V + 8·(1 +
  a) + S·1,648·(1 + a)` (each 9 B over this spec's first revision: the origin for `ref`). The fee blob's count is the
  built one, the fee payee's version and the state's auditor's: it holds nothing for C and no `ownTag`, as built. `E`
  cannot be read from a length (one envelope to either role is 1,688 B), which is why the record's flags are an input
  of the first guard. **The taxed record of a payment with C** is one word under `ref` in a mapping of its own: the
  twin's fields, with the second blob's address (the fee blob, or `other` below) and one more flag, `split`. The
  versions of the terms it was proven against go where its twin's go
  ([PFS-0011](2026-12-27-payment-from-state.md#PFS-0011)): beside the address in the entry's pointer word of this
  spec's mapping, on both schemes; the two pool forms keep their twins' places (the Zether pool's tax record's first
  word; the PQZ pool's main blob holds the seven words). On Zether the record's flags byte takes the twin's bit "the
  public fee was charged" ([PFS-0017](2026-12-27-payment-from-state.md#PFS-0017)), and the pool's taxed record never
  holds it. The twin keys its record by blob address so that a holder finds it from a slot; here the blob's origin
  gives `ref`, and one word serves both blobs.

  **At `n2048-kmax1024` with `S = 0` and `A = 1`** the payment is in two groups ([SAU-0024](#SAU-0024)) and the second
  blob holds the second group, written by every such payment, with a fee leg or without:

  ```text
  R     = salt(16) ‖ P(u_pay) ‖ P(v_N) ‖ P(v_aN) ‖ P(v_cN) ‖ payee(32) ‖ payId(32) ‖ the envelopes, as built
  main  = R ‖ P(v_f) ‖ ownTag(32) ‖ kv(8·3) ‖ origin ‖ u8(0x80 ∣ 3)
  other = P(u_tax) ‖ P(v_T) ‖ P(v_aT) ‖ taxAccount(32) ‖ [P(v_F) ‖ P(v_aF) ‖ feePayee(32)]_F ‖ kv(8·m) ‖ origin
          ‖ u8(0x80 ∣ m),                                                                      m = 2 + F
  ```

  Lengths: main `178 + U + 4V + E`, other `90 + U + 2V + F·(2V + 40)`. `kv` of the main blob is the payee's version,
  the state's auditor's and C's; of `other` the tax account's, the fee payee's with `F = 1`, and the state's
  auditor's. `ownTag` is the built one, over `P(u_pay) ‖ P(v_f)`. The record's `split` flag says which layout the two
  blobs have; the tax account's pending slot, and the fee payee's, name `other`, whose origin leads to `ref` as a fee
  blob's does. In the one-group forms `kv` is the payee's version, the tax account's, the state's auditor's with `A =
  1`, and C's last.
- **Zether layouts**, each with its bytes and its records (`P = 128` B a point), every one in a mapping of this
  spec:
  - **Transfer.** `R2 = salt(16) ‖ 0x02 ‖ B2_1 ‖ … ‖ B2_M`, `B2_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j ‖
    C_aud2_j`: six points, 768 B a leg, `17 + 768·M` B. Inline or by SSTORE2 by the record mode, as built; in
    commit-reveal the sender memo beside it, of the built length.
  - **Taxed payment.** `R2 = salt(16) ‖ 0x03 ‖ B2_0 ‖ B_1 ‖ [B_2]`: leg 0 with its six points, legs 1 and 2 the built
    five (640 B). 1,425 B without a fee leg, 2,065 B with one (the pool's taxed credit with C: [SAU-0039](#SAU-0039)),
    by SSTORE2 as the twin's record ([ZTX-0023](2026-12-22-zether-taxed-payment.md#ZTX-0023)). Beside it, as the twin
    has them: the sender memo (97 B or 137 B), the envelope data, and the tax record, here two words: one with the
    envelope data's address, the class and the four flags, one with `payId` (unwritten when 0). The twin's third word,
    `fromUA`, and its `sendCounter` are not repeated: the entry's origin record holds them (below).
  - **Pool credit.** `R_w2 = Y_rcpt ‖ cW ‖ dW ‖ cWa ‖ dWa ‖ cWa2`: six points, 768 B, under the nullifier, inline
    or by SSTORE2 as the token's disclosure mode stores the built credit, with the built credit's `keyEpoch`.
    `cWa = O` without the state's copy.

  The byte after the salt is the record's own; no reader takes the form from it.
- **Second guard, mandatory, and still the second: the stored forms are ones the built length tests of the clients
  refuse by themselves.** It is what holds when a node answers zero for the second-auditor words: a correct reader
  then takes the built layout, and the first guard cannot catch that. PQZ: the tail's count byte has its top bit set,
  so a built client reads a count of 129 or more and refuses at its bound of 9 key versions, before anything else
  (`ua-rs` and `clientkeys` both bound the count). Zether: every built record has an even length (the single format
  `16 + 4P`, the multi-recipient and the taxed `16 + 5P·k`) and both records of this spec an odd one (`17 + 6P·M`;
  `17 + 6P + 5P·k`). A pool credit is no record a client parses by its length: it is read through a typed view of its
  own, and the built `poolCredit` answers zero. The guard is a property of the clients: the contract's own tail reader
  has no such bound, which is why no built contract path may reach a stored form of this spec (next bullet).
- **In the contract every stored form of this spec lives in mappings of its own, and one built record is written
  beside them.** The PQZ entry pointer, the Zether record, the taxed records and the pool credits are this spec's
  mappings. **The one built record, on Zether:** a transfer and a taxed payment with C write the token's own origin
  record and credit index, as every transfer entry does ([PFS-0001](2026-12-27-payment-from-state.md#PFS-0001),
  [PFS-0002](2026-12-27-payment-from-state.md#PFS-0002)): `entryRecords[ref]` with `fromUA` and `sendCounter` and with
  the class, the flags, the envelope address and `payId` all zero, for a taxed payment with C too, whose class and
  flags are in this spec's taxed record; and one word of `creditRefs` per credited leg. Nothing is stored twice: no
  record of this spec holds the sender or the counter. On PQZ the origin is in the blob and no built mapping is
  written for the entry. **What each built view answers for an entry with C:** `entryOrigin(ref)` the sender and the
  counter; `creditAt(ua, pendingSeq)` the `ref`, for a pool payout the nullifier; the Zether `taxedEntry(ref)` the
  sender, the counter and `taxClass = 0`, **for a taxed payment with C too**, so a reader takes the second-auditor
  words before it believes `taxClass = 0`: with the UA word set and `form` 3 the payment is taxed, and its class is
  `secondAuditorTaxedEntry(ref)`'s; the PQZ and Zether `transferEntry` empty, `transferCiphertextHash` its value for
  an unknown entry, `pqzEntryBlob`, the PQZ `taxedEntry`, `taxedBlob` and `poolCredit` their empty or zero answer, the
  built disclosure its refusal of an unknown entry. Never a silently cut `R`. No built function learns the form: the
  built tail reader (`rOf`, `_vfOf`, `_putTail`) is not called on a blob of this spec, whose tail is read by a
  function of its own that masks the top bit and takes the form from the meta word. A debit and a rollover do not read
  the tail back (the pending slot keeps the pointer and the offsets written at the landing). Two built views give a
  pointer to a blob of this spec, or bytes of it, and parse no tail: the nullifier record's `outBlob`, which
  `poolSpends` returns for a payout with C, and the pending-slot views by account (`pqzPending`, `pqzPendingCt`),
  which give a holder its own slot and its `(u, v)` at the offsets the token wrote. A built client that follows either
  to the blob refuses it at the count byte. Should the contract work find a built path that must reach an entry with
  C, that path's gas pin moves and test 1 lists it by name, old → new; none is known.
- **The views of an entry with C, per scheme,** as each scheme's built views are:
  - **Zether.** `secondAuditorEntry(ref)` returns the record `R2` whole in both record modes, as the built Zether
    `transferEntry` returns `R`; `secondAuditorMemo(ref)` the sender memo, as `transferMemo`;
    `secondAuditorTaxedEntry(ref)` the tax record's named fields, and the twin's envelope view under a name of its
    own; `poolCreditSecondAuditor(nf)` the credit's six points, `keyEpoch` and that epoch's auditor key (empty
    without the state's copy). A paged view at `poolSpends`'s positions, at most 100 a call, returns the credits
    with C and an empty element for a spend of another kind, as `poolTaxedSpends` does for the taxed twin: a
    wallet's recovery reads pages, never its own nullifier. The new `ZetherDisclosure` reads `R2` through
    `secondAuditorEntry`.
  - **PQZ.** `secondAuditorEntry(ref)` returns what the built PQZ `transferEntry` returns, of the new record: `R2` in
    the full record, `keccak256(R2) ‖ memo` in commit-reveal; `secondAuditorCiphertextHash(ref)` is `keccak256(R2)`;
    `secondAuditorEntryBlob(ref)` the op blob whole; `secondAuditorLeg(ref, leg)` a leg's named fields;
    `secondAuditorTaxedEntry(ref)` the two blobs' addresses and the taxed record's fields; a page at `poolSpends`'s
    positions, `poolSecondAuditorSpends(from, n)`, at most 100 a call as the built page: for a spend of kind 4 the
    step-A record made with C (the built record's fields, `secondAuditorUA` and the reference when one was given,
    read under the record's `entryRef`, SAU-0033; 0 where the record has none), an
    empty element for a spend of any other kind; it is declared in the ABI, since the built spend-log view returns the
    built mapping's record, empty for kind 4. **A wallet's pool recovery reads the page, never a record keyed by a
    nullifier of its own notes** ([PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092),
    [PPX-0044](2026-12-22-pqz-pool-taxed-payment.md#PPX-0044)): from it the wallet rebuilds the spend line and proves
    step B. The keyed `poolStepASecondAuditor(nullifier)` is for a reader that names a public payout (the verifier
    service, the node's index, C); no wallet calls it with its own nullifier, which would tie its UA-keyed reads to
    the spend. The token's disclosure entries of [SAU-0050](#SAU-0050) read the blob by its layout.
- **The read set of a pool scan (PQZ), [PPX-0044](2026-12-22-pqz-pool-taxed-payment.md#PPX-0044)'s rule for the new
  events.** For **every** entry of events 7 to 10 on every page a wallet scans, in position order, matched or not: the
  nullifier record as the page gives it; the step-A record made with C, from the page above (events 7, 8 and 10); for
  a landed payout (events 8, 9 and 10) the main blob's bytes (`outBlob`), the two second-auditor words and
  `secondAuditorOf` under the `ref` the blob's origin gives; for event 10 also `secondAuditorTaxedEntry(ref)` and the
  second blob's bytes where it names one. On the same schedule the key bytes of every `(ua, version)` those tails
  record, C's among them, and for each envelope the payment KEM record of its recipient. Each is cached as PQP-0092
  caches a pointer's bytes; matching is local; a cache miss is filled for the whole page, never for one entry. A payer
  and a non-payer that scan the same pages make the same reads, and none is keyed by a nullifier, a blob or a `ref`
  that a match chose.
- **A wallet that does not know the form** (a payee's wallet of before the release) cannot parse a credit paid with
  C. The built holder check answers a blob it cannot parse with an input error before the check, never with a
  skip ([CLI-SGN-0051](../../clients/signers-clientkeys.md#CLI-SGN-0051), `ua-rs` `Refused::Input`), so the
  credit is not skip-marked. The rule for every wallet: a credit it cannot parse stays unrolled and is shown as
  such, never marked bad; the holder rolls it after an update.

<a id="SAU-0039"></a>**SAU-0039 — The pool's taxed payout with C: entry, checks, stored form.** One entry per scheme,
`mtxPoolPayWithTaxSecondAuditor`, with its statement view: direct, unsigned, sent by anyone, not on `mtxSelectors()`
or `_uaAllowed`, not batchable, as its twin ([ZPX-0010](2026-12-22-zether-pool-taxed-payment.md#ZPX-0010),
[PPX-0040](2026-12-22-pqz-pool-taxed-payment.md#PPX-0040)); the proof of the spend is the authority and `ctx` binds C.
Features as its twin: on Zether under feature 23 and the pool; on PQZ under the pool, and feature 23 is not read at
the taxed step B, so that a disable closes no way out of a record
([PPX-0042](2026-12-22-pqz-pool-taxed-payment.md#PPX-0042)). The twin's checks run in the twin's order, with
[SAU-0004](#SAU-0004) where the auditor's checks stand; the twin's entry, structs, records and views are not edited.

- **Zether** (kinds 10, 11; one step). Parameters as the twin's, the struct, the credit and the link each a type of
  its own: `ZetherPoolPayWithTaxSecondAuditor` is `ZetherPoolPayWithTax`'s fields and `secondAuditorUA`; the credit
  holds `cA2` on the net leg, the link `a7` ([SAU-0014](#SAU-0014)). Checks:
  [ZPX-0011](2026-12-22-zether-pool-taxed-payment.md#ZPX-0011)'s, with SAU-0004 steps 1, 2 and 4 in its step 3 (C is
  none of `payee`, `taxAccount`, a non-zero `feePayee` and, with the copies, the shared auditor); in its step 5 the
  copies by `auditorMode`, read from `cA_0` (`PoolAuditorCopy`), and `cA2_0 ≠ O`, `dA_0 ≠ O` (`BadCredit`); in its
  step 7 the link of SAU-0014 (`BadTaxSigma`). C takes no credit seat: it is checked against no freeze, list or
  eligibility rule, as on every form.
- **Zether, effects:** [ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)'s, with nullifier kind **6**
  ([SAU-0033](#SAU-0033)). The credit record is leg 0 as `Y_0 ‖ c_0 ‖ dW ‖ cA_0 ‖ dA_0 ‖ cA2_0` (768 B) and legs 1 and
  2 the built five points (640 B): 1,408 B or 2,048 B, by SSTORE2 with its `keyEpoch`, in a store entry of its own;
  the tax record has the twin's fields, in a store entry of its own too, `payId` among them. The built `poolTaxed(nf)`
  and `poolTaxedSpends` answer a kind 6 position as empty; the declared views `poolTaxedSecondAuditor(nf)` and the
  page `poolTaxedSecondAuditorSpends(from, n)` return the two records and the envelope data, the page at
  `poolSpends`'s positions with an empty element for a spend of another kind, under the built page bound. A wallet
  reads the page; the keyed view is a receiver's, from the nullifier its own credit index holds
  ([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007)). Each credited leg writes the nullifier into the credit
  index ([SAU-0034](#SAU-0034)). The two record words, the list entry and `SecondAuditorNamed` are written under the
  nullifier, `form` 5, `pool` 1. The record's flags never hold "the public fee was charged" ([SAU-0038](#SAU-0038)).
- **PQZ** (kinds 12, 13; a step B). Its struct `PqzPoolPayWithTaxSecondAuditor` is
  [PPX-0041](2026-12-22-pqz-pool-taxed-payment.md#PPX-0041)'s without its Reference group (`payId`) and with `uint64
  secondAuditorKeyVersion` after `feeKeyVersion`. Its output struct is a type of its own, in no typehash: the twin's
  fields with `vNetSecondAuditor`, on an opening token `openingSecondAuditor`, and `uTax`, the `u` of a split shape's
  second group. `uFee` stays the `u` of a fee leg's own group and is used by `…-TAX-FEE2-AUD2` alone; `uTax` by the
  two split shapes alone; each is empty in every other shape. It names neither C nor `payId`: both are what step A
  with C fixed, reached by the nullifier, so no step B changes them ([SAU-0033](#SAU-0033)). `ctx` is the bare
  `hashStruct` of the struct, as the twin's ([PPX-0030](2026-12-22-pqz-pool-taxed-payment.md#PPX-0030));
  `openingsHash` covers C's opening, in blob order.
- **PQZ, checks:** [PPX-0042](2026-12-22-pqz-pool-taxed-payment.md#PPX-0042)'s. The nullifier's record is kind 4 and
  nothing else (`PoolStepAUnknown`; a built step A, kind 3, is no input here), not consumed, its link landed where the
  token has the link. SAU-0004 steps 2 to 4 on the C of the step-A record, the tax account and the fee payee now among
  the parties, and the key bytes pairwise distinct over the payee, the tax account, the fee payee, the auditor of the
  record's epoch and C (`KeyReused`). A version that moved or `KeyReused` consumes nothing and the spender proves
  again, as SAU-0033 states for step B with C. An envelope or a sealed reference with a step-A reference of 0 is the
  twin's `PayEnvelopeWithoutPayId`. **The reference is fixed with the note spent:** the twin chooses `payId` at step
  B, here step A does, so a step A with C sent with reference 0 can carry no envelope and no sealed reference later,
  and a reference is public from step A on, before the payee is credited. The shape is the token's, from its key
  class, set, `A` and `F` ([SAU-0028](#SAU-0028)). A field its shape does not use is `BadPayload`, one case per shape
  and field (`uFee`, `uTax`, the fee leg's fields, each envelope, the sealed reference); an opening or `openingsHash`
  on the wrong token class is `PoolFieldForMode()`; both as the twin's. **The entry has no `OpUnsupported()`**
  (controller call 2026-12-31; owner: no, the owner may override; the sentence that gave it one is withdrawn): the token
  picks the shape and the call never names one, so a shape the set does not generate, or an opening-only one on a
  token without the opening, cannot be asked of the contract; a proof made for such a shape fails as any proof of
  another statement. The SDK and the verifier service refuse to build one, under that name
  ([SAU-0028](#SAU-0028)). `PoolStepAUnknown` answers "no step A" and "a
  step A of the other kind" alike: the SDK tells them apart from the nullifier record's kind. The verdict's id on an
  `OFFCHAIN` token is `poolTaxSecondAuditorPsid()`.
- **A step A with C is not marked taxed**, as the built one is not
  ([PPX-0021](2026-12-22-pqz-pool-taxed-payment.md#PPX-0021)): it ends in the step B with C or in this one, whichever
  lands; each consumes the record once.
- **PQZ, stored form**, the twin's ([PPX-0043](2026-12-22-pqz-pool-taxed-payment.md#PPX-0043)) with C's objects, the
  origin of a pool payout (65 B) and the count byte's top bit, in this spec's mappings ([SAU-0038](#SAU-0038)); `f` is
  1 when the fee leg is in the payee's group:

  ```text
  one group, or the fee leg's own:
    R     = salt ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)]_A ‖ P(v_cN) ‖ payee ‖ P(v_T) ‖ [P(v_aT)]_A ‖ taxAccount
            ‖ [P(v_F) ‖ [P(v_aF)]_A ‖ feePayee]_f ‖ payId ‖ terms ‖ envelopes or sealedRef
    main  = R ‖ [O_payee ‖ O_tax ‖ [O_aud]_A ‖ O_c]_S ‖ ownTag(32) ‖ kv(8·n) ‖ origin ‖ u8(0x80 ∣ n),   n = 3 + f + A
    fee   = the twin's fee blob, its count byte with the top bit set
  split (a token without the opening, both auditors, at n2048-kmax1024):
    R     = salt ‖ P(u_1) ‖ P(v_N) ‖ P(v_aN) ‖ P(v_cN) ‖ payee ‖ payId ‖ terms ‖ envelopes
    main  = R ‖ ownTag(32) ‖ kv(8·3) ‖ origin ‖ u8(0x80 ∣ 3)
    other = P(u_2) ‖ P(v_T) ‖ P(v_aT) ‖ taxAccount ‖ [P(v_F) ‖ P(v_aF) ‖ feePayee]_F ‖ kv(8·m) ‖ origin
                        ‖ u8(0x80 ∣ m),                                                                    m = 2 + F
  ```

  Lengths, with [PPX-0043](2026-12-22-pqz-pool-taxed-payment.md#PPX-0043)'s `U`, `V`, `a = A`, `E` and `S` [derived
  from the layout]: the one-group main blob `254 + U + (3 + 2a)·V + f·(32 + (1 + a)·V) + 8·(3 + f + a) + E +
  S·1,648·(3 + a)`; the fee blob the twin's with the origin, `98 + U + (1 + a)·V + 8·(1 + a) + S·1,648·(1 + a)`; the
  split main `246 + U + 3V + E` and `other` `114 + U + 2V + F·(2V + 40)`. `kv` is the payee's version, the tax
  account's, the fee payee's with `f = 1`, the state's auditor's with `A = 1`, and C's last; in a split shape the main
  blob's is the payee's, the state's auditor's and C's, and `other`'s the tax account's, the fee payee's with `F = 1`,
  and the state's auditor's. The meta word's `legs` is `2 + F`.

- **PQZ, effects:** the twin's, with spend event **10**. The taxed record of SAU-0038 holds the twin's fields and
  flags (`pool`, `feeShared`) and one more flag, `split`, with `feeShared` 0 whenever `split` is 1; it names the
  second blob, the fee's or `other`. In a split shape the tax account's slot, and the fee payee's, name `other`, whose
  origin leads to the main blob as a fee blob's does ([PFS-0003](2026-12-27-payment-from-state.md#PFS-0003)). The two
  record words, the list entry and `SecondAuditorNamed` are written here, under the payee's entry reference, `form` 5,
  `pool` 1; the reference's word is step A's. `outBlob` and its epoch as built.
- **Readers.** Each takes the two second-auditor words first and then the layout `form` 5 names with the record's
  flags, never a length ([SAU-0038](#SAU-0038)). The state's auditor reads all three legs, as on the twin; C reads
  `v_cN` at window 0 of the payee's group, on Zether `cA2_0` with `dA_0`.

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

<a id="SAU-0078"></a>**SAU-0078 — A payment that does not fit one blob is stored in two; no offset is ever cut**
(ruled 2026-12-30, found by the writer of P9 before any code of it; a controller call the owner may override;
SPECIFIED, UNAUDITED). A pending slot and the account's reference hold a blob's two offsets in 16 bits each
(`PqzCore._credit`, `_debit`), and a blob is contract code, one byte longer than its data. The transfer with C to
eight payees with both auditors (form 1, `M = 8`, `A = 1`) passes both at three sets; as first specified `_debit`
would cut the offset and `_credit` would write into the neighbouring field, with no revert.

- **The bound, one at every set and chain:** `PQZ_BLOB_MAX = 65,534` B of data in one blob: the most the built
  `SSTORE2.write` stores (it pushes the length plus one in two bytes and refuses more with `SSTORE2WriteFailed`).
  Every offset inside such a blob fits its 16 bits, and with the store's leading byte the code is at most 65,535 B,
  under the 65,536 B code limit of EIP-7954. It is
  a constant of the contract and no value of a set.
- **When a payment splits:** by its length alone. A transfer with C whose one-blob form (SAU-0038, form 1) is longer
  than `PQZ_BLOB_MAX` is stored in two blobs; one that fits is stored in one, as specified. No set's name and no
  chain decides. Lengths [derived from the layouts, not measured], at `n2048-kmax1024` / `n2304-kmax4096` /
  `n2560-kmax16384` / `n2816-kmax65536`:

  | Form | One blob | Stored as |
  |---|---|---|
  | 1, `M = 8`, `A = 1` | 88,542 / 55,718 / 66,926 / 79,158 | two / one / two / two |
  | 1, `M = 4`, `A = 1` | 44,366 / 27,958 / 33,566 / 39,686 | one |
  | 1, `M = 8`, `A = 0` | 44,854 / 41,726 / 34,118 / 40,270 | one |
  | 3 taxed, main; its fee blob or `other` | 28,898 / 33,938 / 39,490 / 45,554; 14,306 / 16,818 / 19,586 / 22,610 | as specified |
  | 4 pool payout (step B's and the merged one's blob) | 26,954 / 31,978 / 37,514 / no pool | one |
  | 5 taxed pool payout, main; its second blob | 18,338 / 20,890 / 23,698 / no pool; 14,330 / 16,842 / 19,610 / no pool | as specified |

  Form 2, the opening token's transfer, is shorter than form 3's main blob. A step A writes no blob. **No built form
  comes near the bound:** the longest built blob is the audited transfer to eight payees at `n2048-kmax1024`, about
  44,900 B, and the built taxed main blob on an opening token at `n2816-kmax65536`, about 45,600 B; the built taxed
  split form's two blobs are shorter still.
- **The two blobs.** A group is never cut: `u_g` and every leg of group `g` are in one blob. With `h = ⌈G / 2⌉`:

  ```text
  main  = salt(16) ‖ P(u_0 … u_{h−1}) ‖ the legs of groups 0 … h−1, as form 1 ‖ P(v_f) ‖ ownTag(32) ‖ kv(8·n)
            ‖ origin ‖ u8(0x80 ∣ n)
  other = P(u_h … u_{G−1}) ‖ the legs of groups h … G−1, as form 1 ‖ kv(8·m) ‖ origin ‖ u8(0x80 ∣ m)
  ```

  `kv` of each blob: its own payees' versions in leg order, the state's auditor's, C's last. Both carry the same
  origin. The longer of the two is 44,366 / 27,958 / 33,566 / 39,686 B (not stored so at `n2304-kmax4096`, where one
  blob fits). A set at which a half would pass the bound is refused when the set is generated; none exists.
- **Nothing that is proven or signed moves.** `R2` stays the one byte string of form 1; the statement, `bodyHash`,
  the proof, `secondAuditorCiphertextHash(ref)` and the commit-reveal record are over it, computed before it is
  stored. The split is storage only: no id, typehash, selector, built vector or built blob changes.
- **Where the second pointer lives.** One word in a mapping of this spec under `ref`, written only by a split
  payment, and the bit `split` in the meta word (147 of its 256 bits then). Cost of a split over the same payment in
  one blob: a new account (183,600 state gas), a slot (97,920), the second tail (`kv`, origin and count byte, about
  90 B, about 0.14 M), and the regular gas of a second creation: about 0.42 M of state gas [derived, not measured].
  The form's fit does not change by it: it is over 60 M and 131,072 B of transaction at every set and under 200 M
  as [SAU-0060](#SAU-0060) has it, and its regular gas rises by one creation; the measured rows are P9's, old → new.
- **What each reader sees.**
  - A payee's pending slot names the blob that holds its own leg, with that blob's offsets; the leg's `u` is in the
    same blob, so a payee reads one blob. The account's reference of the sender names `main` (`u_0`, `v_f`).
  - A reader that starts from either blob takes `ref` from its origin, then the two words, and requires that the
    entry names this blob as its main or its second one (SAU-0038's rule, for both addresses). `split` and the two
    addresses come from state by named fields, never from a length.
  - The state's auditor, C, the sender's recovery and a wallet restored from its seed take leg `j` from `main` when
    `⌊j / s⌋ < h`, else from `other`; the views of SAU-0038 return a leg's fields, `R2` whole and each blob's bytes
    for a split entry as for one blob. The SDK, `ua-rs` and every binding read by these rules; a build that does not
    know `split` refuses the entry by its meta word, before any secret.
- **The general guard.** `_credit`, `_debit` and the pool's equals revert by name, before any write, on an offset
  above 65,535 (controller call 2026-12-30: in the built functions). A blob above `PQZ_BLOB_MAX` is
  refused by the built `SSTORE2.write` itself, before anything is stored: no new code. No built form reaches either,
  so no built behaviour changes; a gas pin of a built entry that moves by the comparison is the one exception to
  [SAU-0080](#SAU-0080) row 1, named old → new in the commit, per set.

*Tests:* at every set, form 1 with `M = 8`, `A = 1` lands and every one of the eight credits, the sender's
reference, the state's auditor's and C's reads return the amounts sent (the control: `M = 4`, one blob, `split`
0); at each set the stored shape is the table's, by the length and not by the set (a harness bound moved by one
byte flips it); no group in two blobs; `keccak256(R2)` from the two blobs equals the statement's; a payee reads with
one blob fetched (a recorder); a slot's blob that the entry does not name is refused before any secret; a reader
handed `split` 0 for a split entry refuses; a wallet restored from its seed reads a split payment as sender and as
payee; every built vector and built blob byte-identical; the guard: an offset of 65,536 into `_credit`, into
`_debit` and into each pool equal, each reverting by its name with nothing written (the controls: 65,535); a blob
of 65,535 B refused `SSTORE2WriteFailed` with nothing written (the control: 65,534 lands). *Mutants:* the offset check removed in each of the four places; the split point inside a group;
the second pointer not written; `split` read from a length; `v_f` put into `other`.

<a id="SAU-0040"></a>**SAU-0040 — C's reader acts only on a ciphertext that cannot ask a question about its key.** C's
action (a ship leaves port) is a public reaction to a decryption, exactly what
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) guards. For every scheme and class, C's reader (`ua-rs` and its
equals) takes as required inputs the token, `ref`, the two second-auditor words ([SAU-0038](#SAU-0038)), the stored
entry and, for a payment from a balance, its origin (on Zether the origin record `entryRecords[ref]`, on PQZ the
origin in the stored blob), read from chain state at a **final** block under the node-list rule for a read that feeds
a decryption (a discovered node only under the majority option with at least three nodes). It refuses, before any
secret is used: an input not supplied; a record word that is absent or not the reader's own UA; on PQZ a recorded key
version it holds no secret for; an entry whose `index` in the meta word does not answer `ref` in C's list in state
(one read of `secondAuditorEntryAt`); a stored length that is not its form's; for a payment from a balance an origin
that is absent, or whose sender and counter do not give `ref` by the scheme's formula ([SAU-0042](#SAU-0042)). Nothing
about the result is returned or signalled to the source of the bytes. There is no bare-ciphertext entry.

| Scheme and key class | Why C may decrypt and act | The check that carries it |
|---|---|---|
| Zether | the proof verified on chain binds C's copy to the payee's amount; ElGamal has no key recovery by queries, and one rule holds for every scheme | the record and the list; the decryption bound of the amount as built |
| PQZ `registry` (`PRECOMPILE`) | the proof verified on chain shows `v_c` is a well-formed encryption, under C's recorded key version, of digits the payer knows; C's reaction tells the payer nothing it does not know | the record, the list and the key version |
| PQZ opening token (`offchain-shared`; `offchain-token` with the opening) | C never applies its PQZ secret: it decapsulates with its KEM key, outside the rule, re-encrypts from the seed and compares bytes ([SAU-0023](#SAU-0023)) | the holder check; `unreadable` is "not paid" |
| PQZ `offchain-token` without the opening | **not inside the rule; the rule's one excepted class.** The token's verifier, not a proof on chain, admitted `v_c`. A verifier that cheats can plant crafted copies, and C's public action answers each; 288 answers recover C's key of that token at `n2304-kmax4096` | C accepted it by registering a key for that token ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)); the loss is confined to that key: every amount encrypted to C in that token |

- **Two layers, as built.** The layer that reads the chain ([CLI-UAL-0030](../../clients/ua-libraries.md#CLI-UAL-0030)
  to CLI-UAL-0038) chooses the sources, takes every word from one final block as storage and hands `ua-rs` a named
  location and raw words ([CLI-UAL-0021](../../clients/ua-libraries.md#CLI-UAL-0021)): the two second-auditor words,
  the list word at the meta word's `index`, the stored entry, on Zether the origin record of a payment from a balance
  and, on PQZ, C's key record at the recorded version. `ua-rs` reads no chain
  ([CLI-UAL-0027](../../clients/ua-libraries.md#CLI-UAL-0027)) and makes every refusal above from those words, each
  the one refusal before the key (CLI-UAL-0023); nothing goes back to a source (CLI-UAL-0037). The role check those
  rules make for the state's auditor (the account is the token's auditor: CLI-UAL-0022, CLI-UAL-0036) is for C: the
  record word equals the handle's UA, and the handle's key is the one that UA names, on PQZ the registered key of the
  recorded version, on Zether the key whose `toUA` is the word.
- **On the excepted class** the payer's wallet and C's tool both say so before use, and C's tool there acts only on an
  entry whose proof it has itself verified with `pqz-ffi`: then the ciphertext is well formed whatever the verifier
  signed, and the exposure closes for that entry. This check is mandatory for an action and is the difference from a
  plain holder, who has no public reaction. **Where the proof comes from:** a proof is never in state
  ([CTR-PQZ-0035](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)). C's tool takes it from a source it does not
  trust (the table below) and rebuilds the statement from state: the op tag, the id (`secondAuditorPsid()`, on a
  payout `poolSecondAuditorPsid()`, on a taxed payout `poolTaxSecondAuditorPsid()`), the chain, the token, the
  registry, `auditorOn` from `stateCopy`, the legs, the body from the stored entry and the keys at their recorded
  versions. Only the header words state does not hold, the validity bound and the binding word, come with the proof.
  For ops 20 to 22 the binding word is the pool's `ctx`, which state does not keep
  ([PPX-0043](2026-12-22-pqz-pool-taxed-payment.md#PPX-0043)): it is taken from the source with the proof, and any
  `ctx` under which the proof verifies shows `v_c` well formed. It verifies the proof against that statement. Without
  a proof that verifies, the outcome is `ProofUnavailable`: C does not act and does not decrypt, and the outcome is
  told apart from "unpaid".
- **The proof's source, by form and by the token's `proofStore` at the landing.** The log is the debit's
  (`PqzDebitProof`); a pool payout is no debit and emits none under either value (`NONE_FEE` is removed,
  [PFS-0015](2026-12-27-payment-from-state.md#PFS-0015)).

    | Form | 0 `NONE` | 1 `LOG` |
  |---|---|---|
  | transfer, taxed payment | the payer | the debit's event, or the payer |
  | pool payout, merged or step B, taxed or not | the spender | the spender |

  The payment is never refused for its proof store. In every cell without a log the payer, on a pool payout the
  spender, is told before it proves that C will need the proof from it, and C's tool waits for no event there. The
  landing transaction's calldata holds the proof on every form: a tool that knows that transaction may take it
  from a node that still serves it, under the same check.
- **An `msig` as C.** Zether, **as built (Z10):** no client of ours decrypts by shares. Built is the member's
  check alone: a member runs the reader's checks on the words and the entry, on its own reads under the node-list
  rule, and learns that the entry is C's and of its form; it reads no amount. So an `msig` named as C reads its copy
  only where one holder has C's whole secret and reads as a single key does; the members then have that holder's
  word, or C's disclosure proof ([SAU-0050](#SAU-0050)), which the same holder makes. A C whose key is split
  ([CTR-ZTH-0041](../../decisions/CTR-ZTH-0041.md)) reads nothing today. **PLANNED, nothing specified:** a threshold
  decryption, in which each member runs that check before it gives its share, so that a quorum decrypts only an
  entry that passed it and no member answers for a point another chose. PQZ: where an `msig` may hold a key of the token's class, the
  operator's wallet holds the secret and reads, as for any `msig` holder
  ([MOK-0004](2026-12-23-pqz-msig-opening-keys.md#MOK-0004),
  [MOK-0006](2026-12-23-pqz-msig-opening-keys.md#MOK-0006)); a member that wants more than the operator's word
  asks for C's disclosure proof ([SAU-0050](#SAU-0050)), which exists on a token without the opening; on an opening
  token it has no prover yet ([below](#SAU-0040-p13)). An `msig` is refused as a key holder on a shared-key
  token by the registry today ([MOK-0015](2026-12-23-pqz-msig-opening-keys.md#MOK-0015)), so it cannot be C there.
- <a id="SAU-0040-p13"></a>**Changes (controller calls 2027-01-01, the clients of the PQZ half; owner: no, the owner
  may override; SPECIFIED, BUILT where said, UNAUDITED).**
  - **The words that come with the proof, on the excepted class: five, not two.** State does not hold the validity
    bound, the binding word, the beneficiary, `memoHash` (the sealed memo is in the call alone) and, on a transfer,
    the public fee; a taxed payment's fee is the landing's, read from state by its version, never from the source.
    C's tool takes those five from the source with the proof and everything else from state, as above. This is
    sound for the one thing the check is for: the proof verifies over the statement those words complete or it does
    not, and under any five words for which it verifies `v_c` is a well-formed encryption under C's recorded key.
    **The five words are evidence of nothing else:** they are not shown as facts of the payment, decide no action and
    are not kept, since a second proof over other words may exist for the same copy. **A pool payout's reader is built the
    same way** (ops 20 to 22): its words from the source are the pool's `ctx` and, for a merged payout (op 21), the
    root it was proved under, which state does not hold for an entry either; the root is believed for nothing, as
    the five words are. A merged payout lands on a `PRECOMPILE` token only, so on the excepted class that case
    meets no entry today. Test (required): a proof with one of the five words changed is
    `ProofUnavailable`; a taxed payment whose source names another fee is read with the state's fee and verifies
    (the control); mutant: the taxed fee taken from the source.
  - **A reader that starts from a fee blob needs one view.** Both addresses a blob may be come from
    `secondAuditorOf(ref)`, the op blob's and the fee payee's (`other`); the slot's blob must be one of them, else
    the refusal of [SAU-0038](#SAU-0038). `secondAuditorTaxedEntry(ref)` holds the same address and is read for the
    taxed flags, not for this test. Test (required): a blob that is neither address is refused before any secret.
  - **A holder's check on an opening token takes C's keys as a required input.** The check of
    [SAU-0023](#SAU-0023) expands the leg's seed with the payment's whole key list, so the holder's reader needs C's
    record at the version the entry names, from the same final read as the entry. The keys decide nothing in the
    holder's own outcome, but without them there is none: the reader refuses as for any input not supplied, and
    that is neither a skip nor a mark, so no rollover and no mark is proposed from it. Test (required): the check
    without C's keys, or with keys of another version, gives the refusal and no outcome (the control: with them,
    the row's outcome); mutant: a missing key read as a skip.
  - **C's `SENDER_S` on an opening token has no prover in any client: PLANNED.** [SAU-0050](#SAU-0050) stands as the
    rule (any holder of the leg's seed proves it, and C is one), but no built client proves an opening on a token
    with its own key, with C or without: this is not a loss against the twin. C's prover needs the leg's seed kept
    by C's handle after its check of its copy, which is a change of `pqz-core/ffi` (the check of the second
    auditor's copy hands the seed to the handle that holds C's key, never out of it), and a prover of op 4 on that
    handle. Until it is built, C on an opening token reads and acts but cannot prove, and where C is an `msig` its
    members have the operator's word alone there. No client is built for it in this round.
  - <a id="SAU-0040-msig-payer"></a>**An `msig` as the payer of a payment with C: a member signs only what its own
    device rebuilt, or the form is refused.** The legs of a transfer are in `bodyHash` alone and no signed word
    names them, so a member that signs the digest it is handed signs payees and amounts it never saw. The rule is
    [MOK-0010](2026-12-23-pqz-msig-opening-keys.md#MOK-0010)'s, with C: the checked member call takes the
    proposal's container, and before any use of a signing key rebuilds the statement from the arguments and its own
    agreed reads, C's record at the named version among them; verifies the proof over it, keyless; opens every
    hidden leg with the leg seed sealed to it and compares byte for byte `u`, each payee's copy, the state's
    auditor's copy where the entry has one, **C's copy `v_c` re-encrypted to C's key**, and on an opening token each
    opening, C's included; computes `bodyHash` and `proofHash` itself and requires the typed words to equal them.
    **The member is shown**, from that rebuild and nothing else: who proposes; every leg with its payee and its
    checked amount; the tax leg and the fee legs with their payees; C's UA and key version; that C reads every leg
    (on a taxed payment, the leg it reads); whether the token's auditor reads; `payId` where there is one; the
    validity. A leg the member cannot open, a difference, or a proof that does not verify is one named refusal and
    nothing signed; a check that could not run is `NOT_CHECKED`, nothing signed. This is stricter than the taxed
    twin's member call, which tells a member what it could not open and lets it sign: with C a member that cannot
    see a leg cannot see what C will read. **Until that call is built, `ua-rs` and the SDK refuse an `msig` key for
    a payment with C by name** (BUILT: the two signing entries refuse it), and no opaque member signature is
    offered in its place. Tests (required): a container whose `v_c` is not the re-encryption to C's recorded key,
    whose C is another UA or version than the typed data's, or with one leg's seed withheld: refused, key counters at
    0; the control signs and what is shown holds every leg, each amount and C; mutants: `v_c`'s comparison dropped,
    C's record read at the head or from the container, `bodyHash` taken from the proposal.
- **The payer is told, before it proves** (SDK and wallet): who C is and under which key version; that C's UA is
  public on the payment; on Zether, where C's UA is an `msig`, that a group has no decryption of its own here and
  its copy is read only if one holder has its whole key, so the payer does not name it believing that it reads; on several payees that C reads every leg; on an opening token that C reads the tax leg; on a
  pool payout, taxed or not, the cost of SAU-0005; on a pool payout in two steps, before step A, one sentence: "After
  this step only a payout that names this auditor can follow, and the auditor can delay it by changing its key.";
  on the excepted class the line above.

<a id="SAU-0077"></a>**SAU-0077 — The location of an entry is the reader's own read, never a word handed to it**
(ruled 2026-12-30, found by Z10; SPECIFIED, UNAUDITED). A payment from a balance carries its location: `ref` is
`entryRef` over the chain, the token, the sender and the counter, and the reader recomputes it
([SAU-0042](#SAU-0042)). A pool payout does not: on Zether its `ref` is the nullifier, which names no chain and no
token, so the reader on raw words (`ua-rs` and its equals) cannot refuse an entry of another token or chain.

- **What a wrong location could do.** C's copy decrypts under C's key wherever it stands, so a reader given the
  words and the credit of token `T'` under the name of token `T` would state the amount and the payee of a payout
  that `T` never made. No third party can bring that about against a reader that reads state itself: the words, the
  list entry and the credit are then read from the token it names, and a payout lands on a token only with a proof
  that binds that chain and token. It needs the party that feeds the reader: a caller of the raw-words call, or the
  nodes of the read.
- **The rule.** (1) The reader's answer names the chain and the token **it read**, and for a pool payout says that
  the location is the read's and not the entry's. (2) The reading layer takes every input of one entry (the two
  words, the list entry, the credit or the record, the reference) in one read addressed to one `(chainUid, token)`
  at one final block from one node set under the node-list rule (SAU-0040), after the chain's own id answered as
  its chain profile says; it takes no entry bytes, words or location from a caller, and offers no call that does.
  (3) The raw-words call of `ua-rs` and of every binding takes `chainUid` and the token as required inputs, returns
  them with its answer marked "as given" for a pool payout, and its doc says that whoever calls it answers for
  them. (4) A statement to anyone else that a pool payout was made on a token is C's disclosure proof
  ([SAU-0050](#SAU-0050)), which binds the chain and the token; the reader's answer is no such statement. C acts
  on its own read.
- **Not taken:** a word in state that binds the location under the nullifier. It would cost a slot per payout and
  give the reader on raw words nothing a caller that lies about the location could not also replace.

*Tests:* a node double that serves token `T'`'s words, list entry and credit for a pool payout under token `T`: the
raw-words call reads it (stated, with its "as given" mark), and the reading layer's answer names the token it
asked, with one read set and one block (a recorder: no input of the entry from a second address or block); the same
substitution on a payment from a balance refused by `ref` before the key (the control); a chain whose id is not
the chain profile's refused before any read of the entry; the disclosure of the substituted payout refused by its
proof on `T`. *Mutants:* an input of the entry read from a second token; the "as given" mark dropped; the chain's
id not asked.

<a id="SAU-0041"></a>**SAU-0041 — The payment reference stays optional.** `payId` is the commitment of
[PTX-0010](2026-12-22-pqz-taxed-payment.md#PTX-0010) (`metaPayId` with a fresh salt, `save = false`), 0 when no
reference is given; no entry of this spec takes a clear `payNo`. It is a word of the statement and of what the payer
signs (of `ctx` on a pool payout), so nobody swaps or strips it. C learns `payNo` and the salt from the agreement or
from a party and checks them against the word; on an opening token's taxed payment, from a balance or from the pool, C
reads the sealed reference (SAU-0024, SAU-0028). It is in state on every form, and `secondAuditorOf(ref)` returns it,
0 when none was given ([SAU-0034](#SAU-0034)): C and the payee compare a reference after calldata and logs are gone.
The token does not require `payId` to be unique.

<a id="SAU-0042"></a>**SAU-0042 — What C can conclude, and what not.**

| C can conclude, from an entry in its list at a final block | On what it rests |
|---|---|
| the token, the payee, the amount | the proof verified on chain (Zether, `PRECOMPILE`); the seed check, and for the debit behind the credit the token's verifier, as on every `OFFCHAIN` token (opening tokens); on an own-key token without the opening C's own verification of the proof, without which C concludes nothing it acts on (`ProofUnavailable`, SAU-0040): the token's verifier alone carries no action |
| the block of the landing | `landedBlock` of the meta word; a final snapshot alone shows only that the entry exists by then |
| the payer of a payment from a balance | the origin, in state: Zether `entryOrigin(ref)`, PQZ the origin in the op blob. C recomputes `ref` from the sender and the counter it names, each scheme by its own formula, and requires the entry's (SAU-0034). A pool payout names no payer |
| that the payee can spend the credit | the same proof; on an opening token C's run of the payee's whole holder check from the seed, the state's copy and opening included when `A = 1` ([SAU-0023](#SAU-0023)); the public state of the regulated layer at that block |
| on an opening token, more than its copy: the tax of a taxed payment and its `payNo` with no handover, and the means to prove the payee's leg and the tax leg (`SENDER_S`) | the seed opens the whole payment group ([SAU-0024](#SAU-0024)); the other readers' openings are the seed's and give nothing beyond it |
| the reference, when `payId ≠ 0` and C was given `payNo` and the salt | the commitment, read from state (`secondAuditorOf`) |

| C cannot conclude | Why, and what to do |
|---|---|
| that the payment belongs to a given deal, without a reference | two equal payments from A to B are the same to C. C counts each `ref` once; a deal that must be told apart carries a `payId` |
| that it is the C the parties agreed on | the token does not know the agreement. A payment that names another C, or none, is not in C's list; B sees in state which C a payment named, before it delivers |
| that it consented | anybody can name C. An entry obliges C to nothing |
| anything before finality | a payment in a block that is later replaced never happened. C acts on a final block of the chain, by that chain's own finality |
| who paid, on a pool payout | SAU-0005 |
| who paid, with no UA to test | state holds the payer only inside `ref`; C does not search for it |
| that nothing happened afterwards | a forced transfer, a freeze or a pause after the payment is public state C reads itself; an amount moved by force is not shown to C |
| that B was not paid, from an `unreadable` entry on an opening token | the one outcome covers junk sealed to C alone, where B is paid, and a credit B's wallet skips, where it is not (SAU-0023). For C it is unpaid either way; B, who holds the seed, can tell which. The payer opens it to C by a disclosure, or pays again |

## 7. Disclosure — SPECIFIED

<a id="SAU-0050"></a>**SAU-0050 — C can prove the amount of its own copy; every built opening stays, with C too.**

- **Zether.** A fifth opening kind, `SECOND_AUDITOR` (4; the built kinds are 0 to 3): the equality proof of the
  `AUDITOR` kind with, in [CTR-ZTH-0040](../../contracts/zether.md#CTR-ZTH-0040)'s names, `K = Y_c`, `B = D_aud_j`,
  `M = C_aud2_j` and `N = M − [v]G`; `j` and `entryRef` as for the `AUDITOR` kind. The challenge already holds the
  kind byte, the leg and the statement points, so an opening of one kind verifies for no other.
- **Zether: `Y_c` comes with the opening.** The opening is `abi.encode(bytes Yc, bytes A1, bytes A2, uint256 z)`
  and the disclosure requires `toUA(Yc) = entrySecondAuditor[ref]`. A Zether UA is the hash of its key, so the
  stored word fixes the point and no key source is read. An opening of a stored entry therefore verifies whatever
  happened since to the registry, the list or the shared key: a shared auditor named as C whose key was replaced
  still proves its old copies. SAU-0004 step 2 decides who can be named, not what can be opened.
- **Zether: the contract.** A new stateless `ZetherDisclosure` deployment, named by each new release's
  `disclosure()`. It reads `secondAuditorOf(ref)` for every kind to pick the record's layout and the record
  through `secondAuditorEntry` ([SAU-0038](#SAU-0038)). The four built kinds answer byte for byte as today on a
  built entry, and open their leg of an entry with C by its layout.
- **Zether: a pool credit** has no path in `ZetherDisclosure`, which is keyed by entry reference, as built. C's
  opening of a pool credit stays off chain: the same proof over `K = Y_c`, `B = dWa`, `M = cWa2`, `N = M − [w]G`, its
  challenge CTR-ZTH-0040's with the nullifier in `entryRef`'s place, `j = 0` and kind 4, checked by whoever receives
  it against the credit's record, `toUA(Y_c)` against the record word. A taxed pool credit ([SAU-0039](#SAU-0039)) is
  opened the same way with `B = dA_0`, `M = cA2_0`, `N = M − [N]G` on leg 0 and no other.
- **A taxed entry** has a copy for C on leg 0 only: C's kind (4 on Zether, 3 on PQZ) on another leg is refused by
  name, `NoSecondAuditorCopy(leg)`.
- **PQZ: the entry.** The built disclosure views answer an entry with C as an unknown entry (SAU-0038). The token
  declares their twins for an entry with C (the statement view, the verify view, the form with a verdict), which
  read the new mappings by the record words. On a token without the opening they serve four kinds:

  | Kind | Relation, op, op tag, id | Ciphertext |
  |---|---|---|
  | 0 `SENDER_S`, 1 `RECEIVER_X` | the built ones, unchanged ([CTR-PQZ-0014](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0014)) | `v_j` |
  | 2 `AUDITOR`, on an entry with `stateCopy = 1` only | the built ones, unchanged; kind word `2 + 256·w` | `v_{a,j}` |
  | 3 `SECOND_AUDITOR` | `R_DR` on `pk_c`, the built op 5, op tag `keccak256("SCAAS-PQZ-OP-DISCLOSE-AUDITOR2-V1")`, `PQZL_AUD2_ID`; kind word `3 + 256·w` | `v_{c,j}` |

  For every kind the group and the window follow the entry's group size `s`, `S_AUD2` when `stateCopy` is 1 and
  `S_AUD` when it is 0, read from the meta word: `u` of group `⌊j / s⌋`, `w = j mod s`. The built `j mod S_AUD` is
  wrong on an entry with both auditors (`n2304-kmax4096`, `M = 4`, leg 2: 2 for 0). A taxed entry's legs are read from
  its two blobs by its record, as built, a taxed pool payout's too; where the record's `split` flag is set, from a
  balance ([SAU-0038](#SAU-0038)) or from the pool ([SAU-0039](#SAU-0039)), each leg at window 0 or 1 of the group its
  record names; a pool payout's entry has no sender, as built. The codec's check that ties the kind word's low byte to
  the form admits 3 under `PQZL_AUD2_ID` only and still refuses it under every built id. The contract loads `pk_c` at
  the recorded version from the registry, never from the opening.
- **PQZ: the verdict and the price.** On an `OFFCHAIN` token the verdict of kinds 0 to 2 carries the token's own
  id, as built, and the verdict of kind 3 `secondAuditorPsid()`; a verdict under the other id is refused. On a
  `PRECOMPILE` token kind 3 has a price row of its own, op 5 under `PQZL_AUD2_ID` (SAU-0025).
- **PQZ: an opening token.** One kind as built, `SENDER_S`, under the built id and tag, through the same twin
  entries. Any holder of the leg's seed proves it, and C is one. The proof is over the payee's stored copy
  `(pk_t, u, v_t)`, which C's seed check showed to hold the amount of its own. It proves the encrypted amount,
  not receipt, as built.
- **C's prover is C's reader.** On both schemes the prover of C's kind runs every refusal of
  [SAU-0040](#SAU-0040) before it applies C's secret, the excepted class's own proof check included, and answers
  a requester the same refusal whatever the cause.
- **Openings to C that need no second copy** stay as they are and are the cheap way where a party delivers the
  proof itself: the sender's `SENDER_CP` or `SENDER_S`, the recipient's `RECEIVER_X`, on any built payment.
- **The threshold key stays** the way to share the *state's* auditor among several organisations
  ([CTR-ZTH-0041](../../decisions/CTR-ZTH-0041.md)); it is no substitute for C, who must act alone and must not read
  the whole token, and C's own key may itself be a threshold key.

## 8. Gas, size and fit — SPECIFIED

<a id="SAU-0060"></a>**SAU-0060 — Gas: the probes' measured rows, and the estimates that remain.** (Its first
revision was estimates alone; the rows of Task 0's gas probes replaced them on 2026-12-29, each marked
**measured**, **derived** or **estimate**.) The figures of this rule
decide no form's existence: every form is built at every layer, and a figure is only what the SDK and the node refuse
by on a chain that cannot carry the form ([SAU-0061](#SAU-0061)). A transaction is included
only if its regular gas is at most 2^24 = 16,777,216 and regular plus state gas is at most the block limit
([ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)); 60 M is the reference block. State gas is 1,530 per stored byte
and 97,920 per new slot. Every payment with C adds two record words and the list word (three slots, about 0.3 M) and
one count update; a transfer or a pool payout with a `payId` that is not 0 a fourth slot (about 0.1 M), and a PQZ
two-step payout with one a fifth at step A (the record's `entryRef`, SAU-0033; step A with a reference then writes
two slots more than its row below, about 0.2 M of state gas, not measured); the credit
index's word of a Zether leg and the origin in a PQZ blob are every payment's, with or without C, since the
payment-from-state round (SAU-0034): the two Zether transfer rows of the "today" column hold them (the probe was run
again after that round), the other rows are as read on 2026-12-27 and were not read again. Sources of the "today" column: the
pins in `smartcontracts/evm/test/as/confidential/PqzTaxGas.t.sol`, `test/vectors/sdk_gas/`,
`test/vectors/pqz-pool-gas/`, `smartcontracts/evm/runs/2026-12-28-zether-gas-probe.txt` (tracked; its rows `bls12381
direct bundle on M=1` and `M=8`), the pins of `ZetherTaxGas.t.sol` and `test/vectors/sdk_gas/ZetherToken.json` for the
taxed and the pool rows, and [pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md) §9.3 and §9.6.

**What "measured" means here.** The whole table is `runs/2026-12-29-second-auditor-probes-summary.txt` ("GAS" on: 290 PQZ rows at the four
sets, 60 Zether rows, twins beside the forms with C); this rule quotes it and holds no figure of its own. A row is a
whole transaction, isolated and cold, with C's real fields as the ABI writes them, its reads, the record, the list
word, the blob and the origin bytes, and no contract of C: C's hooks were not built. **Not calibrated, and no row is
a pin:** the proofs' lengths of C's forms are the expected ones, the pool's at their upper end; ops 18 to 22 had no
price when the probes ran, so a row takes its twin's op's price and a two-group form the two-group price (they are
calibrated since, see "After the calibration" below; the probes' rows were not run again); ops 16 and 17 have a measured
price at the default set only. Most pool rows stand at the calldata floor, which no price moves. A **derived**
figure is computed from measured bytes and a twin's measured row, not run. Three limits are read off each row:
2^24 regular gas; regular plus state against the 60 M reference block; and 131,072 B of transaction, the public
nodes' pool default, which is no consensus rule ([evm.md](../../networks/evm.md)). Figures below are at the default
set unless a set is named, regular + state.

| Form with C | Today (its one-auditor twin), regular + state | C adds, about | With C: the figure, its basis, the fit |
|---|---|---|---|
| Zether, one payee (`M = 1`, full record) | 2.82 M + 4.01 M | one point (128 B), 3 MSM points, three slots: 0.07 M + 0.5 M | fits [estimate: no row of the probes] |
| Zether, eight payees, full record | 9.59 M + 25.95 M | eight points, three slots: 0.4 M + 1.9 M | fits; the built largest `M` per record mode to be measured again [estimate: no row of the probes] |
| Zether, taxed, dearest form | 7.48 M + 13.30 M | one point: 0.05 M + 0.5 M | fits [estimate: no row of the probes] |
| Zether, pool payout, dearest | 4.46 M + 7.44 M | one point and one link line: 0.05 M + 0.5 M | fits [estimate: no row of the probes] |
| PQZ `n2304-kmax4096`, one payee, `PRECOMPILE` | 9.17 M + 21.44 M | 100 B stored, three slots: 0.3 to 0.7 M + 0.45 M | fits [estimate: no row of the probes] |
| PQZ, one payee, opening token, both | 7.12 M + 47.22 M = 54.34 M | 1,748 B stored, three slots: 0.15 M + 2.97 M | about 57.5 M: fits, about 2.5 M left [estimate: no row of the probes] |
| PQZ, one payee, opening token, C alone | 51.54 M with no auditor | the same | about 54.7 M: fits [estimate: no row of the probes] |
| PQZ, taxed, no opening, no hidden fee, both | 7.70 M + 22.49 M | 0.3 M + 0.45 M | **measured** 7.89 M + 28.17 M = 36.1 M: fits |
| PQZ, taxed, no opening, hidden fee, two envelopes, both | 10.32 M + 48.76 M = 59.09 M | 0.1 M + 0.45 M | **measured** 10.45 M + 49.34 M = 59.79 M: fits 60 M by about 0.2 M |
| PQZ `n2048-kmax1024`, taxed, no opening, both (two groups, [SAU-0024](#SAU-0024)) | no row of the built tables at this set | with a fee leg the built two groups; without one a second `u` (10,752 B stored, about 16.5 M state) and a second proof group (about 15,266 B, about 1.0 M regular) | **measured** at this set: without a fee leg 9.47 M + 41.09 M = 50.6 M, with one 9.79 M + 41.60 M = 51.4 M: fits both limits |
| PQZ, taxed, opening token, no hidden fee, both | 7.41 M + 50.33 M = 57.74 M | 0.15 M + 2.97 M | **measured** on the built entry at op 19's calibrated price (relayed, kind 12, no payment envelopes): 7,570,328 + 53,554,590 = 61,124,918: **over 60 M** by 1,124,918; its twin fits (57,897,006), C is the reason; refused by name there ([SAU-0061](#SAU-0061-taxed-opening)). The probe's row before it: 7.58 M + 53.48 M, over by 1.06 M |
| PQZ, taxed, opening token, no hidden fee, C alone | 54.75 M with no auditor | the same | **measured** on the built entry: 7,406,488 + 50,739,390 = 58,145,878: fits, 1,854,122 left (the probe's row before it: 7.41 M + 50.67 M) |
| PQZ, four payees, both | 8.70 M + 43.29 M (two groups) | four copies, still two groups: 0.4 M + 0.9 M | **measured** on the built entry (see "After the calibration"): direct 9,870,779 regular and 44,821,350 state (54.7 M), relayed with a fee of 0 10,487,913 and with a fee 10,529,918 regular: fits both limits. Before it: calldata measured 110,596 B, gas derived 8.8 to 11.5 M + 44.2 M. At the other sets 62 to 82 M [derived]: over 60 M |
| PQZ, eight payees, C alone (`A = 0`) | 12.73 M + 65.66 M (three groups): over 60 M today | eight copies, no fourth group | **measured** on the built entry (see "After the calibration"): direct 13,194,585 regular + 66,669,750 state = 79.9 M; relayed with a fee 14,037,446 + 66,865,590 = 80.9 M. Under 2^24 by 3.58 M and 2.74 M; over 60 M, as its twin; calldata 145,764 B direct and 149,572 B relayed, over 131,072 B. Not capped ([SAU-0022](#SAU-0022-cap)) |
| PQZ, eight payees, both | 12.73 M + 65.66 M (three groups): over 60 M today | a fourth group, about 20.3 M, and eight copies | calldata **measured** 180,964 B (four groups), the proof 96,101 B, inside the 147,456 B limit of the forms with C ([SAU-0025](#SAU-0025)); regular gas **measured** on the built entry (see "After the calibration"): direct 16,802,042, **over 2^24 by 24,826**; relayed with a fee of 0 17,807,084; relayed with a fee 17,849,089. Its state gas is **measured** too, 88,077,510 direct (the derived 87.4 M before it): over 60 M. The earlier derived range, 13.9 to 16.5 M regular and "under 2^24 at the upper price", no longer holds. At `n2048-kmax1024` the calldata is 276,484 B, 17.71 M regular by its bytes alone: over 2^24. A token refuses the form unless its release was deployed with the payee cap 8; the default is 4 ([SAU-0022](#SAU-0022-cap)) |
| PQZ pool, step B, `PRECOMPILE` | 14,046,104 regular (the calldata floor), 21.5 M state | 128 B of calldata, the proof's growth, 0.45 M state | **measured** on the built entries (kind 12, the calldata floor): C alone 14,189,464 + 22,103,910 = 36.3 M, both 14,195,608 + 22,256,910 = 36.5 M: fits; 2,581,608 regular left with both (the probe's rows before: 14.33 M) |
| PQZ pool, step B with C, opening token, both | 14.59 M + 46.83 M = 61.42 M: 1.42 M over 60 M today ([§10 of the twin's spec](2026-12-22-pqz-pool-taxed-payment.md)) | 0.16 M + 2.97 M | **measured** on the built entry, both 14,515,096 + 50,090,670 = 64.6 M (the probe's 14.65 M + 49.99 M before); C alone the probe's row, 14.54 M + 47.32 M = 61.9 M, no built row: **over 60 M**; with C alone the twin fits (58.6 M) and C is the reason; there the taxed step B is the record's one way out ([SAU-0070](#SAU-0070)), where it fits |
| PQZ pool, step A with C, `PRECOMPILE`, link on | 8,575,240 execution + 1,664,640 state (`test/vectors/pqz-pool-gas/`; its calldata-floor figure is not in the table) | two more words (`secondAuditorUA` and the nullifier record's `recipient`: two slots, about 0.2 M state; with the
link the built step A writes its fee recipient there already) and 96 B of calldata | **measured** on the built entry, 13,509,528 regular (the calldata floor) + 1,958,400 state = 15.5 M: fits 2^24 with 3,267,688 left (the probe's row before: 14.49 M + 1.96 M) |
| PQZ pool, merged hidden payout | 16,325,528 regular: 451,688 under 2^24 | the same; the room is about 7,000 B of calldata in all | the probe's row, **measured** before op 21 had a price: both 16.35 M + 23.14 M = 39.5 M, 423,016 under 2^24. **With op 21's calibrated price, measured on the built entry** (kind 12, relayed, the dearest of the rows with both auditors; pinned in `test/vectors/pqz-pool-second-auditor-gas.json` at `dd86ee07f`; 16,482,810 before the faces' last entries): 16,482,724 regular + 23,529,870 state = 40.0 M [computed], which leaves 294,492 under 2^24 [computed]; direct 16,440,065; its twin 15,772,568. **Accepted and offered** (owner 2026-12-31, [below](#SAU-0061-merged-room)). Built either way ([SAU-0061](#SAU-0061)). At `n2560-kmax16384` the probe's row is 18.99 M, over, and the form is not offered there |
| PQZ `n2560-kmax16384`, `n2816-kmax65536`, opening token | 63.40 M and 73.32 M today | the same bytes | **measured**, the taxed payment with C alone and with both: 67.1 and 70.1 M at `n2560-kmax16384`, 77.1 and 80.1 M at `n2816-kmax65536`: over 60 M, as today; those sets are for larger blocks |

The measured rows hold the origin in the blob and the reference's word; the rows marked estimate are before both.

<a id="SAU-0060-after-calibration"></a>**After the calibration (2026-12-31).** Ops 18 to 22 have measured prices
([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#aud2-calibration); in the plugin's schedule at the four sets); op 18, the transfer
with C, is 11,293,000 at `n2304-kmax4096`. The transfer with both auditors was then **measured** on its built entry
(`mtxConfidentialTransferSecondAuditor`, `n2304-kmax4096`, `PRECOMPILE`, isolated and cold; first at `f5594cd03`,
then moved the same day by the library's one buffer for the sum, the statement, the proof and the blobs, the figures
below; every row old → new, state unmoved, in
`smartcontracts/evm/runs/2026-12-31-pqz-second-auditor-transfer-gas.txt`; the six rows with both auditors then 22 less
each by the faces' dispatch after the disclosure entries, 16,802,064 → 16,802,042 the direct row of eight, as pinned in
`PqzSecondAuditorGas.t.sol` at `dd86ee07f`; the calldata on the entry is 181,060 B
direct and 184,868 B relayed for eight with both, 110,724 B and 114,532 B for four):

| Payees (both auditors unless said) | Direct, regular | Relayed, fee 0, regular | Relayed with a fee, regular | State | Against 2^24 = 16,777,216 |
|---|---|---|---|---|---|
| 8 | 16,802,042 | 17,807,084 | 17,849,089 | direct 88,077,510; relayed, fee 0 88,175,430; relayed with a fee 88,273,350 | **over**: by 24,826 direct, by 1,029,868 and 1,071,873 relayed; over 60 M too (104.9 to 106.1 M in all) |
| 4 | 9,870,779 | 10,487,913 | 10,529,918 | direct 44,821,350; relayed, fee 0 44,919,270; relayed with a fee 45,017,190 | under, with 6,906,437, 6,289,303 and 6,247,298 left; 54.7 M in all direct and 55.5 M relayed with a fee: fits 60 M with 4.45 M left |
| 8, C alone (`A = 0`; op 18 at 8,668,000, proof 80,350 B) | 13,194,585 | 13,995,441 | 14,037,446 | direct 66,669,750; relayed, fee 0 66,767,670; relayed with a fee 66,865,590 | **under**, with 3,582,631, 2,781,775 and 2,739,770 left; 79.9 to 80.9 M in all: over 60 M, inside a 200 M block. Calldata 145,764 B direct, 149,572 B relayed: over 131,072 B, under 2 MiB |

**Execution binds in every one of these rows, never the calldata floor**, so the price of op 18 moves them one for
one. The other three sets are not measured on the entry: their figures stay the plugin writer's derivations (the
built relayed rows scaled to C's measured bytes and op 18's price at that set), eight payees with both about 21.7 M
at `n2048-kmax1024`, 17.2 M at `n2560-kmax16384` and 17.9 M at `n2816-kmax65536`, four payees about 13.1, 10.3 and
14.0 M [estimate]. The merged pool payout with both auditors under op 21's price is measured (the first table's row) and its room accepted ([SAU-0061](#SAU-0061-merged-room)). Ops 18 to 22
have no ceiling row in `pool-ceilings.json`, so the rule for a pool row over its ceiling
([PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)) reads none of them yet.

**The cap on the SCaaS testnet is 4** (owner 2026-12-31, on these figures:
[SAU-0022](#SAU-0022-testnet)).
**Every pool form, the twins of today too, is over 131,072 B** (198,000 to 346,000 B of transaction).

**The taxed payout from a pool with C, one table, measured.** Its first revision was estimates on the twins'
derived figures; every PQZ row below is the probe's row with C at the dearest envelope case of its form, and the
twin's row stands beside it in the run file. "G": over 2^24 regular; "B": regular plus state over 60 M. Every row is
over 131,072 B. `n2816-kmax65536` has no pool.

| Form | Set | Regular, M | Total, M | Over | Against the estimate |
|---|---|---|---|---|---|
| PQZ, registry-key, C alone, no hidden fee | `n2048-kmax1024` | 13.63 | 37.4 | | |
| PQZ, registry-key, both, no hidden fee | `n2048-kmax1024` | **17.26** | 58.1 | **G** | was "at the line"; its twin fits, C is the reason |
| PQZ, registry-key, C alone, hidden fee | `n2048-kmax1024` | 13.68 | 37.8 | | |
| PQZ, registry-key, both, hidden fee | `n2048-kmax1024` | **17.86** | 59.2 | **G** | was about 16.84 |
| PQZ, opening, C alone, no hidden fee | `n2048-kmax1024` | 13.73 | 40.0 | | |
| PQZ, opening, both, no hidden fee | `n2048-kmax1024` | 13.85 | 43.0 | | |
| PQZ, opening, C alone, hidden fee | `n2048-kmax1024` | **17.32** | **63.3** | **G, B** | as its twin |
| PQZ, opening, both, hidden fee | `n2048-kmax1024` | **17.60** | **69.0** | **G, B** | as its twin |
| PQZ, registry-key, C alone, no hidden fee | `n2304-kmax4096` | 14.61 | 42.3 | | built 14,607,256 + 27,740,430; the probe 14.75 and 42.4 |
| PQZ, registry-key, both, no hidden fee | `n2304-kmax4096` | 14.62 | 42.7 | | built 14,619,544 + 28,034,190; the probe 14.76 |
| PQZ, registry-key, C alone, hidden fee | `n2304-kmax4096` | 14.66 | 42.8 | | built 14,658,456 + 28,138,230; the probe 14.80 and 42.7 |
| PQZ, registry-key, both, hidden fee | `n2304-kmax4096` | **18.69** | **67.8** | **G, B** | built 18,690,455 + 49,140,540 (without envelopes 18,499,774 + 43,975,260 = 62.5 M: G and B too); the probe 18.42 and 67.4; its twin fits, C is the reason |
| PQZ, opening, C alone, no hidden fee | `n2304-kmax4096` | 14.72 | 45.0 | | built 14,715,800 + 30,261,870; the probe 14.86 |
| PQZ, opening, both, no hidden fee | `n2304-kmax4096` | 14.83 | 47.9 | | built 14,832,536 + 33,077,070; the probe 14.97 and 48.0 |
| PQZ, opening, C alone, hidden fee | `n2304-kmax4096` | **18.35** | **72.1** | **G, B** | built 18,346,904 + 53,736,660; the probe 18.44; as its twin |
| PQZ, opening, both, hidden fee | `n2304-kmax4096` | **18.57** | **77.8** | **G, B** | built 18,574,232 + 59,226,300; the probe 18.72; as its twin |
| PQZ, registry-key, C alone, no hidden fee | `n2560-kmax16384` | 16.60 | 48.5 | | |
| PQZ, registry-key, both, no hidden fee | `n2560-kmax16384` | 16.62 | 48.8 | | 158,824 left |
| PQZ, registry-key, C alone, hidden fee | `n2560-kmax16384` | 16.66 | 48.9 | | 113,768 left |
| PQZ, registry-key, both, hidden fee | `n2560-kmax16384` | 16.74 | 49.4 | | 33,896 left |
| PQZ, opening, C alone, no hidden fee | `n2560-kmax16384` | 16.60 | 51.1 (the probe's state) | | **measured** floor 16,595,864 (`PqzTaxedRest.t.sol`), 181,352 left with an EOA's verdict; the probe 16.71 |
| PQZ, opening, both, no hidden fee | `n2560-kmax16384` | 16.72 | 54.1 (the probe's state) | | **measured** floor 16,716,696: under 2^24 by 60,520 with an EOA's verdict. The probe's 16.83 and "over by 54,168" took the proof at its upper end and is withdrawn. With an `mldsa65` verdict this row is over by 146,328 and the row above by 25,496 ([below](#taxed-step-b-verdict)) |
| PQZ, opening, C alone, hidden fee | `n2560-kmax16384` | **21.89** | **84.0** | **G, B** | as its twin |
| PQZ, opening, both, hidden fee | `n2560-kmax16384` | **22.18** | **89.8** | **G, B** | as its twin |
| Zether, every measured row (eight and fifteen credits, the three tax cases, the fee leg, one and two envelopes: 30 rows) | — | 6.36 to 10.72 | 12.4 to 28.3 | none; under 131,072 B too | the estimates 7.75, 14.95 and 17.15 were above these; C adds 288 B, 115,469 to 126,184 regular and 489,600 state |

Zether's other forms with C were not run: their rows of the first table stay estimates. **In software** (a chain
without the PQZ precompile, [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)), **derived**: a balance row's holder
signature, checked from the cached key, makes the row 5.65 M dearer; the dearest forms with C are then 14.8, 15.6,
16.4 and 17.3 M at the four sets, so the two forms with a fee leg at `n2816-kmax65536` (17.03 and 17.33 M) are over
2^24, as their twins are (16.89 and 17.19 M); uncached no form fits, so the key is cached first, as today. The pool
forms carry no holder's signature and no other row goes over 2^24 for want of a precompile.

<a id="taxed-step-b-verdict"></a>**The taxed step B with C and the verdict's length, `n2560-kmax16384`** (**measured**,
`PqzTaxedRest.t.sol` at `dd86ee07f`; an opening token, no fee leg; floors). With an EOA's verdict the taxed step B
is 16,595,864 with C alone and 16,716,696 with both auditors, under 2^24. A verdict's signature adds 64 gas a byte
of calldata: an `mldsa65` verdict makes them 16,802,712 and 16,923,544, over by 25,496 and 146,328. The untaxed step
B with C and that verdict fits, 16,417,688 and 16,530,328, so a step A recorded with C is not stuck. The sixteen
forms of the taxed pool payouts (ops 17 and 22) at that set stay outside `REST_FLOOR`, each named with its floor,
since holding them in it would refuse single `mldsa65` and `mldsa87` verifiers for every entry
([CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md#verifier-rest-taxed), [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)).
**The client says so before step A** (controller call 2027-01-01; owner: no, the owner may override; SPECIFIED, the
SDK's, not built; UNAUDITED): before a step A with C whose payout is to be taxed, the SDK computes from the token's
verifier as registered (its kind, for an `msig` its signing slots) and the connected chain's cap whether the taxed
step B with C can fit; where it cannot, the review of step A says that the taxed payout will not fit this chain
with this token's verifier and that only the untaxed step B with C is then left, with both figures, and step A is
built only when the caller asks again after that. Nothing is proved or signed before it. Test (required): on
`n2560-kmax16384` with an `mldsa65` verifier the review of step A carries the sentence and both figures, with zero
proofs; with an EOA verifier it does not (the control).

No row is left out of the build for its figure, at any layer ([SAU-0061](#SAU-0061)); `n2816-kmax65536` has no pool.

<a id="SAU-0061"></a>**SAU-0061 — Every form is built at every layer; one that does not fit the connected chain is
refused by name at run time, never dropped from the build.** Every form of this spec is built in full through every
layer, L0 to L7 (owner 2026-12-29): the cores, the verifiers, the contracts, the signers, the SDK, the node, the CLI
and bindings, the clients. No layer leaves a form out, and no figure of gas, block limit or width decides whether a
form exists: one build is deployed on different chains, some with the room and the precompiles and some without.
"Per chain" is run time only: the SDK and the node hold every form and refuse one, by name and before a proof is
made, where the connected chain's own figures cannot carry it. **Ways to fit come first, the refusal last.** Where a
form does not fit a chain at L2, ways to make it fit are studied before it is left to the refusal: the call split
over several transactions, a proof checked ahead of the payment, data written ahead of it, the storage form, linked
libraries. Each row over a limit is reported with its ways to fit, the saving and the cost of each: the two tables below, from
the probes' figures. None is decided here; the one the owner takes is then written into this spec. The named
refusal at run time is the last resort, for a chain where none of them serves. The fit is decided from the connected chain's own
limits before proving ([PTX-0041](2026-12-22-pqz-taxed-payment.md#PTX-0041)); the node refuses what the chain cannot
include (`TX_EXCEEDS_CHAIN_LIMIT`). No form is disabled on a chain by this spec
([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). The token accepts every form its set generates: no entry has a
gas, block or width condition, and the generator leaves no form out for gas. One limit of the token is not a
figure of the connected chain: the payee cap of a PQZ transfer with both auditors, the value its release was
deployed with, 1, 2, 4 or 8, default 4 ([SAU-0022](#SAU-0022-cap)). The core builds every form
under it and over it; the SDK, the node and the CLI hold every form too and read the cap from the token's view. The
merged pool payout with C is built
beside the two-step payout whatever its figure against 2^24. The measured figures are the data of that refusal and a
report to the owner; none removes a form and no contract task waits for one. Reported with their numbers: the taxed
payment on an opening token with both auditors at 60 M; the merged pool payout against 2^24; the step B with C on an
opening token at 60 M; and of the taxed pool payout the rows of SAU-0060's table marked "no" or "at the line"
([§14](#14-open-questions-the-owners-answers)).

<a id="SAU-0061-merged-room"></a>**Change (owner 2026-12-31; owner: yes; BUILT, the room test and the rows' pins at `dd86ee07f`;
UNAUDITED): the merged pool payout with both auditors stays offered at `n2304-kmax4096` with about 290,000 gas of
room under 2^24.** Old: reported with its number and open, its headroom not accepted
([PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)). New: the room is accepted and the form is offered, by the
token, the SDK, the node and the CLI, as every form that fits. The figure, **measured**: 16,482,724 regular gas for
the dearest row (kind 12, relayed), so 294,492 of room [computed: 2^24 − 16,482,724]. **The floor of the room is
290,000**, the owner's figure and not a measurement: a test holds every merged row with both auditors to at least
290,000 under 2^24 at the default set, the rows' exact gas is held by their pins, and a change that takes a row
under the floor goes back to the owner with its numbers; it is not accepted by moving the floor. The run-time fit is
unchanged: the SDK and the node compare the connected chain's own limits, and on a chain whose cap is lower the form
is refused by name as any other. At `n2560-kmax16384` the form is not offered, as before. Test (required): the
room check red when a merged row with both auditors is made 5,000 gas dearer than its room allows (the control: the
pinned rows pass).

<a id="SAU-0061-taxed-opening"></a>**Change (controller call 2026-12-31, on the owner's words of 2026-12-30; owner: no,
the owner may override; SPECIFIED; the SDK's half for the forms with C not built; UNAUDITED): the taxed payment with
both auditors on an opening token is refused by name on a chain whose block is 60 M, and is never disabled.** The
token takes the form on every chain; no entry has a gas or block condition. The SDK refuses it before the proof and
the node before it sends, `TX_EXCEEDS_CHAIN_LIMIT`, with the figures and what would fit, from the connected chain's
own limits ([PTX-0041](2026-12-22-pqz-taxed-payment.md#PTX-0041)); a chain whose block holds it is served. **No
smaller KEM category** is taken to make it fit, **the public relayer fee comes first** for a form with a hidden fee
(W2), **what is still over is refused**, and **W1 is not built**. The figures, `n2304-kmax4096`, relayed, kind 12, no
payment envelopes (`runs/2026-12-31-pqz-second-auditor-taxed-gas.txt`; S: an opening token, F: a hidden fee leg, A:
the token's auditor too):

| Form | Regular | State | Regular + state | Against 60 M | Its twin without C |
|---|---|---|---|---|---|
| S1F0A0 (C alone, no hidden fee) | 7,406,488 | 50,739,390 | 58,145,878 | fits, 1,854,122 left | 54,913,870 |
| S1F0A1 (both, no hidden fee) | 7,570,328 | 53,554,590 | 61,124,918 | **over by 1,124,918** | 57,897,006, fits |
| S1F1A0 (C alone, hidden fee) | 9,642,904 | 74,177,460 | 83,820,364 | over by 23,820,364 | 80,690,372, over |
| S1F1A1 (both, hidden fee) | 9,946,008 | 79,667,100 | 89,613,108 | over by 29,613,108 | 86,481,068, over |

Every row is **measured** (pinned in `PqzSecondAuditorTaxGas.t.sol`); the twins' sums and the room are computed from
the measured rows. No row is over 2^24. With W2, S1F1A0 becomes S1F0A0 and fits; S1F1A1 becomes S1F0A1, still over:
**one gap is left on a 60 M block, both auditors on an opening token**, by 1,124,918, which is about 735 B of state or 12
of its 16 new slots [computed]. C's part of the row is 3,227,912 (one opening, one copy, three slots). **Computed,
not run:** the state is the payment's own ciphertext and record (the group's `u` and the sender's `u_f` about 20.3 M
each, four openings about 10.1 M), nothing is written twice and nothing may leave state; the three words of C are
about 0.29 M in all; `u` has no spare bits at a modulus just under 2^46; one shared X25519 key for the four readers
would save about 0.15 M. A block of 100 M carries all four forms. The other three sets and kind 13 are not measured.
Test (required): on a chain profile of 60 M the SDK refuses S1F0A1 by the name with zero proofs and the node with
zero sends, each naming the figure and the limit; on one of 100 M both pass (the control); the token lands the form
in a block that holds it.

**What must be measured** (the plan's tasks; every pin old → new in its commit): each row above at the default set
through the isolated gas tests, relayed and direct; the prices of ops 18 to 22 and of op 5 under `PQZL_AUD2_ID` by
calibration, which is asked for first (no timing run beside other heavy work); the proofs' sizes of `R_TXM2` at `M =
8` against the 147,456 B limit of SAU-0025 and of the pool forms against `MAX_PROOF_PQZH`, both against
`MAX_INPUT`; Zether's largest `M` per record mode with C, on the real
contract after its transfer entry is built, then reported to the owner; every row of the taxed pool payout's table;
the size probe of SAU-0037; the deploy gas of every changed or new module and library against 60 M.
**Done by Task 0's probes (2026-12-29):** the rows of SAU-0060 marked measured, at the four sets, and the size probe.
**Done 2026-12-31:** the calibration (ops 18 to 22 priced at the four sets) and the transfer with both auditors
through its built entry at `n2304-kmax4096`, four and eight payees, and eight payees with C alone
([SAU-0060](#SAU-0060-after-calibration)).
**Still to measure:** the pool forms with C on their built entries under the new prices at the other sets (at the
default set their rows are measured on the joined tree, the merged payout's above); the real proofs' lengths of the pool forms with C; the transfer with both auditors at the other three
sets; Zether's
forms with C other than the taxed pool payout; the library that holds the real bodies, against its size line.

**What fits which limit, with C** (measured or derived as SAU-0060 marks each; the whole list is in `runs/2026-12-29-second-auditor-probes-summary.txt`).

| Limit | Over it | Of those, C is the reason (the twin fits) |
|---|---|---|
| 2^24 regular | the taxed pool payout: at `n2048-kmax1024` registry-key with both auditors (with and without a hidden fee) and opening with a hidden fee; at `n2304-kmax4096` registry-key both with a hidden fee and opening with a hidden fee; at `n2560-kmax16384` opening with a hidden fee, and opening without one only under a verdict longer than an EOA's ([measured](#taxed-step-b-verdict)). The transfer to eight payees with both: at `n2304-kmax4096` **measured**, by 24,826 direct and 1.03 to 1.07 M relayed ([SAU-0060](#SAU-0060-after-calibration)); at `n2048-kmax1024` by its bytes alone; at `n2560-kmax16384` and `n2816-kmax65536` by op 18's calibrated price [estimate]. The merged payout at `n2560-kmax16384` (not offered there); at `n2304-kmax4096` it is under, by 294,492 with both auditors | `n2048-kmax1024` registry-key both without a hidden fee; `n2304-kmax4096` registry-key both with one |
| 60 M a block | the taxed payment from a balance: at `n2048-kmax1024` an opening token with a hidden fee; at `n2304-kmax4096` every opening form but C alone without a hidden fee; at `n2560-kmax16384` and `n2816-kmax65536` every form but a registry key without a hidden fee. The taxed pool payout: an opening token with a hidden fee at the three pool sets, and `n2304-kmax4096` registry-key both with one. Step B on an opening token at `n2304-kmax4096` and `n2560-kmax16384`. The transfer with both: four payees at the three sets other than the default [derived], eight payees at every set [derived] | `n2304-kmax4096`: the taxed payment on an opening token with both and no hidden fee, the taxed pool payout registry-key both with a hidden fee, step B on an opening token with C alone; the four-payee transfers (more groups). The rest are over today |
| 80 M and 200 M | of the taxed forms the dearest is 118.0 M (`n2816-kmax65536`), so all fit 200 M; over 80 M: an opening token with a hidden fee at `n2304-kmax4096`, `n2560-kmax16384` and `n2816-kmax65536`, and `n2816-kmax65536` opening both without one. Eight payees with both pass 200 M at every set [derived] | |
| 131,072 B of transaction (the public nodes' pool default, not consensus) | every pool payout form (198,000 to 346,000 B); the taxed payment on an opening token with a hidden fee at every set; at `n2816-kmax65536` every taxed form but a registry key without a hidden fee; four payees with both at `n2048-kmax1024`; eight payees with both at every set; eight payees with C alone at `n2304-kmax4096` (145,764 B direct, 149,572 B relayed, **measured**) | none of the pool forms: today's are over it too |
| 2 MiB (the SCaaS testnet's nodes) | nothing | |

The payee cap with both auditors (a deployment value, default 4, up to 8, [SAU-0022](#SAU-0022-cap)): four payees
pass 2^24 at the four sets (measured at the default set, 9.9 M direct and 10.5 M relayed; estimates at the other
three); eight pass 200 M and 2 MiB at the four sets [derived] and **do not pass 2^24 at any set**: at the default
set measured, 16.80 M direct and 17.85 M relayed with a fee; at the other three by estimate (17.2 to 21.7 M). The
earlier sentence, eight under 2^24 at the default set at 16.5 M, was a derivation made before op 18 had a price and
is replaced by the measurement. The largest count under 2^24 at each set is not measured for 5 to 7 payees: the
core builds 1, 2, 4 and 8.

**Ways to fit, as studied** (none built; every saving **derived** from the measured bytes). In each the checks and
caps stay, every ciphertext stays in contract state, the rule is one on every chain and no entry is routed by a
fallback. Not possible: the proof written ahead in parts (the state gas of 200,000 B is 306 M). 131,072 B is a
pool default: a chain's own endpoint or a builder's takes a larger transaction, and no form may rely on that
everywhere.

| Way | What it is | What it changes | What the user pays or loses | Status |
|---|---|---|---|---|
| W1, outputs written ahead | the output's blobs (the `u`s, the copies, the openings) go to state in a transaction of their own; the landing names them by hash, bound into the statement it already checks | a new declared entry, the record of a written output, the read of a blob, the relayer's fee for the first transaction; the written output must be unusable by anyone else's landing. It moves 1,530 state gas and 64 regular gas a byte out of the landing | one more transaction and block, about 2 to 3 M regular more in all; bytes written and never landed are lost gas, not lost funds | **not now** (owner 2026-12-30, after weighing higher block limits): a transaction is not split, and W1 is not built or designed. Its cost: contracts are not upgraded, so a token deployed meanwhile never has it, and a form that only W1 would fit stays refused on that token on such a chain |
| W2, a public relayer fee in place of the hidden fee leg | step A's public fee for a pool, the envelope's fee from the public balance for a balance form; both exist today | no contract change | the fee is visible | **the first way** (owner 2026-12-30): where the form with a hidden fee is over a chain's limit and the public-fee form fits, the SDK proposes the public-fee form by name and never switches by itself ([SAU-0070](#fee-fit)) |
| W3, two payments of fewer payees | a transfer split in two | no contract change | two proofs, two fees; the payees see no difference; a taxed payment cannot be split this way | studied; a caller's choice today |
| W4, `u` packed in calldata on the balance forms | 5,632, 5,184, 4,480 or 3,520 B less a group at the four sets; the contract unpacks before the statement | the entry's encoding, and with it every client's bytes; no state saved | nothing | studied |
| W5, an `OFFCHAIN` token's landing carries the proof's hash alone | the proof goes to the verifier and not into the transaction: 75,000 to 300,000 B less | a rule: the proof is no longer on the chain, so nobody can check it from the chain afterwards, and whoever needs it later depends on what the verifier or the holder kept | the public check of the proof after the fact | **ruled** (owner 2026-12-30): a setting of the token, fixed at creation, default the whole proof; on a `HASH` token the hash is always written and each transaction chooses whether it carries the proof too; a `PRECOMPILE` token always carries the proof ([CTR-PQZ-0082](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0082), [SAU-0076](#SAU-0076)) |

| Form with C over a limit | Limit | What each way gives [derived] |
|---|---|---|
| pool taxed, `n2048-kmax1024`, registry-key both, no hidden fee | 2^24 | W1: 15.5 M. W2 does not apply. W5 only on an `OFFCHAIN` token |
| pool taxed, `n2048-kmax1024`, registry-key both, hidden fee | 2^24 | W1: 15.5 M. W2 alone gives the row above, still over |
| pool taxed, `n2048-kmax1024`, opening, hidden fee | 2^24, 60 M | W2: 13.9 M and 43.0 M. W1: 15.5 M, both transactions under 60 M |
| pool taxed, `n2304-kmax4096`, registry-key both, hidden fee | 2^24, 60 M | W2: 14.8 M and 42.7 M. W1: 16.3 M |
| pool taxed, `n2304-kmax4096`, opening, hidden fee | 2^24, 60 M | W2: 15.0 M and 48.0 M. W1: 16.3 M, about 0.5 M left |
| pool taxed, `n2560-kmax16384`, opening, no hidden fee | 2^24 | fits with an EOA's verdict (measured); with an `mldsa65` verdict over by 25,496 (C alone) and 146,328 (both): the untaxed step B with C is the way out ([measured](#taxed-step-b-verdict)) |
| pool taxed, `n2560-kmax16384`, opening, hidden fee | 2^24, 60 M | the proof alone is over (300,000 B): W1 does not fit it. W2 gives the forms without a hidden fee: C alone fits, both as the row above. W5 |
| taxed from a balance, `n2560-kmax16384`, registry key, hidden fee | 60 M | W2: 41.6 M. W1 |
| taxed from a balance, `n2304-kmax4096`, opening both, no hidden fee | 60 M | over by 1.12 M (measured on the built entry): W1, not built. W2 does not apply. Refused by name ([SAU-0061](#SAU-0061-taxed-opening)) |
| taxed from a balance, opening, hidden fee | 60 M, bytes | W2: enough at `n2048-kmax1024` (52.7 M) and at `n2304-kmax4096` with C alone (58.1 M). Else W1; at `n2816-kmax65536` (118 M) the output in two parts, three transactions |
| taxed from a balance, `n2560-kmax16384` and `n2816-kmax65536` opening without a hidden fee, `n2816-kmax65536` registry key with one | 60 M; bytes at `n2816-kmax65536` | W1; the registry-key form also W2 (46.5 M) |
| pool step B, opening, `n2304-kmax4096`, `n2560-kmax16384` | 60 M | W1. Or the taxed step B ([SAU-0070](#SAU-0070)), where it fits |
| transfer, four payees, both, `n2048-kmax1024` | 60 M, bytes | W3: two payments of two, 35.2 M state each. W1. W4 is not enough for the bytes (134,660 B) |
| transfer, four payees, both, `n2560-kmax16384`, `n2816-kmax65536` | 60 M | W3: 26.9 and 31.6 M state each. W1 |
| every pool payout, today's too | 131,072 B | W5 only; W1 does not (the proof is 180,000 B and more) |

W2 and W3 need no contract work. They do not cover: the pool's taxed payout at `n2048-kmax1024` on a registry key
with both auditors; an opening token at 60 M (`n2304-kmax4096` with both, the two larger sets, step B); the pool at
`n2560-kmax16384` on an opening token with both auditors. A form that no way taken covers is refused by name at
run time, before anything is drawn or signed ([SAU-0070](#SAU-0070)). **Ruled (owner 2026-12-30):** W5 is a setting of an `OFFCHAIN` PQZ token;
W2 is the first way for a form that does not fit; W1 is not built now. W3 and W4 stay as studied.

## 9. The layers — SPECIFIED

By [architecture.md §3.1](../../architecture.md#31-layers). EVM first.

| Layer | PQZ | Zether |
|---|---|---|
| L0 core | `pqz-core`: `S_AUD2` and the ids in `set.toml` and the generator; `pqz-stmt` encoders and decoders of `R_TXM2`, `R_TXS2`, `R_TX_TAX2`, the pool forms and C's disclosure; `pqzl` relation rows, prover, generic and specialised verifiers, the C oracle, wasm32; `pqzh` the pool circuit forms, the taxed note-out's shapes among them; `pqz-ffi` encryption with C (the equal-key guard, the seal guard, the role-2 opening); vectors and negatives; the gate's relation counts | `zether-prover`: `Z_TX2`, `Z_TX_TAX2`, the pool's credit link and taxed credit link with C, the opening kind, `t_j` reuse, request and reading layers; vectors |
| L1 verification | ops 18 to 22 in the precompile's decoder and price table, and op 5's row under the new id; the Nethermind plugin's rows; the software path as for every op | the Solidity verifiers of the four forms on EIP-2537 |
| L2 contracts | §5: entries, checks, records, list, views, events, the disclosure of an entry with C, pins | the same, and a new `ZetherDisclosure` |
| L3 signers | `ua-rs` signs the new structs, builds the payments, holds C's reader (SAU-0040) and C's disclosure; `clientkeys` reproduces every digest and vector; the other `ua-*` follow the vectors | the same |
| L4 SDK | [SAU-0070](#SAU-0070) | the same |
| L5 to L7 | [SAU-0071](#SAU-0071): the request in a chat, the CLI commands and binding rows, what a screen shows | the same |
| Node | [SAU-0072](#SAU-0072) | the same |
| Verifier service | [SAU-0073](#SAU-0073) | none: Zether has no verifier service |
| Vectors, deploy, gas rows | [SAU-0074](#SAU-0074) | the same |

<a id="SAU-0070"></a>**SAU-0070 — SDK (L4).** One named option on the five payments: the second auditor's UA, absent
by default. With it the SDK calls the entry of this spec, takes C's key and its version in the build read with the
other keys (ARCH-POS-0015), refuses **before the payer signs and before anything is proved** whatever it can decide
from that read (the table below), and returns the statements the payer must see (SAU-0040). After a refusal at the
landing it reads and builds again on the same nonce, zero sends in between, as OPL-0005 states for the state's
auditor. The SDK never fills C by itself, from an assignment, the token's list or a default. For the payee: a read of
a received payment that returns its second auditor, whether the state's copy is present and the `payId`, from state
alone (PQZ: the pending slot, SAU-0038; Zether: the credit index, SAU-0034), so B checks which C a payment named
against its own request before it delivers; on an opening token it also reports whether C's copy and opening are the
seed's (SAU-0023). For C: `list` (the count and the new entries from state, from a given index) and `read` (one entry
through the reader), and `disclose`. No gas figure in code: the rows are data (SAU-0074).

| Refused by the SDK, before signing and before proving | Name |
|---|---|
| what the contract would refuse at the landing, decided from the build read: the steps of SAU-0004, `FULL` with `A = 0`, the record mode, several payees on an opening token, more payees with both auditors than the token's view `secondAuditorBothMaxPayees()` gives (the refusal says that a larger payment is several payments), a form or tag not generated at the set, an opening-only one on a token without the opening | the contract's own name (SAU-0032) |
| a call that has no form with C: a pool deposit, a burn, an unshield, a public withdraw (§1) | `SecondAuditorFormUnsupported` |
| a payment from a balance that does not fit the connected chain (SAU-0061) | `TX_EXCEEDS_CHAIN_LIMIT`, the node's name too |
| a pool payout whose continuation would not fit, or whose fit cannot be read | the pool SDK's own refusal, as built (on PQZ `AnonContinuationUnfit`) |

A case the read cannot decide (a key that moves after it) is refused at the landing by the contract's name, and the
SDK builds again as above.

**A record made with C has two ways out, both with C** (PQZ): the step B with C and the taxed step B with C; no built
step B takes it ([SAU-0033](#SAU-0033)). So before any step A with C, taxed or not, the SDK computes the fit of both
on the connected chain, as [PPX-0060](2026-12-22-pqz-pool-taxed-payment.md#PPX-0060) step 4 does for the twin, from
the chain's own limits and the measured rows, each envelope or the reference and the verdict's size counted. With step
A unsent it refuses, by the name the table above gives that call, a payout whose intended step B does not fit and one
neither of whose ways out fits, with the figures and what does fit. When one way out fits and the other does not, the
one confirmation says so, in PPX-0060's sentence: "on this chain only the taxed form (or: only the untaxed form)
finishes this payment, and no payout without the second auditor finishes this record; if it is refused after step A
the payment waits, and where the token's authority can no longer lift the refusal, until the chain's block limit is
raised". On an opening token at `n2304-kmax4096` the step B with C is estimated over a 60 M block
([SAU-0060](#SAU-0060)): there the taxed step B is the one way out, and the payer is told before step A. A record made
with C never ends without C.

**The taxed payout from a pool** takes the option on the pool SDK's taxed call of each scheme: on PQZ the SDK plans
both steps before the first, a step A with C that carries the payment's `payId` and then the taxed step B with C, and
refuses before step A a payout whose shape the token's set does not generate. Its review before step A names that a
step A sent with no reference can carry no envelope and no sealed reference later, and that the reference is public
from step A on ([SAU-0039](#SAU-0039)). On Zether one call. A taxed step B is never built on a step A made without C,
nor the reverse.

<a id="fee-fit"></a>**A hidden fee that does not fit: the public-fee form is proposed, never taken silently** (owner
2026-12-30; W2 of [SAU-0061](#SAU-0061); SPECIFIED, nothing built). It holds only for a form that does not fit the
connected chain; wherever the chosen form fits, nothing is proposed and the default stays as it is. The fit is read from
the connected chain's own limits before anything is drawn, proved or signed (SAU-0061), for the form the user chose
and, where that one has a hidden fee leg and is over a limit, for the same payment with the public fee in its place
(step A's public fee for a pool, the envelope's fee from the public balance for a balance form).

| The chosen form with a hidden fee | The same payment with a public fee | What the SDK does |
|---|---|---|
| fits | not looked at | builds the chosen form |
| does not fit | fits | refuses the chosen form by name, `HiddenFeeUnfit`, and returns with it the public-fee form by its name, both figures and the limit; the review of that form states that the fee, its amount and its payee will be visible. It builds the public-fee form only when the caller asks for that form after the review |
| does not fit | does not fit, or no such form exists | refuses by the name the table above gives the call (`TX_EXCEEDS_CHAIN_LIMIT`, the pool's own refusal), with the figures |

The user chose a hidden fee, so the SDK never replaces it: no option, default or retry turns a hidden fee into a public
one without the caller's new request. Every refusal here comes before any randomness is drawn and before any
signature. **One rule for both schemes.** Zether's pool has a hidden relayer fee and a public-fee form too; every
Zether form fits today (SAU-0060), so the proposal does not fire at today's figures, and the rule and its tests are
Zether's all the same, run against a chain whose limit the test sets below the form. Tests, per scheme, each with its
control: (1) the hidden-fee form fits: it is built, nothing proposed; (2) it is over and the public-fee form fits:
`HiddenFeeUnfit` carrying the proposal, nothing drawn or signed, the review's visible-fee sentence present, and the
public-fee form built only on the second request (control: the same payment on a chain with room is built hidden);
(3) neither fits: the named refusal, nothing drawn or signed (control: the limit raised by one step, case 2 or 1).

<a id="SAU-0076"></a>**SAU-0076 — The entries with C on a token whose transactions may carry the proof's hash alone**
(owner 2026-12-30; SPECIFIED, nothing built, UNAUDITED). Every PQZ entry of this spec follows
[CTR-PQZ-0082](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0082) as its twin does: one entry per operation, on a
`HASH` token the hash required, the `proof` parameter carried or empty by the transaction's choice (the merged pool
payout with C has no such case: it is a `PRECOMPILE` token's form alone, [SAU-0061](#SAU-0061), and always carries
its proof); and on every token the
proof's hash written to state ([CTR-PQZ-0083](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0083)); SAU-0030's
shape does not move. They are written once, with that rule, since none is written yet. C's reader on an own-key token
without the opening has, for a landing without the bytes, no chain source for the proof ([§6](#6-cs-reader-arch-pos-0013-and-what-c-may-conclude--specified)):
the payer or spender, else the verifier's kept item by the hash in state, else `ProofUnavailable`; the SDK tells the
payer before it proves, as SAU-0040 has it, and where the landing will carry no bytes says that the chain will not hold the proof.
Accepted by the owner (2026-12-30): `HASH` is not refused on such a token; the exposure is stated at the token's
creation and in the review before signing (CTR-PQZ-0082 point 5, PQP-0171). Zether is
not concerned. Tests: each entry with C that an `OFFCHAIN` token has (every one but the merged pool payout) on a `HASH` token lands with an empty `proof` and with the proof, the hash in state both times
(control: a `PROOF` token);
C's reader refuses `ProofUnavailable` when no copy is found, reads with a proof that verifies against the rebuilt
statement, also one whose hash is not state's, and refuses a proof that does not verify under state's hash (PQP-0171
point 7).

<a id="SAU-0071"></a>**SAU-0071 — The payment request, the app cores, the CLI and bindings, the clients (L3 to
L7).** SPECIFIED; built after the SDK option, each in its layer's order.

- **A hidden fee that does not fit ([SAU-0070](#fee-fit)).** The second request, for the public-fee form, comes from the
  person after the review; no flag, preset, stored choice or retry of a CLI, a binding or a client sends it by itself.
- **The request (L3, L4).** A payee may name C in its [payment request](2026-11-28-qr-payloads.md#payment-requests):
  an optional field `second_auditor` (a UA). A request without it signs today's `PaymentRequest` type unchanged; a
  request with it signs a type of its own with the one further word, so no built request vector moves. The SDK
  pre-selects that C for the payment and returns it with the statements owed to the payer (SAU-0040); the payer may
  decline, and then pays without C or not at all, never with a C it did not see. A request that names no C leaves the
  choice to the payer.
- **L5.** `pqchat-core` carries a request with the field as it carries any request ([its payment
  requests](../../clients/pqchat-core.md#payment-request)): the bytes the payee signed, unchanged; it fills no C and
  drops none. `pqvault-core` has no part.
- **L6, the CLI.** One command per SDK call that takes or returns C, named after the call
  ([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017)): the five payments with `--second-auditor <ua>`, a public
  value, never taken from the environment, a profile or a default; the payee's read; C's `list`, `read` and
  `disclose`. Each payment prints the SDK's review with every statement of SAU-0040 and asks before anything is proved
  or signed; answered `n`, nothing is proved, signed or sent. No secret is a flag's value
  ([CLI-UPR-0016](../../clients/scaas-sdk.md#CLI-UPR-0016)): C's key is the profile's; a `salt` comes from the invoice
  file or standard input, never a flag, as for an opening; a proof C's tool takes on the excepted class is a file,
  bounded and refused by name. C's `read` prints its outcome to its own output and exit code and makes no request that
  depends on it ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)); `unreadable`, `ProofUnavailable` and "not in the
  list" are three codes. Refusals are the SDK's names with fixed exit codes
  ([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)).
- **L6, bindings.** Every such call is bound by the SDK's generated bindings or named in the Rust-only list
  ([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)): named records, secrets only as `SecretBytes`, a refusal
  as its code. The signer wrappers add the new builders, digests and signing calls beside those of the twins and read
  the same vector rows.
- **L7.** `scaas-tui` and `scaas-app` show, before the payer confirms: C's UA and key version, whether a request named
  it, and each statement of SAU-0040. C is never pre-filled but from a request shown to the payer. The payee's view of
  a received payment shows which C it named, or none. The screens are each client's own work; these are what they must
  hold.

<a id="SAU-0072"></a>**SAU-0072 — Node.** One `typed.rs` row per relayable entry and kind, with the same rows in
`guard.rs`, `mtxSelectors`, `_uaAllowed` and `selector_audit/`, both directions; the taxed row priced as its twin. Job
JSON in named fields, `secondAuditorUA`, `secondAuditorKeyVersion`, `payId` and on the transfer `recordMode` among
them; an unknown field or an old hex form is refused by name; a job the chain cannot include is
`TX_EXCEEDS_CHAIN_LIMIT` (SAU-0061); a PQZ transfer job with both auditors and more payees than the token's view
gives is refused by the entry's name, the cap read from the token ([SAU-0022](#SAU-0022-cap)). The refusals of SAU-0032 are reported by name; those SAU-0004 lists as final end
the job at once, and for every other the node reports no job `dead` while it is valid. The pool entries follow the
pool's rows ([NODE-JOB-0030](../../decisions/NODE-JOB-0030.md)); the taxed pool payout with C its twin's, admission
included ([ZPX-0015](2026-12-22-zether-pool-taxed-payment.md#ZPX-0015),
[PPX-0061](2026-12-22-pqz-pool-taxed-payment.md#PPX-0061)). The index (NODE-IDX-0010) gains "entries of a second
auditor" as an aid; C needs no index (SAU-0035). Where the index reads an entry it takes the two second-auditor words
first, as every reader (SAU-0038). The node never chooses C and never decrypts.

<a id="SAU-0073"></a>**SAU-0073 — Verifier service (PQZ, `OFFCHAIN` tokens).** One request-map row per entry
([VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003)): ops 18 and 19 in class `transfer` with `pqzAuth` as the new
auth structs and the id of `secondAuditorPsid()`; ops 20 and 21 in class `poolNoteOut` with `poolSecondAuditorPsid()`;
op 22 in the class of the built taxed step B, with `poolTaxSecondAuditorPsid()`, its statement rebuilt from the step-A
record made with C, every key of it checked, C's among them
([PPX-0063](2026-12-22-pqz-pool-taxed-payment.md#PPX-0063)); step A with C in the built step A's class, with op 9, the
built pool id and the `ctx` struct of SAU-0033; the disclosure of an entry with C in class `disclose`, through the
token's twin entries: kinds 0 to 2 under the token's own id, kind 3 under `secondAuditorPsid()`. The accepted
statement lengths gain the new forms (VS-0005). A form or tag of the opening-only list ([SAU-0021](#SAU-0021)) is
refused for a token whose opening flag is off, read from the token and never from the request. The key check of every
key a statement names covers C's (VS-0018), read with its version; `secondAuditorUA` and the version are named inputs.
It refuses what the contract refuses, by the same names. A verdict under one id is none under another.

- **C as a disclosure's subject.** VS-0003 knows the subject roles 1 to 3; C is `subjectRole` 4, accepted when
  `secondAuditorOf(entryRef)` at the pinned block names the subject, so on an entry with C only (`SUBJECT_MISMATCH`
  otherwise). On a token without the opening `kind` 3 (`SECOND_AUDITOR`) takes role 4 and no other, and role 4 no
  other kind; on an opening token the one kind `SENDER_S` takes any of the four roles, C holding the leg's seed. On
  a pool payout with C, which has no sender, the subject is the owner of the leg the disclosure names, the auditor
  where the entry has its copies, or C. The owner is the one `secondAuditorLeg` gives for that leg: the receiver of
  leg 0 on a single payout, and on a taxed payout the payee, the tax account or the fee payee by the leg
  ([PPX-0063](2026-12-22-pqz-pool-taxed-payment.md#PPX-0063)); a leg the entry does not have names no subject.
- **Every read of an entry** (the receiver's leg for role 2, the copies for roles 3 and 4) takes the two
  second-auditor words first and reads the layout they name (SAU-0038), never the built reader on a blob of this
  spec.

<a id="SAU-0074"></a>**SAU-0074 — Vectors, deployment and gas rows.** Known answers are generated, then checked, and
read by every language: `smartcontracts/vectors/pqz/<set>/` and `pqz-pool/<set>/` (statements, proofs, openings with
role 2, the seal guard's fingerprints, `id-digests.json` rows of the new ids, one layout per pool op tag), `zether/`
and `zether-pool/`, the new typed structs in a file of their own beside `typed/typed_ops.json` (with a non-zero
unbound `relayer` and `feeRecipient`), from the same generator, whose `clientkeys` builders for these structs belong
to the vector work; disclosure vectors of the two new kinds; the taxed pool payout with C per shape and set, its split
layouts and the opening-only tags among them, the taxed payment's two-group form at `n2048-kmax1024`, and the Zether
taxed credit link's transcript rows, one of them without the state's copies; the `AUD2` sealed reference; the stored
layouts of SAU-0038 per form, with the built readers' refusal of each. No existing row changes; a check proves the
existing files byte-identical, but the one file of SAU-0080 row 1's exception. Deployment: the new libraries and any new module enter the link closure, the env pins
and the catalogue as a new release of each kind; every deployed contract is verified on the chain's explorer. Gas
rows: one measured row per entry and form in `test/vectors/sdk_gas/`, the SDK's reference table and the per-chain fit
table; the deploy's fit rows for the pool forms.

<a id="SAU-0075"></a>**SAU-0075 — Order against the work in flight.** The contract freeze fixes entries, typehashes
and storage, so L0 to L2 of both schemes land before it; the plan orders the tasks, this rule fixes what waits for
what.

- Bottom-up, each scheme apart: the cores first, with the PQZ full gate once on the final core tree (every later
  core edit, the gate's relation counts among them, pulled forward); then the contracts, after the size probe of
  SAU-0037, which says which bodies move to linked libraries (the owner's word only for a body module of its own);
  no contract task waits for a gas figure ([SAU-0061](#SAU-0061)); then signers, SDK and node.
- "As its twin" rests on parts of the auditor-by-sender spec that are SPECIFIED and not built (its Tasks 3 to 7:
  node verdicts and routes, readers, SDK). The node rows, the readers and the SDK option of this spec are built on
  those, not before them.
- C's Zether reader is built on the Zether auditor reader, which exists only in the Zether pool's CLI layer; it
  waits until that layer is in `dev`.
- The PQZ SDK part and the verifier-service rows wait for the PQZ pool's second SDK part, which changes the same
  verifier files, to be in `dev`.
- **Code starts after the PQZ pool's L6 is in `dev`** (owner 2026-12-27). The taxed payout from a pool with C rests on
  the two built taxed pool payments and is built with the four other forms, each scheme in its stream; its core parts
  land before the core reviews, so the full gate and a set's calibration still run once.
- L5 to L7 (SAU-0071) follow the SDK option, bottom-up; nothing below waits for them.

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
   and gas pin is byte-identical before and after; the generators' `--check` on the existing files; a built entry on a
   token of the new release behaves as on the old; new rows go to files of their own (SAU-0074). Pins of built entries
   allowed to move, by name: **the face's dispatch** (controller call 2027-01-01, the review's D-3; owner: no, the
   owner may override; BUILT, UNAUDITED): a built entry's regular gas moves by what the face's selector dispatch
   costs after entries were added to it or views moved off a module (SAU-0037), old → new in the test, state gas
   unmoved: the eight rows of `S = 0` in `PqzTaxGas.t.sol`, −141 to −136 for the moved views and +42 and +88 for
   the new entries; and the offset comparison of SAU-0078. No other (the stored forms of this spec live in mappings of their own, and the one built
   record a Zether entry with C writes, the origin record and the credit index's words, is written by the new entries
   only, SAU-0038); a later exception is added here with its figures. **One vector file moves, by name**
   (ruled 2026-12-30, found by Z10): `smartcontracts/vectors/zether/state.json` pins the inputs of the built readers,
   and SAU-0038 makes the two second-auditor words an input of every reader. Its generator writes it again: each of
   its 28 built requests keeps every field and value and gains `entrySecondAuditor` and `entrySecondAuditorMeta`,
   both zero; the layout lists keep their 56 rows in place and gain 14 after them; the header's commit moves. The
   check for this file is that one, field by field against the file before (nothing removed, nothing changed, only
   the two words and the appended rows added), in place of byte identity. Where a PQZ file pins readers' inputs the
   same way, P13 names it here with the same check before it moves.
2. **Separation, both directions.** Each form of this spec under each built id and each built form under each new id:
   refused. A signature over `PqzAuth` at the new entry and one over the new struct at the built entry: refused. A
   Zether direct proof of a built entry at the new entry, and the reverse: refused. A verdict, an opening, a sealed
   reference, a pool credit link and a disclosure of one kind presented as the other: refused. Each of the six pool op
   tags, and each of op 22's that the set generates, decodes to its one layout, and a statement of one variant under
   another's tag is refused. The three built proofs an entry with C takes (SAU-0025), each both ways: a built step A's
   proof at the entry with C fails on `ctx`, and the reverse; the same for the Zether pool's circuit proof; a built
   disclosure kind's proof of one entry at another. The split id is refused on the precompile path. Every pair of the
   ids a set generates differs (a test over all pairs; a set without a pool has the zero constants and no pool row).
   Mutant: a decoder that accepts a new form under a built id turns a case red.
3. **Equality of amounts.** For every form and set: a valid proof; a witness whose C copy holds another amount than
   the payee's has no accepting proof, through the honest prover's refusal and through a test-hook prover that skips
   the witness check; the same through the C oracle, wasm32, the generic and the specialised verifier. Zether:
   `C_aud2_j` of another amount fails E6″_j alone. Mutants: E6″ dropped; row SAU-0020 bound to another leg's digits;
   the window constant changed.
4. **Randomness.** Zether: no two copies to one key under one randomness in any form (a structural test over the built
   statement); `D_aud_j` non-zero with `A = 0`. PQZ: groups of `S_AUD2` with both and `S_AUD` with C alone at each
   set; the hint count of every generated form and tag at most `32·S_AUD`, the opening-only list apart, which the test
   names entry by entry (a test over the generator's forms, which fails if a form is added past the count or to the
   list); at `n2048-kmax1024` the taxed forms with both: `S = 0` in two groups of 48 and 32 hints (64 with the fee
   leg), the tax leg's copy at window 0 and the fee leg's at window 1 of the second group, and `S = 1` in one group,
   refused under `PQZL_AUD2_ID`; the ciphertexts equal the built form's only under the same group membership and
   accepted counter (at `M = 4`, `A = 0` the later legs differ at the two smaller sets and agree at the two larger);
   `enc_multi` refuses C's key equal to any other key; `e2_c` is drawn last on every form, the seed forms included,
   and a reader that expands a seed without C's key gets other bytes.
5. **Who C may not be.** C equal to the payer, each payee, the tax account, the fee payee, the state's auditor of the
   payment: one case each, refused by its name with zero state written (a storage diff), the control being the same
   payment with a fresh C. The same key bytes under another UA (PQZ): `KeyReused`. **A listed auditor as C** (the
   shared one and an enrolled one, also a disabled one): lands with `A = 0`, writing C's record and list and no audit
   word, and with `A = 1` beside another state's auditor, writing C's record and list and that auditor's audit words
   as built (ABS-0008), never C's UA in them; on a `FULL` token `A = 0` is still refused; under check flag 1 or 2 only
   `auditorUA` is held against the assignment; on PQZ no list word is read for C (a storage-access check); on Zether
   the one list read allowed for C is its entry's key (SAU-0004 step 2), and the landing is the same with that entry
   enabled, disabled or waiting and under any assignment (one case each): no membership, eligibility, delay or
   assignment decides for C. One UA as the state's auditor of one entry and C of another: each reader reads its own
   and refuses the other's before its secret is used, the copies swapped by a harness included. The Zether verifier's
   point checks each alone, with the token's check removed by a harness. On a pool payout the cases are the payee and,
   with the state's copy, the shared auditor of the payout's epoch; a relayer or fee recipient named as C lands.
   On an opening token with a fee leg the builder refuses a C whose opening KEM key has the fee payee's bytes
   (`EQUAL_OPENING_KEYS`). Mutants: each check dropped lands its case.
6. **C's key.** No key of the class; a key of another class or scope; no opening KEM key on an opening token; an
   unproven key where the registry has the verifier; a key rotated between signing and landing
   (`SecondAuditorKeyMoved`, final below the current version, landable above it); the control accepted.
7. **The signed fields.** Relayed and direct: a relayer, and a third party copying a pending direct call, changing
   or stripping `secondAuditorUA`, the key version, `payId` or `recordMode`: each refused; `secondAuditorUA = 0`
   refused; with a non-zero unbound `relayer` and `feeRecipient` every client reproduces the digest. Pool: the same
   fields changed in a pending payout fail the proof; step B without C on a step-A record with C and the reverse
   refused. Every client reproduces `ctx` from the vectors, each pool's as SAU-0033 builds it; the
   Zether vectors hold a digest `≥ r`, so the reduced word of the circuit and the whole digest of the credit
   transcript are both exercised. Mutants: `ctx` built without `secondAuditorUA` lands a swapped C; the Zether
   public input taken as the bare `hashStruct`; the credit transcript absorbing the reduced word.
8. **Modes.** Every row of SAU-0003 on a token of each mode, lands or is refused as the table says; `FULL` with
   `A = 0` refused; the pool payout by its own scheme's rule: PQZ with the state's copy on `FULL` and `OPTIONAL`
   and without it on `NONE` alone; Zether with `cWa` required on `FULL`, refused on `NONE`, both ways on `OPTIONAL`,
   `dWa = O` refused in every mode (`PoolAuditorCopy`; mutants: the presence read from `dWa`, `OPTIONAL` held to
   `FULL`'s rule); with `A = 1` every test of the auditor-by-sender spec's list, version and flag still passes at
   the new entry.
9. **Record, list and views.** Every landing writes the two record words and appends to C's list exactly once, the
   `index` in the meta word answering `ref` in the list; no built entry writes either; the count and the indexes are
   dense and in landing order; C's copy and opening are read back from state alone after the transaction's calldata
   and logs are discarded (never lose ciphertext); the layout pins. **The block, the payer and the reference, per form
   and scheme:** the meta word holds the landing's block; the origin (Zether `entryOrigin(ref)`, PQZ the op blob's)
   names the payer and its counter, and `ref` computed from them by the scheme's formula equals the entry's, another
   UA's does not; no record of this spec repeats the sender or the counter; C's reader handed no origin for a payment
   from a balance, or one of another sender or counter, refuses before the key (SAU-0040); a `payId` that is not 0 is
   read back from `secondAuditorOf` on each of the five forms after calldata and logs are discarded, a two-step
   payout's from its step A on; `payId = 0` writes no slot (a storage diff against the twin: three new slots, four with a reference on
   a transfer or a one-step pool payout, none more on a taxed payment). **A two-step payout with C (PQZ), by step**
   (controller call 2026-12-31; owner: no, the owner may override; the first text counted three and five over
   both steps and left step A's own words out): step A, one new slot (`secondAuditorUA`), two where the token has the
   link (the nullifier record's `recipient`), and with a reference two more (the reference's word and the record's
   `ref`): 1 or 2 without a reference, 3 or 4 with one; step B, three (the two record words and the list word), the
   same with a reference, and the taxed step B with C the same three, **but two where its twin keeps the fee leg in a
   blob of its own**: the twin writes a record word for each blob, the form with C one word for both, so it writes
   one slot fewer than "the twin plus three" (**measured** by the pool contracts' storage diff at `22ca0817c`: 11
   slots against the twin's 9, an opening token with a fee leg, kinds 12 and 13, `n2304-kmax4096`, no reference).
   Without a separate fee blob the three stand. At `n2048-kmax1024` with both auditors the same case holds as read
   from the code, not measured. Over both steps (a step B that is not the taxed one with a separate fee blob): 4 without the link, 5 with
   it; with a reference 6 and 7. The storage diff is taken per step, on a token with the link and on one without. Mutants: `recipient` written to the nullifier record on a token without the link; the record's `ref` written for a
   reference of 0; the sender or the counter written into a
   record of this spec; the reference's word written for 0; the reference dropped between step A and step B.
10. **C's reader.** It decrypts the entries recorded to it; it refuses, before its secret is used (a spy on the key
    object): an entry of another C, an absent record, a `ref` not in its list, an unknown key version, an input not
    supplied; on an opening token it uses no PQZ secret at all and returns the one outcome `unreadable` alike for a junk
    opening to C, a seed that does not give `u`, a `v_c` that is not the seed's, an opening that does not re-seal,
    and each failure of the payee's whole holder check: a `v_t` or an `O_t` that is not the seed's and, with
    `A = 1`, a junk `O_a` and a `v_a` of other digits; one case each, the control read. The same on the payment
    group of a taxed payment, the tax account's leg included, and on a pool payout, merged and two-step alike. On
    an own-key token without the opening it refuses to return a result for an action until the proof verified
    locally. Each alone, too: a `ref` that stands in C's list at another index than the meta word's; a block that
    is not final; on Zether an amount past the decryption bound, as built; nothing sent to the source after a
    decryption (a spy on the reading layer: no request and no follow-up that depends on the result); a discovered
    node taken only under the majority option with at least three nodes; `ua-rs` refusing on the raw words alone,
    with no chain access. **An `msig` as C:** on Zether the member's check refuses what the reader refuses and
    returns no amount, and the review of a payment naming an `msig` as C carries the sentence of SAU-0040 (the
    control: a single-key C, no sentence); on PQZ the operator's wallet reads and a member's request is answered by C's disclosure; an `msig` on
    a shared-key token is refused as C. A reader that takes a ciphertext from the caller, or the current key in
    place of the recorded version, turns a case red. Mutants: the state's copy left out of C's check; `unreadable`
    split in two outcomes of which one acts.
11. **Disclosure.** C's proof verifies for its amount and no other, for its leg and no other, for its `ref` and no
    other, under its kind and no other. Zether: `Y_c` comes with the opening and is held to the record word,
    another key refused; with C named as the shared auditor and the shared key then replaced, the opening of the
    old entry still verifies; a pool credit has no path on chain, and C's off-chain opening verifies against the
    credit's record. PQZ: the twin entries serve kinds 0 to 3 on an entry with C while the built views answer it
    as unknown; kinds 0 to 2 verify under the built ids and prices; kind 2 is refused on an entry with
    `stateCopy = 0`; the window and the group with `A = 0` and with `A = 1` where they differ (`n2304-kmax4096`,
    `M = 4`, leg 2), a proof made for the built window refused; `pk_c` loaded at the recorded version after C
    rotated; on an `OFFCHAIN` token kind 3 under `secondAuditorPsid()` accepted and under the token's own id
    refused, kinds 0 to 2 the reverse; the price row of op 5 under `PQZL_AUD2_ID` found. Both schemes: C's kind on
    legs 1 and 2 of a taxed entry refused `NoSecondAuditorCopy`. The built kinds unchanged on built entries; on an
    opening token `SENDER_S` by C from its seed. C's prover refuses what C's reader refuses, before its secret.
    Mutants: the window from `S_AUD` with `A = 1`; a key source read in place of the opening's `Y_c`.
12. **Finality of refusals and the node.** After each non-final refusal, state flipped back, the signed bytes land;
    after the rebuilt payment landed on the same nonce they do not; the node reports none of them `dead` while
    valid; allow-lists equal on both sides, both directions.
13. **Fit.** Each form at each chain profile: fits and lands, or is refused before signing and before proving by the
    SDK's name (SAU-0070) and by the node (`TX_EXCEEDS_CHAIN_LIMIT`); no form is silently absent.
14. **Verifier service.** A payment with C passes with C's key at its version; refused with another key or version;
    a verdict of a built id refused at the new entry; step A with C under op 9 and the built pool id, a verdict for
    the built step A's struct refused. **C's disclosure:** role 4 accepted for the entry's C and refused for any
    other subject and on a built entry (`SUBJECT_MISMATCH`); kind 3 with roles 1 to 3 and role 4 with kinds 0 to 2
    refused on a token without the opening; on an opening token role 4 with `SENDER_S` accepted; a request whose
    entry read skips the second-auditor words turns a case red. The disclosure of an entry with C: kinds 0 to 2
    under the token's id and kind 3 under `secondAuditorPsid()`, each refused under the other.
15. **Layouts and the required input** (SAU-0038). For each form: the stored bytes equal the layout; every reader
    refuses, before its secret (a spy on the key object), when the second-auditor words are not supplied; **a built
    reader, unchanged, given an entry of this spec** refuses at its own length test, on PQZ at one payee with C alone
    (the built audited shape) and on Zether at `M = 5` (the length of six built legs without the form byte: the
    control shows the collision, the stored form does not collide); the state's auditor's reader refuses an entry with
    `stateCopy = 0`; a reader that derives the form from a length turns a case red; with the words answered as zero by
    the source, an updated reader refuses the same bytes at its length test (the second guard); every built view of an
    entry and the built disclosure answer an entry of this spec as SAU-0038 lists, view by view, and read no new word
    (a storage-access check): `transferEntry` empty and never a cut `R`; on Zether `entryOrigin` the sender and the
    counter, `creditAt` the `ref` or the nullifier, and `taxedEntry` `taxClass = 0` with the sender and the counter
    for a taxed payment with C too, where a reader that believes it without the second-auditor words turns a case red;
    the two built views that hand out a blob of this spec (`poolSpends`' `outBlob`, the pending-slot views) parse no
    tail, and a built client that follows them refuses at the count byte; a stored length one byte short and one long
    is refused, per form; a taxed entry read with a flag of its record flipped is refused (the envelope to role 0 for
    role 1, equal in length; `split` flipped on the two-group form of `n2048-kmax1024` and on a one-group form);
    Zether's `secondAuditorEntry` returns `R2` whole in commit-reveal; a wallet of before the release leaves a credit
    paid with C unrolled and unmarked; every kind of the new `ZetherDisclosure` answers a built entry as today and an
    entry with C by its layout. **From state alone, no event and no `ref` given:** on PQZ the payee, the tax account's
    holder, the fee payee (from the fee blob) and a pool payout's payee each reach `ref` from the origin of the blob
    of their pending slot, then the words and their own part, and the state's auditor of a pool payout reaches it from
    the nullifier record's `outBlob`, merged and two-step; a blob that its `ref`'s entry does not name is refused
    before any secret; no built form's blob has the top bit (a test over the built forms). On Zether a payee walks the
    token's credit index from its `pendingSeq` to the transfer and the taxed payment with C (`ref`) and to a pool
    payout with C (the nullifier, its kind 5 or 6); no index of this spec exists. Mutants: the origin left out of the
    fee blob; the reader trusting `ref` without the entry's own blob; an index word not written for one leg.
16. **Record mode.** Zether: the mode flipped on a pending direct call and by a relayer fails the proof; PQZ: the
    same fails the signature and the binding; a value above 1 and the full record on a `COMPACT` token refused
    `RecordModeUnsupported`. Several payees on an opening token: `OpUnsupported`, also with a malformed split field
    beside them. `M = 1` with a non-zero `decoyFee` refused, with 0 landed on a token whose
    `minDecoyFee` is not 0.
17. **Transcripts.** Mutants "commitment not absorbed" for `A_aud2_j`, for `a6` and for the opening kind's `A1`, `A2`:
    each lets a copy or an opening of another amount verify and must turn a case red. The verifier refuses `Y_a = O`
    with a non-zero `C_aud_j`, and a non-zero `A_aud_j` or `a4` with `A = 0`. **The randomness point without the
    state's copy:** with `A = 0`, a `D_aud_j = [t′]G` with `t′ ≠ t_j` fails E6′_j alone on `Z_TX2` and on leg 0 of
    `Z_TX_TAX2`, and a `dWa` of another `t` fails the pool credit link's line `zT·G == a3 + e·dWa` alone; each beside
    its control, which lands and whose copy C opens. **How such a fixture is made:** by the test-hook prover, with the
    wrong `D` already in the statement (or the credit) when the challenge is drawn, every response honest; a point
    swapped after proving moves the challenge, fails every line and leaves the mutant refusing, so it shows nothing
    and is not used. "Alone" is the reference verifier's result per equation; the chain's merged check answers the
    entry's one named error. Mutants, one per relation: that line skipped when the state's copy is absent (the amount
    tests stay green under it and C decrypts nothing). The reference verifier of `zether-prover` agrees with the
    Solidity one on every vector and every negative. PQZ: `(M, A)` are read from the statement's words before the
    length is compared.
18. **Seeds and guards.** `SeedReused` on one seed with another C, another C key version and another C opening KEM
    key; at `n2048-kmax1024` a two-group build with C under a seed a built taxed build with a fee leg recorded, and
    the reverse, is `SeedReused` with no ciphertext returned (the control: the same two builds under two seeds); a
    built fingerprint and one with C over equal party bytes differ (the labels); the payout's parent seed differs when
    only C or its version differs; a repeated RNG repeats a Zether salt only for a byte-identical build, `Y_c`,
    `payId` and the record mode included (one payment built in the two modes under one repeated RNG gets two salts).
19. **Two steps.** Step B after C's key moved, and after the payee's: refused, nothing consumed, landed when proved
    again for the current versions; `KeyReused` at step B over the three keys; the built step B and the built taxed
    step B on a record with C, and step B with C on a record without: `PoolStepAUnknown`, the built entries' gas pins
    equal; the built link on a step A with C lands and pays the recorded recipient, and step B with C waits for it
    (`PoolLinkPending`); kinds 4 and 5 and events 7 to 10 in the spend log; the link pays the fee to the recorded
    `feeRecipient`; a wallet restored from its seed between the two steps finds the step-A record with C through the
    page `poolSecondAuditorSpends`, rebuilds the spend line and proves step B, with no read keyed by its own
    nullifier; a PQZ wallet of before the release refuses the page, never misreads it; the Zether nullifier word's
    kind 5, under which the built recovery reads no credit and no taxed record, kind 4 still written by the taxed
    withdraw alone; C's opening swapped in a pending payout on an opening token (merged and step B): refused,
    `openingsHash`; no record word, list entry or `SecondAuditorNamed` after step A alone, while the step-A record,
    its view and event 7 name C; all three after step B; a `payId` that is not 0 written once, at step A, and the one
    `secondAuditorOf` returns after step B.
20. **The excepted class.** With no proof available C's tool returns `ProofUnavailable` and uses no secret; with a
    proof from the log or from the payer that verifies against the statement rebuilt from state it reads; with a proof
    for another statement it refuses; every cell of SAU-0040's source table: under `LOG` a debit's proof is taken from
    the event, under `NONE` and on every pool payout from the payer or spender, and C's tool waits for no event there;
    the payment lands under each value. A proof that fails gives `ProofUnavailable` with no secret used, apart from an
    absent proof and from unpaid; a statement word that is the state's (the id, `auditorOn`, the legs) taken from the
    source turns a case red, one at a time, while the validity bound and the binding word (on ops 20 to 22 the pool's
    `ctx`) are the source's; C's tool states the excepted class before use.
21. **Opt-out marks.** A payment with `A = 0` on an `OPTIONAL` token is marked by the new entry exactly as by the
    built one, also when C is the shared auditor; `auditorCheck ≠ 0` or a named `auditorUA` with `A = 0`
    refused `AuditorForbidden`, as the twin.
22. **Pins.** Typehashes, selectors, storage layout, link closure, size gate, op prices (op 5 under
    `PQZL_AUD2_ID` among them), vectors read by every client.
23. **The built twin's refusals at the new entries** (SAU-0032, SAU-0036). Every refusal of the built twin fires at
    the entry with C, by operation and party as the twin has it and no further: a frozen, listed or ineligible
    payer or payee, a paused token, the feature bit off, the built fee and amount rules. The twin's exceptions
    hold too: the Zether pool's recipient takes a shielded credit and is not checked, and PQZ's step B stays open
    under pause; C is checked against none of them (a frozen C is named and the payment lands). One
    mutant per hook dropped from a new body.
24. **What the payer is told, and what is never filled.** Before proving the SDK returns each statement the spec owes
    the payer, each asserted alone: who C is, under which key version, and that C's UA is public; C reads every leg of
    a payment to several payees; on an opening token's taxed payment C reads the tax; the excepted key class; the pool
    mark of SAU-0005; C needing the proof from the payer or spender wherever SAU-0040's table has no log. The SDK and
    the wallet never fill C (no assignment, list or default reaches the field); `payId` 0 lands on every form and a
    non-zero one is what C and the payee read back from state (row 9).
25. **The SDK's controls** (SAU-0070). Every row of its refusal table: refused before the payer signs and before
    anything is proved (a spy on the signer and on the prover), by the name the table gives, the control being the
    same call accepted. After a refusal at the landing the SDK reads and builds again on the same nonce with zero
    sends in between. C's `read` acts on a final block only and returns nothing for an entry in a block not yet
    final. C's `list` counts each `ref` once, also when two entries carry one `payId`. The payee's read returns
    the C a payment named, and a payment naming another C than the request, or none, is told apart before
    delivery.
26. **The taxed pool payout with C: the copy and the sum** (SAU-0014, SAU-0028). Zether: `cA2_0` of another amount
    fails L7 alone, the control accepted; each of L1 to L7 removed turns a test red; the twin's sum-binding fixtures
    are `BadTaxSigma` with C too; a link for one C verifies for no other; without the state's copies `cA_0 = O`, `a4_0
    = O` and `dA_0 ≠ O`, and there a `dA_0 = [t′]G` with `t′ ≠ t_0`, made as row 17 says (the hook prover, the wrong
    point absorbed), fails L3_0 alone in the reference verifier and is `BadTaxSigma` on chain, the control (the same
    payment with its own `dA_0`) landing and C opening `N`; the transcript row of that form with its fold weights; a
    copy for C on leg 1 has no field. PQZ, per shape and set: `v_cN` of another amount has no accepting proof, the
    control accepted (mutant: the row tying `v_cN` to `d_N` dropped); the builder gives the shape of SAU-0028's table
    for every `(key class, A, F)`; the set of generated tags equals SAU-0028's list at each set (a tag added that
    fits, such as a split tag at a larger set, fails it as a missing one does); every tag outside the opening-only
    list is inside its set's count, and a tag over it that is not on that list fails the generator; in a split shape
    the tax leg's copy sits at window 0 and the fee leg's at 1, and no two copies of a group share a window; the
    twin's related-key test with C's key in the payee's group. Mutants: `a7` not absorbed; `secondAuditorUA` left out
    of the transcript; `e2_c` drawn before the payee's group's draws; L3_0 skipped when `cA_0 = O`; an opening-only
    tag taken where the token's opening flag is off, by the token, by the SDK and by the verifier service (one case
    each, the control an opening token of that set); an opening-only tag served by the precompile path (the controls:
    the `OFFCHAIN` path accepting the same input, and the precompile path accepting the split tag of equal statement
    length).
27. **Its separation.** Op 22 under each built pool id, the tax pool id and `PQZH_POOL_AUD2_ID`, and ops 17, 20
    and 21 under `PQZH_POOL_TAX_AUD2_ID`: refused, the control op 22 under its own id; a split statement under an
    unsplit tag and the reverse refused. Zether: a link of `Z_POOL_OUT_TAX` at the new entry and the reverse
    (`BadTaxSigma`); the auditor link and the opening proof of a plain, a taxed or a hidden withdraw with C of the
    same note refused; the typehashes pinned. A verdict of `poolTaxPsid()` at the new entry and the reverse:
    refused.
28. **Its steps and records** (SAU-0039). PQZ: the taxed step B with C on a built step A (kind 3) is
    `PoolStepAUnknown`, and the built step B and taxed step B on kind 4 too, their code and gas pins equal; a step A
    with C ends in either step B with C, once (`PoolStepAConsumed` after it); the block's and `R`'s `payId` are step
    A's word, 0 when none, and an envelope with a reference of 0 is refused; a moved version or `KeyReused` consumes
    nothing and lands when proved again; C equal to the tax account or the fee payee is `SecondAuditorAsParty`; the
    record words, the list entry and the event once, at step B, `form` 5; spend event 10; a token without the opening
    with both auditors at `n2048-kmax1024`, `PRECOMPILE` and `OFFCHAIN` with its own key, takes the split shape, and
    an opening token there the unsplit one of the opening-only list, C alone landing on both; a field the shape does
    not use is `BadPayload`, one case per shape and field (`uFee` outside `…-FEE2-AUD2`, `uTax` outside the split
    shapes), and an opening on the wrong token class `PoolFieldForMode()`; a step A with C sent with reference 0 takes
    no envelope and no sealed reference at its step B. Zether: kind 6; the two records in store entries of their own,
    `poolTaxed(nf)` empty for them and `poolTaxedSecondAuditor(nf)` empty for a kind 4; the page
    `poolTaxedSecondAuditorSpends` at `poolSpends`'s positions, an empty element for a spend of every other kind, and
    held to the built page's bound (the PQZ page `poolSecondAuditorSpends` the same, for kind 4); each credited leg's
    index word is the nullifier; a frozen C lands and the tax account's seats refuse as the twin's; the copies all or
    none, read from `cA_0`. Mutants: C or `payId` taken from calldata at the taxed step B; kind 3 accepted there; kind
    4 written by the Zether entry; the record words written at step A; the tax account left out of C's party set; a
    page that returns a record at another spend's position; `uTax` read as `uFee`.
29. **Its layouts and readers.** For each shape, the split ones too: the stored bytes equal SAU-0039's layout; each
    pending slot names its blob, and the origin of a second blob leads to the main one; the state's auditor reads
    three legs and C the payee's leg alone on a registry-key token; on an opening token C's whole check of the payee's
    group has one outcome; the built readers refuse every blob and record of the form; C's disclosure kind on leg 0
    only (`NoSecondAuditorCopy` on the others), the PQZ legs of a split shape read by the group the record names; a
    reader given the record with `feeShared` flipped, and with `split` flipped, one at a time, refuses at its length
    test. **The scan's reads (PQZ):** over the same pages, holding payouts of events 7 to 10, the SDK's ordered list
    of RPC calls of a payer and of a non-payer is equal, call for call, and holds no call keyed by a nullifier of the
    wallet's own (`poolStepASecondAuditor` among them), by a blob or by a `ref` that a match chose; the same with both
    caches empty. Mutants: a reader that takes the shape from a length; a split blob read with the fee blob's layout;
    the step-A record with C read by the keyed view; the second blob, or C's key, fetched for matched entries only.
30. **Its fit** (SAU-0060's table). The gas test logs regular and state gas apart for every row and holds each to its
    own limit: a row over either is a red row with its figure, never a skipped one. The token lands each generated
    form under limits that hold it (no gas condition in the entry). The SDK computes the fit of both ways out of a
    record with C before step A (SAU-0070): with the prover never called and step A unsent it refuses a payout whose
    intended step B does not fit the connected chain, one neither of whose ways out fits, and one whose shape the set
    lacks; where one way out fits and the other does not, the confirmation carries the sentence, "no payout without
    the second auditor finishes this record" in it (the control: a chain that holds both, no sentence); the review
    before step A names "no reference: no envelope later"; the node refuses by the same name from its own read.
    Mutant: the fit of the taxed step B alone.
31. **L5 to L7** (SAU-0071). A request without the field: the built type and vectors byte-identical; with it: the
    new type, and a payer that declines pays without C or not at all. `pqchat-core` hands on the signed bytes
    unchanged. The CLI: no flag of a new command holds a secret (the existing test over all flags); answered `n`,
    zero proofs, signatures and sends; `--second-auditor` is never filled from a profile or the environment; C's
    `read` has its three exit codes and sends nothing after the outcome. Bindings: every call bound or on the
    Rust-only list; the wrappers equal on the vector rows. The clients: C shown before the confirm, pre-filled
    from a shown request only.

## 12. Threats

| Threat | Answer |
|---|---|
| A relayer or a copier swaps, adds or strips C | the payer's signature and the statement (SAU-0031); `ctx` on a pool payout (SAU-0033) |
| A payment of one kind is replayed as another | ids, op tags, type strings, binding tags, labels, each new and each refused by the other side (SAU-0025, SAU-0031, test 2) |
| Two copies cancel a mask | distinct keys, per-leg `t_j`, windows, the hint bound (SAU-0010, SAU-0011, SAU-0020, SAU-0021) |
| A rogue key for C built from a party's key | C by UA; a registered or enrolled key has a proof of possession (SAU-0011); on PQZ `proven` where the registry has the verifier |
| A token's creator sets the shared key at `initialize` as a multiple of an arbiter's key (`Y_s = k·Y_L`) and reads the payments naming both | accepted limit: that key has no proof of possession; the creator could as well hold or publish the shared key's secret and read every audited payment, so it gains nothing new (SAU-0011) |
| C's opening is replaced in a pending pool payout | `openingsHash` over the three openings in `ctx` (SAU-0033) |
| C's action used as a decryption oracle | SAU-0040; the excepted class stated, with C's own verification of the proof before an action |
| The payer names a C that B did not agree to, or none | public state: B reads which C a payment named before it delivers (SAU-0042) |
| The payer makes C's copy unreadable on an opening token | for C the payment is unpaid; nothing else is harmed (SAU-0023) |
| The payer blinds the state's auditor on an opening token, so that C acts on a credit B's wallet skips | C runs the payee's whole holder check from the seed and has one outcome (SAU-0023) |
| A payout with C is read as a taxed payout by a pool's recovery | nullifier kinds no built reader takes for another form: 4 and 5 on PQZ, 5 and 6 on Zether (SAU-0033) |
| A shared auditor named as C loses the proof of its old copies when the shared key is replaced | the opening carries `Y_c`, held to the stored UA word (SAU-0050) |
| One payment shown to C for two deals | C counts each `ref` once; a `payId` tells deals apart (SAU-0042) |
| C is flooded with entries it never agreed to | the sender pays a slot each; C reads past them; an entry obliges C to nothing (SAU-0034) |
| A named C breaks a pool payer's anonymity | stated to the payer before it proves; the private way offered (SAU-0005) |
| C reads more than its payment | one C per payment and only its copies; never the list, the balance or another entry. On several payees it reads the decoys, on an opening token's taxed payment the tax: stated (SAU-0002) |
| A reader takes an entry with C for a built entry, or C's copy for the state's | the second-auditor words a required input of every reader, reached from a blob by its origin; layouts per form; stored forms in mappings of their own and ones the clients' built length tests refuse (SAU-0038); two readers by role (SAU-0006) |
| The record mode is flipped on a pending payment | bound by the proof on both schemes (SAU-0010, SAU-0030) |
| After step A with C, C holds the payout back: it moves its key before each step B, or on an own-key `OFFCHAIN` token without the registry's verifier registers the payee's key bytes as its own | no gain and no knowledge for C, a delay only, at a registry write a time; nothing consumed, the spender proves again; stated to the payer before step A (SAU-0033, SAU-0040) |
| A step-A record made with C is paid out without C's copy | a record made with C is in a mapping of its own; no built consumer finds it (SAU-0033) |
| A taxed step B drops or adds C, or changes the reference, between the steps | C and `payId` are step A's, read from state by the nullifier and in no step-B calldata; a step A without C is kind 3 and no input of a step B with C (SAU-0039) |
| A related key in a shared group opens another leg of a taxed pool payout | every key of the statement carries a verified `R_REG` proof, C's too; distinct key bytes over all of them (SAU-0028) |
| A token without the opening is given a group over its set's hint count | outside the opening-only list no such tag is generated; a tag on that list is taken only with the token's immutable opening flag on, the token takes its shape from its own state, never from the call, and the precompile serves no tag of the list (SAU-0021, SAU-0028) |
| A wallet's read of its own step-A record ties its UA to a spend | a wallet reads the pages and the read set of a scan, every wallet alike; the keyed views are not a wallet's (SAU-0038) |
| A record made with C is left with no way out the chain holds | both ways out are sized before step A and the payer is told which one finishes the record; no payout without C does (SAU-0070) |
| A reorganisation takes the payment back after C acted | C acts on a final block only (SAU-0042) |
| A forced transfer after the payment | public state C reads itself; not shown as an amount to C (SAU-0042) |

Accepted risks, named: C's UA is public on every payment that names it; on the excepted key class a cheating verifier
recovers C's key of that token if C acts without verifying the proof itself; a role holder's forced transfer is
outside C's view; a shared Zether key set at `initialize` has no proof of possession, so a token's creator can relate
it to an arbiter's key and read the payments naming both, which gains it nothing over holding the shared key's secret
(SAU-0011); a build of before the release cannot scan a pool past its first payout with C, and a reader of the Zether
`poolTaxedSpends` page alone would pass a kind 6 receipt in silence (SAU-0033); at `n2048-kmax1024` an opening token's
taxed payment with both auditors has 80 hints in one group, outside the accepted count, where every holder of a hinted
key holds the group's seed (SAU-0021).

## 13. What is ruled and what is a controller call — SPECIFIED

**Owner 2026-12-27:** a payment with one auditor stays exactly as built; the second auditor is an optional addition;
the first is the state's auditor and the second a third party that acts as an arbiter between payer and payee; C has
its own ciphertext on chain and reads its payment by itself; naming C in the payee's request is optional and who C is
may be agreed off chain; `payNo` stays optional; the payment to one payee, the taxed payment, the payment to several
payees and the pool payout are in scope, on Zether and on PQZ.

**Owner 2026-12-27, on this spec's first revision:** an auditor on the token's list may be named as C; no entry
checks C against the list. What stays is the key rule of one payment: C is not the state's auditor of that payment
and not one of its parties (SAU-0004 step 4, SAU-0006).

**Owner 2026-12-27, on the open questions of §14:** code starts after the PQZ pool's L6; the taxed payment on an
opening token with both auditors is built and refused by name where the block is too small; size by the probe, then
library moves or a split under the rules in force; **the taxed payout from a pool with C is in the first build, on
both pools**; `S_AUD2` = 1 / 2 / 2 / 2; a token cannot forbid C; Zether's largest number of payees with C is measured
on the real contract and reported. Every measured figure goes to the owner before the freeze.

**Owner 2026-12-29, every form at every layer:** every form of the second auditor is built in full through every
layer, L0 to L7; none is left out at any layer for a chain's gas or block limit. The SDK and the node hold every form
and refuse one, by name and before a proof is made, where the connected chain's own figures cannot carry it. Where
a form does not fit a chain at L2, ways to make it fit are studied first (split over transactions, a proof checked
ahead, data written ahead, storage, linked libraries); that refusal is the last resort, for a chain where none of
them serves ([SAU-0061](#SAU-0061)). This replaces the answer of 2026-12-27 on the merged pool payout with C (measured first, and
offered with the two-step payout only if it did not fit 2^24): the merged payout with C is built. The contract tasks
wait for the size probe only, not for a gas figure.

**Owner 2026-12-29, the payee cap with both auditors:** a PQZ transfer with both auditors takes at most a number
of payees that any deployment may set, up to the 8 the core builds, default 4; no kind of chain is tied to a value;
the core builds every form to `M = 8`; the token shows the value, its entry refuses a larger `M` by name, and the
SDK, the node and the CLI read it from the token ([SAU-0022](#SAU-0022-cap)). **Controller call (2026-12-29; the
owner may override):** the value is an immutable of the implementation given at the release's deployment, not a
source constant, so no rebuild is needed; the names of the view and the error are this spec's.

**Owner 2026-12-27, payment from state:** one credit index for every Zether transfer, and the origin in every PQZ blob
([PFS-0001](2026-12-27-payment-from-state.md#PFS-0001), [PFS-0003](2026-12-27-payment-from-state.md#PFS-0003)). This
spec has no index of its own and no `ref` field of its own (calls 13 and 14 below are so replaced).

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
  3. A list per C in state and two record words, three slots a payment (SAU-0034).
  4. The record mode as a named field of one entry, bound by the proof (SAU-0030); on Zether by an op tag per
     mode, as built.
  5. One PQZ transfer entry for tokens with and without the opening, its split fields named and refused where they
     do not belong, instead of two entries: size (SAU-0030).
  6. Stored forms that the clients' built length tests refuse (a count byte with its top bit set; a form byte
     after the Zether salt), as the mandatory second guard beside the required record words, and every stored
     form in a mapping of its own so that no built contract path reaches it (SAU-0038).
  7. On Zether C's key is taken from the registry, else from the token's list entry of that UA, else from the
     shared line (SAU-0004 step 2), so that a listed auditor can be C.
  8. A payment to one payee takes no decoy fee (SAU-0003).
  9. On a token whose proof store logs nothing (`NONE`), and on every pool payout, a payment with C on
     the excepted key class still lands; C needs the proof from the payer or spender (SAU-0040).
  10. The shared Zether key set at `initialize` is taken as a source of a key without a proof of possession: an
      accepted limit, no change of the built `initialize` and no second `D` (SAU-0011).
  11. A pool payout with C writes nullifier kinds 4 and 5 on PQZ and 5 and 6 on Zether, and spend events 7 to 10,
      so the built step B consumers and the built link need no change, at the cost that a wallet of before the
      release stops scanning such a pool until it is updated (SAU-0033).
  12. The meta word carries the landing's block, and `payId` has a word of its own written only when it is not
      0, so C reads both from state, the block at no slot. The payer and its counter are the origin's, by the
      owner's rule, and no word of this spec repeats them (SAU-0034, SAU-0042).
  13. Replaced by the owner's rule: every PQZ blob carries its origin, and a blob of this spec the same (SAU-0038).
  14. Replaced by the owner's rule: the token's one credit index serves a payment with C (SAU-0034).
  15. The verifier service gains subject role 4 for C (SAU-0073).
  16. On an opening token C runs the payee's whole holder check from the seed and has one outcome (SAU-0023).
  17. On PQZ an entry with C is disclosed through twin entries of the token that serve every kind; kinds 0 to 2
      keep the built ids, tags and prices (SAU-0050).
  18. On Zether C's opening carries `Y_c`, held to the stored UA word; no key source is read at a disclosure
      (SAU-0050).
  19. `seed_leg` and the taxed group seeds keep their built inputs, which name no auditor; the seal guards of a
      payment with C have labels of their own (SAU-0023, SAU-0024).
- One C per payment with a copy of every leg on several payees; C may stand alone; no token switch against C
  (SAU-0036); no auditor link and no payer for C on a pool payout (SAU-0005); no envelope to C; the names and widths
  of every field, entry, error, view, event, id label, op number, tag and label; the reader's conditions (SAU-0040),
  the mandatory proof check on the excepted class among them; the request field with a type of its own (SAU-0071).
- **The taxed payout from a pool with C (controller, 2026-12-27):** at `n2048-kmax1024` with both auditors the payee's
  group is split and the form exists on a token without the opening; at `n2304-kmax4096` both auditors with a hidden
  fee is the fee leg's own group, accepted by the token and refused by the SDK and the node where the chain's figures
  do not hold it; the opening token at `n2560-kmax16384` is specified and measured; the taxed step B with C consumes a
  step A with C and takes C and the reference from it (SAU-0028, SAU-0039, SAU-0061).
- **`n2048-kmax1024` with both auditors: every taxed form exists (controller, 2026-12-27, on the review of the taxed
  pool payout's revision; the owner may override).** On a token without the opening the payee's leg is a group alone
  and the other legs a second group, from a balance (SAU-0024) and from the pool (SAU-0028), every group inside 64
  hints. On an opening token the one payment group of 80 hints stays, from a balance and from the pool, on the
  opening-only list: a named exemption in the generator's count test, refused by the token, the SDK and the verifier
  service where the token's opening flag is off (SAU-0021). It is outside the hint count the owner accepted and goes
  to the owner as such. The earlier call that left the opening token's forms out at that set is withdrawn.
- **Names and numbers of the taxed pool payout (controller, 2026-12-27, the review having found none taken; the owner
  may override):** `Z_POOL_OUT_TAX2`, `R_NOTE_OUT_TAX2`, `mtxPoolPayWithTaxSecondAuditor`, the structs, views and
  store entries of SAU-0039, the five shape names, the id label `pqzh-pool-tax-aud2`, the view
  `poolTaxSecondAuditorPsid()`, the transcript and seed labels; op 22, spend event 10, Zether nullifier kind 6, `form`
  5; `a7` and L7 on leg 0 with no new response; `payId` read from step A's word and absent from the taxed step B's
  struct, in place of a compared field; the split shapes' second blob and the `split` flag; the taxed record's
  versions beside the address in this spec's pointer word; L5 to L7 as SAU-0071 states them.
- **Names of the review's fixes (controller, 2026-12-27; the owner may override):** the output field `uTax`, in the
  pool's taxed step B and in the taxed entry's two-group form; the page `poolSecondAuditorSpends(from, n)`; the name
  "opening-only" of the generator's list, which the precompile serves no entry of; the `split` flag and the `other`
  blob on the taxed payment from a balance; the meta word without the payer's counter, which is read from the origin
  and stored once (call 12).

## 14. Open questions: the owner's answers

Answered (owner 2026-12-27; answer 2 owner 2026-12-29):

1. **The taxed payment on an opening token with both auditors** (61.1 M measured at the default set, SAU-0060; the
   estimate was about 60.9 M): built, and refused by name where the chain's block is too small.
2. **The merged pool payout** (451,688 gas under 2^24 today; with C 423,016 under, measured): built with C at every layer beside the two-step
   payout, whatever its measured figure; the SDK and the node refuse it by name, before proving, on a chain whose
   figures do not hold it ([SAU-0061](#SAU-0061)); the measured figure is reported.
3. **Size** (SAU-0037): the probe, then library moves or a split under the rules in force; the numbers to the
   owner.
4. **The taxed payout from a pool with C: in the first build, on both pools** (SAU-0014, SAU-0028, SAU-0039). It
   was a later step in this spec's first revision.
5. **`S_AUD2`** = 1 / 2 / 2 / 2: accepted.
6. **A token cannot forbid C** (SAU-0036): as specified.
7. **Zether's largest number of payees with C:** measured on the real contract after its transfer entry, then
   reported.

Reported with numbers once measured (SAU-0060's tables); each of these forms is built at every layer whatever its
figure, and refused at run time by the SDK and the node where the chain's figures do not hold it
([SAU-0061](#SAU-0061)): the taxed pool payout with both auditors
and a hidden fee on a registry-key token at `n2304-kmax4096` (about 1.2 M over 2^24 and 1.5 M over 60 M); an opening
token with a hidden fee at every set (over both limits at the default set, as its twin); the two split forms at
`n2048-kmax1024` (at the line, and about 0.06 M over); an opening token at `n2560-kmax16384` (at the line with C
alone, about 0.1 M over 2^24 with both); the step B with C on an opening token at the default set (about 64.5 M, as
its twin is over 60 M today). And one call for the owner's word: the opening-only list at `n2048-kmax1024`, 80 hints
in one group of an opening token's taxed payment with both auditors, outside the accepted count (SAU-0021).
