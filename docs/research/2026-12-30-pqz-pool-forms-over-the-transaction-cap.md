> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The three PQZ pool forms over the transaction cap at `n2304-kmax4096` (2026-12-30)

Which payments stay over the gas cap of one transaction whatever a chain's block limit is, why, and what makes them fit. Kept at the
owner's request (2026-12-30). Status: **research**; no rule, no code. Every figure is from Task 0's probes of the second auditor
(`runs/2026-12-29-second-auditor-probes-summary.txt`; [SAU-0060](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0060) says what
"measured" means there: whole transactions, not calibrated, no pin) unless it is marked [derived]. PQZ only: no Zether form is over a limit.

## Two limits, not one

- **One transaction:** at most 2^24 = 16,777,216 regular gas (EIP-7825). A fixed number: a higher block limit does not raise it.
- **One block:** regular plus state gas. 60 M is the reference; it moves with the chain.

## The three forms

All three are **the taxed payout from the PQZ pool, with a second auditor (C) and a hidden relayer fee**.

| | Row | Token | The state's auditor | Hidden fee: calldata, regular, total | Public fee: calldata, regular, total | Today, without C, hidden fee |
|---|---|---|---|---|---|---|
| 1 | `S0F1A1` | registry key, no opening | yes | 285,604 B, **18.42 M**, 67.4 M | 230,404 B, 14.76 M, 42.7 M | 14.65 M: fits, C is the reason |
| 2 | `S1F1A0` | `OFFCHAIN` with the opening | no | 287,940 B, **18.44 M**, 72.1 M | 231,908 B, 14.86 M, 45.0 M | 18.17 M: over already |
| 3 | `S1F1A1` | `OFFCHAIN` with the opening | yes | 292,196 B, **18.72 M**, 77.8 M | 233,732 B, 14.97 M, 48.0 M | 18.44 M: over already |

**Why.** Such a payout stands at its calldata floor (15,000 + 64 gas a byte), so its length alone decides. A hidden fee that cannot share
the payee's group has a group of its own, with its proof and ciphertext: 55,200, 56,032 and 58,464 B more, 3.5 to 3.7 M gas.

**Not among them at this set:** a taxed payment from a balance (9.95 M at most), every form with a public fee, step A, step B and the
merged payout (16.35 M at most).

## With a higher block limit

| Block limit | Taxed forms with C at this set that do not fit |
|---|---|
| 60 M | these three, and from a balance the opening token's forms but the one with C alone and a public fee |
| 100 M | none for the block (the dearest is 89.6 M); these three for the transaction |
| 200 M | the same three, for the transaction |

This takes state gas at 1,530 a byte as today. A chain that raises its block limit may also raise that price: compute it again then. A
chain without EIP-8037 prices state otherwise, and these figures do not hold there.

The other pool sets, for the same transaction cap: `n2048-kmax1024` has `S0F0A1`, `S0F1A1`, `S1F1A0`, `S1F1A1` over it;
`n2560-kmax16384` has `S1F0A1` (by 54,168), `S1F1A0`, `S1F1A1`. `n2816-kmax65536` has no pool.

## What makes them fit

| Way | Effect on the three | Decision |
|---|---|---|
| a public relayer fee | all fit the transaction and a 60 M block (the table's public-fee column) | **the first way** (owner 2026-12-30); proposed by name, never a silent switch |
| the proof's hash alone in the transaction | rows 2 and 3 only (`OFFCHAIN`): the proof is 180,000 B or more, so at most about 112,000 B stay, a floor of about 7.2 M [derived; the execution gas is not measured]. The state gas stays, 53.6 and 59.1 M, so a 60 M block does not hold them, a 100 M block does [derived] | a token's choice at its creation (owner 2026-12-30) |
| outputs written ahead in a transaction of their own | about 16.3 M for the landing [derived] | not built now (owner 2026-12-30): two transactions, 2 to 3 M more, more contract code; most of its use ends with a 100 M block. A token deployed before it exists never has it |

A form that fits in none of these ways on the connected chain is refused by name before anything is signed.
