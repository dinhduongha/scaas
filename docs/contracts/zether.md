# Zether — confidential amounts (classical)

**Status: BUILT, UNAUDITED.** The kinds `NORMAL_ZETHER` (`NormalZetherToken`) and
`WRAPPED_ZETHER` (`WrappedZetherToken`) on the one meta-transaction base (`ZetherLayer` + `ZetherLib`),
`ZetherStatements`, `ZetherDisclosure`, per curve the transfer, burn and inner-product verifiers
(`ZetherTransferVerifier*`, `ZetherBurnVerifier*`, `ZetherInnerProductVerifier*`, [CTR-ZTH-0020](#CTR-ZTH-0020)), `ZetherCurves`,
`ZetherTranscript` and the Rust prover `zether-prover` exist with tests (P3;
`smartcontracts/evm/src/zether/**`); the accounts are UAs of the UA registry's Zether kinds (UA-3,
[registry](#registry)). Classical Zether is open on every chain with the BLS12-381 precompiles (no chain-id allowlist,
owner ruling 2026-10-31), and the factory's kind gate starts off for kinds 2–3 (`setTokenKindEnabled`, [safety
gate](#safety-gate)). Post-quantum confidential balances are a separate class ([pq-zero-knowledge.md](pq-zero-knowledge.md)). Relaying is
the generic self-call ([relaying](#envelope)), `chainUid` is in every chain-bound digest; the built `ZetherToken` with its
`ZetherMetaTx` envelope is backed up, not built, in `smartcontracts/evm/legacy/p3/`. **Built (P3b):** the storage and auditor modes, the salted `s` and the sender memo ([CTR-ZTH-0038](#CTR-ZTH-0038), [CTR-ZTH-0048](#CTR-ZTH-0048)–[CTR-ZTH-0050](#CTR-ZTH-0050), [CTR-ZTH-0030](#CTR-ZTH-0030)).

This file is the contract between the prover and the Solidity verifier: **every byte** of the statement, the
transcript and the proof must be exactly as written here. An ambiguity is a bug of this document — report it, do not
guess. Notation: groups are written **additively**; `[k]P` = scalar multiplication, `O` = the point at infinity, `G` =
the standard generator of G1, `r` = the group order (scalar field), `p` = the base field; `‖` = byte concatenation;
`be32(x)` = 32 bytes big-endian, `be4(x)` = 4 bytes big-endian, `u8(x)` = 1 byte; a string `"…"` is ASCII without a
terminator.

**Contents**

1. [Scope](#1-scope)
2. [Parameters](#2-parameters)
3. [Curves, encoding, point checks](#3-curves-encoding-point-checks)
4. [NUMS generators](#4-nums-generators)
5. [Hash-to-scalar and the Fiat-Shamir transcript](#5-hash-to-scalar-and-the-fiat-shamir-transcript)
6. [ElGamal state and lifecycle](#6-elgamal-state-and-lifecycle)
7. [Statement (byte layout)](#statement-byte-layout)
8. [Σ-protocol](#8-σ-protocol)
   - 8.1 [Transfer](#81-transfer)
   - 8.2 [Burn](#burn)
9. [Bulletproofs — exactly two range statements](#9-bulletproofs--exactly-two-range-statements)
10. [Proof wire format](#10-proof-wire-format)
11. [Multi-recipient transfer](#11-multi-recipient-transfer)
12. [Meta-transaction envelope and replay protection](#12-meta-transaction-envelope-and-replay-protection)
   - 12.1 [Fees](#121-fees)
13. [Authorization and the UA registry](#13-authorization-and-the-ua-registry)
14. [Disclosure](#disclosure)
15. [Confidential layer](#15-confidential-layer)
16. [Safety gate](#safety-gate)
17. [Client decryption and limits](#17-client-decryption-and-limits)
18. [Decryption bound](#decryption-bound)
19. [Gas (measured)](#gas-measured)
20. [Vectors](#20-vectors)
21. [Interfaces](#21-interfaces)
22. [Keys and families](#22-keys-and-families)
23. [Anonymity pool (`zetherPool`)](#23-anonymity-pool-zetherpool)

## 1. Scope

<a id="scope"></a>
<a id="CTR-ZTH-0001"></a>**CTR-ZTH-0001** — **Full classical Zether** (owner): the `*_ZETHER` kinds clone through the factory,
BLS12-381 verifiers (the bn254 line is in `legacy/ua6/`, [CTR-ZTH-0032](#CTR-ZTH-0032); the curve is a deploy-time parameter of each token: the verifiers are release
immutables of the factory since 5g-Z2, so the release fixes the curve; there is no setter and no system-wide curve; the prover is generic over the curve), ElGamal
`acc/pending` balances, two `mtxRollOver` modes (`PUBLIC` default, `OWNER_ONLY` opt-in per account, with an on-chain
`accSeq`), shield/transfer/unshield, Bulletproofs with exactly two range statements, envelope binding to the meta-tx, public
fee scalars, the `ITransferDisclosure` selective-disclosure interface (open the transfer ciphertext; three openings —
`SENDER_S`, `RECEIVER_X`, `AUDITOR` — all kept; verification is a free view, attestation an optional event; the bundle is
stored per transfer), a Rust prover compiled to WASM for client proving, relayer support, and **mandatory tests**.

The
`UNAUDITED` gate applies: the factory's kind flag and the deploy flag are off by default on
every chain, and NatSpec and client screens carry the warning. Non-EVM families: feasibility only. The statement and transcript are
frozen byte-exact in this file. Classical Zether runs on BLS12-381 only ([CTR-ZTH-0032](#CTR-ZTH-0032)); the bn254 line
(a second curve cost twice the verifier audit and ~1.3× prover work, with no interop between curves) is in
`smartcontracts/evm/legacy/ua6/`; its figures are kept in the "Legacy bn254" notes of §3 and §19.

<a id="philosophy"></a>**Identity visible, amounts hidden.** SCaaS Zether is not a mixer:

| | Mixer | SCaaS Zether |
|---|---|---|
| Transaction graph | broken | fully visible (ring size **2**: sender and receiver only) |
| Identities | hidden | visible (accounts link to verifiable organizational identity) |
| Amounts and balances | fixed pool denominations | ElGamal-encrypted |
| Relayer fee | hidden in the pool | public scalar |
| Travel-rule / audit | incompatible | compatible: disclosure by sender, receiver or auditor ([disclosure](#disclosure)) |

## 2. Parameters

| Constant | Value | Where |
|---|---|---|
| `n_v` (value range bits) | **64** | verifier `NV = 64` — Bulletproof #1 |
| `n_b` (balance range bits) | **64** | verifier `NB = 64` — Bulletproof #2; the older rule `n_b − n_v ≥ 24` is relaxed ([CTR-ZTH-0018](#CTR-ZTH-0018)) |
| BSGS decryption | client-configured: `table_bits ∈ [18, 27]`, `bound_bits ≤ 54`; defaults mobile/WASM 22/44, desktop 24–26/54; WASM caps at 2^24 entries (2^26 with `allowLargeTable`) | client only (`zether-prover` `BsgsParams`); there is **no `DECRYPT_BOUND` constant** in the contract |
| `MAX_TOTAL_SHIELDED` | **2^54** | hard cap of the per-token `maxDecryptableShielded` at `initialize` (the older derivation `2^n_b > total·1024` no longer applies) |
| `MAX_CONFIDENTIAL_FEE` | `< 2^64` and `< maxDecryptableShielded` | `confidentialFee` must be `< 2^n_v`; a fee ≥ the total cap would make every transfer with a beneficiary unprovable |
| Single transfer maximum | `< 2^64` (in practice bounded by the sender's balance ≤ 2^54) — one transaction for any amount, so large payments are no longer split and their size is not revealed by the number of transactions | |
| Balance cache | `{ua, token, accSeq, balance}` in the device vault, verified by `[b]G == C − [x]D` before use, updated on rollOver (BSGS only on `pending`) and own debits; never on chain or on a server; key `chainId:ua:token` ([CTR-ZTH-0024](#CTR-ZTH-0024)) | client (`sealBalanceCache`) |
| Ring size | **2** | identities of sender and receiver are visible; no anonymity set |

<a id="max-total-shielded"></a>
<a id="CTR-ZTH-0026"></a>**CTR-ZTH-0026** — **`MAX_TOTAL_SHIELDED` stays 2^54** (owner): the hard cap of every token's
`maxDecryptableShielded`. Every balance of every account is `≤ totalShielded ≤ maxDecryptableShielded ≤ 2^54 < 2^64`,
so a valid balance is always provable and decryptable by BSGS up to 2^54.

The pool's sink `H_pool` is the one exception (the Zether anonymity design, [ZAP-0014](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0014); BUILT, the pool's L2 plan
Tasks 18 and 27, `10aa11043`, `8e3ee3ee5`; UNAUDITED): a hidden deposit credits it and nothing ever debits it (the sink
never proves), so "every balance ≤ `totalShielded`" excepts it; `totalShielded` and `balanceOf(SHIELD_POOL) ==
totalShielded·shieldScale` are held by the pool's ledger invariant (`PoolInvariant.t.sol`).

<a id="shieldscale"></a>
<a id="CTR-ZTH-0004"></a>**CTR-ZTH-0004** — **`shieldScale` = raw underlying units per shielded unit** (as in the code's
NatSpec; not "the number of decimals kept": with `decimals` and `keep` the relation is `shieldScale =
10^(decimals − keep)`). Example: a 6-decimal stablecoin kept to 2 decimals has `shieldScale = 10^4`; a 0-decimal
underlying has `shieldScale = 1`. `mtxShield(ua, amount)` takes `amount` in **shielded units** and draws `amount · shieldScale` (`amount × shieldScale`)
raw units of the caller's public balance ([CTR-ZTH-0035](#CTR-ZTH-0035)); `mtxUnshield(…, amount)` pays `amount · shieldScale`. Decimals, shield scale and decryption bound are per token (the
creator's choice, [CTR-GEN-0004](README.md#CTR-GEN-0004)).

<a id="range-bits"></a>
<a id="CTR-ZTH-0018"></a>**CTR-ZTH-0018** — **Range bits `n_v = n_b = 64`, sound** (owner; `n_b = n_v = 64`). The rule `n_b − n_v ≥ 24` is
relaxed: safety comes from the total cap `2^54` and `r > 2^253`, not from the gap. **Argument, checked equation by
equation.** Take every ElGamal exponent at its canonical representative in `[0, r)`; `r > 2^253` (bn254 ≈ 2^253.6,
BLS12-381 ≈ 2^254.9). A valid proof extracts `x, v, s, b', γ_v, γ_b` with `v, b' ∈ [0, 2^64)` (BP#1, BP#2, tied to Σ
through E7/E8 sharing `z_v`, `z_b`). E1: `Y_f = [x]G`. E2: `D_out = [s]G`. E3/E4/E6: `C_out`, `C_deb`, `C_aud` encrypt
the same `v` with the same `s` (no sums).

E5: `C_acc − C_deb − [fee]G = [b']G + [x](D_acc − D_out)`; with E4 + E2 this
gives `C_acc − [x]D_acc = [b' + v + fee]G`, i.e. `a ≡ b' + v + fee (mod r)`. This is **the only sum of proven values**
in a transfer: `b' + v + fee < 3·2^64 < 2^66 ≪ r` (also written `b' + v + fee < 3·2^64 ≪ r`; `r` ≈ 2^254 on bn254, ≈ 2^255 on BLS12-381) (`fee < 2^64` is checked at `initialize`), so the balance `a` of `acc` equals `b' + v + fee` **as an
integer**, with no alias mod `r` — i.e. `v + fee ≤ a`: overspending is impossible. Burn (E5 burn): `a = b' + amount +
fee`, `amount ≤ 2^54`, `< 2^66` — the same conclusion; `amount + fee` is also the term `c·(amount+fee)` the verifier
computes with `addmod`, which never wraps.

Integer invariant: the sum of all `acc`/`pending` exponents of a token
`= totalShielded ≤ maxDecryptableShielded ≤ 2^54` — `mtxShield` adds exactly `amount` with the cap checked; a transfer moves
exactly `v` to the receiver's `pending`, takes `fee` out of `totalShielded` (paid in public units from `SHIELD_POOL` to the beneficiary's UA-ledger balance, plan 5h D19: nothing goes to a beneficiary `pending`) and leaves the sender exactly `b'`;
rollOver adds two numbers `≤ totalShielded`; burn removes exactly `amount + fee` (`fee` as in a transfer). The multi-recipient bound is [CTR-ZTH-0037](#CTR-ZTH-0037). No homomorphic addition (`pending += v`,
`+= fee`, `acc += pending`) reaches `r`, because every term and every sum is `≤ 2^54`. Because `b' = b − fee − v ≥ 0` is proven `< 2^64` at the same time, `v ≤ b ≤ 2^54`. Consequences: (a) every real
balance is `≤ 2^54 < 2^64`, so `b'` is always provable (completeness); (b) `v` never exceeds `2^54` in practice although
the proof allows up to `2^64`; (c) every balance is decryptable by BSGS up to `2^54`.

Other sums and bounds: `δ(y,z)`
uses `2^n − 1 = 2^64 − 1 < r`; disclosure takes `amount < 2^64 < r`, so one `[amount]G` opens to exactly one number; the
Rust prover computes `b' = b − v − fee` with checked `u128`, the JS client with BigInt. Wrap resistance comes from
`r / 2^66 > 2^187` and holds for every balance `< r`, cap or not; the `2^54` cap gives completeness, anti-grief (the
24-bit gap was only needed when a balance could be pushed to `2^n_b`, which the cap rules out) and the BSGS bound.
**The argument holds for E1–E8, unshield, rollOver, shield and disclosure.** `proofSystemId` changed to `…/n64-n64/v1` so
that an old `n_v = 32` proof never matches the new transcript. The earlier rule "`2^n_b > total × 1024`" is superseded; `n_b = 128` would add ≈ 1.06 M gas (≈ +32 %) per transfer and ≈ +76 % per burn and is not planned.

## 3. Curves, encoding, point checks

In one paragraph: lifted ElGamal on G1, key `x ∈ [1, r)`, `Y = [x]G`; balance `(C, D) = ([b]G + [ρ]Y, [ρ]G)`;
homomorphic add/sub on ciphertexts; decryption `[b]G = C − [x]D` then a discrete log by client-side BSGS. Proofs: one
Σ-protocol (the sender knows `x`, the three ciphertexts encrypt the same `v` with the same `s`, the remaining-balance
relation) plus **exactly two Bulletproof range statements** — `v ∈ [0, 2^{n_v})` and `b' = b − fee − v ∈ [0, 2^{n_b})`
— in **one** Fiat-Shamir transcript (`init = keccak256("SCAAS-ZETHER-TRANSCRIPT-V1")`, the statement absorbed first:
strong Fiat-Shamir). NUMS generators are computed in the verifier constructor and stored with SSTORE2 (130 points: `h`,
`U`, `G_0..63`, `H_0..63`).

| | BLS12-381 G1 |
|---|---|
| `p` | `0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab` |
| `r` | `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001` |
| `G` | x=`0x17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb` y=`0x08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1` |
| Point `P` bytes | **128** = `pad16 ‖ x48 ‖ pad16 ‖ y48` (EIP-2537; `pad16` = 16 zero bytes) |
| `O` | 128 zero bytes |
| Scalar | 32 bytes BE, **must be `< r`** |
| Precompiles | `0x0b` G1ADD, `0x0c` G1MSM (subgroup check), `0x10` MAP_FP_TO_G1 |
| Security | ~117–126 bit |
| Chains | Prague (EIP-2537) |
| `proofSystemId` | `keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3")` (`v3`, review C0-1 owner ruling 2026-10-27 (per-leg auditor randomness) and C0-9 controller proposal 2026-10-27, owner may override (`validUntilBlock`): the 512-byte header with `validUntilBlock`, per-leg auditor randomness on the multi-recipient format; `v2`: the 480-byte header, P3b, refused since; the `…/v3` label is part of the owner ruling 2026-10-27 on C0-1 (ii), which names the `proofSystemIdMulti` bump); the multi-recipient id is `keccak256(label ‖ "/multi")` |

<details><summary>Legacy bn254 (alt_bn128; <code>smartcontracts/evm/legacy/ua6/</code>, UA-6 U10)</summary>

| | bn254 (alt_bn128) |
|---|---|
| `p` | `21888242871839275222246405745257275088696311157297823662689037894645226208583` |
| `r` | `21888242871839275222246405745257275088548364400416034343698204186575808495617` |
| `G` | `(1, 2)` |
| Point `P` bytes | **64** = `be32(x) ‖ be32(y)` (EIP-196) |
| `O` | 64 zero bytes |
| Scalar | 32 bytes BE, **must be `< r`** |
| Precompiles | `0x06` add, `0x07` mul (MSM = a mul+add loop) |
| Security | ~100 bit |
| Chains | any EVM since Byzantium |
| `proofSystemId` | `keccak256("scaas/zether/sigma-bullets/bn254/n64-n64/v2")` (the backed-up Solidity verifier; the Rust prover's legacy `bn254` feature, default off, follows the shared `…/v3` code) |

</details>

Classical Zether runs on BLS12-381 only ([CTR-ZTH-0032](#CTR-ZTH-0032)). BLS12-381 buys security, **not** gas (measured:
it is more expensive than the legacy bn254 line; an earlier "45–60 % cheaper" claim is wrong).

**The canonical encoding is unique.** Coordinates must be `< p` (the precompiles refuse otherwise); BLS points must have
all-zero `pad16`. The prover **never** outputs a non-canonical point; `UA = keccak256(TAG_ZETHER_BLS12381 ‖ encodedY)` relies on that.

**Point checks.**

- bn254: cofactor 1 — on-curve suffices; the precompiles `0x06/0x07` revert on a bad point. Every call to `0x05`,
  `0x06`, `0x07` also requires the exact return size (64 bytes, `modexp` 32), as the BLS12-381 wrappers do: a chain
  without them answers "success, empty", which on the success flag alone would read the zeros left in memory as a
  result (review W-I, 2026-10-19; defence in depth behind `isSupportedOnThisChain`).
- BLS12-381: G1ADD checks **only** on-curve; G1MSM also checks the subgroup. The verifier feeds **every** externally
  received point into its one G1MSM ([§9.1](#merged-check)), so the subgroup check is implicit. The registry forces the
  key `Y` through a G1MSM with k=1 at registration.
- `D_out ≠ O` (if `O`, then `C_out = [v]G` reveals `v`). `Y ≠ O` for every key. `Y_from ≠ Y_to` (no self-transfer).

## 4. NUMS generators

The verifier **computes** the generators in its constructor (not hard-coded) and writes the blob into a data contract
(SSTORE2, read with `extcodecopy` at verification). Anyone can recompute them from this specification ⇒ verifiable
nothing-up-my-sleeve. List: `Hb` (Pedersen blinding, label `"h"`), `U` (inner product, label `"U"`), `G_i` (label
`"G"`), `H_i` (label `"H"`), `i = 0..63`. Both Bulletproofs (`n = 64`) use all of `G_0..G_63`, `H_0..H_63` (the library
still accepts `n = 32` and then uses the **prefix** `G_0..G_31`, `H_0..H_31`; no op uses it any more). `h` and `U` use
`index = 0`. **Case matters:** `Hb` is `"h"` (0x68), `H_i` is `"H"` (0x48) — using `"H"` for `Hb` makes `Hb == H_0` and
breaks every proof. **Blob** (fixed order): `Hb ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63` = 130 points (bn254 8,320 B; BLS
16,640 B).

bn254 — try-and-increment:

```
msg(label, index) = "SCAAS-ZETHER-GEN-BN254-V1" ‖ u8(len(label)) ‖ label ‖ be4(index)
mapToG1(prefix):
  for ctr = 0, 1, 2, …:
    x   = uint256(keccak256(prefix ‖ be4(ctr))) mod p
    rhs = (x^3 + 3) mod p
    y   = rhs^((p+1)/4) mod p
    if y*y mod p == rhs:
        if y is odd: y = p - y          // choose the even y
        return (x, y)
gen(label, index) = mapToG1(msg(label, index))
```

BLS12-381 — RFC 9380: `gen(label, index) = hash_to_curve(msg, DST)`, suite **`BLS12381G1_XMD:SHA-256_SSWU_RO_`**, with
`msg = u8(len(label)) ‖ label ‖ be4(index)` and `DST = "SCAAS-ZETHER-GEN-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"`
(Solidity: `HashToCurve.hashToG1` — `expand_message_xmd` + `MAP_FP_TO_G1` ×2 + G1ADD; arkworks:
`MapToCurveBasedHasher<G1Projective, DefaultFieldHasher<Sha256,128>, WBMap<g1::Config>>`). Vectors:
`smartcontracts/evm/test/vectors/zether/generators_bls12381.json` (`generators_bn254.json` beside it is legacy, §20).

## 5. Hash-to-scalar and the Fiat-Shamir transcript

```
hashToScalar(seed: bytes32) = ( uint256(keccak256(seed ‖ 0x02)) · 2^256
                              + uint256(keccak256(seed ‖ 0x03)) ) mod r
```

Transcript (keccak, state one `bytes32 st`):

```
init():               st = keccak256("SCAAS-ZETHER-TRANSCRIPT-V1")
absorb(label, data):  st = keccak256(st ‖ 0x00 ‖ u8(len(label)) ‖ label ‖ be4(len(data)) ‖ data)
challenge(label):     st = keccak256(st ‖ 0x01 ‖ u8(len(label)) ‖ label)
                      return hashToScalar(st)          // == 0 ⇒ the proof is refused
```

**One** transcript for Σ and both Bulletproofs (no detached Σ-Bullets). The statement is absorbed **before** every
prover message (strong Fiat-Shamir, against Frozen Heart). A challenge never travels in the proof — the verifier
recomputes it. Vector: `transcript.json`. The fold challenge `ρ` ([§9.1](#merged-check)) comes from a fork of this
transcript and changes nothing on it.

## 6. ElGamal state and lifecycle

Key: `x ∈ [1, r)`, `Y = [x]G`, `UA = keccak256(TAG_ZETHER_BLS12381 ‖ encodedY)` with `TAG_ZETHER_BLS12381 = keccak256("scaas.ua.zether-bls12381.v1")` (`ZetherTypes.toUA`, [CTR-UA-0022](accounts.md#CTR-UA-0022); the Universal Account form is
[CTR-UA-0016](accounts.md#CTR-UA-0016)). Lifted ElGamal: `(C, D) = ([b]G + [ρ]Y, [ρ]G)` (with `r` for the randomness: `(C, D) = ([b]G + [r]Y, [r]G)`);
homomorphic add/sub on ciphertexts. Decryption: `[b]G = C − [x]D`, then the configurable client BSGS ([CTR-ZTH-0019](#CTR-ZTH-0019)). The wallet keeps
the balance in a **device cache** and checks it with `[b]G == C − [x]D` instead of decrypting again; when the cache is
lost and the balance exceeds the device's BSGS bound, `zether-read-balance` (native, up to `2^54`) reads it.

State per `(UA, token)`:

| Slot | Changed by | Role |
|---|---|---|
| `acc = (C, D)` | rollOver (adds pending), debits (transfer/burn) | the **only** source of every proof |
| `pending = (C, D)` | every credit: `mtxShield`, incoming transfers, inner fees | where incoming money waits |
| `accSeq` (uint64) | `+1` per rollOver that does work | **in the statement**; the contract `require(accSeq == provedAccSeq)` before verification |
| `pendingSeq` (uint64) | `+1` per credit | tells the client there is new money |
| `lastRolledPendingSeq` | rollOver | the no-op rule |
| `sendCounter` (uint64) | `+1` per successful debit | **in the statement**; anti-replay of proofs; client PRF for `s` |
| `mode` | `mtxSetRollOverMode` (owner signature) | `PUBLIC` (default) / `OWNER_ONLY` |

A new account has `acc = pending = (O, O)`, every counter `0`, `mode = PUBLIC`.

How value moves between the two slots:

```mermaid
flowchart LR
    SH["mtxShield:<br/>public units in"] -->|"pending.C += amount G<br/>pendingSeq++"| P["pending"]
    IN["incoming transfer,<br/>inner fee"] -->|"credit, pendingSeq++"| P
    P -->|"rollOver:<br/>acc += pending, accSeq++"| A["acc<br/>(source of every proof)"]
    A -->|"transfer: proof over acc,<br/>sendCounter++"| R["recipient pending"]
    A -->|"mtxUnshield:<br/>acc -= amount + fee"| U["underlying paid<br/>to recipient"]
```

<a id="no-epoch"></a>
<a id="CTR-ZTH-0003"></a>**CTR-ZTH-0003** — **No epochs.** `IZetherVerifier.verifyTransfer` / `IZetherBurnVerifier.verifyBurn` take the full
`statement` instead of `(payload, epoch)`; per-account state is read with `accountState(UA)` (there is no
`simulateAccounts(encodedY, epoch)`).

- **mtxShield(toUA, amount):** `pending.C += [amount]G` (D unchanged; the amount is public), `pendingSeq++`. `Y` is resolved from
  the registry by the UA id (the Zether key is the UA, [CTR-UA-0030](accounts.md#CTR-UA-0016)). It moves
  `amount·shieldScale` public units of this token from the caller **to `SHIELD_POOL`** ([CTR-ZTH-0035](#CTR-ZTH-0035),
  [CTR-ZTH-0051](#CTR-ZTH-0051)); nothing is burned.

<a id="CTR-ZTH-0035"></a>**CTR-ZTH-0035** — **`mtxShield` draws from the caller's public balance** (owner):
`mtxShield(toUA, amount)` (signed: the named entry `mtxShield(Envelope, toUA, amount, sig)`, struct `Shield`, typed-signing C3) always moves `amount · shieldScale` public Zether units from `_msgSender()` to `SHIELD_POOL` (since
plan 5h; earlier it burned them) and adds `amount` to `totalShielded`, instead of pulling the underlying a second time — one path
for every Zether token. The escrow invariant (`underlying held ≥ totalSupply()`, with the pool counted in `totalSupply()`,
[CTR-ZTH-0044](#CTR-ZTH-0044)) is unchanged by construction: the underlying is already held for those public units. A holder of an outside underlying wraps, then
funds — two direct calls, or one gasless `mtxBatch` of `mtxExecute(wrap)` and `mtxExecute(mtxShield)`; an EOA holding a
SCaaS underlying wraps by signature (`mtxWrap`, [CTR-TOK-0020](token-wrappers.md#CTR-TOK-0020)), then funds. Without it, an
EOA holding a SCaaS underlying could not shield at all (it cannot approve, [CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001)).
A UA shields from its UA balance through `uaExecute(mtxShield)` ([CTR-ZTH-0051](#CTR-ZTH-0051); the `mtxShield` part BUILT in UA-6 Task 4, the other self-calls BUILT, UA-5c: `test/zether/ZetherUA5c.t.sol`).
- **transfer:** the sender proves over `acc`. Effect:

```
acc_f.C   = acc_f.C − C_deb − [fee]G         acc_f.D   = acc_f.D − D_out
pend_t.C += C_out                             pend_t.D += D_out           pendingSeq_t++
totalShielded −= fee;  SHIELD_POOL → beneficiary's public UA-ledger balance: fee·shieldScale   (if fee > 0; plan 5h D19)
sendCounter_f++
```

- **mtxUnshield(amount, recipient):** `acc_f.C −= [amount + fee]G`, fee as above, `sendCounter_f++`, pays the underlying to
  `recipient`.
- **rollOver:** `acc += pending; pending = (O,O); accSeq++; lastRolledPendingSeq = pendingSeq` (in short:
  `acc += pending; pending = 0; accSeq += 1`). It runs only when
  `pendingSeq > lastRolledPendingSeq`; otherwise it is a **silent no-op** (anti-DoS).

<a id="rollover"></a>Two modes (`enum RollOverMode { PUBLIC, OWNER_ONLY }`, `mtxSetRollOverMode` signed; names per
[CTR-ZTH-0045](#CTR-ZTH-0045), signed through the base, [CTR-MTX-0021](metatx.md#CTR-MTX-0021)):

- `PUBLIC` (default; retail, loyalty, low-risk): anyone may call `mtxRollOver(UA)` / `mtxRollOverBatch(UA[])` without a
  signature. `mtxRollOverBatch` skips `OWNER_ONLY` items only (an unregistered one is a silent no-op).
- `OWNER_ONLY` (treasury, B2B high value): `mtxRollOver` reverts `RollOverOwnerOnly`; only `mtxRollOverSigned(UA,
  expectedPendingSeq, validUntilBlock, sig)` — `block.number ≤ validUntilBlock`, `lastRolledPendingSeq <
  expectedPendingSeq ≤ pendingSeq`, signed by the account's own key (Schnorr by `x` through `requireAuthorized`, purpose `zether-owner`, [registry](#registry)) over
  the typed `ZetherRollOver(bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock)` in the token's own domain (typed-signing C3, TS-D19; `ownerSig` is a `UASig` whose `signature` is the Schnorr). Until C3 the message was `keccak256(abi.encode(keccak256("ZETHER_ROLLOVER_V1"), chainid, chainUid, token, UA, accSeq, expectedPendingSeq, validUntilBlock))` (the chain, the token and the UA are now in the domain and the struct).
- `mtxRollOverSigned` also works for `PUBLIC` accounts.
- The owner ops (`mtxRollOverSigned`, `mtxSetRollOverMode`) accept a registered Zether UA (`kindOf == 0x0141`) only: any other kind or an unregistered id reverts `AccountNotRegistered(ua)` before `requireAuthorized`, even with a valid signature (owner ruling 2026-10-20; `test_ownerOpsZetherUaOnly`).
- `mtxSetRollOverMode(UA, mode, validUntilBlock, sig)`: digest
  `keccak256(abi.encode(keccak256("ZETHER_SET_ROLLOVER_MODE_V1"), chainid, chainUid, token, UA, uint8(mode), modeNonce, validUntilBlock))`,
  `modeNonce++` after every change (no replay of an old signature). `chainUid` is in both digests
  ([CTR-ZTH-0036](#CTR-ZTH-0036)): a re-created chain restarts `modeNonce`, `accSeq` and block numbers, so a captured mode
  or rollover signature would replay without it.

The owner-signed-only rollOver of an earlier design was rejected: the `PUBLIC` default keeps every incoming credit
usable without the owner's key, and `OWNER_ONLY` is chosen per account by risk class (by the client system).

<a id="rollover-signed"></a>
<a id="CTR-ZTH-0016"></a>**CTR-ZTH-0016** — `mtxRollOverSigned` accepts `pendingSeq ≥ expectedPendingSeq` (not `==`): a free
`v = 0` transfer by a griefer cannot kill an `OWNER_ONLY` owner's rollOver. Replay stays blocked because the digest
pins `accSeq`. Test: `test_rollOverSignedSurvivesFrontRunCredit`.

<a id="rollover-signed-new-credit"></a>
<a id="CTR-ZTH-0017"></a>**CTR-ZTH-0017** — `mtxRollOverSigned` also requires `expectedPendingSeq > lastRolledPendingSeq`: a
signature that names no new credit would be a no-op that does not raise `accSeq`, would live until the next credit,
and anyone could use it to force a rollOver and kill the owner's in-flight proof. Now every accepted signature performs
a real rollOver ⇒ single use (`test_rollOverSignedWithoutNewCreditIsRejected`).

**Typed owner ops (typed-signing C3, TS-D19; controller calls, owner may override).** `mtxRollOverSigned` and `mtxSetRollOverMode` are signed as `ZetherRollOver` and `ZetherSetRollOverMode` under the token's domain, so a wallet shows the account, sequence and mode instead of a hash; `ownerSig` is a `UASig` (purpose `zether-owner`, the Schnorr in `signature`). Rules above unchanged (`pendingSeq ≥ expectedPendingSeq`, `expectedPendingSeq > lastRolledPendingSeq`, Zether UA only). Tests `test_zetherOwnerRollOverTyped`, `test_zetherSetRollOverModeTyped`, `test_typedOpsVectors_ZetherRollOver` / `_ZetherSetRollOverMode`; the typed `UAUnauthorized` reverts are pinned. `ZetherProver` `ownerAuth` returns the raw `R‖z` as `sig`.

**Race.** Transfer/burn **never** merge pending by themselves. A credit that arrives while a proof is being built
changes only `pending` ⇒ the proof stays valid. Only rollOver changes `accSeq`; a proof built on an old `accSeq` is
refused **before** verification (`StaleAccSeq`, cheap). With `OWNER_ONLY` nobody but the owner bumps `accSeq`, and an
inserted credit cannot kill the owner's `mtxRollOverSigned`. With `PUBLIC` the grief **costs only gas**: a registered
account with balance 0 can still prove a `v = 0` transfer (a valid proof, the amount hidden ⇒ not blockable on chain)
and then call `mtxRollOver` ⇒ a wallet that needs stable proofs while targeted switches to `OWNER_ONLY`. Wallet
rule: never hold a signed rollOver while a transfer is in flight; short `validUntilBlock` (≈ 50 blocks).

<a id="CTR-ZTH-0031"></a>**CTR-ZTH-0031** — *Open (owner contingency, never ruled).* If rollOver griefing spreads, a
fallback is to accept a stale `accSeq` for **credits only** (a debit proof stays bound to the exact `accSeq`). It is a
protocol change that needs its own cryptographic review; epochs are not the fallback.

## <a id="statement-byte-layout"></a>7. Statement (byte layout)

The token **builds** the statement from storage + payload; the prover builds exactly the same. `P` = the bytes of one
point. Header (common to every op, `chainUid` at offset 96, [CTR-ZTH-0036](#CTR-ZTH-0036); the verifier reads `fee` at 288 and `amount` at 352). **512 bytes** under the `…/v3` `proofSystemId` (review C0-9, controller proposal 2026-10-27, owner may override: + `validUntilBlock`; P3b: 480 with `salt` and `memoHash`, `…/v2`; P3: 416); every payload starts `be32(provedAccSeq) ‖ be32(provedSendCounter) ‖ be32(validUntilBlock)`, both transfer payloads carry `salt(16)` right after it, and a commit-reveal payload appends `memo` after the legs:

| Offset | Len | Field |
|---|---|---|
| 0 | 32 | `opTag` — transfer: `keccak256("SCAAS-ZETHER-OP-TRANSFER-V1")`, burn: `keccak256("SCAAS-ZETHER-OP-BURN-V1")`; the pool deposit's transfer leg (multi format): `keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH")` or `…/BUNDLE` by the token's disclosure mode (§23, BUILT) |
| 32 | 32 | `proofSystemId` |
| 64 | 32 | `chainId` |
| 96 | 32 | `chainUid` (the token's `chainUid()`, [CTR-ZTH-0036](#CTR-ZTH-0036)) |
| 128 | 32 | token address (12 zero bytes ‖ 20 bytes) |
| 160 | 32 | `bindingTag` — `keccak256("ZTX_V1_DIRECT")` or `keccak256("ZTX_V1_RELAYED")` |
| 192 | 32 | `envelopeBinding` (header word 6) — DIRECT: 0, except a direct `mtxUnshieldUnwrap`, where it is `unwrapBinding(u, minOut)` (`keccak256(abi.encode(keccak256("SCAAS-ZETHER-UNWRAP-V1"), u, minOut))`, [CTR-ZTH-0034](#CTR-ZTH-0034)); RELAYED: the [envelope binding](#envelope-binding) (the UA envelope's under `uaExecute`, [CTR-ZTH-0051](#CTR-ZTH-0051)); the pool deposit's transfer leg: DIRECT with the deposit's statement digest `D` ([CTR-ZTH-0006](#CTR-ZTH-0006)) |
| 224 | 32 | `sendCounter` |
| 256 | 32 | `accSeq` |
| 288 | 32 | `fee` (inner fee, shielded units) |
| 320 | 32 | `beneficiary` (UA receiving the fee; 0 if none) |
| 352 | 32 | `amount` (burn; transfer = 0) |
| 384 | 32 | `recipient` (header word 12; burn: 12 zero bytes ‖ address, or a derived SIGNING UA id, [CTR-ZTH-0051](#CTR-ZTH-0051); transfer = 0) |
| 416 | 32 | `salt` — 16 zero bytes ‖ the build salt of [CTR-ZTH-0030](#CTR-ZTH-0030) (burn = 0; offsets 416/448: controller ruling, pending the owner) |
| 448 | 32 | `memoHash` — `keccak256(memo)` on commit-reveal ([CTR-ZTH-0050](#CTR-ZTH-0050)), else 0 |
| 480 | 32 | `validUntilBlock` — the payload's word 2, every op ([expiry](#valid-until)) |

The prover takes `chainId` and `validUntilBlock` below 2^64 and refuses a statement with either word above (`word does not
fit uint64`); this is a prover rule, not consensus: the contract's words are `uint256`.

<a id="valid-until"></a>**Expiry (part of [CTR-ZTH-0003](#CTR-ZTH-0003)): every Zether debit carries `validUntilBlock`; the token refuses it once
`block.number > validUntilBlock` (`TransferExpired(uint256 validUntilBlock)`)** (review C0-9, controller proposal (1) under
the owner's C0-1 ruling of 2026-10-27, the same `…/v3` bump: the PQZ header's rule). Single and multi-recipient transfers and the unshield (every
debit statement, as PQZ binds it on every path), direct and relayed, and the statement views (`ZetherStatements`), checked
in the cheap pre-checks before the verifier. The word is the payload's word 2 and the statement header's word 15, so the
proof binds it: a relayer can neither extend nor drop it. Before it a direct-path proof that became public (mempool, a
reverted transaction's calldata) stayed valid until `accSeq` / `sendCounter` moved, and anyone could submit it later.
Wallets set it a short horizon ahead (the PQZ client's value); `type(uint64).max` restores the old bearer behaviour.

<a id="CTR-ZTH-0036"></a>**CTR-ZTH-0036** — **Every chain-bound Zether digest carries `chainUid` beside `chainid`** (owner):
the statement header (above), the envelope binding ([CTR-ZTH-0006](#CTR-ZTH-0006)), the disclosure challenge
([disclosure](#disclosure)), the rollover digest `ZETHER_ROLLOVER_V1` and the mode digest
`ZETHER_SET_ROLLOVER_MODE_V1` ([rollover](#rollover)) and `entryRef` (`SCAAS-ZETHER-ENTRY-V1`). `chainUid` is the
implementation's constructor immutable, exposed as `chainUid()` and equal to the chain's `chain_uid`
([CTR-GEN-0005](README.md#CTR-GEN-0005); derived from the genesis hash and the chain id from 2026-12-02, BUILT).

Without it a re-created chain restarts `modeNonce`, `accSeq`, `sendCounter` and
block numbers, so a captured mode or rollover signature, a proof or a disclosure would verify there; `entryRef` gains
it so that references never collide across chains (client reconciliation still keys by `(chain_key, entryRef)`). The
UA registry (target) takes `chainUid` as a constructor immutable (its `UAAuth` domain salt; its PoP challenge carries no chain since
UA-8); because it checks raw digests, every caller's digest carries `chainUid` itself. **Built (P3)** for every token-side digest and
the prover (which also mixes `chainUid` into its `s`); the vectors are regenerated. The UA registry has it since UA-3 (the `UAAuth` domain salt; the registration PoP itself became portable in UA-8 and carries no chain, [CTR-UA-0007](accounts.md#CTR-UA-0007)).

Points:

- **transfer:** `Y_f ‖ Y_t ‖ Y_a ‖ C_acc ‖ D_acc ‖ C_out ‖ D_out ‖ C_deb ‖ C_aud` (9P). `Y_a` = the token's auditor key,
  `O` when off; when off `C_aud` **must** be `O`; when on, neither `Y_f` nor `Y_t` is `Y_a` (`AuditorKeyAsParty()`, review
  C0-1, the Zether twin of PQZ F-4).
- **burn:** `Y_f ‖ C_acc ‖ D_acc` (3P).

The transfer layout above is the single-recipient format (`mtxConfidentialTransferSingle`); the multi-recipient statement is
in [Multi-recipient transfer](#multi-recipient).

`fee = confidentialFee()` if `beneficiary ≠ 0`, else `0` (a fixed fee per token, never a function of `v`). Since plan 5h the beneficiary
fee is **not** a confidential credit (before, the effect was `pend_ben.C += [fee]G`, `pendingSeq_ben++`): the library returns the `fee` it debited from `totalShielded` and the token pays exactly that
from `SHIELD_POOL` to the beneficiary's public balance (spendable at once, visible on `UATransfer` for a derived UA); the
beneficiary is any UA under an unshield's recipient rule ([CTR-ZTH-0005](#CTR-ZTH-0005)'s Change of 2026-12-08, built
`45ace4a1b`). The relation is unchanged (`fee` was already public in the statement). This is the
`txFee` of [CTR-PQZ-0006](pq-zero-knowledge.md#CTR-PQZ-0006). The multi-recipient format adds the sender's per-leg
**`decoyFee`** `d` (owner 2026-10-20, as PQZ op 7; built in the 5h final fix wave): there `fee = txFee + M · d` (§ CTR-ZTH-0037);
the single format never pays one.

## 8. Σ-protocol

### 8.1 Transfer

Witness: `x, v, s, b' = b − v − fee, γ_v, γ_b`. Bulletproof commitments: `V_v = [v]G + [γ_v]Hb`, `V_b = [b']G +
[γ_b]Hb`. The prover builds `C_out = [v]G + [s]Y_t`, `D_out = [s]G`, `C_deb = [v]G + [s]Y_f`, `C_aud = [v]G + [s]Y_a`
(shared `s`; `O` when the auditor is off). Nonces `k_x, k_v, k_s, k_b, k_gv, k_gb` are **hedged** — a repeated nonce reveals `x`.
Derivation (prover, not consensus; `clients/zether-prover/src/nonce.rs`; the proof bytes in the vectors depend on it):
`seed = SHA-512("ZETHER-NONCE-v1" ‖ be8(len(secrets)) ‖ secrets ‖ rng32)`, `rng32` 32 bytes from the CSPRNG, and
`k_i = SHA-512(seed ‖ be8(i))` read big-endian mod r, for `i = 1, 2, …` in draw order. Here `secrets` = the 32-byte
encodings of `x, v, s, b', γ_v, γ_b` ‖ the statement bytes of §7 (header, then the 9 points); the draw order is
`k_x, k_v, k_s, k_b, k_gv, k_gb`, then from the same seed the Bulletproof of `v` and then that of `b'`, each drawing
`α, ρ, τ1, τ2`, then `s_L` and `s_R` (n each). `γ_v, γ_b` are drawn before, in that order, from their own seed with
`secrets` = `x` ‖ the statement bytes.

```
A_y   = [k_x]G
A_D   = [k_s]G
A_out = [k_v]G + [k_s]Y_t
A_deb = [k_v]G + [k_s]Y_f
A_bal = [k_b]G + [k_x](D_acc − D_out)
A_aud = [k_v]G + [k_s]Y_a          (O if the auditor is off)
A_Vv  = [k_v]G + [k_gv]Hb
A_Vb  = [k_b]G + [k_gb]Hb

T.init(); T.absorb("statement", statement)
T.absorb("sigma.commit", V_v ‖ V_b ‖ A_y ‖ A_D ‖ A_out ‖ A_deb ‖ A_bal ‖ A_aud ‖ A_Vv ‖ A_Vb)
c = T.challenge("sigma.c")
z_x = k_x + c·x   z_v = k_v + c·v   z_s = k_s + c·s
z_b = k_b + c·b'  z_gv = k_gv + c·γ_v  z_gb = k_gb + c·γ_b        (mod r)
```

Verifier — each line must equal `O`; all of them are folded into one MSM ([§9.1](#merged-check)):

```
E1  [z_x]G − [c]Y_f − A_y
E2  [z_s]G − [c]D_out − A_D
E3  [z_v]G + [z_s]Y_t − [c]C_out − A_out
E4  [z_v]G + [z_s]Y_f − [c]C_deb − A_deb
E5  [z_b + c·fee]G + [z_x]D_acc − [z_x]D_out − [c]C_acc + [c]C_deb − A_bal
E6  [z_v]G + [z_s]Y_a − [c]C_aud − A_aud               (only when the auditor is on; off ⇒ A_aud == O)
E7  [z_v]G + [z_gv]Hb − [c]V_v − A_Vv
E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
```

E5 is `T = C_acc − C_deb − [fee]G = [b']G + [x](D_acc − D_out)`, a congruence mod `r`: the verifier does not range-check the
header's `fee`, so the precondition is the token's, `fee < 2^64` before it builds the header, with every balance `≤ 2^54`. E7/E8 share `z_v`, `z_b` with E3/E4/E5 — that is the
Σ-Bullets link; removing E7 or E8 prints money.

### <a id="burn"></a>8.2 Burn

Witness `x, b' = b − amount − fee, γ_b`; `V_b = [b']G + [γ_b]Hb`.

```
A_y = [k_x]G      A_bal = [k_b]G + [k_x]D_acc      A_Vb = [k_b]G + [k_gb]Hb
T.init(); T.absorb("statement", statement)
T.absorb("sigma.commit", V_b ‖ A_y ‖ A_bal ‖ A_Vb)
c = T.challenge("sigma.c")
z_x = k_x + c·x   z_b = k_b + c·b'   z_gb = k_gb + c·γ_b

E1  [z_x]G − [c]Y_f − A_y
E5  [z_b + c·(amount + fee)]G + [z_x]D_acc − [c]C_acc − A_bal
E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
```

`recipient` and `amount` are in the statement ⇒ a relayer cannot change where a burn pays out. E5 is a congruence mod `r` here
too, and the verifier does not range-check `amount` or `fee`: the token bounds `fee < 2^64` and `0 < amount ≤ maxShielded ≤
2^54` before it builds the header.

## 9. Bulletproofs — exactly two range statements

Transfer: `BP(n=64, V_v)` then `BP(n=64, V_b)`, **in the same transcript**, right after `c`. Burn: only `BP(n=64,
V_b)`. `k = log2(n) = 6`. `be4(n)` in `"bp.AS"` is still absorbed, so the two BPs differ only by their position in the
transcript. `y^n = (1, y, …, y^{n-1})`, `2^n = (1, 2, …, 2^{n-1})`.

Prover:

```
a_L = bits of value (LSB first, a_L[i] = (value >> i) & 1);  a_R = a_L − 1^n
α, ρ, τ1, τ2, s_L[n], s_R[n] ← hedged random
A = [α]Hb + Σ[a_L[i]]G_i + Σ[a_R[i]]H_i
S = [ρ]Hb + Σ[s_L[i]]G_i + Σ[s_R[i]]H_i
T.absorb("bp.AS", be4(n) ‖ A ‖ S);  y = T.challenge("bp.y");  z = T.challenge("bp.z")
l0 = a_L − z·1^n          l1 = s_L
r0 = y^n ∘ (a_R + z·1^n) + z²·2^n      r1 = y^n ∘ s_R
t1 = <l0, r1> + <l1, r0>     t2 = <l1, r1>
T1 = [t1]G + [τ1]Hb      T2 = [t2]G + [τ2]Hb
T.absorb("bp.T", T1 ‖ T2);  x = T.challenge("bp.x")
l = l0 + x·l1;  r = r0 + x·r1;  t̂ = <l, r>
τ_x = τ2·x² + τ1·x + z²·γ;   μ = α + ρ·x
T.absorb("bp.t", be32(τ_x) ‖ be32(μ) ‖ be32(t̂));  w = T.challenge("bp.w")
IPA with a = l, b = r, generators G_i, H'_i = [y^{-i}]H_i, Q = [w]U:
  for j = 1..k (current length m, half h = m/2; lo = [0,h), hi = [h,m)):
    L_j = Σ[a_lo]G_hi + Σ[b_hi]H'_lo + [<a_lo, b_hi>]Q
    R_j = Σ[a_hi]G_lo + Σ[b_lo]H'_hi + [<a_hi, b_lo>]Q
    T.absorb("ipa.LR", L_j ‖ R_j);  u_j = T.challenge("ipa.u")
    a  = a_lo·u_j + a_hi·u_j⁻¹          b  = b_lo·u_j⁻¹ + b_hi·u_j
    G  = [u_j⁻¹]G_lo + [u_j]G_hi        H' = [u_j]H'_lo + [u_j⁻¹]H'_hi
  final a, b (scalars)
```

Verifier:

```
δ(y,z) = (z − z²)·Σ_{i<n} y^i − z³·(2^n − 1)
s_i = Π_{j=1..k} u_j^{ +1 if bit (k−j) of i is 1, else −1 }        (i ∈ [0,n))

BP-1  [t̂ − δ]G + [τ_x]Hb − [z²]V − [x]T1 − [x²]T2                                  == O
BP-2  A + [x]S + Σ[−z − a·s_i]G_i + Σ[z + y^{-i}·(z²·2^i − b·s_i⁻¹)]H_i
        − [μ]Hb + [w·(t̂ − a·b)]U + Σ[u_j²]L_j + Σ[u_j⁻²]R_j                        == O
```

Every challenge `y, z, x, w, u_j, c` must be `≠ 0`, and `ρ` of §9.1. Every scalar in the proof `< r`. Inverses by Fermat
(`MODEXP 0x05`).

### <a id="merged-check"></a>9.1 The merged check: one MSM

<a id="CTR-ZTH-0053"></a>**CTR-ZTH-0053** — **The verifier folds every equation of a proof into one MSM** (owner 2026-10-31;
built on EVM, the `zether-soroban` verifier starts merged). The prover, the proof bytes, the statement bytes and every
challenge of §5–§9 are unchanged: the equations of §8, §9 and §11 are what is proved, only their check changed.

```
st_c = the transcript state right after c = T.challenge("sigma.c")
ρ    = challenge(absorb(st_c, "fold.proof", proof), "fold.rho")         // the whole proof; == 0 ⇒ refused
Q_0 … Q_{e−1} = the form's equations, each Σ[s_t]P_t, in this order:
  transfer   E1 E2 E3 E4 E5 E6 E7 E8, then BP-1 BP-2 of BP(v), of BP(b')
  multi      E1 E2, (E3_j E6_j E6′_j E7_j)_j, E4 E5 E8, then BP-1 BP-2 of BP(v_1) … BP(v_M), of BP(b')
  burn       E1 E5 E8, then BP-1 BP-2 of BP(b')
accept ⇔ Σ_i [ρ^i]Q_i == O, one G1MSM                                   // auditor off: no E6, no E6′
```

Everything checked outside an equation still runs before it, as written in §7–§9 and §11: lengths, `opTag`, the proof
system id, every scalar `< r`, every challenge `≠ 0`, the `O` and inequality checks, distinct auditor copies.

**Slots.** Terms on one point add mod `r` into one scalar, so a point used twice (`Y_f`, `D_out`, `C_deb`, each `V`, `G`,
`Hb`, all of `G_i`, `H_i`) is one point of the MSM:

| Slot | Point |
|---|---|
| 0, 1, 2 | `G`, `Hb`, `U` |
| 3–66, 67–130 | `G_0..63`, `H_0..63` |
| from 131 | the proof's Σ points in wire order, then the statement's points in order (`be32(M)` left out) |
| after them | for each `BP` in wire order, `A S T1 T2 L_1 R_1 … L_6 R_6` |

| Form | Points of the MSM |
|---|---|
| transfer | 131 + 10 + 9 + 2 · 16 = **182** |
| burn | 131 + 4 + 3 + 16 = **154** |
| multi | 131 + (6 + 5M) + (6 + 4M) + 16(M + 1) = **159 + 25M** (184 at M = 1, 559 at M = 16) |

With the auditor off its `O` points keep their slots (3 on a transfer, `1 + 4M` on a multi-recipient one). The transfer
and burn verifiers fold Σ; the inner-product verifier (`verifyFold`) adds the range proofs and runs the MSM.
`verifyRange` keeps its signature and answer, its two equations folded alone under a `ρ` that hashes `V ‖ proof`.

**Why it is sound.** Five requirements, each with its test in `test/zether/ZetherMsm.t.sol` and
`ZetherMsmDifferential.t.sol`. `runs/2026-11-01-zether-msm-mutation.py` removes one thing per row and shows a test fail:
each equation, each advance of the weight, and the checks the fold added or leans on (`ρ` and the weight `≢ 0`, scalars
`< r`, every point in the MSM, the auditor-off `O` fields, what `ρ` hashes on both entries, both support probes, the
recipient limit). It leaves out two groups: the `≠ 0` checks on
`c, y, z, x, w, u_j`, which no test can reach (each needs a hash output of 0), and the older shape and point checks of §7,
§8 and §11 (lengths, `opTag`, `Y_f ≠ Y_t`, distinct auditor copies), which have their own tests but no mutation row. A
machine review of this section, not an independent audit, is the Source of the CTR-ZTH-0053 register entry.

1. **`ρ` hashes the full statement and the full proof, and nothing the prover chooses depends on it.** The running
   transcript absorbs no `z_*` and neither `a` nor `b`, so its final state does **not** bind the whole proof: a weight read
   off it is known before those scalars are chosen. `z_gv + δ` and `z_gb − δ/ρ` then break E7 and E8 by opposite terms
   on `Hb`, which cancel, and the proof passes with both equations false. The fork therefore absorbs every proof byte, and
   `st_c` binds the statement. The labels `"fold.proof"`, `"fold.rho"` are used nowhere else and the fork's state is
   dropped, so every existing challenge keeps its value.
2. **Width, non-zero, bound.** `ρ` is one full-width scalar (`hashToScalar`, 512 bits mod `r`, bias `< 2^-250`) and the
   weights are its powers: one hash, nothing to port but a loop. `verifyFold` reduces `ρ` and the first range weight mod
   `r` and refuses either at 0, so every weight is non-zero (`r` is prime). Let
   `R_i` be the value of `Q_i`, all in the prime-order group (3 below), `R_i = [d_i]B`. If not all are `O`, then
   `P(X) = Σ d_i X^i` is a non-zero polynomial of degree `≤ e − 1` with at most `e − 1` roots, and the `d_i` are fixed by
   the statement and proof that `ρ` hashes. One attempt passes with probability `≤ (e − 1)/r + 2^-250`, so `Q` hash queries
   pass with probability `< Q · 2^-247` at the largest form (`M = 16`, `e = 103`, `r > 2^254`): far below the curve's
   ~117–126 bits, on top of each challenge's own soundness error. The tests read the weights from the sum: an equation
   broken alone leaves exactly its power of `ρ`, in every range proof of every form (`test_rangeEquationsAloneRefused_*`).
3. **Which points need a subgroup check: every untrusted one, and on EVM the MSM does it.** EIP-2537: G1ADD (`0x0b`)
   checks encoding and on-curve, "no subgroup check"; G1MSM (`0x0c`) also errors on "on the G1 elliptic curve but not in
   the correct subgroup", every input, and "MSMs and pairings MUST perform a subgroup check"; scalars need not be `< r`.
   The EIP states no exception for a zero scalar, and a skip would be silent, so it was tested: `(0, 2)`, a point of order 3,
   passes `0x0b` and fails `0x0c` with scalar 0 at k = 1 and k = 2, in forge (`test_precompilesOnTheLowOrderPoint`) and on
   the SCaaS testnet's Nethermind 2.2.0 (read-only `eth_call`, 2026-11-01). So:
   - **Every untrusted point is in the input, and stays there.** A slot is never dropped for a zero scalar: `z_x = 0`
     gives `D_acc` the scalar 0. Each point of each form moved out of the subgroup reverts (`test_every*PointReachesTheMsm`).
   - **No component can cancel.** A bad input fails the whole call before any sum, so `T` on one equation and `−T` on
     another never meet (`test_lowOrderPairAcrossEquationsRefused`).
   - **A point used twice.** One slot, `[a]P + [b]P = [(a + b) mod r]P`, which holds on the subgroup only: the check is what
     makes the merge exact.
   - **A point also used outside the MSM.** `_isZero` and the byte comparisons (`Y_f ≠ Y_t`, distinct auditor copies) read
     raw bytes before the MSM; equal bytes mean equal points because the MSM refuses every non-canonical encoding, and a
     point refused there refuses the call. The token's G1ADD and G1SUB run after the verdict, on statement points that passed
     the MSM.
   - **Off EVM.** Without an explicit subgroup check on every untrusted point, a 3-torsion component survives with
     constant probability (always on a weight-1 slot carrying −1, about 1/3 for a cancelling pair); check every point before
     folding.
   - **The precondition is probed.** `isSupportedOnThisChain` requires `G1MSM((0, 2) ‖ 1)` and
     `G1MSM(G ‖ 1 ‖ (0, 2) ‖ 0)` to fail, so a token's `initialize` refuses a chain whose G1MSM skips the check
     (`test_supportProbeRefusesMsmWithoutSubgroupCheck`; the vectors are in
     [networks/evm.md](../networks/evm.md#3-precompiles)). Each call is capped: both fail on every compliant chain, a failed
     precompile burns all it is sent, and `ZetherLib.init` reads an out-of-gas probe as an unsupported chain. A failure must
     mean a refusal, not out of gas, so two valid G1MSM calls of the same shape run first under the same cap and must answer
     the expected point, and the function answers false if too little gas is left for both probes.
4. **Shared generators add mod `r`.** Every term enters by one line, `f[slot] = addmod(f[slot], mulmod(w, s, r), r)`:
   both opcodes are exact past 256 bits (`r` < 2^255 also keeps a port's plain addition from overflowing). Honest proofs
   pass only if every slot is exact, and `test_sharedGeneratorsAddModR` wraps each shared slot past `r`.
5. **Same verdicts, up to the bound of 2.** Old accepts ⇒ new accepts, unless `ρ = 0` (`1/r`); new accepts ⇒ old accepts,
   up to 2. The **form** of a refusal differs: every point now reaches the one MSM, so a bad point reverts `BadPoint` where
   the per-equation verifier could answer `false` at an earlier equation, and the token surfaces that instead of
   `ProofRejected`. Not a new cost: a proof that passed the earlier equations already reached the point, and
   [CTR-ZTH-0015](#CTR-ZTH-0015) still holds. The reverse never occurs on the corpus. The old verifier is kept in
   `legacy/zether-msm/`; `ZetherMsmDifferential.t.sol` runs both on the vectors and on every point, scalar, header word
   and length mutated. A revert of the merged verifier counts as a refusal only as `BadPoint`, and a row holding only valid
   points may not revert at all, because 0x0c out of gas also surfaces as `BadPoint`.

<a id="zether-msm-psid"></a>**`proofSystemId` stays `…/v3`** (controller call, owner may override,
[decisions.md](../decisions.md)): it names the format and the relation, both unchanged, and a proof valid under one
verifier is valid under the other up to the bound above. A new id would change word 1 of every statement, so the
statement bytes, the vectors and the prover, which this change leaves alone.

**Release.** New verifier code is a new verifier set, hence a new env version and release on a chain that has the old one
([CTR-ZTH-0020](#CTR-ZTH-0020)). Every chain is test-only: the SCaaS testnet gets it at its next reset, no migration code.

## 10. Proof wire format

Points as above (P bytes), scalars 32 bytes BE. No length fields, no challenges. Inside `BP(n)` every point precedes
every scalar; the transcript absorption order **differs** from the byte order (`τ_x ‖ μ ‖ t̂` are absorbed before `L_1 ‖
R_1`) — the verifier reads by offset, not sequentially.

```
BP(n) = A ‖ S ‖ T1 ‖ T2 ‖ L_1 ‖ R_1 ‖ … ‖ L_k ‖ R_k ‖ τ_x ‖ μ ‖ t̂ ‖ a ‖ b        ((4+2k)P + 160)

transfer = V_v ‖ V_b ‖ A_y ‖ A_D ‖ A_out ‖ A_deb ‖ A_bal ‖ A_aud ‖ A_Vv ‖ A_Vb
         ‖ z_x ‖ z_v ‖ z_s ‖ z_b ‖ z_gv ‖ z_gb
         ‖ BP(64) ‖ BP(64)                         = 42P + 512   (bn254 3,200 B; BLS 5,888 B)

burn     = V_b ‖ A_y ‖ A_bal ‖ A_Vb ‖ z_x ‖ z_b ‖ z_gb ‖ BP(64)
                                                   = 20P + 256   (bn254 1,536 B; BLS 2,816 B)
```

Payload (calldata for the token, from which the statement takes its points):

```
transfer payload = be32(provedAccSeq) ‖ be32(provedSendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ Y_f ‖ Y_t ‖ C_out ‖ D_out ‖ C_deb ‖ C_aud   (112 + 6P)
burn payload     = be32(provedAccSeq) ‖ be32(provedSendCounter) ‖ be32(validUntilBlock) ‖ Y_f                                       (96 + P)
```

## 11. Multi-recipient transfer

<a id="multi-recipient"></a>
<a id="CTR-ZTH-0037"></a>**CTR-ZTH-0037** — **One transfer, `M ≥ 1` recipients, one proof; `mtxConfidentialTransfer` is the
multi-recipient transfer** (explicit parameters since typed-signing C3: `ZetherSingle` `{accSeq, sendCounter, validUntilBlock, salt, beneficiaryUA, yFrom, yTo, cOut, dOut, cDeb, cAud}`, `ZetherMulti` `{accSeq, sendCounter, validUntilBlock, salt, beneficiaryUA, decoyFee, yFrom, dOut, cDeb, ZetherLeg[] legs, sealedMemo}`, `ZetherBurn`, each point a `G1 {x0, x1, y0, y1}` whose `abi.encode` is its 128 bytes, so `ZetherLib` assembles the statement and the stored record from the struct with no packed payload in between; byte equality against the packed code on every prover row: `test_zetherTransferExplicitStatementBytes`, `test_zetherTransferStoredBytesUnchanged`, `zether-cross`; the ciphertext and `R` stay in contract state; owner; the post-quantum form is PQZ op 7 `R_TXM`,
[pq-zero-knowledge CTR-PQZ-0025 / CTR-PQZ-0026](pq-zero-knowledge.md#CTR-PQZ-0025)). The sender may add randomly chosen decoy recipients that receive an encryption of 0
and so hide the real one; sender anonymity (a ring) is not wanted and the sender stays public. **One shared `s`** serves
every recipient: handing `s` to a checker opens every leg of that transfer, decoys included (accepted; the per-leg
opening without `s` is [`SENDER_CP`](#CTR-ZTH-0040)). **Every auditor copy has its own randomness `t_j`** (review C0-1,
P0; owner ruling 2026-10-27 option (ii), `…/v3`): with one `s` for the auditor copies too, `C_aud_j − C_aud_k = [v_j −
v_k]G` was public — decoys had byte-identical `C_aud`, the real leg was the odd one out, its amount a 64-bit discrete
log, and one known amount gave `[s]Y_a` and so every `[v_j]G` (receiver anonymity and amount confidentiality lost,
`AUDITOR` opened more than one leg). Option (i), public per-leg coefficients `h_j` under the one `s`, is broken the same
way (`h_k·C_aud_j − h_j·C_aud_k = [h_k·v_j − h_j·v_k]G`; every single-`s` scheme with public per-leg coefficients
leaks) and was not taken. `C_out_j` (distinct keys) and `C_deb` are unaffected. With the auditor on, neither the
sender nor a recipient is the auditor key (`Y_f ≠ Y_a`, every `Y_tj ≠ Y_a`, else `AuditorKeyAsParty()`, before the
verifier and in the statement views; both formats). The multi-recipient transfer has two entries by storage, `mtxConfidentialTransfer` (the mode's default) and `mtxConfidentialTransferCompact` ([CTR-ZTH-0038](#CTR-ZTH-0038); the third, `…NoBundle`, is retired: review C0-3, owner ruling 2026-10-27); the single-recipient format above is kept unchanged (same payload, statement, proof, proof system id and full-record storage) under the name `mtxConfidentialTransferSingle`. The statement header is the common header of [Statement](#statement-byte-layout) (with `chainUid`).

**Relation and proof.** Witness: `x, s, v_1..v_M, t_1..t_M, b' = b − Σv_j − fee, γ_vj, γ_b` (`t_j` only with the
auditor on). Ciphertexts (shared `s`, shared `D_out = [s]G`; the auditor copy of leg `j` under its own `t_j`,
[CTR-ZTH-0030](#CTR-ZTH-0030)):

```text
C_out_j = [v_j]G + [s]Y_tj        C_aud_j = [v_j]G + [t_j]Y_a    D_aud_j = [t_j]G   (both O when the auditor is off)
C_deb   = [V]G + [s]Y_f   with V = Σ v_j            V_vj = [v_j]G + [γ_vj]Hb      V_b = [b']G + [γ_b]Hb
```

The auditor decrypts leg `j` as `C_aud_j − [x_a]D_aud_j = [v_j]G`. Σ commitments (hedged nonces as in the single
format): `A_y = [k_x]G`, `A_D = [k_s]G`, `A_deb = [Σk_vj]G + [k_s]Y_f`, `A_bal = [k_b]G + [k_x](D_acc − D_out)`,
`A_Vb = [k_b]G + [k_gb]Hb`; per `j`: `A_out_j = [k_vj]G + [k_s]Y_tj`, `A_aud_j = [k_vj]G + [k_tj]Y_a`,
`A_Daud_j = [k_tj]G`, `A_Vvj = [k_vj]G + [k_gvj]Hb`. Responses `z_x, z_s, z_b, z_gb`, per `j`: `z_vj, z_gvj, z_tj`.
Auditor off: `A_aud_j = A_Daud_j = O` and `z_tj = 0` (the verifier requires all three, so no proof byte is free;
`test_auditorOffLegFieldsRefused`, on proofs made for the junk they carry).
Auditor on: every `D_aud_j ≠ O` and no two legs share `C_aud` or `D_aud` (a reused `t_j` would publish `[v_j − v_k]G`
again), refused by the verifier (`ProofRejected`), not only never built.
Transcript: `T.absorb("statement", statement)`; `T.absorb("sigma.commit", V_b ‖ A_y ‖ A_D ‖ A_deb ‖ A_bal ‖ A_Vb ‖
(V_vj ‖ A_out_j ‖ A_aud_j ‖ A_Daud_j ‖ A_Vvj)_{j=1..M})`; `c = T.challenge("sigma.c")`; then the range proofs in the
order `v_1 … v_M, b'` with the existing per-proof transcript use.

```text
E1    [z_x]G − [c]Y_f − A_y
E2    [z_s]G − [c]D_out − A_D
E3_j  [z_vj]G + [z_s]Y_tj − [c]C_out_j − A_out_j
E4    [Σ z_vj]G + [z_s]Y_f − [c]C_deb − A_deb
E5    [z_b + c·fee]G + [z_x]D_acc − [z_x]D_out − [c]C_acc + [c]C_deb − A_bal
E6_j  [z_vj]G + [z_tj]Y_a − [c]C_aud_j − A_aud_j           (auditor on for this transfer, D_aud_j ≠ O;
E6′_j [z_tj]G − [c]D_aud_j − A_Daud_j                       off ⇒ every C_aud_j, D_aud_j, A_aud_j, A_Daud_j = O, z_tj = 0)
E7_j  [z_vj]G + [z_gvj]Hb − [c]V_vj − A_Vvj
E8    [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
```

Range proofs: one Bulletproof per `v_j` and one for `b'`, all `n = 64`, the existing single-value proof (no
aggregation). Soundness as [CTR-ZTH-0018](#CTR-ZTH-0018): the only sum of proven values is `a = b' + Σv_j + fee <
(M + 2)·2^64 ≪ r`, so `Σv_j + fee ≤ a` as integers.

**Encoding.**

```text
payload   = be32(provedAccSeq) ‖ be32(provedSendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ be32(M) ‖ be32(decoyFee) ‖ Y_f ‖ D_out ‖ C_deb ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_{j=1..M} [‖ memo]   (176 + 3P + 4P·M [+ 17 + 40·M])
statement = header(opTag) ‖ Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_{j=1..M}   (512 + 6P + 32 + 4P·M)
opTag     = keccak256("SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/" ‖ mode)     mode ∈ {"HASH", "BUNDLE"}   ("NONE" retired, review C0-3)
proof     = V_b ‖ A_y ‖ A_D ‖ A_deb ‖ A_bal ‖ A_Vb ‖ (V_vj ‖ A_out_j ‖ A_aud_j ‖ A_Daud_j ‖ A_Vvj)_j ‖ z_x ‖ z_s ‖ z_b ‖ z_gb ‖
            (z_vj ‖ z_gvj ‖ z_tj)_j ‖ BP(v_1) … BP(v_M) ‖ BP(b')   ((6 + 5M)P + (4 + 3M)·32 + (M + 1)(16P + 160))
```

The mode is in `opTag`, so a relayer cannot switch the mode of a signed proof. `1 ≤ M ≤ MAX_RECIPIENTS = 16`
(`BadRecipientCount`); recipients pairwise distinct, none equal to the sender, all registered (`DuplicateRecipient`,
`SelfTransfer`, `AccountNotRegistered`). The multi-recipient format has its own proof system id, so a single-recipient proof never
matches it; `…/v2` statements and proofs (the shared-`s` auditor copies, the 480-byte header) are refused: the id is
`keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/multi")`. Relaying through the meta-transaction envelope is the generic self-call ([CTR-ZTH-0034](#CTR-ZTH-0034)).

**Decoy fee** (owner 2026-10-20; built in the 5h final fix wave). The payload's `decoyFee` word `d` is the sender's
per-leg fee: `minDecoyFee() ≤ d < 2^64`, else `DecoyFeeOutOfRange(d, minDecoyFee)`; the statement's public `fee` word is
`txFee + M · d` (`txFee = confidentialFee` when a beneficiary is named, else 0; `≥ 2^64` ⇒ `AmountOutOfRange`), so the
proof binds `d` — the statement layout and the relation are unchanged (the fee was already public). `minDecoyFee` is the
token's immutable `ConfidentialConfig.minDecoyFee` (may be 0, the default; `initialize` requires `minDecoyFee < 2^64` and
`confidentialFee + 16 · minDecoyFee` `< 2^64` and `< maxDecryptableShielded`; no chain floor). `ZetherLib.transferMulti`
returns what the debit moved (`Paid {txFee, decoyFee, legs}`) and the token pays exactly that from `SHIELD_POOL`: `txFee`
to the beneficiary's public UA-ledger balance, `d` to **every** leg's (the real recipient included, so it reveals no decoy).
A non-zero `d` adds ≈ 28.7 k gas per leg (the prover's `DECOY_LEG_GAS` = 32 k in its gas check).

**Token.** Checks and order as `mtxConfidentialTransferSingle` (cheap first, `accSeq`/`sendCounter`, `kindOf(from)` is the Zether kind, verify; the proof alone authorizes). Effects: `acc_f −= (C_deb + [fee]G, D_out)`; per `j`
`pending_tj += (C_out_j, D_out)`, `pendingSeq_tj++`; `txFee` to the beneficiary as in the single format and `d` to every leg
(above); `sendCounter_f++` once. `entryRef` as in the single format (one per transfer); recipient `j` is addressed as `(entryRef, j)`.

<a id="storage-modes"></a>
<a id="CTR-ZTH-0038"></a>**CTR-ZTH-0038** — **Two transfer entries; the plain name is the mode's default** (owner 2026-10-08, 2026-10-11; built in P3b; `…NoBundle` retired by owner ruling 2026-10-27, C0-3). `mtxConfidentialTransfer` and `mtxConfidentialTransferCompact`, both `(ZetherMulti t, bytes proof) returns (bytes32 entryRef)` since typed-signing C3 (until then `(bytes payload, bytes proof, UA beneficiary)`); the salt ([CTR-ZTH-0030](#CTR-ZTH-0030)) and the sender memo ([CTR-ZTH-0050](#CTR-ZTH-0050)) are explicit fields of `t` (`salt`, `sealedMemo`), so they are signed and the ABI shape is the same for every entry. The bundle of leg `j` is `B_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` (BLS12-381 640 B per leg; `D_aud_j` since `…/v3`, review C0-1); the record is `R = salt ‖ B_1 ‖ … ‖ B_M`. The single format keeps `B = Y_t ‖ C_out ‖ D_out ‖ C_aud` (its one auditor copy is under `s`, `D_aud = D_out`), so `R` is `16 + 4P` bytes exactly there and `16 + 5P·M` on the multi-recipient format, (the memo, `17 + 40·M`, is a separate value). **Every entry keeps `R` in contract state** (the ciphertext rule, owner ruling 2026-10-21; Zether brought in line by owner ruling 2026-10-27, C0-3): BUNDLE stores `R` inline (`entries[entryRef]`, a `bytes` value); commit-reveal stores `R` by SSTORE2 (the data contract holds `0x00 ‖ R`; `entryPtrs[entryRef]` holds its address, one slot) next to the sender memo (`memos[entryRef]`) and still emits `TransferBundles(entryRef, R)`, so an indexer that keeps `keccak256(R)` as the commitment stays consistent (the stored bytes hash to it). `transferEntry(entryRef)` returns `R` for every form and `transferMemo(entryRef)` the memo; on-chain disclosure reads `R` from state and takes no `bundles` argument. No `proofSystemId` change: the mode is in `opTag` and the statement is unchanged. The `NONE` mode (nothing stored; disclosure from calldata only) and `OP_MULTI_NONE` are gone; a call to the old selector hits the token's unknown-selector path and reverts. A large `M` exceeds the EIP-7825 cap on a transaction's gas limit: the prover takes at most 6 to 8 recipients by form, auditor and direct or relayed (BLS12-381, measured after UA-6: [§19](#gas)) and refuses a larger build against its table of measured gas limits; the contract has no cap. Every entry emits `ConfidentialTransferMulti(from, beneficiary, fee, sendCounter, entryRef, recipients, mode)`; `mode` in the event and the `opTag` names how it is stored:

| Entry | BUNDLE token ([CTR-ZTH-0048](#CTR-ZTH-0048)): stored per transfer | COMPACT token: stored per transfer |
|---|---|---|
| `mtxConfidentialTransfer` | `R` inline (`bytes`; bn254 256 B per leg) — **default**; on-chain disclosure with nothing supplied | `R = salt ‖ B_1 ‖ … ‖ B_M` by SSTORE2 (one pointer slot) + the sender memo (17 + 40·M B, [CTR-ZTH-0050](#CTR-ZTH-0050)) — **default** |
| `mtxConfidentialTransferCompact` | `R` by SSTORE2 + sender memo, as on COMPACT (cheaper in regular gas: [§19](#gas-multi)) | same as `mtxConfidentialTransfer` |
| `mtxConfidentialTransferSingle` | stores `R` with its one leg (`j = 0`), event `ConfidentialTransfer` | reverts `TransferEntryDisabled` (controller ruling, pending the owner) |

Every entry also updates `acc_f`, `pending_tj` and `sendCounter`; the commit-reveal entry also puts `R` in `TransferBundles(entryRef, bundles)` and calldata. The prover and client default to `mtxConfidentialTransfer`; a caller on a BUNDLE token may pick commit-reveal (a smaller regular-gas cost, [§19](#gas-multi)). `s` of one transfer opens only that transfer ([CTR-ZTH-0030](#CTR-ZTH-0030)). Off-chain checking needs no storage. Who can open what under each storage: [who can open what](#who-opens); costs: [gas](#gas). The P3 entry `zetherTransferBundle` is gone (`mtxConfidentialTransfer` was HASH there).

<a id="disclosure-mode"></a>
<a id="CTR-ZTH-0048"></a>**CTR-ZTH-0048** — **`disclosureMode ∈ {BUNDLE, COMPACT}` is chosen at `initialize` and immutable** (owner, 2026-10-11; built in P3b). It is `ConfidentialConfig.disclosureMode` through `OpenFactory` ([CTR-TOK-0025](token-wrappers.md#CTR-TOK-0025)), readable as `disclosureMode()`; an unknown value reverts `BadDisclosureMode`. BUNDLE: every entry of [CTR-ZTH-0038](#CTR-ZTH-0038) is open and `mtxConfidentialTransfer` stores the full record inline. COMPACT: commit-reveal only (`mtxConfidentialTransfer` = `mtxConfidentialTransferCompact`, `R` by SSTORE2); `mtxConfidentialTransferSingle` reverts `TransferEntryDisabled(disclosureMode)`. Both modes keep `R` in state (review C0-3, owner ruling 2026-10-27); there is no third (`NONE`) mode, and any `disclosureMode` above COMPACT, the retired NONE value included, reverts `BadDisclosureMode` at `init`. One implementation per kind serves both modes: COMPACT is a subset of BUNDLE, the modes are config flags and the kinds stay `NORMAL_ZETHER` / `WRAPPED_ZETHER` ([CTR-TOK-0021](token-wrappers.md#CTR-TOK-0021)); separate implementations were rejected and are revisited only if EIP-170 forces smaller bytecode.

<a id="auditor-mode"></a>
<a id="CTR-ZTH-0049"></a>**CTR-ZTH-0049** — **`auditorMode ∈ {NONE, FULL, OPTIONAL}` is chosen at `initialize` and immutable** (owner, 2026-10-11; built in P3b), `ConfidentialConfig.auditorMode` beside `auditorKey` ([CTR-ZTH-0009](#CTR-ZTH-0009)), readable as `auditorMode()`. The rule binds every transfer, single and multi-recipient:

| Mode | `auditorKey` | Each transfer | The auditor reads |
|---|---|---|---|
| NONE | empty | every `C_aud_j = O`, statement `Y_a = O` | nothing |
| FULL | set | every `C_aud_j ≠ O`, `Y_a` = the key; an opt-out reverts `AuditorRequired` | every transfer from token creation; exact balances by bookkeeping (balances start at 0, shield and unshield are public) |
| OPTIONAL | set | all legs in or all out, the sender's choice ([CTR-ZTH-0042](#CTR-ZTH-0042)) | every transfer except the publicly visible opt-outs; balance reconstruction breaks after an opt-out |

The factory and `initialize` refuse FULL or OPTIONAL without a key, NONE with a key and an unknown value (`BadAuditorMode`; the error names `BadAuditorMode`, `AuditorRequired`, `BadDisclosureMode`, `TransferEntryDisabled` are a controller ruling, pending the owner). Reading still needs the leg data: the stored record, or `TransferBundles` / calldata ([who can open what](#who-opens)). One implementation serves the three modes: the token-side difference is a few checks, the E6 check lives in the shared verifier, and an immutable public config gives the same assurance as a separate kind. Built: the NONE refusal of an auditor leg is `AuditorForbidden` (controller ruling, pending the owner).

<a id="auditor-per-transfer"></a>
<a id="CTR-ZTH-0042"></a>**CTR-ZTH-0042** — **Under `auditorMode = OPTIONAL` the sender may leave the auditor out of a transfer**, in both formats (owner; mode: [CTR-ZTH-0049](#CTR-ZTH-0049); built in P3b). Either every `C_aud_j ≠ O` (statement `Y_a` = the token key) or every `C_aud_j = O` (statement `Y_a = O`, E6 skipped); a mix reverts (`AuditorLegsMixed`). `Y_a` is in the statement and the transcript, so a proof made for one choice never verifies under the other. The single format follows the same rule with its one `C_aud`. Owner-accepted consequence: on such a transfer the auditor reads nothing, and the opt-out is publicly visible (`C_aud = O`). NONE forces every `C_aud_j = O`, FULL every `C_aud_j ≠ O`.

<a id="sender-memo"></a>
<a id="CTR-ZTH-0050"></a>**CTR-ZTH-0050** — **Commit-reveal stores a sender memo, so the sender opens its transfer from its seed and contract storage alone** (owner, 2026-10-11; built in P3b; both disclosure modes; no logs, nothing remembered). Next to `R` (kept in state by SSTORE2, review C0-3):

```text
key  = HKDF-SHA256(seed_zether, info = "ZTX/memo/v1" ‖ chainUid ‖ token(20) ‖ fromUA ‖ be32(sendCounter) ‖ salt)   (32 B)
ks   = HKDF-Expand-SHA256(key, info = "ZTX/memo/ks/v1", L = 1 + 40·M)
memo = salt ‖ ((flags ‖ (be8(v_j) ‖ toUA_j)_{j=1..M}) XOR ks)      flags: u8, bit0 = auditor included   (17 + 40·M B)
```

No MAC: a wrong decryption rebuilds a record that differs from the stored `R`. The memo travels in `payload`; `memoHash = keccak256(memo)` is in the statement header ([Statement](#statement-byte-layout)), so the proof covers it and a relayer can neither alter nor drop it; the token checks `|memo| = 17 + 40·M` and that the memo's clear salt is the payload's (`MemoSaltMismatch`: with a stale salt the transfer would not open from storage; controller ruling). The keystream label `"ZTX/memo/ks/v1"` and the `flags` byte are a controller ruling, pending the owner. Only what cannot be recomputed is stored (the sender's choices: amounts, decoys at 0, recipients); `s`, every `t_j` ([CTR-ZTH-0030](#CTR-ZTH-0030)), the memo key and `Y_a` are recomputed. The `flags` byte records the auditor choice, so recovery needs no guessing (it matters under OPTIONAL). The memo is read with `transferMemo(entryRef)` (a separate view; `transferEntry` returns `R`). Size at `M = 1`: the memo's length slot and two data slots (57 B) beside `R`'s data contract of 657 B (BLS12-381; gas: [§19](#gas)). The recipients' keys come from the registry's `keyOf(toUA)` (stored at registration: SSTORE2 of `Y` in the UA registry since UA-3, [§19](#gas); controller ruling, pending the owner). The prover runs the flow below: `openMemo` (`entry` = `transferEntry`, `memo` = `transferMemo`) returns the salt, the flag, the amounts and the recipient UAs, and `recoverTransfer` takes the same two values: `R` carries every `Y_tj`, so no registry key lookup is needed (the old two-step `keys` / `keyOf` flow and the commitment-only entry are gone), and the sender's rebuilt `R` must equal the stored one. The receiver and the auditor read `R` from state too (`transferEntry`, disclosure with `RECEIVER_X` / `AUDITOR`), with no dependence on logs or calldata (review C0-3). Recovery:

```mermaid
flowchart LR
    N["sendCounter(fromUA) on chain"] --> E["entryRef(n), n < sendCounter"]
    E --> T["transferEntry(entryRef) = R,<br/>transferMemo(entryRef) = memo"]
    T --> K["salt (memo, clear) + seed_zether:<br/>s and the memo key"]
    K --> D["decrypt memo: (v_j, toUA_j)"]
    D --> B["rebuild B_j: Y_tj from R,<br/>D_out = [s]G, C_out_j, C_aud_j, D_aud_j = [t_j]G"]
    B --> H{"salt ‖ B_1 ‖ … ‖ B_M<br/>= the stored R?"}
    H -->|yes| O["SENDER_S / SENDER_CP openings"]
```

**PQZ.** The PQZ encryption is already multi-recipient with shared randomness ([CTR-PQZ-0004](pq-zero-knowledge.md#CTR-PQZ-0004)); an extra recipient there costs a full `u ‖ v_j` credit at rollover ([CTR-PQZ-0011](pq-zero-knowledge.md#CTR-PQZ-0011)), and the PQZ multi-recipient proof is op 7's `R_TXM` (BUILT, [CTR-PQZ-0026](pq-zero-knowledge.md#CTR-PQZ-0026)). The storage and auditor modes, the salt and the sender memo carry over ([CTR-PQZ-0023](pq-zero-knowledge.md#CTR-PQZ-0023), [CTR-PQZ-0024](pq-zero-knowledge.md#CTR-PQZ-0024)).

## 12. Meta-transaction envelope and replay protection

<a id="envelope"></a>

<a id="zethermetatx"></a>
<a id="CTR-ZTH-0008"></a>**CTR-ZTH-0008** — **A confidential token is a meta-tx token** (owner: Zether is a child of the
meta-transaction layer, not a parallel branch): Zether is a `ZetherLayer` on `MetaTokenBase`, kinds `NORMAL_ZETHER` /
`WRAPPED_ZETHER` ([CTR-TOK-0021](token-wrappers.md#CTR-TOK-0021)) — nonce, envelope, fee and ticket steps are the base's
([CTR-MTX-0007](metatx.md#CTR-MTX-0007)). Every confidential token is relayable through the same pipeline
([metatx.md](metatx.md)); the post-quantum class follows the same rule ([CTR-PQZ-0015](pq-zero-knowledge.md#CTR-PQZ-0015)). The
envelope (`ZetherMetaTx`, `_executeOp`, `relayed*`) is gone: every Zether entry point is an allowlisted self-call of
`mtxExecute` ([CTR-ZTH-0034](#CTR-ZTH-0034), [CTR-MTX-0019](metatx.md#CTR-MTX-0019)). **Built (P3)**; the old `ZetherToken` with
its `ZetherMetaTx` mixin (own pipeline, envelope ops, salt-less domain) is in `legacy/p3/`, not built.

Three layers:

1. **Envelope:** the 2D nonce `(from, batch) → nonce`, `validUntil`, the EIP-712 signature (`MetaTxLib.METATX_TYPEHASH`,
   domain `("SCaaS ZetherToken", "1", chainId, token, chain_uid)`), a random lane per `entryRef` chosen by the client.
2. **State:** `accSeq` and `sendCounter` in the statement, compared with storage **before** verification.
3. **Binding:** `bindingTag`/`envelopeBinding` in the statement.

<a id="envelope-binding"></a>
<a id="CTR-ZTH-0006"></a>**CTR-ZTH-0006** — **The envelope binding covers every envelope field except `data`** (which
contains the proof — including it would be circular); the EIP-712 signature covers `data`; the binding covers the
envelope's identity `(from, batch, nonce, …)`:

```
envelopeBinding = keccak256(abi.encode(
    keccak256("SCAAS-ZETHER-ENVELOPE-V1"), chainid, chainUid, token,
    m.from, m.batch, m.nonce, m.validUntil, m.mode,
    canonRelayer, m.fee, canonFeeRecipient))        // canon* per MetaTxLib.canon
```

`MetaTransaction` has no `to`/`value` ([CTR-MTX-0015](metatx.md#CTR-MTX-0015)), so the binding carries none; the
binding and statement vectors are regenerated with those of [CTR-ZTH-0036](#CTR-ZTH-0036) (built, P3).

It is part of the statement (`ZTX_V1_RELAYED`); direct calls use `ZTX_V1_DIRECT` with binding 0 (a direct `mtxUnshieldUnwrap`: `unwrapBinding(u, minOut)`, [CTR-ZTH-0034](#CTR-ZTH-0034)). The base computes it
in step 5 of `mtxExecute` (its `_envelopeBinding` hook, which the token implements) and passes it to the self-call
through the transient ticket ([CTR-ZTH-0034](#CTR-ZTH-0034)); a function reads it only while `msg.sender == address(this)` and the ticket is live, else
it proves with binding 0. Consequences:
stripping the proof out of its envelope and calling directly ⇒ the statement carries `ZTX_V1_DIRECT`, binding 0 ⇒ the
transcript differs ⇒ revert; putting the proof into another envelope (other `from`/`batch`/`nonce`/expiry/fee) ⇒ the
binding differs ⇒ revert; another token / another chain ⇒ the header differs ⇒ revert; a replay after execution ⇒
`sendCounter`/`accSeq`/the envelope nonce have advanced ⇒ revert.

**The pool deposit's binding (the Zether anonymity design, overview §2; BUILT, the pool's L2 plan Tasks 2 and 18,
`00ede9496`, `10aa11043`; UNAUDITED).** The transfer leg of `mtxPoolDepositHidden` is proved with `bindingTag =
ZTX_V1_DIRECT` and `envelopeBinding` = the deposit's statement digest `D` ([ZAP-0015](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0015) (7)), not 0: the deposit is a direct
call whose authority is the depositor's typed signature, and `D` binds the leg to that deposit (its label, entry and
delivery), so the leg cannot be lifted into a plain transfer entry nor a plain transfer's proof into a deposit
([ZAP-0005](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0005)'s invariant; `PoolDepositHidden.t.sol`'s copied-pair negatives on both transfer entries).

<a id="direct-calls"></a>
<a id="CTR-ZTH-0034"></a>**CTR-ZTH-0034** — **Zether runs through the generic self-call** (owner). `mtxExecute` with `m.data` =
the real calldata of an allowlisted Zether function
([CTR-MTX-0019](metatx.md#CTR-MTX-0019)): `mtxConfidentialTransfer*(ZetherMulti | ZetherSingle, bytes proof)`,
`mtxUnshield(ZetherBurn, uint256, bytes32, bytes proof)`, `mtxUnshieldUnwrap(ZetherBurn, Unwrap, bytes proof)` (explicit parameters since typed-signing C3, [CTR-ZTH-0037](#CTR-ZTH-0037)), `mtxShield(bytes32,uint256)`, `mtxWrapShield`, public `wrap(uint256)` and `unwrap(uint256,address)` (the shared signature of [CTR-ZTH-0045](#CTR-ZTH-0045));
a public ERC-20 transfer is a `MetaTransfer` like on every token ([CTR-MTX-0023](metatx.md#CTR-MTX-0023)). `PqzToken`
relays the same way ([CTR-PQZ-0021](pq-zero-knowledge.md#CTR-PQZ-0021)). **Envelope binding of the named entries (typed-signing C3, `test_zetherEnvelopeBindingNamed`):** `mtxShield`, `mtxWrapShield`, the confidential transfers, `mtxUnshield` and `mtxUnshieldUnwrap` also exist as signed overloads with an `Envelope` first (and `ua*` twins; `uaShield` keeps `bytes auth`), run through the same ticket self-call, so the ticket's binding is the named entry's envelope and the statement tag is `ZTX_V1_RELAYED` exactly as inside `mtxExecute`; the direct overloads keep `ZTX_V1_DIRECT`. The named entry and the generic call of one transfer share a `(from, batch)` lane. `mtxConfidentialTransfer` and `mtxUnshield` compute
`binding = (msg.sender == address(this) && ticket live) ? ticketBinding : 0`, so the statement tag is
`ZTX_V1_RELAYED` with the envelope's binding inside `mtxExecute` and `ZTX_V1_DIRECT` with binding 0 otherwise: a proof
lifted from a pending meta-tx fails as a direct call, and the envelope-stripping attack stays closed. Under a UA
signer (`uaExecute`) the binding is the UA envelope's, with its own tag ([CTR-ZTH-0051](#CTR-ZTH-0051); UA-5c (a), plan 5h Task 3b).

The outer fee is
the base's step 6, `FIXED` absolute or `NONE` (fee class `ABSOLUTE`, [CTR-MTX-0020](metatx.md#CTR-MTX-0020)); the inner fee
(`confidentialFee` to the beneficiary's public balance out of `SHIELD_POOL`) keeps its amount and statement word. The dynamic arguments are re-encoded canonically by the node
before it computes the mesh `intent_id`. The four roll-over functions are on both allowlists too, `ABSOLUTE` with the outer fee `FIXED` (possibly 0) or
`NONE` (owner 2026-10-20: every `mtx*` write is relayable): `mtxRollOver(bytes32,uint256)`, `mtxRollOverBatch(bytes32[])`,
`mtxRollOverSigned` and `mtxSetRollOverMode`. They do exactly what the direct call does (the first two need no
signature; the signed pair keep checking their owner signature inside, so a relayer only pays the gas). BUILT, commit `b5e61c96`.
**Built (P3)**, with every signer-authorised confidential op allowlisted `ABSOLUTE`: the three transfers (`…NoBundle` is retired), `mtxShield`,
`mtxUnshield`, and on `WRAPPED_ZETHER` `mtxWrapShield` and `mtxUnshieldUnwrap` beside `WrappedToken`'s
wrap and unwrap entries (without `unwrap(uint256,address)`); `mtxWrapShield` is on the `mtxExecute` allowlist only (a UA wrap-shields in two signed steps, `uaWrap` then `uaExecute(mtxShield)`) and with the native coin as the leg it is not relayable at all: the leg is paid from `msg.value`, which a relayer cannot supply (the one exception to "every `mtx*` is relayable", C0-18, controller proposal 2026-10-27, owner may override: the holder wraps directly, then relays `mtxShield`; [CTR-MTX-0019](metatx.md#CTR-MTX-0019)). A direct `mtxUnshieldUnwrap` proves under `ZTX_V1_DIRECT`
with `keccak256(abi.encode(keccak256("SCAAS-ZETHER-UNWRAP-V1"), u, minOut))` as its binding word, so a copied proof can
neither change the leg, drop `minOut` nor become a `mtxUnshield` (controller rulings, pending the owner). Relayed, the
envelope binding covers every envelope field except `data`, so `u` and `minOut` are protected only by the envelope
signer's signature: the envelope signer (on `mtxExecute`, the address `m.from` the holder chose; on `uaExecute` the signing UA `m.from` the holder chose, since these proof-carrying ops are on the UA allowlist, UA-5c (a) BUILT, [CTR-ZTH-0051](#CTR-ZTH-0051)) can re-route a proof to another leg with `minOut` 0, or into public
units through `mtxUnshield`; the relayer cannot (amount and recipient stay bound), and the signer is the holder's own choice, so there is no new attacker. Binding `u` and `minOut` when relayed
is an open question (controller ruling, pending the owner).

**No pool entry relays through the self-call** (the Zether anonymity design, [ZAP-0084](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0084); BUILT, the pool's L2
plan Tasks 17–26; UNAUDITED): every pool entry is a direct call (a signed deposit by anyone with the depositor's
signature, a withdraw or ragequit by anyone with the proof), none is on `mtxSelectors()` or `_uaAllowed`, none is
batchable; `poolExclude` relays only as the router's `mtxZetherPoolExclude` ([CTR-GOV-0034](../decisions/CTR-GOV-0034.md)).
Tested both ways against `selector_audit/` and the node's rows (`PoolViews.t.sol` `test_noPoolSelectorOnAllowLists`).

<a id="direct-transfer"></a>
<a id="CTR-ZTH-0013"></a>**CTR-ZTH-0013** — **A direct call carries no outer fee.** The caller (`msg.sender`) pays its own
gas, statement `ZTX_V1_DIRECT`, `envelopeBinding = 0`; the outer fee lives only in the envelope:

```
mtxConfidentialTransfer(bytes payload, bytes proof, bytes auth, bytes32 beneficiary, bytes accHint) returns (bytes32 entryRef)
mtxUnshield(bytes payload, bytes proof, bytes auth, bytes32 beneficiary, bytes accHint, uint256 amount, bytes32 recipient)
```

In short: the shared signature of [CTR-ZTH-0045](#CTR-ZTH-0045); on Zether `auth` and `accHint` must be **empty** (the proof alone authorizes,
[CTR-UA-0030](accounts.md#CTR-UA-0016); they exist so that one selector serves both layers).

(A first version had 7 parameters `…, FeeMode, uint256, address` — dropped: nobody needs to pay a fee to themselves,
and 7 parameters push every Solidity caller into *stack too deep* with legacy codegen.) There is no
signature argument on either path: the proof of knowledge of `x` is the spending authority ([authorization](#registry)),
and `from` must be a registered `zether-bls12381` UA. `mtxUnshield`:
`0 < amount ≤ maxDecryptableShielded` (≤ 2^54) is checked **before** the statement is built — with `fee < 2^64` this
guarantees `amount + fee < 2^65 < r`, no alias mod `r`.

`entryRef = keccak256(abi.encode(keccak256("SCAAS-ZETHER-ENTRY-V1"), chainid, chainUid, token, fromUA, sendCounter))`
(`sendCounter` before the increment).

### 12.1 Fees

<a id="fees"></a>
<a id="CTR-ZTH-0005"></a>**CTR-ZTH-0005** — **Two fee layers.** The **inner** fee is a public scalar `fee` in the statement,
subtracted homomorphically `C_acc − [fee]G` and paid, since plan 5h, from `SHIELD_POOL` to the public UA-ledger balance of the
`beneficiary` UA (any UA under an unshield's recipient rule, the Change below; before 5h it was credited as `[fee]G` to its `pending`); it is fixed per token (`confidentialFee`), independent of `v`. The
**outer** fee is paid from the token's **public** ERC-20 balance (`wrap`/`unwrap` the underlying 1:1). Three
combinations serve different cases: inner only (a relayer that holds a confidential account), outer only (a relayer
paid in the public balance), or a direct call with neither.

**Change (owner 2026-12-08; BUILT, the Zether pool L2 plan's Task 35, `45ace4a1b`).** The beneficiary of the inner fee
takes **any UA, the native id of an address included**, under the recipient rule of an unshield
([CTR-ZTH-0051](#CTR-ZTH-0051); controller call 2026-12-08, the owner may override: the existing rule, no new one). A
zero beneficiary pays no fee. A padded address that is neither pool, or a registered SIGNING derived UA, is paid
`fee · shieldScale` from `SHIELD_POOL` on its public balance; a registered Zether UA is such a UA, so it is paid as
before. Anything else is refused with the unshield's own errors: `SHIELD_POOL` `ShieldPoolNotPayable`, `UA_POOL`
`UAPoolNotPayable`, the token itself `TransferToSelf` (also with a fee of 0, where nothing moves), a derived UA that is not a registered SIGNING UA by the ledger's
one receiver rule. The check that the beneficiary is registered as `zether-bls12381` (`AccountNotRegistered`)
guarded the confidential credit of before plan 5h, which no longer exists, and leaves. Nothing else moves: `fee`
stays `confidentialFee()` and public in the statement; the relation, the statement bytes and the `proofSystemId`s
are unchanged. Tests: `test/zether/ZetherFeeBeneficiary.t.sol`, and the unshield-unwrap's in `ZetherWrapped.t.sol`.

<a id="fixed-fee"></a>
<a id="CTR-ZTH-0007"></a>**CTR-ZTH-0007** — **Fees are flexible for public tokens and fixed for confidential ones** (owner).
A percentage fee on a hidden amount reveals it (`fee = v·p ⇒ v = fee/p`), so on every confidential op the outer fee is
`NONE` or `FIXED` (`FeeMode.NONE` or `FIXED`) — `PERCENT` is refused by `FeePolicy.requireConfidentialSafe` — and `FIXED` is absolute, **not**
capped at 1 % (the amount is hidden, so there is nothing to take a percentage of); the inner fee is one constant per
token. A plain ERC-20 transfer (empty data) keeps `FeePolicy.compute`. The inner fee must be public so that relayers can
judge profitability; the cost is that small confidential transfers pay a high fee ratio, which matches the relayer's
real cost (gas of a confidential transfer barely depends on `v`).

| Layer | Allowed modes | Paid in | Recipient |
|---|---|---|---|
| Outer (meta-tx) on a public token | `NONE` / `PERCENT` / `FIXED` | public ERC-20 | `address` |
| Outer (meta-tx) wrapping a confidential op | `NONE` / `FIXED` | public ERC-20 | `address` |
| Inner (confidential) | `NONE` / `FIXED` — **`PERCENT` refused** | ElGamal balance | `bytes32` UA |

<a id="CTR-ZTH-0028"></a>**CTR-ZTH-0028** — *Open (owner, unruled).* **A tiered fee also leaks the amount.** A fee schedule
by bracket ("larger transfers pay more") reveals the bracket of `v` (three brackets leak ~1.6 bits per transaction,
which accumulate). Rule wanted: a confidential fee is never a function of `v` in any form — no percentage, no brackets,
no amount-dependent cap; one constant per `(token, chain)`, changed by governance, not per transaction. The inner fee
already is one constant per token, but nothing forbids an outer `FIXED` fee chosen by amount.

<a id="fee-would-stick"></a>
<a id="CTR-ZTH-0023"></a>**CTR-ZTH-0023** — The outer fee recipient = m.feeRecipient or `msg.sender`; a resolved
recipient `== address(token)` reverts `FeeWouldStick` (as in the DEX); the base also refuses every transfer **to**
`address(this)` (`TransferToSelf`, [CTR-MTX-0018](metatx.md#CTR-MTX-0018)). **Built (P3):** the base's `TransferToSelf`
refuses it in step 6 (no separate `FeeWouldStick` error; controller ruling, pending the owner).

<a id="erc1271-cap"></a>
<a id="CTR-ZTH-0021"></a>**CTR-ZTH-0021** — Zether envelopes get the same ERC-1271 cap as every token of the base
([CTR-ACC-0005](accounts.md#CTR-ACC-0005)): 400 k when `m.from.codehash` is the `SmartKeyAccount` clone codehash
(immutable at `initialize`/deploy), else 50 k. **Built (P3)** through the base (`MetaTokenBase._erc1271Gas`); the built
registry is not changed (the UA registry replaces it and already sets 400 k, [CTR-UA-0017](accounts.md#CTR-UA-0017)). An
envelope test with a real passkey `SmartKeyAccount` is open (a `Mock1271Wallet` signer is tested).

Pipeline order: the base's ([CTR-MTX-0017](metatx.md#CTR-MTX-0017)) — relayer → expiry → mode → nonce → signature →
shape (allowlist, fee class) → nonce written → the self-call (cheap op checks `accSeq`, `sendCounter`, registration,
lengths, then **proof verification**, then effects) → outer fee from the public balance → event; a failure anywhere
reverts everything. Relayers simulate first, so an envelope whose signer lacks the fee is refused at intake.

<a id="no-memo"></a>
<a id="CTR-ZTH-0012"></a>**CTR-ZTH-0012** — **No AEAD memo** (the only memo is the commit-reveal sender memo, [CTR-ZTH-0050](#CTR-ZTH-0050)); the client decrypts balances itself, with the configurable BSGS
and the device balance cache of [CTR-ZTH-0019](#CTR-ZTH-0019) (there is no `DECRYPT_BOUND` constant).

## 13. Authorization and the UA registry

<a id="registry"></a>

A Zether account is a Universal Account of the kind `zether-bls12381` (0x0141) in the UA registry
([accounts.md](accounts.md#zether-kinds), CTR-UA-0016; `smartcontracts/evm/src/ua/UARegistry.sol`): the Zether key is the
UA, `UA = keccak256(TAG_ZETHER_BLS12381 ‖ Y)` (`ZetherTypes.toUA`, [CTR-UA-0022](accounts.md#CTR-UA-0022)), and the record carries no authority. The token derives the UA
from `Y` in the payload and counts it registered when `registry.kindOf(UA)` is the Zether kind. The Zether-era
`UniversalAccountRegistry` (eight `AuthScheme`s, `links`/`link_eth`, a PoP bound to `msg.sender`) is backed up, not
built, in `smartcontracts/evm/legacy/ua3/` ([legacy registry](accounts.md#legacy-registry)); the bn254 Zether line
(kind `zether-bn254`, its Schnorr verifier and token verifier instances) is in `smartcontracts/evm/legacy/ua6/`.

**The key is the authority.** Transfer, unshield and burn authenticate by the proof alone (knowledge of `x`); the entry
points take no signature argument. A leaked `x` loses the funds and the privacy together (accepted, CTR-UA-0030). Every
other write of the account is a Zether Schnorr by `x` through `registry.requireAuthorized(UA, purpose, digest, auth)`:

| Write | Purpose | `auth` |
|---|---|---|
| `mtxRollOverSigned`, `mtxSetRollOverMode` | `zether-owner` | `UASig{signature: sig}` (before typed-signing C3 `abi.encode(bytes(""), sig)`): Schnorr by `x` over `uaMessage(0x0141, PURPOSE_ZETHER_OWNER, digest)`, `Y` from the record; a registered Zether UA only, else `AccountNotRegistered` |
| `register` PoP | `pop` (version 2) | Schnorr by `x` over `uaMessage(0x0141, PURPOSE_POP_V2, typed(UARegistration{UAPortableRecord{UA, 0x0141, 0, UAKemRecord{UA, 0, 0, 0}}, 0}))` |
| UA-ledger writes of the account's public balance (`ua*`, `uaExecute(mtxShield)`, trade, mandates, payee fee) | the write's purpose | the same Schnorr (`abi.encode(bytes(""), sig)`); `zether-bls12381` is a SIGNING UA, not an `msig` member (CTR-UA-0014) |

Schnorr (every curve):

```
sign(x, msg32):  k hedged;  R = [k]G;  e = hashToScalar(keccak256("SCAAS-ZETHER-SCHNORR-V1" ‖ R ‖ Y ‖ msg32))
                 z = k + e·x mod r;   sig = R ‖ be32(z)                    (P + 32 bytes)
verify:          z < r, R ≠ O, Y ≠ O, e ≠ 0, [z]G − R − [e]Y == O
```

`UARegistry.register(0x0141, Y, attrs0, pop, "")` (`attrs0` = all absent) ([accounts.md §1.8](accounts.md#registry)): `Y` canonical, on
the curve, in the subgroup, `≠ O` (BLS12-381 128 bytes in the EIP-2537 encoding); `pop` = the
Schnorr above by `x` over the typed registration ([CTR-UA-0007](accounts.md#CTR-UA-0007)), which binds the UA
and nothing else — no chain key, no `chainUid`, no registry (UA-8, portable: the same `pop` registers the Zether UA on any chain,
[CTR-UA-0007](accounts.md#CTR-UA-0007)) and never the caller, so anyone may relay it and a front-runner gets the
identical record or a revert. The prover's `purpose_tag_v(p, version)` builds the `pop.v2` tag; `r33_keys.json` and `schnorr_bls12381.json` carry the portable PoP. A Zether UA holds no PQZ key (`UAPqzHolder`); BLS keys and signatures at
infinity are refused ([CTR-UA-0001](accounts.md#CTR-UA-0001)). Using one secret as both a Zether key and a
`bls12381-minsig` key would make DDH on G1 decidable (publishing `[x]G2`): a wallet derivation rule (separate trees),
not a registry check. `Y` is stored with SSTORE2: `keyOf(UA)` serves the sender's storage-only recovery
([CTR-ZTH-0050](#CTR-ZTH-0050)). No key rotation: a new key = a new UA ([CTR-UA-0013](accounts.md#CTR-UA-0013)). The registry's
interface is [accounts.md §1.8](accounts.md#registry); the Zether Schnorr verifier (`ZetherSchnorrBls12381Verifier`)
deploys on every chain; `DeployBase` registers it where `UAPrecompileProbe` passes EIP-2537, never on Hedera.

<a id="legacy-zether-registry"></a>

### 13.1 The Zether-era registry (backed up, UA-3)

**Backed up, not built** (`smartcontracts/evm/legacy/ua3/`; [CTR-UA-0022](accounts.md#CTR-UA-0022)). Until UA-3 the tokens used this `UniversalAccountRegistry`; the text below is how it worked, kept for the record (line references are to the backed-up files).

Transfer and burn authenticate **two** things: the proof (knowledge of `x`) **and** `authSig` by the account's
authorization scheme over `authDigest = keccak256("SCAAS-ZETHER-AUTH-V1" ‖ keccak256(statement))`. A leaked `x` of an
account that is not `SELF_SCHNORR`/`PQ_COMMITMENT` is only a read-only breach.

Schnorr (every curve):

```
sign(x, msg32):  k hedged;  R = [k]G;  e = hashToScalar(keccak256("SCAAS-ZETHER-SCHNORR-V1" ‖ R ‖ Y ‖ msg32))
                 z = k + e·x mod r;   sig = R ‖ be32(z)                    (P + 32 bytes)
verify:          z < r, R ≠ O, Y ≠ O, e ≠ 0, [z]G − R − [e]Y == O
```

`register(encodedY, scheme, authData, popSignature, linkEVM)`: `|encodedY| ∈ {64, 128}` selects the curve; the point is
valid, `≠ O`, in the subgroup (`y = g^x` in G1; `encodedY` is bn254 64 bytes `x‖y`, BLS12-381 128 bytes in the
EIP-2537 encoding); `UA = keccak256(TAG_ZETHER_BLS12381 ‖ encodedY)` does not exist yet (`AccountAlreadyRegistered`). Challenge
`c = keccak256(abi.encodePacked(registry, encodedY, msg.sender))` (target: plus `chainUid`, [CTR-ZTH-0036](#CTR-ZTH-0036));
because `c` binds `msg.sender`, `register` **cannot be relayed by a third party** and, as built, binds no chain id
(`UniversalAccountRegistry.sol:95-96`; acceptable only because the registry is dev-only): the subject calls from its own EOA or smart account (a relayer, if any, pays gas at that
account's level); a replay needs that same `msg.sender` and yields the same record, so there is no cross-chain replay.
`popSignature = abi.encode(bytes schnorrPop, bytes authPop)`: `schnorrPop` = a Schnorr signature by `x` over `c`
(anti-rogue-key for the ElGamal key); `authPop` = a proof of the authorization key, also over `c`:

| # | Scheme | `authData` | `authSig` (transfer/burn/mtxRollOverSigned) | `authPop` |
|---|---|---|---|---|
| 0 | SELF_SCHNORR | `0x` | empty when a proof is present; otherwise `abi.encode(encodedY, schnorrSig)` | empty |
| 1 | ECDSA_MULTISIG | `abi.encode(address[] owners_sorted, uint256 threshold)` | `abi.encode(bytes[] sigs)` sorted by signer, ascending | as authSig, over `c` |
| 2 | FROST_BN254 | `abi.encode(bytes groupKey64, uint256 threshold, uint256 total)` | a bn254 Schnorr by the group key | a Schnorr by the group key over `c` |
| 3 | MUSIG2_BN254 | `abi.encode(bytes aggKey64, uint256 totalSigners)` | as 2 | as 2 |
| 4 | BLS_BN254 | `abi.encode(bytes g2PubKey128)` | a G1 signature of 64 B; `e(sig,−G2)·e(H(m),pk)=1` | BLS over `c`, POP label |
| 5 | BLS_12381 | `abi.encode(bytes g2PubKey256)` | a G1 signature of 128 B (min-sig) | BLS over `c`, POP DST |
| 6 | PQ_COMMITMENT | `abi.encode(bytes32 pqCommitmentHash)` | as 0 (PQ verification off chain; the commitment kept on chain) | empty |
| 7 | SMART_ACCOUNT_1271 | `abi.encode(address account)` | bytes for `isValidSignature(digest, sig)` | `isValidSignature(c, authPop)` |

- ECDSA_MULTISIG: `0 < threshold ≤ len(owners)`, owners non-zero, strictly increasing — checked at `register`.
  Signatures are ECDSA over the **raw digest** (no EIP-191 prefix), low-s, sorted by signer address ascending
  (`MultiSig.sol`).
- bn254 G2 (EIP-197): `x_im ‖ x_re ‖ y_im ‖ y_re`. `H(m)` for BLS_BN254 = `mapToG1("SCAAS-BLS-BN254-SIG-V1" ‖ m)`, PoP
  uses `"SCAAS-BLS-BN254-POP-V1"`.
- BLS_12381: `HashToCurve.hashToG1(m, DST)`, `DST_SIG = "SCAAS-AUTH-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_SIG_"`, `DST_POP =
  "SCAAS-AUTH-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"`; pk through `G2MSM` k=1 (subgroup).
- **BLS on the same curve as the ElGamal key is forbidden** (publishing `[x]G2` breaks DDH on G1): `BLS_BN254` with a
  64-byte `Y` and `BLS_12381` with a 128-byte `Y` ⇒ `UnauthorizedScheme`. BLS keys and signatures at infinity are
  refused ([CTR-UA-0001](accounts.md#CTR-UA-0001)).
- `linkEVM`: `links[msg.sender] = UA`, `link_eth[UA] = msg.sender`; an already-linked `msg.sender` ⇒ `EVMAlreadyLinked`.
- A duplicate UA ⇒ `AccountAlreadyRegistered`. No key rotation: a new key = a new UA ([CTR-UA-0013](accounts.md#CTR-UA-0013)).
- FROST and MuSig2 share one Schnorr verification path (`z·G == R + c·P`, O(1) gas regardless of the signer count).
- **Built limitations, not fixed in this registry:** the PoP does not bind `scheme`/`authData`/`linkEVM` — when
  `msg.sender` is a shared contract (a public multicall/forwarder), a front-runner can replay `schnorrPop` through that
  contract with `SMART_ACCOUNT_1271` pointing at its own always-true contract, giving the UA a foreign authority forever;
  **register only from an account you alone control** (an EOA, your own `SmartKeyAccount`, your own Safe;
  `UniversalAccountRegistry.sol:96`) until the UA registry, whose portable PoP binds the UA and its record, not the chain or the registry ([CTR-UA-0007](accounts.md#CTR-UA-0007)), replaces it. `SMART_ACCOUNT_1271`
  calls `isValidSignature` with a 50 k cap (`UniversalAccountRegistry.sol:206`), so a passkey `SmartKeyAccount` (Solidity P-256 on a dev chain without
  P256VERIFY) cannot register (`InvalidProofOfPossession`; fail-closed, no loss). `AuthSchemeLib`'s leak predicate for `PQ_COMMITMENT`
  returns `true` (`AuthScheme.sol:58-60`) although the registry treats `PQ_COMMITMENT` exactly like `SELF_SCHNORR`
  (registry `:122-127`; a leaked `x` loses funds for both); the helper is used only in `test/AuthScheme.t.sol` and the
  file is deleted with the registry.

The built interface is quoted in [accounts.md](accounts.md#legacy-registry).

## <a id="disclosure"></a>14. Disclosure

<a id="disclosure"></a>
<a id="CTR-ZTH-0043"></a>**CTR-ZTH-0043** — **Disclosure lives in a separate stateless `ZetherDisclosure`** (owner): no state, no admin, no upgrade, one instance for every Zether token on every curve. `verifyTransferAmount` and `transferCiphertext` are there; the token exposes the raw record `transferEntry(entryRef)` (as [CTR-ZTH-0038](#CTR-ZTH-0038): `R` for every entry, read from state, inline or by SSTORE2 for commit-reveal; empty only for an unknown ref; review C0-3) and the implementation-immutable `disclosure()` (set in the constructor, shared by every clone), so a third party finds the canonical contract from the token. `ZetherDisclosure` reads `transferEntry(entryRef)`, `verifier()` and `auditorKey()` from the token: `token.disclosure().verifyTransferAmount(token, entryRef, j, amount, kind, opening)` serves both formats (a single entry has `j = 0`; there is no `bundles` argument: the record always comes from the token's state; an unknown ref is `UnknownEntry`, an entry that is not a record length `RecordMalformed`). `transferCiphertext(token, entryRef, j)` exports the raw leg for an independent verifier. The caller picks the token it trusts (a fake "token" can answer anything); the challenge binds the token address, not the disclosure contract's.

**Change (owner 2026-11-17; BUILT at `eb05597c8`; [CTR-ZTH-0095](#CTR-ZTH-0095)).** For `AUDITOR` it reads `auditorKeyOf(entryRef)`, the key
of the entry's auditor epoch, instead of `auditorKey()`; the other kinds are unchanged. A new `ZetherDisclosure` deployment,
named by each new release's `disclosure()`; nothing deployed is upgraded.

A verifier checks an opening like this:

```mermaid
sequenceDiagram
    participant V as Verifier (auditor, third party)
    participant D as ZetherDisclosure
    participant T as Zether token
    V->>T: disclosure()
    T-->>V: ZetherDisclosure address
    V->>D: verifyTransferAmount(token, entryRef, j, amount, kind, opening)
    D->>T: transferEntry(entryRef), verifier(), auditorKey()
    T-->>D: record, verifier, auditor key
    D-->>V: true or false (a free view)
```

<a id="CTR-ZTH-0039"></a>**CTR-ZTH-0039** — **There is no on-chain attestation** (owner). `attestTransferAmount` and `AmountAttested` are removed; `verifyTransferAmount` is a view that any contract, third-party ones included, can call, and a contract that needs an on-chain trace records the result itself.

<a id="CTR-ZTH-0040"></a>**CTR-ZTH-0040** — **Four opening kinds; `SENDER_CP` opens one leg; the leg index `j` is in every disclosure challenge** (owner). Leg `j` has `M_j = C_out_j − [v]G`:

| Kind | Who | Secret | Opening | Checks (leg `j`) | Opens |
|---|---|---|---|---|---|
| `SENDER_S` (0) | sender | `s` | `abi.encode(uint256 s)` | `[s]G == D_out`, `M_j == [s]Y_tj` | every leg of the transfer |
| `RECEIVER_X` (1) | recipient `j` | `x_tj` | `abi.encode(bytes A1, bytes A2, uint256 z)` | DLEQ `log_G Y_tj == log_{D_out} M_j` | leg `j` |
| `AUDITOR` (2) | auditor | `x_a` | `(A1, A2, z)` | DLEQ `log_G Y_a == log_{D_aud_j}(C_aud_j − [v]G)` (`K = Y_a`, `B = D_aud_j`, `M = C_aud_j`; the single format's `D_aud = D_out`); false when `C_aud_j = O` | leg `j` |
| `SENDER_CP` (3) | sender | `s` | `(A1, A2, z)` | DLEQ `log_G D_out == log_{Y_tj} M_j` | leg `j` |

DLEQ `log_G K == log_B N` (`ZetherDisclosure._chaumPedersen`) checks `[z]G − A1 − [e]K == O` and `[z]B − A2 − [e]N == O` over the pairs above. `SENDER_CP` lets the sender prove one leg without handing over `s`, which would open every leg, decoys included.

```
e = hashToScalar(keccak256("SCAAS-ZETHER-DISCLOSE-V2" ‖ be32(chainid) ‖ chainUid ‖ token(20) ‖ entryRef ‖ be32(j)
                           ‖ be32(amount) ‖ u8(kind) ‖ G ‖ K ‖ B ‖ M ‖ A1 ‖ A2))
```

**Strong Fiat–Shamir** (review C0-4; the tag is `…-V2` since the transcript changed). `G`, `K`, `B`, `M` are the statement points of the kind (table above: `K = Y_tj`, `B = D_out`,
`M = C_out_j` for `RECEIVER_X`; `K = Y_a`, `B = D_aud_j` (single format `D_out`), `M = C_aud_j` for `AUDITOR`; `K = D_out`,
`B = Y_tj`, `M = C_out_j` for `SENDER_CP`), each in the token's own G1 encoding (EIP-2537 on BLS12-381), `G` the generator in
that encoding. Before this, `e` carried none of them and `entryRef` is known before the transfer exists, so a sender who knew
`e` before choosing `s` could set `s = k1⁻¹(k2 + e(v − a))`, send an honest transfer of `v` and, with the key holder
(`z = k1 + e·x`), open the false amount `a`. Now `e` depends on `s` through `D_out` / `C_out_j`, which the sender fixes
first. `SENDER_S` has no challenge and is unaffected. Not a `proofSystemId` change (the disclosure is a view); every
Chaum–Pedersen opening changed, so the disclosure vectors were regenerated, and the old ones are kept only as refusal
fixtures (`test/vectors/zether/s3/weak-fs/`).

`j` is in the challenge for every kind (single format: `j = 0`); the disclosure vectors changed with it. Since `…/v3`
(review C0-1) a multi-recipient leg's auditor copy is under its own `t_j`, so an `AUDITOR` opening of leg `j` uses
`D_aud_j` as its base and opens that leg alone (with the shared `s` one opening gave `[s]Y_a` and so every leg);
`transferCiphertext` returns `C_out ‖ D_out ‖ C_aud ‖ D_aud`. The challenge also absorbs the statement points (review C0-4, above). The nonce `k` is hedged (`H(secret ‖ statement ‖ rng)`, the statement being the challenge preimage before `A1`: `pre ‖ G ‖ K ‖ B ‖ M`): a repeated `k` over two openings reveals the secret. The prover's `verify_opening` mirrors `ZetherDisclosure` (`open_sender_cp` builds `SENDER_CP`); `chainUid` built in P3.

Additional checks: `amount < 2^n_v = 2^64` (otherwise `amount + r` would also "pass", because `[amount]G` depends only on `amount mod r`; `2^64 < r`, so each `[amount]G` has exactly one valid `amount`), `z < r`, `e ≠ 0`; `A1`, `A2` go into the same MSM (subgroup check on BLS12-381). The auditor reads exactly the per-transfer `C_aud_j` and never anyone's `acc`/`pending` (encrypted under the owners' keys). Disclosure is irrevocable once an opening is handed over (the sender's `s` opens only this transfer, [CTR-ZTH-0030](#CTR-ZTH-0030)).

<a id="who-opens"></a>**Who can open what, per storage** (built in P3b; [CTR-ZTH-0038](#CTR-ZTH-0038), [CTR-ZTH-0049](#CTR-ZTH-0049), [CTR-ZTH-0050](#CTR-ZTH-0050)). The auditor column assumes FULL, or OPTIONAL and a transfer that included it; under auditor mode NONE, or after an opt-out, the auditor opens nothing. Every storage keeps `R` in state (review C0-3): no opening depends on logs or calldata; the `…NoBundle` row is retired.

| Storage | Sender (`s`, every leg; or `SENDER_CP`, one leg) | Receiver `j` (`RECEIVER_X`, its leg) | Auditor (`AUDITOR`, every leg) |
|---|---|---|---|
| Full record (`mtxConfidentialTransfer` on BUNDLE, single format) | always, from seed + storage (salt in `R`); on chain with nothing supplied | always, from storage with `x_tj` | always, from storage with `x_a` |
| Commit-reveal | always, from seed + storage (memo, [CTR-ZTH-0050](#CTR-ZTH-0050)); on chain with nothing supplied | always, from storage with `x_tj` (`R` by SSTORE2) | always, from storage with `x_a` |

<a id="disclosure-bundle"></a>
<a id="CTR-ZTH-0014"></a>**CTR-ZTH-0014** — **The disclosure bundle is stored per transfer** (owner) so that `transferCiphertext` can return it; what is stored for the multi-recipient entry points depends on the mode ([CTR-ZTH-0038](#CTR-ZTH-0038)), the single format stores the full bundle: **bn254 256 B** (≈ 9 slots, ≈ +200 k gas), **BLS12-381 512 B** (4 points × 128 B, ≈ 17 slots, ≈ +375 k gas — estimate); `be32(amount)` already has room for 64 bits. Unsupported underlyings (fee-on-transfer, rebasing) are the `WrappedLib` rule ([CTR-TOK-0011](token-wrappers.md#CTR-TOK-0011)). The built NatSpec of `ITransferDisclosure.sol:24` ("no extra gas at transfer") is corrected in P3, where HASH stores its hash in one `bytes32` slot as CTR-ZTH-0038 says (built: a 32-byte `bytes`, two slots).

<a id="auditor"></a>
<a id="CTR-ZTH-0009"></a>**CTR-ZTH-0009** — **The auditor key is immutable**, set at `initialize` (there is no setter, so no timelock is needed). It follows the immutable `auditorMode` ([CTR-ZTH-0049](#CTR-ZTH-0049)): none under NONE, required under FULL and OPTIONAL.

**Change (owner 2026-11-17; BUILT at `eb05597c8`; [CTR-ZTH-0095](#CTR-ZTH-0095)).** Immutable only on a token created without bit 32
`AUDITOR`. With bit 32 set at creation a holder of the bit replaces the key, with the new auditor's proof of possession, after
`max(noticePeriod(), grantDelay)`, the earlier keys kept for the entries of their epochs ([§14.1](#auditor-replacement)); `auditorMode` stays immutable, so the key is never
empty under FULL or OPTIONAL and never set under NONE.

<a id="threshold-auditor"></a>
<a id="CTR-ZTH-0041"></a>**CTR-ZTH-0041** — **The auditor key should be a k-of-n threshold key** (owner), e.g. company, audit firm and regulator: `Y_a` stays one public key and `x_a` is split off chain by a DKG, so decrypting or an `AUDITOR` opening needs k parties (FULL and OPTIONAL tokens). No contract change; the prover/CLI protocol follows with [CTR-ZTH-0029](#CTR-ZTH-0029).

**Change (owner 2026-11-17; BUILT: [CTR-ZTH-0095](#CTR-ZTH-0095), `test/zether/ZetherAuditor.t.sol`).** Re-sharing the threshold key off chain, `Y_a` unchanged, stays the way to change
the auditing parties without a new key. A new key is set on chain only under bit 32 `AUDITOR` ([CTR-ZTH-0095](#CTR-ZTH-0095));
the "no setter" Change of the same day ([decisions.md](../decisions/CTR-ZTH-0041.md)) is replaced.

<a id="sender-randomness"></a>
<a id="CTR-ZTH-0030"></a>**CTR-ZTH-0030** — **The sender randomness `s` is derived from the seed and a published salt, not stored** (owner; salt form 2026-10-11, built in P3b): `s = OKM mod r`, `OKM = HKDF-SHA256(seed_zether, info = "ZTX/s/v2" ‖ chainUid ‖ token(20) ‖ fromUA ‖ be32(sendCounter) ‖ salt, L = 64)`, where `salt` = 16 bytes per build, hedged like the proof nonces (owner 2026-12-02, early audit CZT-2): `salt = SHA-512("ZETHER-SALT-v1" ‖ be8(|x ‖ ctx|) ‖ x ‖ ctx ‖ rng16 ‖ be8(i))[..16]`, `x` = `be32(x)`, `ctx` the build as the prover holds it before the salt (binding tag and word, `be8` of `chainId`, `sendCounter`, `accSeq`, `fee`, `validUntilBlock`, `beneficiary`, `acc`'s `C ‖ D`, `Y_a`, then `Y_tj ‖ be8(v_j)` per leg), `rng16` 16 fresh random bytes and `i` the draw (prover `salt_context`, `draw_salt`), so a stuck or repeated RNG repeats a salt (and `s`, every `t_j`, the memo key) only for a byte-identical build; published with the transfer (statement header and payload, hence in the event, the stored record `R`, the commitment and the no-bundle calldata) and not checked by the contract (beyond the memo's copy, [CTR-ZTH-0050](#CTR-ZTH-0050)); the prover re-draws on `s = 0` (`OKM mod r` and the re-draw: controller ruling, pending the owner). The sender rebuilds `s` from its seed and the published salt, and opens the transfer from storage alone through the memo ([CTR-ZTH-0050](#CTR-ZTH-0050)). Why the salt: the counter-only form (`"ZTX/s/v1" ‖ chainId ‖ tokenAddress ‖ fromUA ‖ sendCounter`) reuses `s` on a retry at the same counter, and `C_aud₁ − C_aud₂ = [v₁ − v₂]G` leaks the amount difference (failed-transaction calldata is public); mixing the amounts into `s` made the sender remember amounts. (An earlier rule "the client must store every `s`" is superseded.) `seed_zether` is the account's confidential key `x` (the IKM is `be32(x)`, 32 bytes big-endian, and HKDF-Extract runs without a salt, i.e. 32 zero bytes, here and for the memo key of [CTR-ZTH-0050](#CTR-ZTH-0050); controller ruling, pending the owner); `clients/zether-prover/src/zether.rs` `derive_s`.

**The auditor randomness `t_j` of an audited multi-recipient leg** (review C0-1, owner ruling 2026-10-27 option (ii),
`…/v3`; built in review2 T3): `t_j = OKM mod r`, `OKM = HKDF-SHA256(seed_zether, info = "SCAAS-ZETHER-AUD-T-V1" ‖
chainUid ‖ token(20) ‖ fromUA ‖ be32(sendCounter) ‖ salt ‖ be32(j), L = 64)`, `j` the 0-based leg index, the IKM and
Extract as for `s` (`derive_t`). Its own tag and `j` make every `t_j` independent of `s` and of the other legs; the
sender re-derives it from its seed and the published salt like `s` (the storage-only recovery of
[CTR-ZTH-0050](#CTR-ZTH-0050) rebuilds `C_aud_j = [v_j]G + [t_j]Y_a`, `D_aud_j = [t_j]G`). The prover re-draws the salt if
any `t_j` is 0 (the verifier refuses `D_aud_j = O` with the auditor on). The contract never sees how `t_j` was chosen.
The single format keeps its one auditor copy under `s` (one leg, no cross-leg difference).

<a id="independent-verifier"></a>
<a id="CTR-ZTH-0029"></a>**CTR-ZTH-0029** — **An independent, open-source disclosure verifier CLI** (owner, PLANNED): any third party (an auditor, a dispute resolver) verifies an opening against chain data without trusting SCaaS. The chain of evidence holds in both directions: the sender cannot open falsely (the ciphertext binds `v` and `s`), and the receiver cannot deny the amount (its own key opens it). The CLI takes `(entryRef, v, s)`, reads an archive node or a signed chain export, and prints PASS/FAIL with every intermediate value, deterministically (two examiners get the same result); the client exports a standalone evidence file `(entryRef, v, s, chainId, tokenAddress)` that the CLI checks without the app.

### <a id="auditor-replacement"></a>14.1 Replacing the auditor key (bit 32 `AUDITOR`)

Status: **BUILT** (owner 2026-11-17; spec [2026-11-17-set-auditor.md](../superpowers/specs/2026-11-17-set-auditor.md));
`eb05597c8`, matrix rows `db10fdd09`. **UNAUDITED.** The bit itself (kinds, holder, revoke): [CTR-GOV-0031](../decisions/CTR-GOV-0031.md); the PQZ
twin: [CTR-PQZ-0043](pq-zero-knowledge.md#CTR-PQZ-0043).

<a id="CTR-ZTH-0095"></a>**CTR-ZTH-0095** — **A holder of bit 32 replaces the auditor key with the new auditor's proof of
possession, after `max(noticePeriod(), grantDelay)`; every audited entry keeps the key of its epoch** (owner 2026-11-17: build
`setAuditor` on one bit, any UA as holder, the delay `max(noticePeriod(), grantDelay)`, at once when it is 0; the other
mechanics are controller calls, spec §4–§9, §15). On the kinds 2, 3, 10, 11 created with bit 32 (never on a NONE token, never
with admin 0, CTR-GOV-0031):

- **Entry.** `setAuditorKey(bytes newKey, uint32 epoch, bytes pop, bytes32 chainUid_)`: the holder first (`MissingRole(32,
  caller)`), then its chain word (CTR-GOV-0028), then `use(32)` (one use per call), then `epoch` = the current epoch + 1
  (`AuditorEpochMismatch`). Router: `mtxSetAuditorKey` over `UASetAuditorKey(bytes32 from,address target,bytes newKey,uint32
  epoch,bytes32 chainUid,…)`, `pop` forwarded beside it; fee mode `NONE`, relayable at fee 0.
- **Delay and window.** `D = max(IOpenFactory(FACTORY).noticePeriod(), grantDelay)`, at most 30 days (both values are capped at
  30 days), never `PqzStorage.noticePeriod`. With no live proposal, a key other than the current proposes it: `eta = now + D`,
  `AuditorKeyProposed(epoch, newKey, proposer, eta)`; `D = 0` applies at once. The same key by the same holder in
  `[eta, eta + AUDITOR_CONFIRM_WINDOW]`, `AUDITOR_CONFIRM_WINDOW = 7 days` (its own constant, so the window is never empty),
  applies it (`AuditorNotReady(eta)` before `eta`, `NotProposer` for another holder); the current key by the proposer cancels
  its own proposal (`AuditorProposalCancelled`); another key while one is live `AuditorPending()`; the current key with none
  live `AuditorSame()`. A proposal is live only inside its window, while its proposer keeps the bit without a break (its role
  epoch is stored) and bit 32 is set; an expired or void proposal frees the slot for the next proposal, no cancel needed. The
  admin's `revokeRole(32, …)` or `disableFeature(32, …)` ends a proposal at once; after an apply neither undoes it (spec §5.3).
- **Consent and checks**, at the proposal and again at the apply: `pop` is the new auditor's Schnorr proof of possession of
  `x_a` (`pop = R ‖ be32(z)`, `c = hashToScalar(keccak256("SCAAS-ZETHER-AUDITOR-POP-V1" ‖ d ‖ G ‖ Y_a ‖ R))`, `[z]G − R −
  [c]Y_a == O`, `z < r`, `c ≠ 0`; `AuditorConsentInvalid()`) over `d`, the token-domain digest of `AuditorConsent(address
  token,bytes32 auditor,uint32 epoch,bytes32 chainUid)` with `auditor = toUA(newKey)`; so a key nobody holds, or another
  holder's key without its consent, is never named. `newKey` is a valid point of the token's curve, not `O`, of the encoded
  length (`AuditorKeyInvalid()`). A proof of possession is not withdrawn on chain: within its epoch any holder of the bit may
  reuse it after a cancel or an expired window (owner 2026-11-18, accepted residual,
  [CTR-GOV-0031's Change on the consent's reuse](../decisions/CTR-GOV-0031.md)).
- **Apply.** The outgoing key is kept as `auditorKeys[epoch]` (written once, never rewritten), `auditorKey` becomes the new
  key and `auditorEpoch` (a `uint32` in slot 0's free bytes, read with `auditorMode` on every transfer) grows by one:
  `AuditorKeySet(epoch, previousKey, newKey)`. A transfer reads `auditorKey` as before; no relation, statement or
  `proofSystemId` changes.
- **Per entry.** A transfer with the auditor on (`Y_a ≠ O`), single or multi-recipient, at an epoch other than 0, writes
  `entryAuditorEpoch[entryRef] = auditorEpoch`; absent means epoch 0, so a token never replaced writes nothing.
  `auditorKeyOf(entryRef)` returns the key of the entry's epoch; `auditorState()` the epoch and the stored proposal with its
  status (none, waiting, confirmable, expired, void).
- **Disclosure and readers.** `ZetherDisclosure` checks an `AUDITOR` opening against `auditorKeyOf(entryRef)`
  ([CTR-ZTH-0043](#CTR-ZTH-0043)'s Change); `K = Y_a` of that epoch is in the challenge, so no opening verifies across epochs. The
  sender's recovery uses the entry's key; an auditor's reader refuses an entry of another epoch before it applies its secret
  ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).

No retroactive reading either way: earlier transfers stay readable by their epoch's key only, and the new key reads from its
epoch on. Threat and residual (spec §11): any holder of the bit, one single key included, can move the readability of every
later audited transfer to a consenting key of its choice after `D`; the guard is the consent, the public proposal, the delay,
the window and the admin's revoke before the apply; when `D` is 0 it applies at once, with no notice, and the wallet says so.

## 15. Confidential layer

<a id="underlying"></a>
<a id="CTR-ZTH-0044"></a>**CTR-ZTH-0044** — **Zether is a layer over the public balance** (owner, T4–T6; supersedes the
"underlying must be an ERC-20" rule of v1). `ZetherLayer` (abstract, in the token) holds the ERC-7201 `scaas.zether`
storage (per-UA `acc`/`pending`, counters, `totalShielded`, disclosure entries) and the external stubs of
[CTR-ZTH-0045](#CTR-ZTH-0045); the logic is `ZetherLib`. The verifier (curve) and the auditor key are chosen at creation and
immutable; the registry address is an implementation immutable; the kind gate stays
([safety gate](#safety-gate)). `ZetherDisclosure` stays as built but for `chainUid` in its challenge (P3, controller
ruling, pending the owner; [CTR-ZTH-0043](#CTR-ZTH-0043)); the prover views move to
`ZetherStatements` ([CTR-ZTH-0046](#CTR-ZTH-0046)).

All rules of the multi-recipient design (Z1–Z13,
[CTR-ZTH-0037](#CTR-ZTH-0037)…[CTR-ZTH-0043](#CTR-ZTH-0043)) carry over unchanged except the names.
The confidential layer keeps **no underlying of its own**: it reuses `WrappedLib` on kind `WRAPPED_ZETHER`, so a
leg may be the native coin like on every `WRAPPED*` kind ([CTR-TOK-0026](token-wrappers.md#CTR-TOK-0026)) and
`mtxWrapShield` of a native leg is payable like a native wrap. `shieldScale` = public units per shielded unit
([CTR-ZTH-0004](#CTR-ZTH-0004); shielded amounts are bounded by `2^54`).

- **Reserve invariant.** `WRAPPED_ZETHER`, on a non-hybrid: `Σ_i ⌊reserve_i·num_i/den_i⌋ ≥ totalSupply()`, where `totalSupply()` includes
  `balanceOf(SHIELD_POOL) == totalShielded·shieldScale` (plan 5h: shielded value is held in the pool, not burned, so `totalSupply()`
  is the true total). Held by construction (a wrap-shield mints whole units to the pool, an unshield-unwrap burns from the pool
  and pays at most what it removes) and checked by `executeRate` on `totalSupply()` alone. `totalShielded()` is a view. A hybrid
  (`maxSupply ≠ 0`, [CTR-GOV-0012](../decisions/CTR-GOV-0012.md)) claims none: `totalSupply() ≤ maxSupply` holds instead, `balanceOf_i ≥ reserve_i` stays, a mint
  adds no reserve, and `executeRate` skips only the supply comparison (BUILT on branch `governance`, T9 `20620a1e`).
- **The minter never mints shielded.** `MINTABLE` on `NORMAL_ZETHER` mints public balance only; shielded value exists only
  through `mtxShield` / `mtxWrapShield`, which take public units or an underlying deposit.
- **Fees.** The inner confidential fee (fixed per token, paid from `SHIELD_POOL` to the beneficiary UA's public balance) stays in `ZetherLib`, which returns the fee it debited. Relaying
  goes through the base ([CTR-ZTH-0034](#CTR-ZTH-0034)).
- **Removed with the built `ZetherToken`** (now in `legacy/p3/`): its own underlying, `wrap`/`unwrap`/`fund`,
  `_checkEscrow`, `UnsupportedUnderlying`, `ZetherMetaTx` and the envelope, the v1 init, `burn`, the prover views.

<a id="CTR-ZTH-0094"></a>**CTR-ZTH-0094** — **The Zether entry bodies run in the existing libraries** (owner 2026-11-03, BUILT on branch
`zether-lib`): shared code in `ZetherLib`, wrapped-only code in `ZetherWrappedLib`, no new library. A moved entry keeps its
declaration on the token (selector, ABI, the decoder of its arguments, `nonReentrant`); its body is one DELEGATECALL that hands the
library the entry's **own calldata as it arrived** under the library function's selector, followed by what the library cannot read
itself (`abi.encode(Env)` of `_env()`, for the multi-recipient forms `abi.encode(mode, Env)`, for a signed builder one `bool`), so no
coder of a Zether struct stays in the token. The library returns what the token does with its own internals: the pool payouts
(`_poolMove`, `_fromPool`), the named pipeline (`_namedCall` / `_namedCallUA` over the typehash, struct words and op call the library
built), `GovernanceLib.init` and the initial mint.

| Token entry | Body in |
|---|---|
| `mtxConfidentialTransfer`, `…Compact` (direct) | `ZetherLib.transferMulti` |
| `mtxConfidentialTransferSingle` (direct) | `ZetherLib.transferSingle` |
| `mtxUnshield` (direct) | `ZetherLib.unshield` |
| the signed and `ua*` forms of the three, and their typehashes | `ZetherLib.multiCall` / `uaMultiCall`, `singleCall` / `uaSingleCall`, `unshieldCall` / `uaUnshieldCall` |
| `mtxUnshieldUnwrap` (direct, wrapped) | `ZetherWrappedLib.unshieldUnwrap` (the unwrap binding and `ZetherLib`'s unshield, inlined) |
| `mtxUnshieldUnwrap` / `uaUnshieldUnwrap` (signed, wrapped), their typehashes | `ZetherWrappedLib.unwrapCall` / `uaUnwrapCall` |
| `NormalZetherToken`'s init (`_initRaw`) and `mtxSelectors()` | `ZetherLib.initNormal`, `initNormalConf`, `normalSelectors` (lever 1, as `ZetherWrappedLib` on the wrapped kind) |

`mtxShield`, `mtxWrapShield`, the roll-overs and the views stay on the token. `ZetherLib` holds no DELEGATECALL and
`ZetherWrappedLib` exactly two (`LinkClosure`); the release closures do not change. The libraries write the token's namespaces
(`scaas.zether`, `scaas.token`) as before; the guard stays on the token's entries and the libraries call nothing back. One
difference, on malformed calldata only: an offset inside `ZetherMulti` is checked where the library reads it, against the longer
calldata, so one aimed at an appended word reads that public word as the caller's own argument where the earlier code reverted
(`ZetherMulti.t.sol` `test_nestedOffsetReadsAnAppendedWord`, as `UARegistryCoreLib`). Figures: [§19](#gas-measured) and
`docs/research/zether-library-split.md`.

<a id="CTR-ZTH-0045"></a>**CTR-ZTH-0045** — **One `mtx*` interface for both confidential layers** (owner 2026-10-20, plan 5h D20, Q3 approved; before that
entry points carried the prefix `zether` or `pqz`, [CTR-PQZ-0022](pq-zero-knowledge.md#CTR-PQZ-0022)). The Zether and PQZ tokens
implement one interface, `IConfidentialToken` (`src/confidential/IConfidentialToken.sol`), with **one selector per shared function across
both layers**, no layer argument (the combined kinds 6 and 7 are dropped, [CTR-TOK-0021](token-wrappers.md#CTR-TOK-0021)); layer-only functions sit in
`IZetherToken` / `IPqzToken` on the same scheme. `mtxTransfer` is taken (the public meta-transfer of `MetaTokenBase`), so the
confidential transfers are `mtxConfidentialTransfer…` (wallets may label them "Secure Transfer"). `shieldScale` as above.

| Function | Layers | Effect |
|---|---|---|
| `mtxShield(bytes32 toUA, uint256 amount)` | both | `amount·shieldScale` public units signer → `SHIELD_POOL`; Zether: `pending[toUA] += [amount]G`, `Y` resolved from the registry by UA id; PQZ: a TRIVIAL queue entry ([CTR-PQZ-0006](pq-zero-knowledge.md#CTR-PQZ-0006)) |
| `mtxWrapShield(address underlying, uint256 amountIn, bytes32 toUA)` | `UNDERLYING_*` | `WrappedLib` pulls `amountIn` of the leg and mints the public-equivalent `minted` **to `SHIELD_POOL`**; `minted % shieldScale ≠ 0` ⇒ `AmountNotScaled`; then as `mtxShield` |
| `mtxConfidentialTransfer`, `…Compact`, `…Single` | both | the multi-recipient / single transfers of [CTR-ZTH-0037](#CTR-ZTH-0037)/[CTR-ZTH-0038](#CTR-ZTH-0038) and [CTR-PQZ-0025](pq-zero-knowledge.md#CTR-PQZ-0025) |
| `mtxConfidentialTransferSingleCompact` | PQZ only | op 1 in commit-reveal form |
| `mtxUnshield(…, uint256 amount, bytes32 recipient)` | both | the unshield proof; `amount·shieldScale` from `SHIELD_POOL` to `recipient`; PQZ `amount = 0, recipient = 0` is a refresh; one function for native and UA recipients ([CTR-ZTH-0051](#CTR-ZTH-0051)) |
| `mtxUnshieldUnwrap(…)` | `UNDERLYING_*` | the same proof; `amount·shieldScale` burnt **from the pool**, then the leg pays `u` that value rounded down, bounded by `minOut`, nothing minted; the holder loses less than one raw underlying unit to the rounding (a public `unwrap` burns only `⌈out·q⌉`), so a client picks `amount` with `previewUnwrap(u, amount·shieldScale).burned == amount·shieldScale` |
| `mtxRollOver(bytes32 ua, uint256 n)` | Zether only (since PQZ's 3g; `IZetherToken`) | one aggregated `pending`, any `n ≥ 1` rolls it |
| `mtxRollOver(bytes32 ua, uint64 keyVersion, uint256 n)` | PQZ only (3g, [CTR-PQZ-0031](pq-zero-knowledge.md#CTR-PQZ-0031)) | roll `n` queue entries of that key version ([§7.6](pq-zero-knowledge.md#76-rollover)); event `PqzRolledOver` |
| `mtxRollOverBatch`, `mtxRollOverSigned`, `mtxSetRollOverMode` | Zether only | the roll-over functions of [ElGamal state and lifecycle](#rollover) |
| `mtxPrepareAcc(bytes32 ua, uint64 keyVersion, uint256 half)` | PQZ only | [pq-zero-knowledge.md §7.6](pq-zero-knowledge.md#76-rollover), per key version since 3g |

**Shared proof-taking signature** (controller ruling, plan 5h): `(bytes payload, bytes proof, bytes auth, bytes32 beneficiary,
bytes accHint[, layer-neutral trailing arguments])`. PQZ: `auth` = the signing UA's signature over `authDigest` (formerly
`authSig`), `beneficiary` must equal the payload's beneficiary (the call reverts otherwise), `accHint` = the optional materialised `acc`.
Zether: `auth` and `accHint` **must be empty** (the proof alone authorizes, UA-6): `AuthNotEmpty()` / `AccHintNotEmpty()`, checked first
on every proof-taking entry point; `mtxRollOver(ua, 0)` ⇒ `RollOverRange(0)`. Trailing arguments:
`mtxUnshield(payload, proof, auth, beneficiary, accHint, uint256 amount, bytes32 recipient)`; `mtxUnshieldUnwrap` takes the five and then
the leg as one calldata struct `Unwrap(address underlying, bytes32 recipient, uint256 amount, uint256 minOut)` (declared in
`IConfidentialToken`; a flat 9-argument form is stack-too-deep on the legacy code generator, `via_ir = false`). The relay allow-lists (`mtxSelectors`, address and UA path)
list these selectors; the Zether roll-overs (all four) and PQZ's `mtxRollOver` and `mtxPrepareAcc` are on them too (Task R, owner 2026-10-20, [CTR-ZTH-0034](#CTR-ZTH-0034)).

**Events** (shared names): `Shielded(bytes32 indexed toUA, address indexed from, uint256 amount, uint64 index)` (Zether `index` =
`pendingSeq`), `ConfidentialTransfer`, `ConfidentialTransferMulti` (fields unified where both layers have them),
`Unshielded` (refresh: `amount = 0`), `RolledOver(bytes32 indexed ua, uint64 rolled, uint32 accUnits, bytes32 accHash)` (Zether:
`rolled` = `accSeq`), `Credited`, `Debited`; `TransferBundles` and `RollOverModeChanged` unchanged. **Views keep their names**
(`accountState`, `pqzAccount`, …): this rule is about entry points. `NORMAL_ZETHER` has `mtxShield` / `mtxUnshield` only. There is no
`zetherRegister` / `pqzRegister` (T6): the registry's `register` is relayable (portable PoP over `registrationDigest`, anyone submits,
[accounts.md](accounts.md)), and the confidential kinds depend on that registry for gasless onboarding. **Built (P3)** as
`zether*` names, **renamed in plan 5h Task 3b** (before P3: `transferConfidential*`, `burn`, `fund`, `rollOverPublic`,
`setRollOverMode`, …; no compatibility shims, all chains are test chains); the two underlying paths emit `Shielded` / `Unshielded` only, since
nothing is minted or burnt on the user's balance (controller ruling, pending the owner).

**The pool entries and views (the Zether anonymity design; BUILT on branch `zether-pool-l2`, UNAUDITED)** are
`IZetherPool`'s, inherited by `IZetherToken` and declared on the faces of kinds 2, 3, 10 and 11 (`poolExclude` and
`poolAssocRoots` on 10 and 11 only), each a forwarder into the kind's body module O ([CTR-TOK-0030](token-wrappers.md#CTR-TOK-0030));
none is on the relay allow-lists ([CTR-ZTH-0034](#CTR-ZTH-0034)). §23.

<a id="ua-public-side"></a>
<a id="CTR-ZTH-0051"></a>**CTR-ZTH-0051** — **The public side from and to the UA ledger, and `SHIELD_POOL`** (owner 2026-10-13,
[CTR-UA-0027](accounts.md#CTR-UA-0027); pool: owner 2026-10-20, plan 5h D19). The confidential account is the Zether UA itself (CTR-UA-0014, CTR-UA-0016), which is also a SIGNING UA on the UA
ledger, so its public balance and its confidential account share one id. The **public** side — the units a shield moves into
the pool, the units an unshield moves out of it, the outer fee — may be any UA, so a PQ UA holder needs no classical key to *pay into* a
Zether token (its own confidential account is classical by nature). Since typed-signing C3 the recipient and the amount are explicit parameters of the signed entries (`mtxUnshield(Envelope, ZetherBurn, amount, recipient, proof, sig)` and `mtxUnshieldUnwrap`, struct `ZetherUnshield` / `ZetherUnshieldUnwrap`): a wallet shows the real recipient, a native address or a derived UA id, beside the hashed `proof`; the encrypted amount is absent from the struct by construction ([CTR-ZTH-0037](#CTR-ZTH-0037)).

- **`SHIELD_POOL`** (both layers): `SHIELD_POOL = address(uint160(uint256(keccak256("scaas.shield.pool.v1"))))`, not payable, cannot spend
  (as `UA_POOL`, `ShieldPoolNotPayable`); shielded value is **held there instead of being burned**. Shield: signer → pool
  (`Transfer(signer, SHIELD_POOL)`); wrap-shield: mint to the pool; unshield: pool → recipient; unshield-unwrap: burn from the pool, then the
  leg pays; the beneficiary fee: pool → the beneficiary's public UA-ledger balance (no longer a confidential credit). Invariants, tested
  on both layers (the Zether invariant handler of plan 5h Task 3z, `PqzPoolInvariantTest`): `totalSupply()` unchanged by shield / unshield / fees,
  `Σ balanceOf == totalSupply`, `balanceOf(SHIELD_POOL) == totalShielded·shieldScale`, `reserve ≥ totalSupply()`. The pool guard lives in
  `ERC20MetaTx._uaMove` (a native `SHIELD_POOL` side reverts `ShieldPoolNotPayable`, which covers outer fees, `uaExecute` fee calls and
  payee fees); a unshield's payee check also refuses `UA_POOL` (`UAPoolNotPayable`). **Trust boundary:** the layers move the pool only
  through the internal `_poolMove`, which is unguarded by design (the guarded `_uaMove` would refuse the pool); only layer code may call it, and
  any contract that inherits `ERC20MetaTx` and calls `_poolMove` can move the pool. The libraries return what the debit moved (Zether
  `fee`, PQZ `PqzCore.Paid`) and the token pays exactly that.
- **Shield from a UA.** `mtxShield` joins the UA allowlist on both Zether kinds: it moves from `_msgSender()` (the subject under a derived
  ticket, [CTR-UA-0026](accounts.md#CTR-UA-0026)) to the pool; it carries no proof, so it needs no binding.
- **Confidential ops paid by a UA (UA-5c (a)).** `mtxConfidentialTransfer*`, `mtxUnshield`, `mtxUnshieldUnwrap` join the UA allowlist
  (`ABSOLUTE`, the outer fee from the signer's UA balance), and `uaExecute` stores a UA
  envelope binding in the ticket as the address path does ([CTR-ZTH-0034](#CTR-ZTH-0034)):
  `uaEnvelopeBinding(m) = keccak256(abi.encode(TAG_UA_ENVELOPE, chainid, chainUid, token, m.from, m.batch, m.nonce,
  m.validUntil, m.mode, canonRelayer, m.fee, canonFeeRecipient))` with `TAG_UA_ENVELOPE =
  keccak256("SCAAS-ZETHER-UA-ENVELOPE-V1")`, a tag distinct from the address envelope's (as PQZ's
  `SCAAS-PQZ-UA-ENVELOPE-V1`, [CTR-PQZ-0021](pq-zero-knowledge.md#CTR-PQZ-0021)): a proof lifted from a UA envelope into an address
  envelope, or back, fails (tested in both directions).
- **Unshield to a UA (UA-5c (b)) — the same function.** There is no `…ToUA` entry point (controller ruling, plan 5h; it supersedes the
  separate `zetherUnshieldToUA` / `zetherUnshieldUnwrapToUA` of the earlier text): `mtxUnshield(payload, proof, auth, beneficiary,
  accHint, uint256 amount, bytes32 recipient)` takes the recipient as a `bytes32`. The same `OP_BURN` statement, whose recipient word
  (header word 12 counting from 0) carries `recipient`: a native recipient's word is unchanged (a zero-padded address, so existing vectors
  and statements are unchanged) and a derived id has non-zero top bits, so one proof binds exactly one recipient id with no new op tag. A
  derived id must be a registered SIGNING UA and is credited on the UA ledger by a pool move `SHIELD_POOL → recipient` (`_poolMove`; no mint, so
  no `Transfer(0, UA_POOL)`, [CTR-UA-0028](accounts.md#CTR-UA-0028)); the pools are refused as recipient. `mtxUnshieldUnwrap` to a UA pays a
  SCaaS ledger leg through `transferToUA` (`UALegNotLedger` otherwise). The prover takes the recipient as 32 bytes; the statement layout does
  not change. PQZ takes a `bytes32` recipient the same way.
- **Invariant.** `totalSupply` counts `UA_POOL` and `SHIELD_POOL`, so the reserve invariant of `WRAPPED_ZETHER` ([CTR-ZTH-0044](#CTR-ZTH-0044))
  is `reserve ≥ totalSupply()`, on a non-hybrid; a hybrid claims none ([CTR-GOV-0012](../decisions/CTR-GOV-0012.md)).
- **Unchanged:** a one-call `mtxWrapShield` from a UA source (a UA wrap-shields in two signed steps, `uaWrap` then
  `uaExecute(mtxShield)`; owner 2026-10-13); the roll-over functions; the Zether UA as the confidential account.

Status: the pool, the pool fee path and the `mtxShield` UA allowlist entry are **BUILT** (plan 5h Task 3z, UA-6 Task 4); the `mtx*` rename,
the one-function unshield to a UA and the UA-5c (a) envelope are **BUILT** (plan 5h Task 3b). PQZ takes a
`bytes32` recipient the same way. The unshield-unwrap payout is one branch, `WrappedLib.payOutTo(i, recipient, wrapped, minOut)` (3b fix 1,
on both wrapped kinds): a native id ⇒ `quoteUnwrap` + `payOut`, a derived UA ⇒ `quoteUnwrapToUA` + `payOutToUA` (`UALegNotLedger` for an
outside leg); the order is debit, pool burn of `amount · shieldScale`, beneficiary fee, then `payOutTo`.
`Shielded.from` is `_msgSender()`: for a UA signer (`uaExecute`) it is `UA_POOL` on both layers, not the UA (the shielding UA is in the same
transaction's `UAMetaTransactionExecuted(from, …)` and in the `UATransfer(ua, SHIELD_POOL, …)` of the pool move).

<a id="CTR-ZTH-0046"></a>**CTR-ZTH-0046** — **The prover views live in a stateless `ZetherStatements`** (owner, T14; pairs
with `ZetherDisclosure`). It serves `transferStatement`, `transferStatementSingle` and `unshieldStatement` (built:
`burnStatement`) from the token's `accountState`, so the token carries no prover-only view; no admin, no upgrade, one
stateless instance, as `ZetherDisclosure` ([CTR-ZTH-0043](#CTR-ZTH-0043)); it reads the curve from the token. Its output is the byte layout of [Statement](#statement-byte-layout) and
nothing else. **Built (P3)**; every view takes `envelopeBinding` (`transferStatement` too: a multi-recipient transfer
relays), and `unshieldUnwrapStatement` / `unwrapBinding` serve `mtxUnshieldUnwrap` (controller ruling, pending the owner).

It also serves `poolDepositStatement` (the Zether anonymity design, overview §2, [ZAP-0015](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0015) (7); BUILT, the pool's
L2 plan Tasks 2 and 18; UNAUDITED): the pool deposit's transfer statement, the pool `opTag` of the token's mode, the one
receiver key `H_pool` (`poolSink()`), the binding `D` ([CTR-ZTH-0006](#CTR-ZTH-0006)) and no decoy floor.

<a id="CTR-ZTH-0047"></a>**CTR-ZTH-0047** — **Regulated flags are refused on confidential kinds** (owner, T11). The flags
valid on `NORMAL_ZETHER` / `WRAPPED_ZETHER` are `PAYABLE`, `RESCUABLE`; `MINTABLE` / `BURNABLE` or `BURNER` (`NORMAL_ZETHER`);
`MINTABLE` as a hybrid, `RATE_ADJUSTABLE` / `WRAP_DISABLEABLE`, `SUPPLY_CAP_ADJUSTABLE` (`WRAPPED_ZETHER`) ([CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022);
bits 30 `BURNER` and 31 `SUPPLY_CAP_ADJUSTABLE` BUILT, build 3zb + 3zc, branch `burner-wrap-caps`). The
`ZetherBurn` unshield (`mtxUnshield`, and the refresh) is **not a burn**: it moves units from `SHIELD_POOL` to a recipient,
`totalSupply()` does not move, and it is not gated by `BURNER` (owner O1, [CTR-GOV-0029](../decisions/CTR-GOV-0029.md)); a shielded
holder that wants to destroy units unshields to itself and burns under the role check. `mtxWrapShield` and
`mtxUnshieldUnwrap` move `totalWrapped()` like any wrap and unwrap ([supply caps](token-wrappers.md#supply-caps)). The regulated
flags 5–9 (`FREEZE`, `FORCE`, `PAUSE`, `ALLOWLIST`, `DENYLIST`) are refused at creation (`FeatureInvalidForKind`; the token
validates, not the factory) ([CTR-AS-0017](asset-suite.md#CTR-AS-0017)). This is the built state, not a permanent rule: the
regulated confidential kinds (enum ids 10 `NORMAL_ZETHER_REGULATED`, 11 `WRAPPED_ZETHER_REGULATED`, off until published)
follow [CTR-GOV-0017](../decisions/CTR-GOV-0017.md); BUILT (`src/regulated/NormalZetherRegulatedToken.sol`, `WrappedZetherRegulatedToken.sol`; `test/as/confidential/Zether*.t.sol`).

The pool property on kinds 10 and 11 (the Zether anonymity design, [ZAP-0002](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0002), [ZAP-0022](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0022), [ZAP-0025](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0025); BUILT,
the pool's L2 plan Tasks 20, 24 and 27, `fa85e41f6`, `da5801d3b`, `8e3ee3ee5`; UNAUDITED) requires neither `PAUSE` nor
`FREEZE`; under `PAUSE` deposits and withdraws are refused while a ragequit stays open and is paid without the receiver
check `R` (a [CTR-GOV-0017](../decisions/CTR-GOV-0017.md) addition, owner 2026-11-30); `poolExclude` exists on 10 and 11 only
(`PoolRegulatedMatrix.t.sol`).

<a id="precompile-gas"></a>
<a id="CTR-ZTH-0015"></a>**CTR-ZTH-0015** — **The verifier forwards `gas()` to the precompiles** (it does not pin the
EIP-1108/EIP-2537 prices): one bad point makes the transaction spend all its gas, so relayers must simulate first (the
node's simulation gate). The one exception is `isSupportedOnThisChain`, whose G1MSM calls are capped: its two subgroup probes
fail by design, and two valid calls of the same shape under the same cap show that a failure there is a refusal
([§9.1](#merged-check)).

<a id="chains"></a>
<a id="CTR-ZTH-0027"></a>**CTR-ZTH-0027** — *Open (owner).* The owner put the private chain in scope as the **first**
target for confidential payments (where gas is not a blocking constraint); the private reference chain is the SCaaS testnet (chain id 22779).
Classical Zether runs there as on every chain with the curve's precompiles ([CTR-ZTH-0052](#CTR-ZTH-0052)); post-quantum
Zether is a separate class on the same chain ([pq-zero-knowledge.md](pq-zero-knowledge.md)).

## <a id="safety-gate"></a>16. Safety gate

<a id="safety-gate"></a>
<a id="dev-gate"></a>
<a id="CTR-ZTH-0052"></a>**CTR-ZTH-0052** — **Classical Zether is open on every chain that has the curve's precompiles**
(owner ruling 2026-10-31): no chain-id check in any contract or script — the SCaaS testnet 22779, the SCaaS mainnet 22777
and customer chains alike. The only chain requirement is capability: BLS12-381 needs the Prague precompiles `0x0b`–`0x10`
(EIP-2537). A chain without them fails the call: the inner-product verifier's constructor (the generators) reverts, a
token's `initialize` reverts `VerifierUnsupportedOnThisChain` (the release's transfer verifier answers
`isSupportedOnThisChain()`), and `DeployBase` registers the UA kind `zether-bls12381` only where `UAPrecompileProbe`
passes EIP-2537 (`DEPLOY_ZETHER` refuses such a chain before deploying anything). The same answer also requires G1MSM to
refuse a point outside the subgroup ([§9.1](#merged-check)). Never on Hedera (`ZetherLayer` refuses a
Hedera env; `DEPLOY_ZETHER` refuses a Hedera deploy; the Hedera registry gets no `zether-bls12381`; regression test
`test/zether/ZetherNoEip2537.t.sol`).

<a id="zether-no-eip2537"></a>**Change (owner 2026-12-21, [ARCH-POS-0046](../decisions/ARCH-POS-0046.md); the
contracts' refusals and the registry's kind predicate BUILT as above; the name `ZETHER_NO_EIP2537` BUILT on branch
`pq-kind-path`, `1a14b4d1c` (`script/DeployBase.sol`; `test/ua/UADeploy.t.sol`'s
`test_kp17_zether_no_eip2537_named` and `test_probeFailureDisables`); UNAUDITED;
[spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §7).** An EVM chain without EIP-2537
refuses classical Zether, and no software BLS12-381 verify is built for it: the owner's confirmation under
[ARCH-POS-0018](../decisions/ARCH-POS-0018.md), for every such chain alike. It covers the UA kind `zether-bls12381`
(`0x0141`), every Zether token kind and the Zether pool; the other BLS12-381 kinds keep their own rules, and a
`zether-<family>` on another family's own host functions is not touched.

- **The fork gate comes first.** Every EVM deploy target runs Amsterdam, whose fork carries EIP-2537, and the deploy
  checks it on the live chain before anything is sent, `FORK_NO_EIP2537`
  ([NET-EVM-0006](../networks/evm.md#fork-live-gate)'s Change of 2026-12-21). `ZETHER_NO_EIP2537` is the
  Zether-specific name beside it, for a forge run that still meets a failing probe.
- **Derived from the live probe.** A chain has EIP-2537 for this rule when `UAPrecompileProbe` passes on it. No list
  names chains or kinds, and no deploy code reads the profile's `eip2537`, which stays a record.
- **At the deploy.** `DEPLOY_ZETHER` where the probe does not pass is refused by name, `ZETHER_NO_EIP2537`, before
  any registry, factory or Zether transaction of the forge run; it replaced the unnamed message built before. The
  chain step's own creations may already be on chain by then.
- **The kind follows the same probe (BUILT).** A generation-1 registry holds `zether-bls12381` exactly where the probe
  passes, `_checkGen1Kinds` requires it under the same result, and only the `DEPLOY_ZETHER` step calls
  `setTokenKindEnabled` for a Zether token kind. A registry deploy without `DEPLOY_ZETHER` asks for no Zether and is
  not refused by this name.
- **The contracts stay the authority.** The deploy checks are extra guards. On a chain without the precompiles the
  verifier's constructor reverts and a token's `initialize` reverts `VerifierUnsupportedOnThisChain`, whoever enabled
  the kind (`test/zether/ZetherNoEip2537.t.sol`).

- `OpenFactory.tokenKindEnabled(NORMAL_ZETHER / WRAPPED_ZETHER)` starts `false`; `setTokenKindEnabled` (registrar) is the
  generic gate of every kind (plan 5g-Z2): enabling the Zether kinds is an admin act per chain; creating a `*_ZETHER`
  token reverts when the kind is off (`KindDisabled`).
- The release's verifiers stay pinned ([CTR-ZTH-0020](#CTR-ZTH-0020)).
- The NatSpec of every Zether contract carries **UNAUDITED**.

<a id="parameters"></a>
<a id="CTR-ZTH-0032"></a>**CTR-ZTH-0032** — **Classical Zether is BLS12-381 only** (owner). BLS12-381 is more secure
(~117–126 vs ~100 bit) and measured more expensive than bn254 (the bn254 figures are kept in the "Legacy bn254" notes
of §3 and §19). The bn254 line — the kind `zether-bn254`, its Schnorr verifier, the bn254 token verifier
instances and `proofSystemId`, deploy steps, vectors and prover paths — is in `smartcontracts/evm/legacy/ua6/`
(backup, not deleted); the NUMS generators and parameters of §2–§5 name bn254 only for that legacy line.

<a id="pinned-verifier"></a>
<a id="CTR-ZTH-0020"></a>**CTR-ZTH-0020** — **One canonical verifier set per curve, fixed at deployment; the creator never names a
verifier** (owner rulings 2026-10-19 / 2026-10-20, on-chain review W-B; built in plan 5g-Z1). Before, the creator passed
`conf.verifier` and the factory only checked code and `isSupportedOnThisChain()`, so a token from a registered implementation
could carry a fake verifier (`true` for every proof ⇒ `mtxUnshield` drains the escrow). Now:

- **Verifiers, per curve** (owner 2026-10-19: split for less code per call): a **transfer verifier** (`verifyTransfer`,
  `verifyTransferMulti` and the group operations the token and `ZetherDisclosure` use), a **burn verifier** (`verifyBurn`:
  unshield, unshield-unwrap) and one **inner-product verifier** (the NUMS generators, §3, every 64-bit range proof and the
  one MSM of a proof, `verifyFold` by `STATICCALL`, [CTR-ZTH-0053](#CTR-ZTH-0053)), which the other two fix in their constructors
  (`innerProduct()` immutable; they read the generator store from it). Same statements, proofs and verdicts as the former
  combined verifier; sizes and gas in §19 and `smartcontracts/evm/runs/2026-10-19-5gz.txt` (layout (2) of three measured).
- **The implementation holds them.** `NormalZetherToken` / `WrappedZetherToken` take the disclosure contract,
  the transfer verifier and the burn verifier as constructor arguments (immutables; the two verifiers must share one
  `proofSystemId`), so every clone of a release uses them; `verifier()`, `burnVerifier()` and `curve()` (the transfer
  verifier's `curveName()`) read them. The curve is an attribute of the release, version numbers carry no curve meaning
  (since UA-6 the deploy releases BLS12-381 as version 1 of each kind; the bn254 releases are in `legacy/ua6/`). `ConfidentialConfig` has no
  verifier field (plan 5g-Z2; for the PQZ kinds too, [pq-zero-knowledge.md](pq-zero-knowledge.md)).
- **The factory deploys them with the release's env** (plan 5g-Z2, owner 2026-10-20; it replaces 5g-Z1's
  constructor-fixed `Canonical` sets, `zetherVerifiers` / `pqzVerifier` and `NotCanonicalVerifiers`). The registrar
  publishes per kind a versioned, never-changed `Env` whose `deps` are, for `*_ZETHER`, the transfer, burn and
  inner-product verifier and `ZetherDisclosure` of one curve (positions `ENV_ZETHER_*` 0–3), for `*_PQZ` the
  `PqzKeyVerifier` (`ENV_PQZ_VERIFIER` 0); `deployTokenImplementation(kind, version, envVersion, initcode, implArgs)`
  `CREATE2`s the init code with that env appended, so the verifiers are immutables of the release by construction
  ([CTR-TOK-0003](token-wrappers.md#release-env)). The Zether constructor refuses missing code, two verifiers of different
  proof systems, verifiers not fixed to `deps[2]`, a swapped or duplicated transfer / burn pair (the transfer verifier
  must answer `ringSize()`, the burn verifier must not) and a Hedera env (`BadInit`); its `initialize` refuses a transfer
  verifier that does not run on this chain (`VerifierUnsupportedOnThisChain`, moved from the factory). No setter, no admin
  list (an admin list would only move the trust to the admin key); a new verifier set is a new env version and a new
  release; tokens of older versions keep theirs. `createTokenUnregistered` refuses every confidential kind. The UA registry's Zether kind (`zether-bls12381`) verifies with `ZetherSchnorr*Verifier`, fixed in the registry constructor, not with these proof
  verifiers: unchanged.
- **Limit, stated plainly:** the factory proves which env was appended to a release's init code and that the env's
  listed libraries had their pinned code hashes, not which libraries the code links nor what it does; a deliberately malicious registrar can still deploy init code that ignores the env. The registrar's key is
  the trust root for code — a multisig / UA msig before mainnet (a timelock is an option, not built).
- **Clients and the gateway** accept a Zether token only when the chain's published `OpenFactory` answers
  `isRegisteredToken(token)` and `registry()` equals the chain's canonical registry; the factory is the published source of
  the verifier addresses (`releaseOf(kind, version)` → `tokenEnvOf(kind, envVersion).deps`). The built `clients/clientkeys/src/zether.js` does not check this yet. Tests: the client
  refuses an unregistered token or a foreign `registry()`; the gateway errors when relaying a Zether op of one. The gateway
  half is [NODE-GW-0001](../node/gateway.md#NODE-GW-0001)'s door; the client half
  [CLI-SGN-0010](../clients/signers-clientkeys.md#CLI-SGN-0010). Status: contracts **BUILT** (5g-Z1, 5g-Z2), clients and gateway
  **SPECIFIED**.

Open work (owner/operator; none of it is a deploy gate, owner ruling 2026-10-31): there is no dev gate to lift — the
kind is open on every chain with EIP-2537 once `setTokenKindEnabled` turns it on ([CTR-ZTH-0052](#CTR-ZTH-0052)); an independent
cryptographic audit (Σ-Bulletproofs, transcript, inner-product argument, registry PoP) is still wanted, and until one is
recorded the label stays **UNAUDITED** and client screens show the warning
([README](README.md#production-gates-unaudited)); the curve is decided, BLS12-381 only ([CTR-ZTH-0032](#CTR-ZTH-0032)), the
bn254 line is legacy (`smartcontracts/evm/legacy/ua6/`); gas optimization continues ([§19](#gas-measured)).

- **The pool verifier set (the Zether anonymity design, [ZAP-0009](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009); BUILT on branch `zether-pool-l2`, the pool's L2
  plan Tasks 7–11, 9 (`646587132`), 13 (`a63aa2af4`) and 14 (`bacf66124`); UNAUDITED).** A Zether release with the
  pool property carries a fifth dependency, `deps[ENV_ZETHER_POOL]` (index 4, [CTR-TOK-0029](token-wrappers.md#CTR-TOK-0029)):
  `ZetherPoolVerifier`, the PLONK / KZG verifier with the commit-and-prove column, its support probe (`isSupportedOnThisChain`,
  `probeGas`) and the linked key libraries `ZetherPoolKeys` (`ZetherPoolKeysPart0`–`2`, circuits 0–18, generated from the
  EIP-4844 2^15 sub-transcript `POOL_TRANSCRIPT_SHA256` names). The token's `initialize` recomputes `sha256(keyBytes(id))`
  for its keys and compares it with `POOL_KEY_DIGESTS(id)` (`PoolKeyDigest`), so the token, not the library's report, is the
  check. The release's transfer verifier also accepts the two pool deposit `opTag`s (§7); relation, transcript and
  `proofSystemIdMulti` are unchanged. The deploy publishes the set as `deps[4]` of kinds 2, 3, 10 and 11
  (`DeployBase._deployZether`, JSON `zether_pool_verifier_set`) after refusing a set that is not the release's: its
  transcript and, per circuit, `sha256(keyBytes)` and `POOL_KEY_DIGESTS` against the deploy's own pins
  (`POOL_RELEASE_KEY_DIGESTS`, equal to `keys-release.json`), else `PoolKeyDigest(circuitId)`; and, before anything of the
  stack is sent, the fit check of the measured pool rows ([§23](#23-anonymity-pool-zetherpool)). BUILT on the branch (the
  plan's Task 31, `efbcbdb77`; tests `test/zether/ZetherDeploy.t.sol`); the anvil e2e of the release is SPECIFIED.

## 17. Client decryption and limits

<a id="client-decryption"></a>
<a id="CTR-ZTH-0019"></a>**CTR-ZTH-0019** — **Configurable client BSGS plus a device balance cache** (owner; replaces the
constant `DECRYPT_BOUND = 2^40`). BSGS `BsgsParams(table_bits 18–27, bound_bits ≤ 54)`; the baby-step table (16 B ×
2^table_bits; the multiples `[j]G`, identical for every account) is public data (regenerated, or loaded from a file and then checked: correct shape, sorted, each `j`
exactly once, 64 random entries recomputed); a result is returned only when `[v]G == target`, so a wrong table can only
miss, never mislead. Defaults: WASM/mobile `table_bits 22, bound_bits 44`, desktop 24–26 with `bound_bits 54` by RAM; WASM refuses a 2^27 table (2 GiB — a 32-bit
`Vec` cannot hold it) and stops at 2^24 unless called with `allowLargeTable`; the native API checks RAM.

The balance cache
`{ua, token, accSeq, balance}` lives in an AES-GCM box whose key is derived from `x` (opened only after the confidential
vault is opened), is checked with `check_balance` on every use, and is updated on rollOver (`b += pending`, i.e. `+pending`, BSGS only on
`pending`) and on own spending (`b −= v + fee`, i.e. `−v−fee`). When `acc` changes outside the wallet's view (someone else's public rollOver,
a late credit, an unrecorded own spend), the last verified value is the anchor and the wallet BSGS-searches the
**difference** `(C − [x]D) − [b_cache]G` (up, then down) within the device bound; `accSeq` only increases — an `acc` with an `accSeq` below the
anchor is refused.

Only when the difference also exceeds the bound does the wallet ask for `zether-read-balance` (native,
`--table-bits` default 24, 20–27, refuses without enough RAM; the key only through a piped stdin, a terminal is refused,
it never leaves the machine). It decrypts only a ciphertext it rebuilt itself from storage words it read as a reading
layer meeting the requirements of §4.2 of the spec linked below, or reads the holder's own sealed balance-cache box
(`--cache-box`). `--rpc` takes the nodes the holder names ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)): failover in the order given by default, or with `--rpc-agree`
a strict majority returning the same complete read at one block; the URL and body go to curl on its stdin. With `--rpc`
as well, the cached balance is used only when it checks against the rebuilt `acc` (`accSeq` and `[b]G == C − [x]D`),
else the rebuilt `acc` is searched by BSGS. A pasted ciphertext (`--ct`) exists only in a build with the test feature
`hazmat`. The output carries `"source": "rpc"`, `"source": "cache"` (the box alone, no chain read) or `"source": "cache+rpc"`
(`"source": "pasted"` only under `hazmat`). The reading-layer requirements and the cache box are defined in the
[no-decryption-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2 and §4.7. The API accepts
numbers `> 2^53 − 1` only as decimal strings and returns amounts as strings (beyond JavaScript's `2^53`).

| `table_bits` | Memory | Table build (once) | Worst-case search to 2^54 (desktop) |
|---|---|---|---|
| 22 | ~64 MiB | ~1.5 s | ~25 min |
| 24 | ~256 MiB | ~6 s | ~6 min |
| 25 | ~512 MiB | ~12 s | ~3 min |
| 26 | ~1 GiB | ~24 s | ~1.5 min |
| 27 | ~2 GiB | ~47 s | ~47 s |

These times are **estimates** from ≈ 0.35 µs per step on a desktop (Android ≈ 4× slower; no benchmark exists in
`zether-prover`); the number of search steps is 2^(bound_bits − table_bits), entries 16 bytes.

<a id="balance-cache-key"></a>
<a id="CTR-ZTH-0024"></a>**CTR-ZTH-0024** — **The client balance-cache key includes the chain**: `chainId:ua:token`; with chain
identity it becomes `chain_uid` ([NET-ALL-0022](../networks/README.md#NET-ALL-0022)). **Not built:** the built key is
`ua:token`, in three places that change together as one task: `clients/clientkeys` (`keyOf` in `src/zether.js`, the
entries `sealBalanceCache` seals), `clients/zether-prover` (`state.rs`, the cache box a command opens) and the reader
`zether-read-balance` (`--cache-box`); the owner schedules that change separately (2026-12-02). Test:
two chains with the same token address do not make each other `staleSeq`. The client implementation is
[CLI-SGN-0010](../clients/signers-clientkeys.md#CLI-SGN-0010).

<a id="schnorr-export"></a>
<a id="CTR-ZTH-0025"></a>**CTR-ZTH-0025** — **The public `schnorrSign` export takes no caller-chosen nonce `k`**: it is
`schnorrSign(curve, x, msg)` and throws on a fourth argument (BUILT, `clients/clientkeys/src/zether.js`; before
2026-12-05 it was `schnorrSign(curve, x, msg, k)`). The fixed-`k` path is `schnorrSignVectorNonce(curve, x, msg, k)` in
the vector tooling only (`clients/clientkeys/scripts/zether-vector-nonce.mjs`, read by the vector test and generator; not
in `src/` and not in the shipped keys bundle; core-l0 audit cx F-6, F-10, D-17). Test: the public export does not
accept `k`.

<a id="limits"></a>

Limits (shielded units; for a 6-decimal stablecoin kept to 2 decimals, `shieldScale = 10^4`, one unit = 0.01):

| Limit | Where decided | Value |
|---|---|---|
| Maximum shielded supply of a token (hard cap) | `MAX_TOTAL_SHIELDED` | 2^54 = 18,014,398,509,481,984 units (≈ $180 trillion at one unit = $0.01; ≈ $706 billion when one unit is worth 1/25,500 USD, a low-value fiat unit with `shieldScale = 1`) |
| Actual supply cap of a token | `maxDecryptableShielded`, set by the creator at `initialize`, ≤ 2^54 | per token |
| Maximum balance of one account | ≤ the token's supply | ≤ 2^54 |
| **Maximum amount of ONE transfer** (`v < 2^n_v`) | `n_v` | 2^64 − 1 ⇒ in practice bounded only by the sender's balance: the whole balance in one transaction (the former 2^32 − 1 = 4,294,967,295-unit cap — $42.9 million at one unit = $0.01 — forced large payments into several transactions, whose count revealed "amount > cap") |
| Withdrawal (`mtxUnshield`) | `0 < amount ≤ maxDecryptableShielded` | ≤ the supply |
| Confidential fee | `confidentialFee < 2^n_v` **and** `< maxDecryptableShielded` (else `BadInit`, `ZetherLib.init`) | < 2^64 and < `maxDecryptableShielded` |
| Amount provable by disclosure | `amount < 2^n_v` | < 2^64 |
| Node gas cap per transaction | `max_gas_per_tx`, default 3,000,000 | **below** every transfer (single, minimum gas limit: bn254 3,593,875 direct / 3,750,726 relayed, BLS12-381 4,284,877 / 4,465,468) ⇒ a chain with Zether sets ≥ 4.5 M; the cap is on the total gas limit (regular + state, `min(max_gas_per_tx, block limit, 2^32 − 1)` under Amsterdam), so a large `M` needs it above 2^24 (edge transfers 21.4–34.3 M in total, [§19](#gas)) |

| Client limit (defaults) | Value |
|---|---|
| Balance a wallet can read **without** a cache | mobile 2^44 (≈ $176 billion at one unit = $0.01); desktop up to 2^54 |
| Balance a wallet can read and spend **with** a cache | up to 2^54 |
| Incoming money between two rollOvers that a mobile wallet decrypts itself (`pending`) | 2^44 per round (≈ $176 billion at one unit = $0.01) |

Beyond the mobile `pending` limit nothing is lost: roll over more often, or read on a desktop/CLI. When the cache is
lost: a balance ≤ the device's BSGS bound is read again; a larger one needs a desktop or the CLI.

## <a id="decryption-bound"></a>18. Decryption bound

<a id="decryption-bound"></a>

The `MAX = 2^32 − 1` of the original Zether (`ZSC.sol`: `uint256 constant MAX = 4294967295`; `fund` requires
`bTransfer <= MAX` and `bTransfer + bTotal <= MAX`; `burn` requires `bTransfer <= MAX`; the client `utils.readBalance` loops
linearly `b = 0 … B_MAX` with `B_MAX = 4294967295` (`B_MAX = 2^32 − 1`); its range proofs are 32 bits, every proven value in `[0, 2^32)`: `ZetherVerifier` `m = 64` = 2 values
× 32 bits, `n = 6` rounds, `BurnVerifier` `m = 32`, `n = 5`) is a **decryption bound, not a soundness bound**:

1. A balance is ElGamal `(C, D) = (g^b·y^r, g^r)`; the owner computes only `g^b = C·D^{-x}` and must solve a discrete
   logarithm, solvable only when `b` is known to lie in a small range — `MAX` is that range (linear search, or BSGS /
   kangaroo in O(√MAX), still bounded by MAX).
2. The contract enforces the bound by capping the **total** (`mtxShield` checks `bTransfer + bTotal <= MAX`; the original ZSC's `fund`): every balance
   ≤ the total ≤ MAX, so every wallet can read its balance.
3. It is not "the maximum per transfer"; it only coincides with the original 32-bit range proofs, and the "amount out
   of range" messages caused that misreading. Per transfer the limit is the range proof and the balance; MAX is the
   bound that keeps a balance **readable**. With an 18-decimal token, 2^32 − 1 units are only 4.29e-9 tokens, and as a
   `constant` it cannot be set per token.

Simply raising MAX (e.g. `MAX = 2^128 − 1`, as an old note proposed) is accepted by such a contract but makes balances unreadable (2^128 search
steps) and therefore unspendable (the prover needs the plaintext balance). SCaaS splits the original MAX into three
independent quantities:

| Role of the original MAX | Original | SCaaS |
|---|---|---|
| Soundness: provable value of **one transfer** | 32-bit range proof | `n_v = 64` (6 rounds) — each transfer bounded only by the balance |
| Soundness: **remaining balance** after spending | 32-bit range proof | `n_b = 64` (6 rounds) |
| Total supply cap of the token (how the contract enforces the decryption bound) | 2^32 | `MAX_TOTAL_SHIELDED = 2^54`; each token sets `maxDecryptableShielded ≤ 2^54` |
| **Decryption bound** (the real MAX) — the owner solves the discrete log of its balance | linear search to 2^32, enforced by the 2^32 total cap | BSGS O(√bound), client-configured table 2^18–2^27, search bound ≤ 2^54; + device balance cache |

Raising the bound further. Decryption = finding `b` from `g^b` knowing `b < bound`. Pollard kangaroo needs ≈ 2·√bound point additions with near-constant memory and
parallelizes on cores and GPUs. Estimates on bn254 (CPU ≈ 0.35 µs per addition per core; high-end GPU ≈ 2–5 × 10^9
additions/s, extrapolated from public secp256k1 kangaroo tools written for the "Bitcoin puzzle", since the point-add cost is close; BLS12-381 ~2–3×
slower) — **to be measured on real hardware**:

| Bound | √bound | Desktop, 1 core | 16-core CPU | 1 high-end GPU |
|---|---|---|---|---|
| 2^54 | 1.3e8 | ~0.8–6 min (BSGS table 2^27–2^24) | ~5–20 s | < 0.1 s |
| 2^60 | 1.1e9 | ~12 min | ~45 s | ~0.5–1 s |
| 2^64 | 4.3e9 | ~50 min | ~3 min | ~2–4 s |
| 2^72 | 6.9e10 | ~13 h | ~50 min | ~30–70 s |
| 2^80 | 1.1e12 | ~9 days | ~14 h | ~7–18 min |

A total above 2^54 must address three things: (1) soundness does not bound the total ([CTR-ZTH-0018](#CTR-ZTH-0018)):
completeness needs only `total ≤ 2^64 − 1` with `n_b = 64` (the other code bounds hold to 2^64 too: `v < 2^64`,
`fee < 2^64`, burn `amount + fee < 2^65 < r`, disclosure `amount < 2^64`), so a total up to `2^64 − 1` needs a new
`MAX_TOTAL_SHIELDED` constant (a new implementation version) and a decryption plan, **not** larger range proofs; only a
total `≥ 2^64` needs `n_b = 128` (BP-2 grows by `2·64 + 2 = 130` points, 144 → 274, × ≈ 8.2 k gas per point ≈ **+1.06 M**
⇒ transfer ≈ **+32 %**, 3.29 M → ≈ 4.35 M; burn ≈ +76 %, 1.40 M → ≈ 2.46 M; estimates); (2) mobile devices have no
usable GPU — they keep the cache and a small BSGS; (3) outsourcing the search to a GPU machine does not reveal the key
(only `g^b` is needed) but that machine **learns the balance `b`** — use only machines the account owner controls.

The
shipped client BSGS would need ~2^33 steps with a 2^27 table to reach 2^60 (~50 min on one desktop core), unusable for
recovery; a kangaroo tool is not built (`elgamal.rs` has BSGS only). Recommendation: keep the 2^54 total for v1; a token
that needs more opens a separate change (a new `MAX_TOTAL_SHIELDED` up to `2^64 − 1` with `n_b = 64`, plus an internal
GPU kangaroo tool, measured first). Separate **series** are separate, non-fungible tokens with their own escrow; no
factory path creates linked series.

## <a id="gas-measured"></a>19. Gas (measured)

<a id="gas"></a>

Not re-measured after `zether-msm` ([CTR-ZTH-0053](#CTR-ZTH-0053)): every verifier figure below is the per-equation verifier's.

Measured with `gasleft()` around the call in tests (`forge test --match-path 'test/zether/*' -vv`, forge 1.3.5, EVM
Osaka, solc 0.8.37, chain 31337, real proofs from the prover vectors and `ZetherProver.sol`; **re-measured 2026-10-11 on
the P3 kinds** for `n_v = 64`, the figures of the old `ZetherToken` are gone): **execution gas, excluding the 21,000
intrinsic and calldata** (a bn254 transfer ≈ 3.9 KB calldata ≈ +52 k; BLS ≈ 7 KB ≈ +99 k). Verification gas does not
depend on the value (identical for `v = 300`, `v = 2^32 + 5`, `v = 2^64 − 1`). The test that produced each figure is in
the first column; `mtxUnshield` is on `NORMAL_ZETHER` (public mint, no underlying transfer); `mtxWrapShield` and
`mtxUnshieldUnwrap` are not measured. UA-6 (U9) removed the registry authorization call and the `authSig` calldata
from every spend and moved the owner ops to `requireAuthorized`; the BLS12-381 figures below are re-measured after it (UA-6 U18, 2026-10-20, `runs/2026-10-20-ua6-gas.txt`; the
max-`M` rows of the EIP-7825 table were re-measured 2026-10-27, `runs/2026-10-27-zether-gas-v3.txt`).

| Operation (test) | BLS12-381 | Earlier estimate (bn254 unless noted) | Deviation (n_v = 64) |
|---|---|---|---|
| `verifyTransfer` (verifier, auditor off; `ZetherVerifier.t` `test_transferBls`) | **2,962,817** | BP 1,507 k + Σ 171 k = 1,678 k | +63 % |
| `verifyTransfer` (auditor on; `test_transferBlsAuditor`) | **3,004,284** | +27.5 k | matches (+28 k / +43 k) |
| `verifyBurn` (`test_burnBls`) | **1,457,771** | ~1.27 M | +6 % |
| `mtxConfidentialTransferSingle` / `mtxConfidentialTransfer` (multi) | see tables (a) and (b) below | earlier single-recipient figures: 3.29 M / 3.92 M (direct, auditor, inner fee) | superseded by (a) |
| `mtxUnshield` (`ZetherNormal.t` `test_lifecycleShieldTransferRollOverUnshield`) | **1,568,179** | ~1.27 M | +13 % |
| `mtxShield` (first credit / warm; `test_shieldAndRollOverGas`) | 214,130 / 34,021 | — | UA-3 (`kindOf`); before 159,788 / 25,384 and 215,748 / 33,639; UA-6 −2.4 k / −0.4 k |
| `mtxRollOver` (work / no-op; `test_shieldAndRollOverGas`) | 166,822 / 2,922 | ~66 k execution | unchanged |
| `mtxRollOverSigned` (Schnorr; `test_ownerOnlyRollOver`) | **207,962** | ~31 k | UA-3: the registry's verifier call and `Y` from SSTORE2 (before 135,768 / 199,750) |
| UA registry `register`, self (`UARegistryZether.t` `test_registerSelf`, cold, `--isolate`) | **251,761** | — | UA-3: the UA PoP + SSTORE2(`Y`) for `keyOf` (CTR-ZTH-0050); 205,059 before the UA index and UA-6 (main 250,236) |
| `register` SELF_SCHNORR, the backed-up registry (`legacy/ua3`, `UniversalAccountRegistry.t` `test_registerGas`) | 194,966 | ~105,750; BLS ~160 k | P3: 102,659 / 83,440; +67 k / +112 k in P3b, the key kept for `keyOf` (CTR-ZTH-0050) |

<details><summary>Legacy bn254 column (as measured before UA-6; <code>legacy/ua6/</code>)</summary>

| Operation | bn254 |
|---|---|
| `verifyTransfer` (verifier, auditor off; `ZetherVerifier.t` `test_transferBn254` / `Bls`) | **2,738,357** |
| `verifyTransfer` (auditor on; `test_transferBn254Auditor` / `BlsAuditor`) | **2,766,616** |
| `verifyBurn` (`test_burnBn254` / `Bls`) | **1,349,144** |
| `mtxUnshield` (`ZetherNormal.t` `test_lifecycleShieldTransferRollOverUnshield`) | **1,439,816** |
| `mtxShield` (first credit / warm; `test_shieldAndRollOverGas`) | 160,332 / 25,928 |
| `mtxRollOver` (work / no-op; `test_shieldAndRollOverGas`) | 115,783 / 3,093 |
| `mtxRollOverSigned` (Schnorr; `test_ownerOnlyRollOver`) | **144,588** |
| UA registry `register`, self (`UARegistryZether.t` `test_registerSelf`, cold, `--isolate`) | **165,126** |
| `register` SELF_SCHNORR, the backed-up registry (`legacy/ua3`, `UniversalAccountRegistry.t` `test_registerGas`) | 169,802 |

</details>

`n_v` 32 → 64 (measured 2026-10-05) adds exactly one inner-product round and 64 pairs `G_i`/`H_i` to the BP-2 MSM of Bulletproof #1:
≈ +538 k (bn254) / +519 k (BLS) execution gas, ≈ +20 %/+15 % on a single-recipient transfer. The relayed form adds ≈ +85 k (bn254, `ZetherRelay.t` `test_relayedTransferSingle_outerFeeFromPublicBalance_innerFeeToBeneficiary`) to a direct transfer. Burn is unchanged (BP#2 only).
A few hundred gas of drift on `register`/`mtxRollOverSigned` is bytecode/memory layout, not logic. Why the numbers differ
from earlier estimates, so nobody "fixes" the wrong thing:

- **bn254 verify +63 % over the estimate:** the estimate assumed one `n_v = 32` BP and 6,550 gas per MSM point; now
  two `n = 64` BPs (2 × 144 BP-2 points + 2 × 5 BP-1) plus 32 Σ points = 330 points. Each point is a `staticcall` 0x07
  + 0x06 through an assembly loop plus buffer copies, plus 8 small Σ MSMs (each paying its own overhead) and the keccak
  transcript over a 960 B statement. The irreducible floor is 6,150 × 330 points ≈ 2.03 M (before `n_v = 64`: 264
  points ≈ 1.62 M).
- **BLS is more expensive than bn254, not cheaper:** final EIP-2537 prices G1MSM at 12,000 per pair × a discount whose
  floor is **519/1000** at k ≥ 128 ⇒ ≈ 6,230 gas per point — level with bn254 `ecMul` — while the estimate assumed a
  deeper discount; plus 128 B points (double memory/calldata). BLS12-381's advantage is **security** (117–126 bit), not
  gas.
- **The token adds ~560 k (bn254) over verification:** storing the disclosure bundle `Y_t‖C_out‖D_out‖C_aud` (256 B ≈ 9
  new slots ≈ 200 k — the price of `transferCiphertext`, [CTR-ZTH-0014](#CTR-ZTH-0014)), updating `acc`/`pending` as `bytes`
  in storage, the `g1Add/g1Sub/g1MulBase` calls to the verifier, the registry auth call (`requireZetherAuthorized`, removed in UA-6).
- **rollOver:** 4 `bytes` points rewritten + 2 additions through the verifier; the estimate counted 10 warm SSTOREs.

<a id="gas-multi"></a>
**(a) Transfer, single and multi-recipient** (2026-10-11, re-measured on P3b: the salt, the 480-byte header, the memo;
`NormalZetherToken`, `ZetherLib`, `ZetherDisclosure`). `test/zether/ZetherMulti.t.sol` `test_gas*`, forge 1.3.5, Osaka, `gasleft()` around the call: execution gas
without the 21,000 intrinsic and calldata, each cell from a fresh state (every recipient and the beneficiary get their
first credit), inner fee to a beneficiary, one real recipient and `M − 1` decoys at 0, real proofs (test prover
`ZetherProver.sol`). **on** = auditor on; **out** = the same auditor-on token, the sender leaves the auditor out
([CTR-ZTH-0042](#CTR-ZTH-0042): every `C_aud = O`, statement `Y_a = O`). Calldata = the ABI-encoded call in bytes (same for
on and out). Compact = `mtxConfidentialTransferCompact` (and `mtxConfidentialTransfer` on a COMPACT token), BUNDLE = `mtxConfidentialTransfer` on a
BUNDLE token (the `NONE` form, `mtxConfidentialTransferNoBundle`, is retired: review C0-3, its rows are dropped).

| Curve | Entry | Aud. | M = 1 | M = 2 | M = 4 | M = 8 | Calldata (M = 1 / 2 / 4 / 8) |
|---|---|---|---|---|---|---|---|
| BLS12-381 | `mtxConfidentialTransferSingle` | on | 3,962,306 | — | — | — | 6,916 |
| BLS12-381 | `mtxConfidentialTransferSingle` | out | 3,841,474 | — | — | — | 6,916 |
| BLS12-381 | Compact | on | 3,673,079 | 5,437,135 | 8,925,099 | **15,942,363** | 7,012 / 10,212 / 16,644 / 29,476 |
| BLS12-381 | Compact | out | 3,632,840 | 5,355,647 | 8,760,589 | 15,609,732 | same |
| BLS12-381 | BUNDLE | on | 3,976,535 | 6,046,855 | 10,191,643 | **18,499,048** | 6,948 / 10,116 / 16,452 / 29,124 |
| BLS12-381 | BUNDLE | out | 3,856,696 | 5,806,166 | 9,708,732 | **17,529,613** | same |

<details><summary>Legacy bn254 rows (minimum gas limits as measured on Osaka before UA-6; <code>legacy/ua6/</code>; not re-measured: no bn254 verifier is deployed any more, and the prover keeps them with its <code>HASH_RECORD_GAS</code> stop-gap on compact)</summary>

| Curve | Entry | Aud. | M = 1 | M = 2 | M = 4 | M = 8 | Calldata (M = 1 / 2 / 4 / 8) |
|---|---|---|---|---|---|---|---|
| bn254 | `mtxConfidentialTransferSingle` | on | 3,352,792 | — | — | — | 3,908 |
| bn254 | `mtxConfidentialTransferSingle` | out | 3,284,946 | — | — | — | 3,908 |
| bn254 | Compact | on | 3,239,635 | 4,809,467 | 7,916,175 | 14,198,340 | 4,004 / 5,732 / 9,220 / 16,164 |
| bn254 | Compact | out | 3,212,449 | 4,754,406 | 7,804,810 | 13,972,187 | same |
| bn254 | BUNDLE | on | 3,368,038 | 5,068,803 | 8,481,710 | 15,353,653 | 3,940 / 5,636 / 9,028 / 15,812 |
| bn254 | BUNDLE | out | 3,301,051 | 4,954,040 | 8,270,846 | 14,948,398 | same |

</details>

- **Per extra recipient** (slope M = 1 → 8, auditor on): bn254 Compact ≈ 1.57 M, BUNDLE ≈ 1.71 M (NONE ≈ 1.53 M, retired);
  BLS12-381 Compact ≈ 0.75 M, BUNDLE ≈ 0.97 M of regular gas (2026-12-28) — against ≈ 3.35 M / 2.70 M for another separate transfer.
- **What P3b added** (against P3): the commit-reveal memo +72 k at M = 1, +274 k at M = 8 (either curve: storage); the
  salt in a stored `R` +26 k (one slot); the 480-byte header and the salt in calldata ≈ +3 k.
- **The auditor scan:** the multi cells carry ≈ 1 k per leg for the `C_aud` scan that picks `Y_a` ([CTR-ZTH-0042](#CTR-ZTH-0042)).
- **What `…/v3` added** (review C0-1 / C0-9, review2 T3; Amsterdam, state gas included, `runs/2026-10-27-review2-t3-zether-gas.txt`;
  the table above is the older Osaka measurement): `validUntilBlock` +32 B calldata, ≈ +2 k per transfer; per audited leg
  `D_aud_j` (+128 B calldata and statement), `A_Daud_j`, `z_tj`, E6′_j and the pairwise-distinct check: ≈ +50 k (HASH;
  commit-reveal stored only a hash then), ≈ +490 k on BUNDLE (`D_aud_j` stored in `R`: four more new slots); M = 8 verify 13.20 M → 13.57 M; the single
  format and the burn unchanged but for the header word. The BUNDLE-with-auditor edge cell (M = 6) now needs 33.1 M /
  34.3 M total gas (direct / relayed), `ZetherGasLimit`'s edge limit is 36 M; the prover's per-`M` table predates it (the
  edges still settle).
- **What review C0-3 added** (owner ruling 2026-10-27; `…NoBundle` retired; Amsterdam, isolated, `vm.lastCallGas()` for the
  regular / state split, `runs/2026-10-27-review2-t5-zether-gas.txt`): commit-reveal stores `R` by SSTORE2 (the slot holds the
  pointer) instead of `keccak256(R)`, a CREATE of `0x00 ‖ R` per transfer. BLS12-381, auditor on, one real leg:

  | Commit-reveal | M = 1 | M = 2 | M = 4 | M = 8 |
  |---|---|---|---|---|
  | regular gas, before → after | 3,656,090 → 3,668,996 | 5,382,571 → 5,395,856 | 8,818,450 → 8,832,157 | 15,730,710 → 15,746,779 |
  | state gas (EIP-8037), before → after | 2,056,320 → 3,245,130 | 3,329,280 → 5,497,290 | 5,679,360 → 9,805,770 | 10,477,440 → 18,520,650 |
  | total, before → after | 5,720,996 → 6,922,712 | 8,722,344 → 10,903,639 | 14,513,638 → 18,653,755 | 26,241,223 → 34,300,502 |

  The record adds ≈ 13–16 k REGULAR gas (the CREATE; the BLS12-381 rows of the prover's table are measured with it,
  `HASH_RECORD_GAS` = 17,000 rides on the legacy bn254 rows only) and ≈ 1.19 M (M = 1) to 8.04 M (M = 8) STATE gas (≈ 1,560–1,810 per stored byte of `R`, the new data contract included): state gas is not
  counted against the 2^24 cap, but a sender's gas limit must cover it (`ZetherGasLimit` `test_edge_*` settle every largest `M` at 2^24 + 60 M, §19 above). Auditor out, M = 1 / 8:
  regular 3,573,473 → 3,586,271 / 15,034,712 → 15,050,840, state 2,056,320 → 3,245,130 / 10,477,440 → 18,520,650. BUNDLE
  is unchanged (its `bytes` was already state). Commit-reveal is still the cheaper form in regular gas, and now the dearer
  one only by its memo in state gas at small `M`; the cost buys the ciphertext rule (the receiver and the auditor no
  longer depend on logs or calldata).
- **Leaving the auditor out** (OPTIONAL only) saves E6 per leg (bn254 ≈ 27–28 k, BLS12-381 ≈ 41–45 k) and, where the
  record is stored, the zero `C_aud` words: single −68 k / −122 k, BUNDLE M = 8 −405 k / −1.0 M (bn254 / BLS12-381).
- **On chain, the SCaaS testnet (2026-10-31, Nethermind 2.2.0, `runs/2026-10-31-zether-testnet-e2e-7622.txt`):**
  `scripts/e2e-zether.sh` on the deployed releases, a BUNDLE token without auditor; regular / state gas per call, each
  re-run isolated on a fork just before it (regular + state − refund = the receipt's gasUsed): Compact M = 4 (one leg
  already credited) 8,388,464 / 8,141,130, BUNDLE M = 2 (one leg already credited) 5,374,393 / 3,623,040, single
  3,582,332 / 2,839,680, unshield 1,698,539 / 0, shield (first credit) 177,242 / 783,360, roll-over 205,112 / 587,520
  (refund 58,080), `register` of a Zether UA 205,514 / 1,545,300, wrap-shield 246,991 / 1,077,120. The regular gas is
  within ~2 % of the "auditor out" rows below (8,493,722 and 5,479,837: every leg fresh, a beneficiary); the state gas is
  lower by the legs already credited.
- **EIP-7825 under Amsterdam (EIP-8037, EIP-7976; review C3-3), re-measured 2026-12-28 at `52b4de116` (the later `911ca85a4` moves a transfer by hundreds of gas at most, no `M` with it) with every transfer's origin and credit references in state (PFS-0001, PFS-0002; CTR-ZTH-0034; before, 2026-12-26, `smartcontracts/evm/runs/2026-12-26-zether-gas-probe.txt`):** 2^24 = 16,777,216 caps a transaction's REGULAR gas (intrinsic 21,000, the calldata floor, execution); EIP-8037 state gas (new slots 97,920 each, code 1,530 per byte: every recipient's first credit, the SSTORE2 record) comes on top, so the transaction's gas LIMIT is larger and comes from `eth_estimateGas`, never from the prover's table. Measured (`ZetherGasLimit.t.sol`, `ZETHER_GAS_PROBE=true`, run log `smartcontracts/evm/runs/2026-12-28-zether-gas-probe.txt`): each call its own transaction (forge `isolate`: cold accounts and slots, calldata floor EIP-7623 / EIP-7976), inner fee paid, every account's first credit, limit 2^24 + 60 M; `vm.lastCallGas()` reports the regular gas (`gasTotalUsed`) and the state gas (`gasStateUsed`) apart. Forge gas is deterministic. The prover's `gas_limits` hold the REGULAR column (BLS12-381), takes the relayed column when the request carries an `envelopeBinding`, and refuses a build over the cap less a 1 % margin (167,772 gas; 16,609,444), naming the cheaper forms that fit (controller ruling, pending the owner). Forge does not enforce the regular cap on a transaction above it, so `test_edge_*` settles every form's largest `M` (direct and relayed, auditor on and out) at 2^24 + 60 M and asserts its reported regular gas is within the cap less the margin. The 1/64 holdbacks of the clone → implementation → `ZetherLib` → verifier frames (and `mtxExecute`'s two more) fall on the verifier call, which comes early; the binding constraint is the total, so the margin is the only allowance for them. **State gas has no field in the prover API and its table does not hold it**: a transfer the prover builds may still be over the block gas limit (regular + state), which the SDK checks against the block's limit ([CLI-SDK-0042](../clients/scaas-sdk.md#CLI-SDK-0042)) and any other sender by `eth_estimateGas`, which gives the gas limit too; the state column below is the figure to expect (it grows ≈ 2.3 M per recipient, a bundle with the auditor ≈ 3.1 M; 97,920 per slot). Sixteen recipients are the statement's own bound (`MAX_RECIPIENTS`), so a form that fits there has no `M + 1`. The bundle with the auditor stops at 14, direct and relayed: at 15 it takes 16,650,761 and 16,812,229, over the cap less the margin by 41,317 and 202,785. Largest `M` (direct / relayed), regular gas at that `M` and at `M + 1`, and the state gas at `M`:

| Curve | Form | Aud. | max `M` | regular at max | regular at max + 1 | state at max |
|---|---|---|---|---|---|---|
| BLS12-381 | Compact | on | 16 / 16 | 14,173,578 / 14,344,535 | — / — | 37,615,050 / 37,810,890 |
| BLS12-381 | Compact | out | 16 / 16 | 13,948,497 / 14,119,854 | — / — | 37,615,050 / 37,810,890 |
| BLS12-381 | BUNDLE | on | 14 / 14 | 15,622,911 / 15,776,567 | 16,650,761 / 16,812,229 | 44,749,440 / 44,945,280 |
| BLS12-381 | BUNDLE | out | 16 / 16 | 16,180,347 / 16,349,783 | — / — | 38,482,560 / 38,678,400 |

**The SDK's own check** ([CLI-SDK-0042](../clients/scaas-sdk.md#CLI-SDK-0042)) holds the quote's figure, without a margin, to the caps before the proof. With the reference rows, a regular cap of 2^24 and a block gas limit of 60,000,000 it refuses no transfer up to the rows' largest measured count, 16 legs, in either form; the prover's table above still refuses a BUNDLE with the auditor past 14.

Before, of 2026-12-26 (no origin, no index): the same but BUNDLE with the auditor 15 / 14; a transfer now takes 27 k more regular gas at `M` = 1 and ≈ 12.5 k more per further recipient, and 195,840 + 97,920 per further recipient more state gas. Of 2026-10-27: Compact 8 / 8 with or without the auditor, BUNDLE on 7 / 7, out 8 / 8 (Osaka minimum gas limits, before the regular / state split, not comparable gas-for-gas: Compact on 7 / 7, out 8 / 7, BUNDLE on 6 / 6, out 7 / 6). The largest total transaction (regular + state) is BUNDLE with the auditor, M = 14, relayed: 15.8 M + 44.9 M = 60.7 M. Per `M`, regular and state gas:

<details><summary>Per-<code>M</code> regular and state gas, BLS12-381 (2026-12-28)</summary>

**Compact, auditor on** (regular / state gas; `M` past the cap less the margin, 16,609,444, is refused):

| `M` | direct regular | direct state | relayed regular | relayed state |
|---|---|---|---|---|
| 1 | 2,626,065 | 3,440,970 | 2,705,673 | 3,636,810 |
| 2 | 3,362,110 | 5,791,050 | 3,445,757 | 5,986,890 |
| 3 | 4,091,796 | 8,043,210 | 4,179,691 | 8,239,050 |
| 4 | 4,827,420 | 10,295,370 | 4,920,076 | 10,491,210 |
| 5 | 5,569,033 | 12,547,530 | 5,666,842 | 12,743,370 |
| 6 | 6,318,842 | 14,799,690 | 6,421,651 | 14,995,530 |
| 7 | 7,082,300 | 17,149,770 | 7,190,699 | 17,345,610 |
| 8 | 7,842,312 | 19,401,930 | 7,956,706 | 19,597,770 |
| 9 | 8,607,984 | 21,654,090 | 8,728,478 | 21,849,930 |
| 10 | 9,392,184 | 24,004,170 | 9,518,973 | 24,200,010 |
| 11 | 10,170,612 | 26,256,330 | 10,303,962 | 26,452,170 |
| 12 | 10,955,834 | 28,508,490 | 11,096,064 | 28,704,330 |
| 13 | 11,747,167 | 30,760,650 | 11,894,660 | 30,956,490 |
| 14 | 12,557,351 | 33,110,730 | 12,712,242 | 33,306,570 |
| 15 | 13,361,937 | 35,362,890 | 13,524,745 | 35,558,730 |
| 16 | 14,173,578 | 37,615,050 | 14,344,535 | 37,810,890 |

**Compact, auditor out** (regular / state gas; `M` past the cap less the margin, 16,609,444, is refused):

| `M` | direct regular | direct state | relayed regular | relayed state |
|---|---|---|---|---|
| 1 | 2,615,376 | 3,440,970 | 2,695,030 | 3,636,810 |
| 2 | 3,342,939 | 5,791,050 | 3,426,935 | 5,986,890 |
| 3 | 4,063,490 | 8,043,210 | 4,151,797 | 8,239,050 |
| 4 | 4,789,327 | 10,295,370 | 4,882,171 | 10,491,210 |
| 5 | 5,520,060 | 12,547,530 | 5,617,857 | 12,743,370 |
| 6 | 6,257,954 | 14,799,690 | 6,361,175 | 14,995,530 |
| 7 | 7,008,896 | 17,149,770 | 7,117,651 | 17,345,610 |
| 8 | 7,755,211 | 19,401,930 | 7,870,062 | 19,597,770 |
| 9 | 8,506,597 | 21,654,090 | 8,627,302 | 21,849,930 |
| 10 | 9,275,921 | 24,004,170 | 9,402,866 | 24,200,010 |
| 11 | 10,038,223 | 26,256,330 | 10,171,951 | 26,452,170 |
| 12 | 10,806,704 | 28,508,490 | 10,947,270 | 28,704,330 |
| 13 | 11,580,310 | 30,760,650 | 11,728,038 | 30,956,490 |
| 14 | 12,371,841 | 33,110,730 | 12,527,093 | 33,306,570 |
| 15 | 13,157,027 | 35,362,890 | 13,320,299 | 35,558,730 |
| 16 | 13,948,497 | 37,615,050 | 14,119,854 | 37,810,890 |

**BUNDLE, auditor on** (regular / state gas; `M` past the cap less the margin, 16,609,444, is refused):

| `M` | direct regular | direct state | relayed regular | relayed state |
|---|---|---|---|---|
| 1 | 2,822,981 | 4,014,720 | 2,902,334 | 4,210,560 |
| 2 | 3,772,216 | 7,148,160 | 3,855,590 | 7,344,000 |
| 3 | 4,726,774 | 10,281,600 | 4,814,670 | 10,477,440 |
| 4 | 5,687,386 | 13,415,040 | 5,779,740 | 13,610,880 |
| 5 | 6,653,399 | 16,548,480 | 6,750,666 | 16,744,320 |
| 6 | 7,625,855 | 19,681,920 | 7,728,139 | 19,877,760 |
| 7 | 8,603,912 | 22,815,360 | 8,711,835 | 23,011,200 |
| 8 | 9,588,215 | 25,948,800 | 9,701,881 | 26,144,640 |
| 9 | 10,578,422 | 29,082,240 | 10,697,840 | 29,278,080 |
| 10 | 11,574,514 | 32,215,680 | 11,700,678 | 32,411,520 |
| 11 | 12,577,143 | 35,349,120 | 12,709,664 | 35,544,960 |
| 12 | 13,586,111 | 38,482,560 | 13,725,229 | 38,678,400 |
| 13 | 14,601,441 | 41,616,000 | 14,747,620 | 41,811,840 |
| 14 | 15,622,911 | 44,749,440 | 15,776,567 | 44,945,280 |
| 15 | 16,650,761 | 47,882,880 | 16,812,229 | 48,078,720 |

**BUNDLE, auditor out** (regular / state gas; `M` past the cap less the margin, 16,609,444, is refused):

| `M` | direct regular | direct state | relayed regular | relayed state |
|---|---|---|---|---|
| 1 | 2,732,232 | 3,231,360 | 2,811,811 | 3,427,200 |
| 2 | 3,593,141 | 5,581,440 | 3,676,803 | 5,777,280 |
| 3 | 4,458,711 | 7,931,520 | 4,546,610 | 8,127,360 |
| 4 | 5,329,060 | 10,281,600 | 5,421,672 | 10,477,440 |
| 5 | 6,204,253 | 12,631,680 | 6,301,852 | 12,827,520 |
| 6 | 7,084,803 | 14,981,760 | 7,187,471 | 15,177,600 |
| 7 | 7,970,347 | 17,331,840 | 8,078,478 | 17,527,680 |
| 8 | 8,861,173 | 19,681,920 | 8,975,051 | 19,877,760 |
| 9 | 9,757,049 | 22,032,000 | 9,876,804 | 22,227,840 |
| 10 | 10,658,098 | 24,382,080 | 10,784,531 | 24,577,920 |
| 11 | 11,564,913 | 26,732,160 | 11,697,421 | 26,928,000 |
| 12 | 12,477,176 | 29,082,240 | 12,616,430 | 29,278,080 |
| 13 | 13,394,262 | 31,432,320 | 13,541,003 | 31,628,160 |
| 14 | 14,317,364 | 33,782,400 | 14,470,965 | 33,978,240 |
| 15 | 15,245,919 | 36,132,480 | 15,407,589 | 36,328,320 |
| 16 | 16,180,347 | 38,482,560 | 16,349,783 | 38,678,400 |

</details>

<details><summary>Legacy bn254 rows (minimum gas limits as measured on Osaka before UA-6; <code>legacy/ua6/</code>; not re-measured: no bn254 verifier is deployed any more, and the prover keeps them with its <code>HASH_RECORD_GAS</code> stop-gap on compact)</summary>

| Curve | Entry | Aud. | M = 1 | M = 2 | M = 4 | M = 8 | Calldata (M = 1 / 2 / 4 / 8) |
|---|---|---|---|---|---|---|---|
| bn254 | `mtxConfidentialTransferSingle` | on | 3,352,792 | — | — | — | 3,908 |
| bn254 | `mtxConfidentialTransferSingle` | out | 3,284,946 | — | — | — | 3,908 |
| bn254 | Compact | on | 3,239,635 | 4,809,467 | 7,916,175 | 14,198,340 | 4,004 / 5,732 / 9,220 / 16,164 |
| bn254 | Compact | out | 3,212,449 | 4,754,406 | 7,804,810 | 13,972,187 | same |
| bn254 | BUNDLE | on | 3,368,038 | 5,068,803 | 8,481,710 | 15,353,653 | 3,940 / 5,636 / 9,028 / 15,812 |
| bn254 | BUNDLE | out | 3,301,051 | 4,954,040 | 8,270,846 | 14,948,398 | same |

</details>

- **Per extra recipient** (slope M = 1 → 8, auditor on): bn254 Compact ≈ 1.57 M, BUNDLE ≈ 1.71 M (NONE ≈ 1.53 M, retired);
  BLS12-381 Compact ≈ 0.75 M, BUNDLE ≈ 0.97 M of regular gas (2026-12-28) — against ≈ 3.35 M / 2.70 M for another separate transfer.
- **What P3b added** (against P3): the commit-reveal memo +72 k at M = 1, +274 k at M = 8 (either curve: storage); the
  salt in a stored `R` +26 k (one slot); the 480-byte header and the salt in calldata ≈ +3 k.
- **The auditor scan:** the multi cells carry ≈ 1 k per leg for the `C_aud` scan that picks `Y_a` ([CTR-ZTH-0042](#CTR-ZTH-0042)).
- **What `…/v3` added** (review C0-1 / C0-9, review2 T3; Amsterdam, state gas included, `runs/2026-10-27-review2-t3-zether-gas.txt`;
  the table above is the older Osaka measurement): `validUntilBlock` +32 B calldata, ≈ +2 k per transfer; per audited leg
  `D_aud_j` (+128 B calldata and statement), `A_Daud_j`, `z_tj`, E6′_j and the pairwise-distinct check: ≈ +50 k (HASH;
  commit-reveal stored only a hash then), ≈ +490 k on BUNDLE (`D_aud_j` stored in `R`: four more new slots); M = 8 verify 13.20 M → 13.57 M; the single
  format and the burn unchanged but for the header word. The BUNDLE-with-auditor edge cell (M = 6) now needs 33.1 M /
  34.3 M total gas (direct / relayed), `ZetherGasLimit`'s edge limit is 36 M; the prover's per-`M` table predates it (the
  edges still settle).
- **What review C0-3 added** (owner ruling 2026-10-27; `…NoBundle` retired; Amsterdam, isolated, `vm.lastCallGas()` for the
  regular / state split, `runs/2026-10-27-review2-t5-zether-gas.txt`): commit-reveal stores `R` by SSTORE2 (the slot holds the
  pointer) instead of `keccak256(R)`, a CREATE of `0x00 ‖ R` per transfer. BLS12-381, auditor on, one real leg:

  | Commit-reveal | M = 1 | M = 2 | M = 4 | M = 8 |
  |---|---|---|---|---|
  | regular gas, before → after | 3,656,090 → 3,668,996 | 5,382,571 → 5,395,856 | 8,818,450 → 8,832,157 | 15,730,710 → 15,746,779 |
  | state gas (EIP-8037), before → after | 2,056,320 → 3,245,130 | 3,329,280 → 5,497,290 | 5,679,360 → 9,805,770 | 10,477,440 → 18,520,650 |
  | total, before → after | 5,720,996 → 6,922,712 | 8,722,344 → 10,903,639 | 14,513,638 → 18,653,755 | 26,241,223 → 34,300,502 |

  The record adds ≈ 13–16 k REGULAR gas (the CREATE; the BLS12-381 rows of the prover's table are measured with it,
  `HASH_RECORD_GAS` = 17,000 rides on the legacy bn254 rows only) and ≈ 1.19 M (M = 1) to 8.04 M (M = 8) STATE gas (≈ 1,560–1,810 per stored byte of `R`, the new data contract included): state gas is not
  counted against the 2^24 cap, but a sender's gas limit must cover it (`ZetherGasLimit` `test_edge_*` settle every largest `M` at 2^24 + 60 M, §19 above). Auditor out, M = 1 / 8:
  regular 3,573,473 → 3,586,271 / 15,034,712 → 15,050,840, state 2,056,320 → 3,245,130 / 10,477,440 → 18,520,650. BUNDLE
  is unchanged (its `bytes` was already state). Commit-reveal is still the cheaper form in regular gas, and now the dearer
  one only by its memo in state gas at small `M`; the cost buys the ciphertext rule (the receiver and the auditor no
  longer depend on logs or calldata).
- **Leaving the auditor out** (OPTIONAL only) saves E6 per leg (bn254 ≈ 27–28 k, BLS12-381 ≈ 41–45 k) and, where the
  record is stored, the zero `C_aud` words: single −68 k / −122 k, BUNDLE M = 8 −405 k / −1.0 M (bn254 / BLS12-381).
- **EIP-7825 under Amsterdam:** the largest `M` of each form and the regular and state gas per `M` are above (re-measured 2026-12-28); the rows before the
  regular / state split are kept for bn254 alone.

<details><summary>Legacy bn254 rows (minimum gas limits as measured on Osaka before UA-6; <code>legacy/ua6/</code>; not re-measured: no bn254 verifier is deployed any more, and the prover keeps them with its <code>HASH_RECORD_GAS</code> stop-gap on compact)</summary>

| Curve | Form | Aud. | max `M` | limit at max | limit at max + 1 |
|---|---|---|---|---|---|
| bn254 | Compact | on | 8 / 8 | 14,988,311 / 15,515,275 | 16,641,769 / 17,222,681 |
| bn254 | Compact | out | 9 / 8 | 16,364,440 / 15,262,054 | 18,012,699 / 16,936,814 |
| bn254 | BUNDLE | on | 8 / 7 | 16,175,389 / 14,874,606 | 17,986,008 / 16,739,892 |
| bn254 | BUNDLE | out | 8 / 8 | 15,744,842 / 16,295,902 | 17,503,407 / 18,111,911 |

</details>

  A limit under 2^24 at `M + 1` is refused by the margin. More recipients go in separate transfers; the statement itself allows `M ≤ 16`.
- **Prover** (release `zether-cli proveTransferMulti`, one process per call; median of 3 on the SCaaS testnet host, AMD
  Ryzen 5 7235HS): bn254 single 74 ms, M = 1/2/4/8 = 75 / 114 / 181 / 322 ms; BLS12-381 single 162 ms, M = 1/2/4/8 =
  159 / 231 / 361 / 660 ms.
- **After the metatx split (T8, measured 2026-10-27, `ZETHER_GAS_PROBE=1`, `smartcontracts/evm/runs/2026-10-27-metatx-split-zether-probe.txt`):** the direct rows are unchanged to the gas; the relayed BLS12-381 rows rose by +8.2 k to +8.7 k (M=1 3,739,409 to 3,747,629; M=8 15,845,170 to 15,853,660; M=9 17,582,157 to 17,590,811; no auditor M=1 3,656,636 to 3,664,904, M=9 16,793,840 to 16,802,362), 0.05 to 0.22 %, inside the 1 % margin (167,772 gas). No row crosses CAP - MARGIN = 16,609,444, so every `max_recipients` is unchanged and the table rows were not re-pinned; the relayed rows of that day were that much below the measured figures (inside `GAS_MARGIN`); the re-measurement of 2026-12-26 above holds it.
- **`uaExecute` relay (review C3-2):** the relayed column is the `mtxExecute` one; `_uaAuthorize` adds the UA signer kind's verify cap on top (`fndsa512` 2.5 M, `mldsa65` 5.95 M on a chain without the precompile, `mldsa87` 0.25 M on its precompile, a provisional estimate, [CTR-UA-0039](accounts.md#CTR-UA-0039); `fndsa1024` 5.25 M, provisional, [CTR-UA-0040](accounts.md#CTR-UA-0040); [accounts.md](accounts.md)). ESTIMATES from those caps, not measured with the audited `…/v3` legs (a gas run on the owner's go). The prover **requires** `uaSigner` on every relayed `proveTransferMulti` (`"ecdsa"` = the `mtxExecute` envelope, adds 0; `"fndsa512"` | `"mldsa65"` | `"mldsa44"` | `"slhdsa128s"` | `"ed25519"` | `"p256"` | `"webauthn-p256"` = `uaExecute` with that kind's gen-1 cap from [accounts.md](accounts.md) verify-cap table, lines 1440-1455: 2.5 M / 5.95 M / 4.25 M / 1.4 M / 0.21 M / 0.4 M / 0.4 M, estimates), or a numeric `uaSignerGas` for any other kind (an `msig`: Σ of its members' caps) and refuses a relayed build without it; it counts the kind's cap: a BLS12-381 bundle with the auditor at M = 14 is 15.6 M relayed and about 18.1 M through an `fndsa512` UA, so it is refused. A chain with a precompile verifies for far less: the cap is a documented over-estimate there (no per-chain logic). CTR-ZTH-0038 / §19 cover the `mtxExecute` path only.
- **The cap is the chain's:** the prover takes `txGasCap` (the SDK gives its chain profile's `tx_gas_cap`, 2^24 where that is lower: there the chain's own gas rows decide, before the proof too), null on a chain without one, 2^24 where a caller names none, and refuses by name what is over it less 1 %. The contract takes 16 recipients in every form on every chain.

**(b) Disclosure** (`ZetherDisclosure.verifyTransferAmount`, `test_gasDisclose*`): an on-chain call from a contract
(`Escrow3P.measure`: `token.disclosure()`, then `gasleft()` around the call), every opening true, on the real leg
`j = M − 1`. Token, `ZetherDisclosure` and verifier cooled with `vm.cool` before each call (cold accounts and slots as
in a new transaction; the token account itself is warm, the caller just read `disclosure()`). Compact: `R` is passed in
calldata — its size in the last column, its transaction calldata cost (≤ 16 gas/B) not included — and the token's
`transferEntry` returns `R` from state (review C0-3: no `R` in calldata any more; the Compact rows below are the older Osaka
measurement with `R` passed in).

| Curve | Entry | `SENDER_S` | `RECEIVER_X` | `AUDITOR` | `SENDER_CP` | Bundles in calldata |
|---|---|---|---|---|---|---|
| BLS12-381 | Single (stored) | 120,531 | 151,955 | 165,203 | 152,004 | — |
| BLS12-381 | BUNDLE M = 1 | 120,531 | 151,955 | 165,203 | 152,004 | — |
| BLS12-381 | BUNDLE M = 8 | 364,737 | 396,223 | 409,486 | 396,272 | — |
| BLS12-381 | Compact M = 1 | 88,553 | 119,974 | 133,222 | 120,023 | 528 B |
| BLS12-381 | Compact M = 8 | 110,959 | 142,422 | 155,677 | 142,471 | 4,112 B |
| BLS12-381 | Compact M = 1, `R` from state (review C0-3; Amsterdam) | 89,337 | 124,692 | 137,922 | 124,741 | — |
| BLS12-381 | Compact M = 8, `R` from state (review C0-3; Amsterdam) | 94,529 | 130,010 | 143,258 | 130,059 | — |

<details><summary>Legacy bn254 rows (minimum gas limits as measured on Osaka before UA-6; <code>legacy/ua6/</code>; not re-measured: no bn254 verifier is deployed any more, and the prover keeps them with its <code>HASH_RECORD_GAS</code> stop-gap on compact)</summary>

| Curve | Entry | `SENDER_S` | `RECEIVER_X` | `AUDITOR` | `SENDER_CP` | Bundles in calldata |
|---|---|---|---|---|---|---|
| bn254 | Single (stored) | 79,651 | 103,580 | 112,496 | 103,629 | — |
| bn254 | BUNDLE M = 1 | 79,651 | 103,580 | 112,496 | 103,629 | — |
| bn254 | BUNDLE M = 8 | 201,670 | 225,622 | 234,543 | 225,671 | — |
| bn254 | Compact M = 1 | 64,926 | 88,855 | 97,771 | 88,904 | 272 B |
| bn254 | Compact M = 8 | 86,068 | 110,013 | 118,933 | 110,062 | 2,064 B |

</details>

- `SENDER_CP` costs as `RECEIVER_X` (+49 gas: the bases swap); `AUDITOR` adds the cold `auditorKey()` read (≈ 9 k /
  13 k). A stored entry is read whole: BUNDLE M = 8 pays ≈ 65 / 129 cold slots for 2 / 4 KiB, which was why commit-reveal
  (the commitment, the memo + calldata) was the cheaper on-chain check at large `M`; now `R` is one SSTORE2 data contract read with EXTCODECOPY (M = 8: 94.5 k against BUNDLE's 438.8 k). Off chain (`eth_call`) every kind is free.

**Sizes** (`forge build --sizes`, runtime bytes, optimizer 200 runs; the ceiling is 65,536 B under Amsterdam, EIP-7954, with
`size-baseline/` as a ratchet):

| Contract | Before [CTR-ZTH-0094](#CTR-ZTH-0094) (main `db9f9d86`) | After (branch `zether-lib`) |
|---|---|---|
| `NormalZetherToken` (init) | 52,874 (56,446) | 47,470 (51,042) |
| `WrappedZetherToken` (init) | 62,305 (65,887) | 58,407 (61,986) |
| `ZetherLib` / `ZetherWrappedLib` | 19,690 / 4,958 | 26,131 / 11,471 |

**Deploy transaction** (EIP-8037: it fits a block only if regular + state gas does; `ZetherDeploy.t.sol`
`test_zetherStack_fitsOneOsakaTx`, each deploy its own transaction; the libraries measured the same way). About 1,601 gas per runtime
byte in all (1,530 of it state gas), so a 60 M block holds about 37.3 KB of runtime and a 70 M block about 43.5 KB.

| Contract | Before: regular + state | After: regular + state | 60 M | 70 M |
|---|---|---|---|---|
| `NormalZetherToken` | 3,731,285 + 81,178,740 = 84.9 M | 3,381,760 + 72,910,620 = 76.3 M | no (10.2 KB over) | no (3.9 KB over) |
| `WrappedZetherToken` | 4,345,035 + 95,608,170 = 100.0 M | 4,093,293 + 89,644,230 = 93.7 M | no (21.1 KB over) | no (14.9 KB over) |
| `ZetherLib` | about 31.6 M (by the formula) | 1,725,675 + 40,164,030 = 41.9 M | yes | yes |
| `ZetherWrappedLib` | about 8.1 M (by the formula) | 772,803 + 17,734,230 = 18.5 M | yes | yes |

Neither token kind deploys on a 60 M or 70 M block yet: the base kinds are `NormalToken` 37,487 B and `WrappedToken` 48,278 B.

| Contract | Built (P3b, solc 0.8.37) |
|---|---|
| `NormalZetherToken` / `WrappedZetherToken` | 31,162 / 40,706 (over EIP-170: ratchet baseline; owner: size waits for Glamsterdam) |
| `ZetherLib` / `ZetherStatements` / `ZetherDisclosure` | 17,324 / 8,748 / 5,077 |
| `ZetherTransferVerifierBn254` / `…Bls12381` (5g-Z1) | 11,181 / 11,521 |
| `ZetherBurnVerifierBn254` / `…Bls12381` (5g-Z1) | 5,195 / 5,430 |
| `ZetherInnerProductVerifierBn254` / `…Bls12381` (5g-Z1) | 7,176 / 7,408 |
| (the combined `ZetherVerifierBn254` / `ZetherVerifierBls12381` before 5g-Z1) | 15,955 / 16,312 |


**Node gas cap:** the default `max_gas_per_tx = 3,000,000` (`scaas-node/src/config.rs:429-430`) is below every Zether transfer. The node compares `eth_estimateGas` (the minimum gas limit) with it, so a chain with Zether sets `max_gas_per_tx` ≥ 4.5 M for single transfers (minimum limit, auditor on, measured as above: bn254 3,593,875 direct / 3,750,726 relayed, BLS12-381 4,284,877 / 4,465,468) and, to relay larger `M`, raises it to the total gas limit of that `M` (the table above bounds the regular part at 2^24; state gas comes on top, up to 34.3 M at the edge cells). Registering a Zether token on a chain whose cap is below that warns (SPECIFIED, [NODE-STO-0010](../node/store.md#NODE-STO-0010)). The node pads the estimate by 20 % and clamps it: it sends `min(g + g/5, cap)` with `cap` = `guard::total_cap` = `min(max_gas_per_tx, block gas limit, 2^32 − 1)` under Amsterdam (EIP-8037: 2^24 caps only the regular gas, the rest is the state-gas reservoir), and `min(…, 2^24)` before it (`guard::gas_limit`).

The 2.5 M per-transfer kill criterion of the original plan is exceeded by the bn254 transfer (3.33 M direct after
`n_v = 64`; 2.75 M before) — accepted by the owner for v1 in exchange for one transaction per payment of any size. This
is an unoptimized reference: open optimizations are points stored as `bytes32[2]` and moving the disclosure bundle out of
storage (one merged MSM is built, [CTR-ZTH-0053](#CTR-ZTH-0053), not re-measured here).

## 20. Vectors

Common format: JSON, numbers as hex strings `0x…` (32-byte scalars, points in the encoding above), bytes as `0x…`.

Exported by the contracts (`smartcontracts/evm/test/vectors/zether/`, written by `kat.py` there):

- `generators_bls12381.json`: `{ "curve", "proofSystemId", "h", "U", "G": [64], "H": [64], "blobKeccak" }`.
- `transcript.json`: `{ "cases": [ { "ops": [ {"absorb": label, "data": hex} | {"challenge": label, "curve": c} … ],
  "states": [st after each op], "challenges": [scalar] } ] }` + `hashToScalar` cases `{seed, bn254, bls12381}`.
- `schnorr_bls12381.json`: `{ "x", "Y", "msg", "k", "R", "e", "z", "sig" }`.
- `curve_misc.json`: `{ "blsNonSubgroup", "bn254G2Sk", "bn254G2Pk" }`.
- **Legacy (bn254):** `generators_bn254.json`, `schnorr_bn254.json` and the `bn254` cases of `transcript.json`; the prover
  reads them only under its feature `bn254` (default off; bn254 left the contracts in UA-6).

Exported by the prover (`clients/zether-prover/vectors/`, copied into `smartcontracts/evm/test/vectors/zether/s3/`):

- `transfer_bls12381.json`: `{ "curve", "statement", "proof", "payload", "witness":
  {"x","v","s","b","bPrime","gammaV","gammaB"}, "expect": true }` — the statement as above with any chainId/token (the
  verifier reads them only through the transcript); `transfer_noaud_bls12381.json` the same with the auditor off.
- `burn_bls12381.json`: as above, witness `{"x","b","amount","bPrime","gammaB"}`.
- `transfer_multi_bls12381.json`: as `transfer`, plus `"mode"`, `"bundles"`, `"memo"`, witness `"v"`, `"t"` (the auditor
  randomness per leg, review C0-1), `"gammaV"` lists; `transfer_multi_noaud_bls12381.json` the same with the auditor off.
- `schnorr_bls12381.json` (cross-checked with the contracts' own), `disclosure_bls12381.json`:
  `{ "entryRef","chainId","token","amount","kind","Yt","Cout","Dout","Ya","Caud","Daud","opening" }` (`Daud` = `D_aud_j`;
  the single format's is `D_out`).
- `transcript_s3.json` (`{ "cases" }`), `envelope.json`, `r33_keys.json`, `r33_inputs.json` (the key derivation of §22
  and the registration PoP).
- `v2/`: the last `…/v2` transfer, multi-recipient and burn vectors, kept so that the `…/v3` verifiers' refusal of them is
  tested (`ZetherS3Vectors.test_v2ProofRefused`, the prover's `v2_vectors_refused`).
- `legacy/` (backup of superseded vectors, not current): `ua6/` holds the bn254 transfer, multi-recipient, burn,
  disclosure and Schnorr vectors (feature `bn254`, default off), beside `ua8/` and `typed-signing/`; the contracts'
  `s3/legacy/` holds `ua8/` and `typed-signing/` only. The contracts' `s3/weak-fs/` holds the refusal fixtures of §14. The prover's `s2/` is its copy
  of the contracts' `kat.py` files (`tests/s2_crosscheck.rs`).

In `smartcontracts/vectors/zether/` (cross-language rows): `state.json` (storage words of a token, written by
`test/zether/ZetherStateVectors.t.sol`; its `epochs` section holds the shared auditor's entries and a listed auditor's),
`state_second_auditor.json` (the storage words of the entries with a second auditor, written by
`test/zether/ZetherSecondAuditorStateVectors.t.sol`; readers in the [vectors' README](../../smartcontracts/vectors/README.md)) and
`auditor_pop.json` (the auditor's proofs of possession over `AuditorConsent` and `AuditorListConsent`, and the binding word of
a direct payment that names its auditor; written by `zether-cli auditor-pop`).

The contracts check: a correct vector ⇒ `verifyTransfer/verifyBurn == true`; flipping any bit of proof/statement ⇒
`false` or revert. Since `n_v = 64` the transfer/disclosure vectors carry a balance of `2^44 + 10^6` and an amount of
`2^33 + 250,000` — above the old caps of both `n_v` and BSGS — so the Solidity side cross-checks the new value range.
Regenerate with `zether-cli vectors vectors` (prover) and `kat.py` (py_ecc ≥ 8; `kat.py --check` reports a stale file).

<a id="required-tests"></a>
<a id="CTR-ZTH-0022"></a>**CTR-ZTH-0022** — **Mandatory tests for the load-bearing invariants:** (a) an invariant/fuzz
handler (using `test/zether/helpers/ZetherProver.sol`) over random shield/transfer/rollOver/unshield/wrap/unwrap sequences:
Σ of the `acc` + `pending` exponents = `totalShielded ≤ maxDecryptableShielded`, `balanceOf(SHIELD_POOL) == totalShielded·shieldScale`, escrow `held ≥ totalSupply()` on a non-hybrid
(the pool is part of `totalSupply()`, plan 5h; [CTR-ZTH-0018](#CTR-ZTH-0018)); (b) BLS points outside the subgroup placed in the
statement/proof (`C_out`, `D_out`, `A_*`, `L_j`) ⇒ `verifyTransfer` false/revert (the implicit subgroup check through
MSM); (c) `D_out = O` is refused (`ZetherVerifier.sol`). **Built (P3):** (a) `ZetherInvariant.t`, (b) and (c) `ZetherVerifier.t`.

## 21. Interfaces

```solidity
interface IZetherToken is IERC20MetaTx {  // target; built (P3): standalone, the ops both kinds share (wrap-shield / unshield-unwrap on WrappedZetherToken)
    // plan 5h Task 3b: every proof-taking function below takes the shared arguments (payload, proof, bytes auth /* empty */, bytes32 beneficiary,
    // bytes accHint /* empty */[, trailing]) of CTR-ZTH-0045 (mtxUnshield: ..., uint256 amount, bytes32 recipient); the sketch keeps the pre-5h argument lists
    struct AccountState { bytes accC; bytes accD; bytes pendingC; bytes pendingD; uint64 accSeq; uint64 pendingSeq;
                          uint64 sendCounter; uint64 modeNonce; ZetherTypes.RollOverMode mode; }
    event Shielded(bytes32 indexed toUA, address indexed from, uint256 amount, uint64 index);   // shared name, index = pendingSeq
    event ConfidentialTransfer(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32 indexed toUA, bytes32 beneficiary,
                               uint256 fee, uint64 sendCounter, address blob);               // single format; blob = 0 on Zether
    event ConfidentialTransferMulti(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32 indexed beneficiary, uint256 fee,
                                    uint64 sendCounter, bytes32[] recipients, uint8 mode, address blob);  // mode = TransferMode
    event TransferBundles(bytes32 indexed entryRef, bytes bundles);                          // commit-reveal (HASH): R also kept in state by SSTORE2
    event Unshielded(bytes32 indexed ua, uint256 amount, bytes32 indexed recipient, address blob);   // shared name; recipient a native id or a UA; blob = 0 on Zether
    event RolledOver(bytes32 indexed ua, uint64 rolled, uint32 accUnits, bytes32 accHash);   // shared name; Zether: rolled = accSeq
    event RollOverModeChanged(ZetherTypes.UA indexed account, ZetherTypes.RollOverMode mode);

    function maxDecryptableShielded() external view returns (uint256);   // ≤ 2^54
    function shieldScale() external view returns (uint256);
    function confidentialFee() external view returns (uint256);
    function auditorKey() external view returns (bytes memory);
    function disclosureMode() external view returns (uint8); function auditorMode() external view returns (uint8);   // CTR-ZTH-0048/0049 (enums, ABI uint8)
    function disclosure() external view returns (ITransferDisclosure);   // implementation immutable (CTR-ZTH-0043)
    function transferEntry(bytes32 entryRef) external view returns (bytes memory R);   // R from state (inline or SSTORE2), empty if unknown
    function transferMemo(bytes32 entryRef) external view returns (bytes memory);       // commit-reveal sender memo (CTR-ZTH-0050)
    function creditAt(ZetherTypes.UA account, uint64 pendingSeq) external view returns (bytes32 ref); // PFS-0001, PFS-0007: the `entryRef` of the transfer, or the nullifier of the pool payout, behind a credit (`entryOrigin` has a sender, or `poolNullifier` a kind); 0 for a shield
    function shieldAt(ZetherTypes.UA account, uint64 pendingSeq) external view returns (bytes32 payer, uint64 amount, uint64 blockNumber); // PFS-0008: a shield's record; 0 for a transfer
    function entryOrigin(bytes32 entryRef) external view returns (bytes32 fromUA, uint64 counter); // PFS-0002: who paid, at which counter
    function totalShielded() external view returns (uint256);
    function registered(ZetherTypes.UA account) external view returns (bool);
    function accountState(ZetherTypes.UA account) external view returns (AccountState memory);
    function sendCounter(ZetherTypes.UA account) external view returns (uint256);

    function mtxRollOver(bytes32 ua, uint256 n) external;   // shared; any n >= 1 rolls the one aggregated pending
    function mtxRollOverBatch(ZetherTypes.UA[] calldata accounts) external;
    function mtxRollOverSigned(ZetherTypes.UA account, uint64 expectedPendingSeq, uint64 validUntilBlock, IUARegistry.UASig calldata ownerSig) external;
    function mtxSetRollOverMode(ZetherTypes.UA account, ZetherTypes.RollOverMode mode, uint64 validUntilBlock, IUARegistry.UASig calldata ownerSig) external;

    function mtxShield(bytes32 toUA, uint256 amount) external;   // moves amount·shieldScale public units to SHIELD_POOL (CTR-ZTH-0035)
    // multi-recipient (CTR-ZTH-0037/0038); enum TransferMode { HASH, BUNDLE }
    function mtxConfidentialTransfer(ZetherMulti calldata t, bytes calldata proof) external returns (bytes32 entryRef);        // BUNDLE token: R; COMPACT: commit-reveal
    function mtxConfidentialTransferCompact(ZetherMulti calldata t, bytes calldata proof) external returns (bytes32 entryRef);  // commit-reveal
    function mtxConfidentialTransferSingle(ZetherSingle calldata t, bytes calldata proof) external returns (bytes32 entryRef); // one recipient
    function mtxUnshield(bytes calldata payload, bytes calldata proof,
                  ZetherTypes.UA beneficiary, address to, uint256 amount) external;
    function mtxWrapShield(address u, uint256 amountIn, ZetherTypes.UA ua) external payable;   // WRAPPED_ZETHER; payable for a native leg
    function mtxUnshieldUnwrap(bytes calldata payload, bytes calldata proof,
                  ZetherTypes.UA beneficiary, address u, address recipient, uint256 amount, uint256 minOut) external;
    // wrap / unwrap / mtxWrap and the legs are the WrappedLib surface of WRAPPED_ZETHER (CTR-TOK-0024), not repeated here
    function chainUid() external view returns (bytes32);

    function envelopeBinding(MetaTxLib.MetaTransaction calldata m) external view returns (bytes32);

    function verifier() external view returns (IZetherVerifier);
    function registry() external view returns (address);
    // provenance: factory(), creator(), implementation(), version()
}

interface IZetherStatements {            // stateless prover views, CTR-ZTH-0046 (built: ZetherStatements, P3)
    function transferStatement(address token, bytes calldata payload, ZetherTypes.UA beneficiary, ZetherTypes.TransferMode mode,
                               bytes32 envelopeBinding) external view returns (bytes memory);
    function transferStatementSingle(address token, bytes calldata payload, ZetherTypes.UA beneficiary, bytes32 envelopeBinding) external view returns (bytes memory);
    function unshieldStatement(address token, bytes calldata payload, uint256 amount, address recipient, ZetherTypes.UA beneficiary,
                               bytes32 envelopeBinding) external view returns (bytes memory);
    // + unshieldUnwrapStatement(…, address u, uint256 minOut, bytes32 envelopeBinding), unwrapBinding(u, minOut)
}

interface ITransferDisclosure {          // implemented by the stateless ZetherDisclosure (CTR-ZTH-0043)
    enum OpeningKind { SENDER_S, RECEIVER_X, AUDITOR, SENDER_CP }
    error UnknownEntry(bytes32 entryRef);
    error OpeningMalformed();
    error RecordMalformed(bytes32 entryRef);     // the token's entry is not a record length (16 + 4P or 16 + 5P·M)
    error BadRecipientIndex(uint256 index);
    function verifyTransferAmount(address token, bytes32 entryRef, uint256 index, uint256 amount, OpeningKind kind,
                                  bytes calldata opening) external view returns (bool);
    function transferCiphertext(address token, bytes32 entryRef, uint256 index)
        external view returns (bytes memory encodedCiphertext, bytes memory encodedYTo);
}
```

Compared with earlier drafts: the direct `mtxConfidentialTransfer` (multi-recipient, [CTR-ZTH-0037](#CTR-ZTH-0037)) has 4 parameters and no outer fee (the outer fee lives
only in the envelope); the built names are listed in [CTR-ZTH-0045](#CTR-ZTH-0045); `mtxUnshield` carries `recipient`, `beneficiary`; registration lives in the registry, not the
token (no `Registered` event); `RolledOver` carries `accSeq` (no epoch). `IZetherVerifierCommon`: `proofSystemId`,
`proofSystemIdMulti`, `curveName`, `g1EncodedBytes`, `groupOrder`, `isSupportedOnThisChain`, `generators`;
`IZetherVerifier` (transfer verifier) adds `verifyTransfer`, `verifyTransferMulti` and the point ops;
`IZetherBurnVerifier` adds `verifyBurn` (the unshield statement); `IZetherInnerProductVerifier` adds `generatorStore`,
`verifyRange`, `verifyFold` ([CTR-ZTH-0020](#CTR-ZTH-0020), [CTR-ZTH-0053](#CTR-ZTH-0053)).

## 22. Keys and families

Keys: the confidential key `x` is derived from the same 24-word seed on a separate path — BLS12-381 EIP-2333
`m/12381/<coin>/<account>/7`; bn254 EIP-2333-style with salt `"SCAAS-ZETHER-BN254-v1"` on `m/254/<coin>/<account>/7`;
`<use> = 8` reserved for viewing/disclosure keys; `x` never equals a signing scalar of the same seed and never leaves the
device (the client seals it with `sealConfKey`, [CLI-SGN-0010](../clients/signers-clientkeys.md#CLI-SGN-0010)). Relayers never need `x`.
An import also accepts a checksum-valid English BIP-39 mnemonic of 12 to 21 words and flags it as a short seed (the warning
to move funds to a 24-word seed; `seed_from_mnemonic_warned` in `clients/zether-prover/src/keys.rs`), per Q-K15 of the
[SDK spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §25 (owner 2026-11-17).

<a id="families"></a>Families: classical Zether is EVM-only in v1 (bn254 or BLS12-381 precompiles). Confidential
intents are not carried on the mesh (`W = 0` and single-flight per sender need their own design); neither are PQ
Zether envelopes (`metatx`/`ua_metatx` jobs naming a PQ Zether token are never exported). Non-EVM feasibility (notes only, nothing planned):

| Family | Feasibility |
|---|---|
| Soroban | host functions for BLS12-381 (CAP-59) and BN254 (CAP-74, protocol 25) + Poseidon ⇒ a Bulletproofs/ElGamal verifier is feasible in principle, but one transaction's CPU budget (~100 M instructions) may not suffice for an `n = 64` Bulletproofs range proof ⇒ to be measured; Groth16 (one pairing check) over a Zether-like circuit is the more realistic candidate |
| GRAM | TVM has BLS12-381 (`BLS_*`, pairing, MSM) since 2024 but **no** bn254; a port is mathematically feasible (a BLS12-381 verifier in TVM opcodes, ElGamal on G1), but the asynchronous actor model breaks the assumption that one transaction reads and updates several balances (a transfer reads/writes both parties' balances in one transaction) ⇒ the confidential balances would have to live in **one** contract (losing the jetton's sharding), at hundreds of thousands to millions of gas per transfer; if ever needed, a single-contract `ZetherTon` on BLS12-381 |
| Hedera | never: HSCS has no BLS12-381 precompiles (EIP-2537) and classical Zether is BLS12-381 only ([CTR-ZTH-0032](#CTR-ZTH-0032); the bn254 line is legacy, `smartcontracts/evm/legacy/ua6/`); `ZetherLayer` refuses a Hedera env and `DEPLOY_ZETHER` a Hedera deploy ([CTR-ZTH-0052](#CTR-ZTH-0052)); notes: [networks/hedera.md](../networks/hedera.md#wrappers) |
| Cosmos | BLS12-381 variant: [networks/cosmos.md](../networks/cosmos.md#limitations) |
| Sui | Groth16 path: [networks/sui.md](../networks/sui.md#limitations) |
| Aptos | Ristretto255, native `confidential_asset`: [networks/aptos.md](../networks/aptos.md#limitations) |
| Solana | Token-2022 ConfidentialTransfer: [networks/solana.md](../networks/solana.md#limitations) |

## 23. Anonymity pool (`zetherPool`)

**Status: BUILT on branch `zether-pool-l2` (the Zether anonymity design's L2 plan, `superpowers/plans/2026-12-05-zether-anonymity-l2.md`,
Tasks 1–27, 31 (Step 0, Step 1) and 35, Task 32's measurable rows, and Task 18's follow-up,
[ZAP-0010's sender counter](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0010)), UNAUDITED; the
release's anvil e2e (Task 31 Steps 2–4), the integrated-maximum gas row, the on-chain group (Task 36) and the auditor's
reader of that counter ([ZAP-0074](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#deposit-auditor-read)) are SPECIFIED.** The rules are the spec's ([L2 contract](../superpowers/specs/2026-11-30-zether-anonymity-contract.md), ZAP-0001 … ZAP-0085; the
[overview](../superpowers/specs/2026-11-30-zether-anonymity.md)); this section names what is built and where, and restates
no rule.

- **The property** (`ConfidentialConfig.zetherPool`, `IFactoryToken.ZetherPoolConfig`, [CTR-TOK-0025](token-wrappers.md#CTR-TOK-0025);
  [ZAP-0001](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0001) … [ZAP-0003](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0003)): on kinds 2, 3, 10 and 11; `mode` `DEFAULT`, `CUSTOM` or `OFF`, resolved at `initialize`
  against the release's pool verifier set and its probe; `poolOn()` and `poolConfig()` answer the result. `CUSTOM` with
  `depositProofSystem = 1` (LegoGroth16, PLANNED) reverts `DepositProofSystemNotBuilt()`.
- **State:** the ERC-7201 namespace `scaas.zether.pool` (`ZetherPoolStore`, pinned in `test/v2/layout/namespaces.json`;
  [ZAP-0004](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0004)): the note tree and its root ring, the association tree under `CHAIN_DERIVED`, the ASP roots under `NAMED_ASP`,
  the deposit records by label, the nullifiers, the spend log, the delivery records (SSTORE2, [ZAP-0011](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0011), [ZAP-0055](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0055)),
  the hidden credits and the auditor links. Every ciphertext and record stays in state ([ZAP-0005](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0005), [ZAP-0011](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0011), [ZAP-0013](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0013)).
- **Code:** the entries and views run in the kind's body module O ([CTR-TOK-0030](token-wrappers.md#CTR-TOK-0030), group id
  13), which calls the linked libraries `ZetherPoolLib` (deposits, views, trees, derivations, the Σ links and opening PoKs),
  `ZetherPoolSpendLib` (the withdraws and the ragequit; split from `ZetherPoolLib` by flow, `da4a8e8c2`) and `PoseidonBls`
  (one call per tree update); module A calls `ZetherPoolLib.init` itself at the end of the token's own init, and no source a
  face imports names a pool library; the pool verifier set is the release's fifth env dependency ([CTR-ZTH-0020](#CTR-ZTH-0020)).
- **Entries** ([ZAP-0084](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0084): direct calls only, [CTR-ZTH-0034](#CTR-ZTH-0034)): `mtxPoolDepositPublic`, `mtxPoolDepositHidden`
  (its transfer leg under the pool `opTag`, §7), `mtxPoolWithdraw` (legs `PUBLIC` and `ZETHER`), `mtxPoolWithdrawHidden`,
  `mtxPoolRagequit`, `mtxPoolSetAspRoot` (`NAMED_ASP`), `poolExclude` (`CHAIN_DERIVED`, kinds 10 and 11; relayed by the
  router's `mtxZetherPoolExclude`). **Views** ([ZAP-0066](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0066)): `poolOn`, `poolConfig`, `poolSink`, `poolId`, `poolDeposit`,
  `poolNonce`, `poolLeaves`, `poolNextIndex`, `poolRoots`, `poolDepositCount`, `poolDeliveries`, `poolDeliveryCount`,
  `poolNullifier`, `poolCredit`, `poolAuditorLink`, `poolAspRoots`, `poolAssocRoots`, `poolDeposits`, `poolSpends`; pages
  of at most 100 (`PageTooLarge`).
- **Tests:** `smartcontracts/evm/test/zether/pool/` (one file per entry and per verifier part, the ledger invariant
  `PoolInvariant.t.sol`, the regulated matrix `PoolRegulatedMatrix.t.sol`), the token against the router release
  (`test/governance/GovRouterZetherPool.t.sol`), the vectors `smartcontracts/vectors/zether-pool/`; mutant records
  `smartcontracts/evm/runs/2026-12-05-zether-pool-l2-<task>-mutants.txt`.
- **Deploy and gas (BUILT):** the release deploy with the digest refusal and the fit check (Task 31 Step 1, §16's pool
  verifier set); the release-key entry proofs `zether-pool-vectors release <entry>` (Task 31 Step 0); the measured rows
  of ZAP-0080's table, regular and state apart, in `test/vectors/sdk_gas/ZetherToken.json` (`zether_mtxPool*`,
  `zether_poolExclude_direct`, `zether_createToken_fresh_pool`, each with its `_calldata` byte count;
  `runs/2026-12-05-zether-pool-l2-gas.txt`). The deploy's fit check is on the whole transaction: regular + the intrinsic
  15,000 + 64 a calldata byte within 2^24, and that + state within the block gas limit, on the creation row (1,918,960
  regular + 168,856 for 2,404 bytes = 2,087,816, + 3,390,480 state = 5,478,296) and the largest entry row (the taxed
  payment with a second auditor, circuit 15, class T2 with a maximum rate, a hidden fee, both envelopes: 10,304,647 regular
  + 1,819,544 for 28,196 bytes = 12,124,191, + 17,679,150 state = 29,803,341); `ZetherDeploy.t.sol` checks every pool row on its own and that this row is the largest of both sums.
- **Not built here:** the release's anvil e2e (Task 31 Steps 2–4); the integrated-maximum row ([ZAP-0048](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0048),
  `circuitId` 15: no proof table yet), the `pendC`-only credit and the worst root scan rows, the relayed
  `mtxZetherPoolExclude` on a real token, and the SDK reference rows (no SDK entry point yet); the on-chain group (Task 36), the
  prover's wall-clock figures (the owner's run), every non-EVM family ([ZAP-0072](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0072), PLANNED).
