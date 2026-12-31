# PQZ anonymity: the SDK layer

**Status:** SPECIFIED as a whole (§20 rewritten on 2026-12-02 against the lean verifier service and re-reviewed, L4 review rounds
2–3); **UNAUDITED**. The SDK of this spec is in `dev` (L4: pull requests 175 and 197; the calls L6 needed: pull request 226), and a
line that says BUILT names what was checked in the code. Set on 2026-12-29 by reading `dev` at `e4433ff19`, nothing run: the own
account, the gas check before the pages, a relayer held by an attempt and a landed link proved again. The other section tags were
not read against the code then and say SPECIFIED as written. One layer of the PQZ anonymity
design, split by layer (owner 2026-12-01); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings, security, privacy, the vectors, the node and verifier-service requirements (§19) and the open
questions. Rule ids and section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md)'s derivations, proving, signing,
  the delivery's sealing, the public tree calls (controller call 68) and assembly (PQP-0112 … PQP-0115); the [contract](2026-11-30-pqz-anonymity-contract.md)'s entries, views,
  ordered pages and errors (§6, PQP-0042) through `scaas-rpc`, and its gas figures (§10); the
  [core](2026-11-30-pqz-anonymity-core.md)'s `max_proof_len` (§10); the node's job API and gateway (overview §19)
  and the verifier service's API (the verifier-service spec), as their client.
- **Offers (the layers above):** the calls of PQP-0116 with their named refusals, the note states and records of
  PQP-0117, quotes priced by PQP-0118, events by subscription; the client behaviour of §20.
- **Build when:** the `ua-rs` layer is merged (PQP-0107). **Change (owner 2026-12-09):** §20's client
  (PQP-0096 … PQP-0105) and every `OFFCHAIN` step of an operation are built after the verifier-service round; the
  `PRECOMPILE` steps do not wait for it.

## 10. Gas: the SDK's pricing before sending (part of §10; SPECIFIED)

These items of §10 are the SDK's; the figures they read are the [contract file](2026-11-30-pqz-anonymity-contract.md)'s §10 and the gas rows of PQP-0120.

**The caps** (ARCH-POS-0033, CLI-SDK-0009; Codex B-3, C-8). In this file "2^24" stands for the chain profile's regular
cap (`tx_gas_cap`; none where the profile names none; lowered by `Limits::max_regular_gas`) and "the block" for the
total cap (regular + state gas against the block gas limit, or a lower `Limits::max_gas`). Every figure against 2^24 is
the SCaaS testnet profile's fixture (EIP-7825), not a rule of another chain. Pin: the 16,862,104 step B refused on that
profile and at a lower configured cap, admitted on a profile with no transaction cap whose block takes it.

- **PQZH value token** (`n2048-kmax1024`, review A-17; Codex RR-14, R2-8): its step 1 is a PQZH op 1 (16.38–16.48 M),
  floor-bound, so its fit is a calldata count of the **current** op-1 ABI (the named `UAEnvelope` call with the
  verdict parameter and both opening structs even when empty; the historical rows of
  `plans/2026-10-31-typed-signing-appendix-x.md` predate them and are not used). Rows of the `ua*` call with an
  `mldsa65` fee UA, from the current fixture (`PqzStateGas.t.sol`, op 1 named call), the pinned op-1 proofs
  (`TRANSFER0` 234,744 B without the auditor, `TRANSFER` 235,470 B with it, `test/vectors/pqz-gas/n2048-kmax1024.json`),
  the holder's `pqzAuth` and the fee UA's signature 3,309 B each, an empty verdict and accumulator hint, the current
  transfer struct and the pool's fields (commitment 64 B, a populated delivery ≈ 1.9 KB with its ABI framing)
  [computed, Codex R2-8, calldata floor `15,000 + 64 · calldata` only; execution and block checks apart]:

  | `ua*`, `mldsa65` fee UA, single-key depositor | Proof | Calldata | Margin to 2^24 at the floor |
  |---|---:|---:|---:|
  | auditor off, empty delivery (self-deposit) | 234,744 B | 260,772 B | 72,808 under |
  | auditor off, populated delivery (another owner) | 234,744 B | 262,628 B | **45,976 over** |
  | auditor on, empty delivery (self-deposit) | 235,470 B | 261,636 B | 17,512 under |
  | auditor on, populated delivery (another owner) | 235,470 B | 263,492 B | **101,272 over** |

  For comparison only (the SDK sends step 1 as its `UAEnvelope` twin, PQP-0116; the direct overload is that twin's
  inner self-call, the contract layer's relay table, and no route of its own; Codex re-read of 2026-12-14, B-9): on `mtx*` the fee UA's
  signature and its framing are absent (≈ 3,392 B, ≈ 0.217 M at the floor, the difference of
  the historical rows), so a deposit for another owner there would be ≈ 0.12 M under with the auditor [estimate]; an `msig`
  depositor adds its assembled `UASig` (below): a 2-of-2 `mldsa65` holder ≈ 0.24 M above one signature [measured, the
  burn rows of that plan], over on every populated row; a one-signature quorum adds only its member framing and
  version word (≈ 0.02 M [estimate]); every other holder by its actual assembled transaction (Codex R3-9). Proof
  lengths vary per build, so these rows are examples, not the rule: **the SDK prices the actual assembled step-1
  transaction** (its proof bytes, relay path, auditor leg,
  the depositor's assembled authorization, the empty or populated delivery) against 2^24 and the block before sending,
  and the owner's Q7 restriction applies **only where that transaction does not fit**: there the SDK refuses a hidden
  deposit for another owner by name, with zero sends, and the payer deposits to itself and pays by a withdraw. Every
  admitted deposit for another owner carries its delivery, creator memo included, at step 1: it is never deferred after
  step 2, which would leave the depositor's only seed-recoverable copy of the payee's address out of state between the
  steps (Codex ALL-2).

- **Continuations priced before the first spend** (Codex RR-13, R2-1, R2-7, R3-1, R3-7; controller calls 41, 49):
  the SDK evaluates every mandatory continuation (step 2 after step 1; step B after step A; the link after a linked
  withdraw or step A) with its **proof budget** and the **authorization shape** below against 2^24 and the block, and
  refuses **before the first irreversible step** when one does not fit, with zero sends. **Step 2 before step 1**
  (R2-1): a funded step 1 is debited at once, and its `R_NOTE_IN` must reach `status = 2` before the note can be
  withdrawn or ragequit, so the SDK prices step 2 for the token's actual set, `hashMatrix`, verification path and
  verifier, and the slots step 2 can create wherever it lands (the contract file's
  [fresh slots](2026-11-30-pqz-anonymity-contract.md#fresh-slots): at most 3, or 71 where `poolAssocStep() = 2`,
  counted for the known state by that section's admission rule), before it sends step 1; step B and the link are
  priced by the same rule, step B's auditor-epoch word included where that section charges it. Refusal pins, each with
  a block limit between the continuation's totals without and with the one slot: next index 62 (level 6's first use at
  63), completion log position 7 (a new slot at 8), spend log position 31 (a new slot at 32), and, on a token created
  with bit 32 at auditor epoch 0, a replacement applied between the preflight and step A (the limit between step B's
  epoch-zero and epoch-one totals): refused before the first irreversible step with zero sends. Admission pins: at that
  same limit, a token created with bit 32 that disabled replacement for good at auditor epoch 0 (CTR-GOV-0031) is
  admitted, its step B charged no epoch word; and, on a fixture whose step 1 fits the block, with a block limit between
  its step 2's totals with and without the two frontier words, a step 1 taking the last reservation (next index
  `2^32 − 1`, none outstanding) is admitted, its step 2 charged no frontier word. On the published design-set `ALL`
  figures step 1 does not fit such a limit (≈ 31.3 M of regular and state gas against a step-2 boundary of
  ≈ 13.76–13.96 M [estimate, the contract file's §10]), so a pin on those figures asserts the continuation budget's
  result directly (195,840 less). **Step B before step A:** the block
  check takes the complete payout blob of the token's layout (the contract file's
  [§10.1](2026-11-30-pqz-anonymity-contract.md#payout-blob)), not its ciphertext alone; so does a hidden ragequit, when
  it is chosen. **The proof budget** (R3-1): a Ligero proof's length varies per build with the transcript's query
  indices, and the SDK learns `depositNo` and proves step 2 only after the debit, so no measured proof decides
  admission: every continuation is priced at the **verifier's maximum proof length** for its final relation at the
  token's set and `hashMatrix`, the bound the verifier itself enforces (`1 ≤ len(proof) ≤ max_proof_len(rel)`, the
  `pqzh_ligero` verifier's first check, `= max_len_exact`, from the relation's row count and the set's preset; the
  spike's `lig::max_len`), generated per `(relation, set, matrix)` into the vectors (§15); no proof the verifier accepts
  is longer, and the prover's output never is (its first attempt meets that limit by construction), so no retry policy
  is needed. Spike figures for `R_NOTE_IN`, L3, Cauchy matrix: 193,362 B at `n2048-kmax1024`, 206,248 B at
  `n2304-kmax4096`, 234,238 B at `n2560-kmax16384` (measured proofs 189,970 / 203,080 / 230,686 B) [computed,
  `lig::max_len` at the rows of `runs/2026-11-30-layouts.txt`]; the Poseidon2 matrix and the final relations take their
  own generated bounds. At those bounds, with the full step-2 ABI and a versioned flat `msig` verifier of `mldsa65`
  members, step-2 calldata is `772 + pad32(proof) + 3,520 × members` bytes (772 B of selector, struct, verdict, framing
  and version word; the proof padded to 32 B, so the bytes beside the raw proof differ per set; Codex R3-1, R4-8), and
  the calldata floor gives [computed]:

  | Set, Cauchy L3 | Maximum proof | Calldata-only ceiling (floor at it; one more) | Attainable quorum |
  |---|---:|---|---|
  | `n2048-kmax1024` | 193,362 B (+14 B padding) | 19 (16,720,792; 20: 16,946,072, over) | **16** (16,044,952): CTR-UA-0044's 16 enabled slots bind first |
  | `n2304-kmax4096` | 206,248 B (+24 B) | 15 (16,645,016; 16: 16,870,296, over) | **15** |
  | `n2560-kmax16384` | 234,238 B (+2 B) | 7 (16,632,728; 8: 16,858,008, 80,792 over) | **7** (a measured 230,686 B proof with 8 would give 16,630,680, under) |

  The calldata-only ceiling is arithmetic; only the attainable column is a registrable verifier. The
  signature-verification execution is checked apart (below) and binds first without the ML-DSA precompile. These
  counts are this fixture's and this ABI's, not a universal cutoff; the build regenerates them. **The configuration consequence** (stated; Q9 (a) covers a verifier change after
  commitment, this is before it): where the token's current verifier puts step 2 over at the budget, the SDK refuses
  **every** hidden deposit, a self-deposit included (it has a step 2 too), with zero sends; with public denominations
  off (the default) the token then has no SDK deposit route into its pool until the issuer sets a fitting verifier, and
  with a fixed verifier (`pqzVerifierFixed`) never. **Deposit availability** is shown before any funding is approved:
  the SDK computes it from the token's set, matrix, verification path and current verifier, and the wallet shows it in
  the token's pool view and on the deposit screen (available; or unavailable, with the continuation that does not fit
  and the largest fitting quorum of that verifier kind), so an issuer sees it before it chooses or changes a verifier.
  Pins: at `n2560-kmax16384` with the full step-2 ABI, 7 `mldsa65` verdict signatures admitted and 8 refused before
  step 1 with zero sends even when the measured proof would fit, the displayed availability equal to the SDK's
  decision; a fitting step 1 whose step 2 does not fit refused with zero sends.
  **The authorization shape** (R2-7, R3-7, R4-5) is priced as the encoded `UASig` it can be, never as a registry budget.
  `UARegistryRegLib._authBytes` (CTR-UA-0044) is the registry's aggregate **budget**: it pairs sorted weights with sorted
  sizes and prices every classical and native signature at a 1,024 B allowance, so used as the encoding it refuses
  fitting verdicts (a versioned flat 16-of-16 EOA verdict on the measured 230,686 B `n2560-kmax16384` step-2 proof is
  16,073,624 at the floor by the budget and 15,123,352 by its actual ABI [computed, Codex R4-8]; the 26-of-26 example
  of the previous text exceeded CTR-UA-0044's 16 enabled slots and was never a registrable verifier). Before the first
  irreversible step the SDK prices the **worst admissible signing list** of the token's current verifier
  (CTR-PQZ-0028's kinds, one level: a nested `msig` is not an accepted verifier, so none is priced). **Admissible** is
  what the verdict's own check accepts (Codex R5-1): `PqzCore` calls `requireAuthorized(verifier,
  PURPOSE_PQZ_VERDICT, digest, sig)`, which for a registered `msig` runs `UARegistry._msig`, the ordinary transaction
  rule of [CTR-UA-0007](../../contracts/accounts.md#CTR-UA-0007): members at **enabled and accepted** slots in **strictly
  increasing** slot order, the accumulated weight **below the threshold before each member** (so before the last),
  the total **at least the threshold**, a member after the threshold refused; **no minimality** on this path (Codex
  R6-4: the registry's calls that do require the "every slot necessary" form, the stored portable signatures and
  `updateMsig`'s check over the stored structure, run `UARegistryCoreLib._msig` and follow the registry's own rules,
  [CTR-UA-0007](../../contracts/accounts.md#CTR-UA-0007), [CTR-UA-0044](../../contracts/accounts.md#CTR-UA-0044) and accounts.md's
  "Minimal form of a stored `msig` signature"; none of them authorizes a verdict). The R4 text applied that
  minimality and so under-priced. A verifier has at most 16 enabled slots (CTR-UA-0044), so the SDK enumerates the
  subsets of its enabled and accepted slots at the pinned block (at most 2^16, each in slot order) and keeps those that
  predicate accepts. **For each admissible list** it computes both sides of the continuation's transaction with that
list's verdict: its **full calldata floor** and its **standard side**, the intrinsic gas plus that list's own standard
calldata charge plus the execution, signature verification included (the ML-DSA precompile or, without it, the
Solidity verifier, ≈ 5.81 M per `mldsa65` signature on the cached key [measured, CTR-UA-0023]). Both sides are additive
in the members (review P-8): the transaction's fixed part (selector, struct, proof budget, framing, version word) is
encoded and priced once, and each list adds its members' terms: each member's 192 B head plus its signature rounded up
to 32 B at the kind's length (`mldsa65` 3,309 B → 3,520 B, 225,280 at the floor; `mldsa44` 2,420 B → 2,624 B; a
native or `secp256k1` signature 65 B → 288 B; `p256` 64 B → 256 B; `webauthn-p256` at the bound below; plus the signing
`msig`'s version tag word, CTR-UA-0074), their standard calldata charge by their own bytes and zero bytes, and one
verification cost per member, at its kind's figure (review P-R2-4); only the list finally used is assembled. It then takes the maximum of each side
over the admissible lists (the two maxima may come from different lists) and checks each against 2^24 and the block. **The fixture** (threshold 8; eight EOAs of weight
  1 at slots 0–7, eight `mldsa65` of weight 8 at slots 8–15; the `n2560-kmax16384` maximum step-2 proof): 2,041 lists
  are admissible (any 0–7 EOAs followed by one `mldsa65`: 255 × 8 = 2,040; all eight EOAs: 1), of which 9 would be
  minimal; the worst floor is **seven EOAs followed by one `mldsa65`**, 15,410,072 (one `mldsa65` alone 15,281,048;
  eight EOAs 15,203,224), so it admits, where the earlier rule (the count of the lightest weights reaching the
  threshold, filled with the largest entries) gave 16,858,008 and refused every deposit [computed, Codex R5-1,
  reproduced]. Slot order matters: with the eight `mldsa65` at slots 0–7 an EOA can no longer precede one, and the
  worst list is one `mldsa65` (15,281,048). **The cap-crossing case** (Codex R5-1): one EOA (slot 0) and seven
  `mldsa65` (slots 1–7) of weight 1, then one `mldsa65` of weight 8 (slot 8), threshold 8, the same proof: the
  admissible list of the seven light `mldsa65` followed by the heavy one is 16,858,008, over 2^24, so the SDK refuses
  the hidden deposit before step 1 with zero sends; a minimality-filtered enumeration would have priced at most
  16,651,160 (the EOA and seven light `mldsa65`) and admitted a deposit whose step 2 the registry can be handed over
  the cap. With the heavy member at slot 0 instead, no light member precedes it and the worst is 16,651,160: admitted.
  A list with a signature **after** the threshold is reached is refused by the check (`acc ≥ threshold` before the
  next member) and is never assembled. So a threshold of 3 over two enabled members of weight 3 prices one signature,
  never three. **A `webauthn-p256` member** (R4-6; realigned to the lean verifier service, review P-1): its assertion is
  variable (`authenticatorData`, `clientDataJSON`; `WebAuthnP256Verifier` accepts any canonical encoding, whose length
  moves in 32 B steps), and no signer commits to a bound any more (the signed descriptor and its per-signer assertion
  bound are dropped, D-V5): its only bound is [VS-0034](2026-11-30-pqz-verifier-service.md#VS-0034)'s 64 KiB on the
  result that carries it (never the registry's 1,024 B allowance, which a 1,056 B canonical assertion exceeds). So the
  SDK counts it at the longest canonical assertion whose result fits 64 KiB in ABI: **64,512 B** for an `msig`
  member's `part` and **64,416 B** for a single-key verifier's `verdict` with its 96-byte `keyData` (1,024 B and
  1,120 B of `PqzVerifyResultWire` beside the signature [computed, VS-0007]). A part at 64,512 B is 64,704 B of the
  step-2 verdict, ≈ 4.14 M at the floor (an `mldsa65` member 0.23 M): at the maximum step-2 proof with the full step-2
  ABI, a list holding it is 16,581,528 at `n2048-kmax1024` with that member alone (195,688 under 2^24: room beside it
  for at most ten EOA members and no `mldsa65`), 17,406,872 at `n2304-kmax4096` and 19,196,824 at `n2560-kmax16384`
  (both over) [computed]. **Which lists are priced: one predicate** (Codex C-9, B-10; it replaces "a list that does
  not fit is not counted", which read against the maxima above gave two answers for one verifier). The SDK first
  fixes the verifier's **eligible members** at the pinned block: its enabled and accepted slots, less every signer the
  transport fit below leaves out, less every variable-length member (`webauthn-p256`) for which some admissible list
  of those slots that holds it, priced at its bound, is over on either side or over the block. A member left out is
  not asked, and a part of its is never assembled (PQP-0099). The admissible lists are then the predicate's lists over
  the eligible members alone; the maxima above are taken over them; the continuation is admitted only when at least
  one such list exists and every one of them fits. A fixed-length member is never left out for its size, so the
  cap-crossing verifier above stays refused; step B and the link, whose margins are smaller, take the same rule. **A stated limit** (owner
  2026-12-02: no tighter bound than VS-0034's 64 KiB for a variable-length verifier member): a WebAuthn verifier member
  counts in a step-2 quorum only at `n2048-kmax1024`; at the larger sets a quorum must reach its threshold without it.
  **Transport fit** (Codex R5-5, R6-3; realigned to the lean service, review P-1): before counting a signer (an `msig`
  member, or a single-key verifier), the SDK checks that its configuration names a path to it (an endpoint, or a store
  it puts requests into (never a disclosure's request, VS-0030), for that chain and verifier or member UA: PQP-0097) and that the **outcome that signer returns**
  fits VS-0034's 64 KiB in an encoding the client can ask in (VS-0007: JSON or ABI; every signer takes both). The result
  sized is VS-0007's `PqzVerifyResultWire`, unpadded, with no length prefix: for a single-key verifier `outcome =
  "verdict"`, the `pqzVerdict` and its full `UASig` (`pqzVerdictSig`: `keyData`, `signature`, `members`); for an `msig`
  member `outcome = "part"`, the `pqzVerdict` and its `MemberSig` (`index`, `members`, `sig`); each at the signer's
  longest signature (the kind's length, or the WebAuthn bound above) and at the request's own field values (chain id,
  epoch, `verdictValidUntil`, the member's index). The SDK then asks that signer in an encoding that fits (a record keeps
  the encoding of the copy that created it, VS-0011); a signer with no configured path or no fitting encoding is left out
  of every admissible list, as above (a single-key verifier so left out leaves the token without a fitting verdict, the
  deposit refused before step 1 with zero sends). The single-key `verdict` carries the **full kind-specific `UASig`**
  (Codex R7-1, R8-4): a single-key verifier signs under `PURPOSE_PQZ_VERDICT`, checked by the verifier's kind
  (`UARegistry`'s kind dispatch): for a single-key `webauthn-p256` verifier the registry derives the UA from the
  supplied `keyData`, so empty `keyData` fails there and a `webauthn-p256` verdict carries the 96-byte
  `x ‖ y ‖ rpIdHash` ([accounts.md](../../contracts/accounts.md), derived kinds); a native EOA and registered `mldsa44`
  / `mldsa65` keys require `keyData` empty (an EOA is checked by address recovery, `UAStore.byCode`; registered ML-DSA
  keys are read from storage); a member's `part` signs under
  `PURPOSE_MEMBER` against its registered key, with no `keyData`. Every single-key size fixture first passes
  `requireAuthorized` (an `eth_call`). The two outcomes then differ at the boundary: with chain id 11155111, epoch
  1,000, ten-digit times, member index 0 and VS-0010's fixed JSON form, the result sizes are [computed, VS-0007 and VS-0010 of
  the lean service: 643 B and 858 B of JSON, 1,024 B and 1,120 B of ABI beside the signature; 2 B per signature byte in
  JSON, 1 B in ABI]:

  | Assertion | Member JSON `part` | Single-key JSON `verdict` | Member ABI `part` | Single-key ABI `verdict` |
  |---:|---:|---:|---:|---:|
  | 32,320 B | 65,283 B | 65,498 B | 33,344 B | 33,440 B |
  | 32,352 B | 65,347 B | **65,562 B** (over) | 33,376 B | 33,472 B |
  | 32,416 B | 65,475 B | 65,690 B (over) | 33,440 B | 33,536 B |
  | 32,448 B | **65,539 B** (over) | 65,754 B (over) | 33,472 B | 33,568 B |
  | 64,416 B | over | over | 65,440 B | 65,536 B |
  | 64,448 B | over | over | 65,472 B | **65,568 B** (over) |
  | 64,512 B | over | over | 65,536 B | over |

  The JSON byte counts depend on the serialization, which the build takes from VS-0010's fixed form
  ([§19](2026-11-30-pqz-anonymity.md#PQP-0095) D-V8) and regenerates. JSON doubles a signature into hex, so a part above
  32,416 B and a single-key verdict above 32,320 B are asked in ABI. The node and the SDK check the **final encoded
  transaction** with the assembled verdict against 2^24 and the block before every broadcast (PQP-0094); every part is a
  result within 64 KiB (a longer one is never returned, VS-0018 step 9), which the pricing above already assumed. Pins: a weighted quorum; a versioned `msig`;
  the fixture above admitted at `n2560-kmax16384` where the earlier rule refused it: the **pre-funding budget test**
  asserts its worst list, seven EOAs followed by one `mldsa65`, at **15,410,072** at the 234,238 B maximum proof (the
  admission figure, never a landed one; a proof padded to the budget is not a valid proof); the **landing test**
  assembles that list over a **valid** step-2 proof, asserts the floor from that transaction's actual encoded length
  (15,182,744 at the measured 230,686 B proof [computed, Codex R6-5]; another valid proof's length moves it), checks
  `requireAuthorized` accepts it and lands it on the SCaaS testnet's profile (EIP-7825's 2^24 cap, its block gas limit)
  on a local Nethermind node, which enforces the cap where forge and anvil skip it by default, with the ML-DSA
  precompile (the 16-slot verifier registers there: its eight-signer registration worst is at most 8 × 400,000 +
  8 × 45,000 + 3,500 = 3,563,500 against the 12,000,000 budget [computed]); on the **software profile** (the Solidity
  `mldsa65` verifier, ≈ 5.81 M, CTR-UA-0023) that verifier is **refused at registration**, pinned: its eight weight-1
  EOAs make the registry's largest signer count eight, so registration charges the eight largest member caps,
  8 × 5,950,000 + 8 × 45,000 + 3,500 = 47,963,500 before the forwarding hold, over the 12,000,000 budget
  (`UAKeyData`, `UARegistryRegLib._membersWorst`; caps `DeployBase.sol`) [computed, Codex R7-2]; the software landing
  instead uses a registrable versioned verifier of seven EOAs and one cached `mldsa65`, all required (weight 1 each,
  threshold 8; registration worst at most 9,201,595 with the forwarding hold [computed]), whose verdict carries the same
  encoded signing list (seven EOA signatures, then one `mldsa65`) over a valid proof; in both landings the floor stays
  asserted exactly from the transaction's encoded length, the **standard side** (intrinsic gas, its own standard
  calldata charge and the execution) is measured from the landed transaction on that profile and recorded together
  with **which side binds**, with no ordering of the two required (on the software profile the cited model already
  puts the standard side above the floor: 3,806,936 + 5,653,468 + 100,000 + 5,811,372 = 15,371,776 against
  15,182,744, before the seven EOA checks [estimate, Codex R8-3]), and the transaction is required to land with
  `max(floor, standard) ≤ 2^24` and `regular + state ≤` that profile's block gas limit (EIP-8037, ARCH-POS-0033)
  (Codex R6-5, R7-2, R8-3); and an additional
  signature after the threshold (eight EOAs then one `mldsa65`; one `mldsa65` then an EOA) refused by it; the
  cap-crossing verifier refused before step 1 with zero sends, and the same members with the heavy one at slot 0
  admitted as its positive control; a flat 16-of-16 EOA verdict on the measured 230,686 B proof priced by its ABI (not
  `_authBytes`), its floor asserted at 15,123,352 (16,073,624 by the budget, both below 2^24) and landing; a `webauthn-p256` verifier member counted at 64,512 B: a quorum of that member alone admitted at
  `n2048-kmax1024` (16,581,528) and the same verifier refused before step 1 with zero sends at `n2304-kmax4096`
  (17,406,872), with a quorum there that does not need the member admitted as its positive control, the member left
  out (not asked); at `n2048-kmax1024` a threshold-2 verifier of that member at slot 0 and two `mldsa65` at
  slots 1 and 2, weight 1 each: the list of the member and one `mldsa65` is over (16,581,528 + 225,280 = 16,806,808
  [computed]), so the member is left out and the deposit admitted on the two `mldsa65` alone, and the same verifier
  without the second `mldsa65` refused before step 1 with zero sends (Codex C-9); transport, each
  signer asked first in JSON, then in ABI (VS-0007) (these are serialization fixtures at fixed assertion lengths: live
  selection sizes the signer's longest result before anything is signed, PQP-0098 (b), and a test of both encodings uses
  two request ids, since a record keeps its first encoding, VS-0011): an `msig` member's part at a 32,416 B assertion
  counted with its
  requests in JSON (65,475 B), at 32,448 B (32 B longer) not counted in JSON (65,539 B) and counted in ABI (33,472 B,
  its requests sent in ABI); a **single-key** `webauthn-p256` verifier sized as its `verdict` with its full `UASig` (the
  96-byte `keyData`; each fixture verdict accepted by `requireAuthorized`), at 32,352 B not counted in JSON (65,562 B,
  though its `part`-shaped size would fit) and selected in ABI (33,472 B), the deposit admitted with its requests in
  ABI, and at 32,320 B counted in JSON (65,498 B); a signer with no endpoint or store in the client's configuration
  not counted (a single-key verifier so: refused before step 1 with zero sends). **The reads** (review P-5): every chain
  read the fit and the availability use (the token's set, `hashMatrix`, `poolConfig()`, `poolAssocStep()`,
  `pqzVerifyConfig().verifier`, `msigOf` and `memberAccepted`, the block gas limit) is made at one block on
  the client's RPC list under [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) (failover by default, never mixing nodes;
  under the strict-majority option, the agreed answer of the whole read); a read that cannot be made refuses the deposit
  `AnonDepositUnavailable` with zero sends. Pin: under the majority option with three nodes, one answering a
  three-member verifier that fits and two answering the cap-crossing verifier above: refused before step 1 with zero
  sends; the three agreeing on the fitting verifier: admitted (the positive control). The ragequits, which are exits rather
  than continuations, are priced with the depositor's key class and the quorum when chosen. **No count of signatures
  decides a route:** step B and the link are admitted or refused by the checks above (the maximum proof, the actual
  layout, the admissible lists, both gas sides, the block), and where step B does not fit the SDK offers a public
  withdraw instead (the owner's Q7 restriction). Examples at `n2560-kmax16384` with a versioned flat `msig` verdict of
  `mldsa65` members, the calldata floor alone, the standard side checked apart [computed at the maximum proof, with
  the packed wire form]: step B on an opening token with three members is 16,749,464 with the recipient's opening only
  (27,752 under) and 16,862,104 with the auditor's too (84,888 over); the link is 16,614,296 with three members
  (162,920 under) and 16,839,576 with four (62,360 over). A verifier change after the first spend
  (`pqzSetVerifier` raising the quorum) can push a committed step 2, step B or link over: **§18 Q9 = (a), a stated
  limit**: the obligation stays in state and waits until the issuer sets a quorum that fits (PQP-0028, PQP-0094).

## 14. SDK and wallet (part of §14; SPECIFIED)

<a id="PQP-0091"></a>**PQP-0091 — The hidden deposit as one operation.** The SDK prices step 2 first (§10's continuations at
the verifier's maximum proof length, Codex R2-1, R3-1: a step 2 that would not fit refuses the operation with zero
sends, and the wallet has shown the token's deposit availability before funding; every other proving `prepare`:
[CLI-SDK-0042](../../clients/scaas-sdk.md#CLI-SDK-0042)), then sends step 1, waits for its
receipt, reads `depositNo` from the `poolDepositAt(ua, i)` whose record's `commitment` and salt equal the ones it built
(review P-7: two wallets of one UA may each send a step 1 in the same block), proves step 2, records its `proofHash`
with the statement (PQP-0094's handoff check) and sends it on a path NODE-JOB-0030 names for step 2 (a gateway's door,
[NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), controller call 65; a job-API submitter; or self-relay from a native
payer: step 2 is unsigned; from the L6 plan's Task 27 that payer is the own account of
["The own account"](#own-account), a path only when chosen and confirmed).
**Before step 1** the SDK requires one such path for step 2 (a gateway counts only when its `GET /v1/gateway` lists
that it takes step 2 for this token, review R2-X-2); a self-relay counts only when the budgeted step-2 transaction
passes both caps as CLI-SDK-0009 holds them (BUILT, [its Change of 2026-12-27](../../decisions/CLI-SDK-0009.md)):
its regular figure, the chain's own `max(floor, standard)` with no margin, against the regular cap, and its whole
figure, that plus the state gas, against the total cap. At `n2304-kmax4096` the generated maximum proof, 206,248 B, is
13,199,872 gas at 64 gas a byte, and the step 2 landed on the local copy, 204,292 B of calldata, counted 13,089,688:
under 2^24, so there a native payer is a path. Before that Change the figure carried the half margin (19,799,808 for
that proof alone, over 2^24 before any other calldata byte [computed, Codex B-2; round-2 review P-16]:
`GasAboveTxCap`) and that payer was no path. Step 1's own two checks are held to the caps before its proof too, and a
holder kind with no verify row on the chain's path is `GasUnquoted` there, on a gateway path as well (that entry's
second Change). With no path it refuses the whole
operation `SubmitPathNone` ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)) with zero sends (review X-2: a funded
step 1 with no step-2 path leaves the credit in the sink). A failure of step 2 is retried with no deadline (on `OFFCHAIN` a quorum raised over the cap after
step 1 is waited out without broadcasts, §18 Q9 = (a), PQP-0094; an expired verdict is renewed over the same proof,
which is re-proved only when the step-2 struct expired or a proof-bound input changed, Codex R3-8; the renewal's
request is the depositor's signer's, on the wallet side, PQP-0063, so a step 2 waits for it as `POOL_REQUEST_AUTH` and
the depositor's wallet, on its next session, takes the retained request inputs from the job's submitter, checks them,
signs a fresh request over the same proof and returns it to that submitter, which attaches it to the waiting job,
PQP-0094's submitter handoff, a proof it has no record of verified locally first; a fresh install recovers the credit from the seed and state (an `msig`: with the vault entry, below) but cannot rebuild the old
proof's hash, and without a submitter holding the job proves step 2 afresh; Codex R4-7, R5-3, R5-4, R6-1, R7-3). **Change (2026-12-08, the pool-specs review's row D-1;
the node's half is [PQP-0130](2026-12-08-pqz-anonymity-node.md#PQP-0130)): the renewal at a gateway's door.** The
path above is the job API's: a submitter holds the job and attaches the request. A step 2 the wallet posted at a
gateway's door has no submitter and no attachment. There, when the job's status shows `POOL_REQUEST_AUTH` (the `reason`
of PQP-0117's "waiting with a named node reason", read from the gateway's status of the job,
[PQP-0131](2026-12-08-pqz-anonymity-node.md#PQP-0131)), the depositor's wallet signs a fresh request over the same
proof (PQP-0104), obtains the verdict itself (PQP-0101) and posts the same entry again with that verdict; the proof is
re-proved only as above. Nothing else of this rule changes. **Recovery from
the seed and state alone** (ruling 2; review A-18), by
PQP-0092's reads only (ordered whole pages and reads keyed by the wallet's own UA, Codex ALL-7): for each own deposit
(`poolDepositAt(ua, i)`, keyed by its own UA; its record from the `poolDeposits` pages) still `status = 1`, take its `sendCounter`, key version and salt,
re-derive `(r, e1, e2)` from `seed_enc` (CTR-PQZ-0019, CTR-PQZ-0023; on an opening token from its `seed_leg`; `seed_enc`
comes from the depositor's PQZ key seed at the record's `keyVersion`, which the mnemonic gives for a single-key UA and
not for an `msig`, whose operator drew that version fresh (CLI-SGN-0049, CLI-SGN-0050): an `msig` depositor's pending
hidden deposit is recovered from the mnemonic and the vault or backup entry `(ua, keyVersion, pqzKeyHash)`, a stated
limit shown on PQP-0114's step-1 row of a group UA), recover the
digits from `v_t − pk_poolᵀ r − e2 = Δ·d` (no decryption: the sink has no secret), **re-encrypt and compare with the
stored `(u, v_t)` byte for byte** (so a lying node cannot feed it another credit; review F-11), re-derive `ρ` from the
record's salt, `a` = `a_0` (PQP-0090) or, for a deposit for another owner, from the creator memo of the deposit's delivery
record, check `C_11(C_7(a, ρ), β)` against the record's `commitment`, and send step 2. A test stops between the steps
and completes from a fresh install with the seed alone, **for a self-deposit and for a deposit to another owner** (review
F-4). **Note recovery** (Codex ALL-8): the starting points are every own deposit (`ρ` and `v` rebuilt: hidden from the
credit, public the denomination; the leaf checked in the leaf pages) **and every received note**, the authenticated
deliveries of PQP-0092's scan and the validated imported openings, **spent or not**. A line is followed only with its
owner's nullifier material (Codex T-3): under `LINEAGE` the owner's `nk` (the spend handle or a full key of the
owner's seed), so a deposit for another owner is recorded as an outgoing deposit by its public identity (deposit
number, value, the leaf index; the payee's address `a` and the opening from the creator memo, which names no UA; the
payee's UA and request from the sealed store, else `unknown`; Codex U-3, controller call 146) and not traversed by its
depositor, which lacks the payee's `nk` and for which an unmatched nullifier would prove nothing; under `CREATOR` the
creator's traversal below. Each part follows the seed's role (PQP-0011; Codex U-5, controller call 148): the deposit's
reconstruction the building seed, the delivery's opening the seed whose KEM version it was sealed to, the traversal
the seed that holds its nullifier secret: under `LINEAGE` the note owner's `nk`, under `CREATOR` the line's `ρ` (its builder and each holder of a delivery). Each note's line is followed locally: its `nf` (the mode's
nullifier at its leaf index) is matched in the `poolSpends` pages; a ragequit ends the line;
otherwise the change leaf is `leaves[changeIndex]` with `v′ = v − w − fee − feeB − feeL` (`w` from the record, a hidden
payout's `w` from its blob by its re-derived randomness, or from `wMemo` in the two-step form; every fee the spend
carried) and the mode's change rule: `LINEAGE`, and a `CREATOR` change kept, owner `a`, `ρ′` from the spender's own
full view branch `fvkSeed` over `nf ‖ salt` (PQP-0090; the payee of a received note is that spender); a `CREATOR` note with `β = 1`, or a
change passed, `ρ′ = H_8(ρ)` (a first pass under the salt-keyed domain, PQP-0033, Codex C-1), the passed change's owner `a′` from its creator memo (the creator's view). **Two
traversals** (Codex RR-10): the **spender's** wallet (it holds `nk` and its own full view branch: the spend handle or a full view key, PQP-0126) takes `w` as above, a
hidden payout's from its blob by PQP-0064's seed over the keys at the blob's recorded versions; the **creator's**
wallet, for a `CREATOR` line whose later spends are another owner's (a passed note and its successors, `β = 1`), uses
only what it holds: for each note of the line with secret `ρ_i` (`ρ_(i+1) = H_8(ρ_i)`), its nullifier `H_2(ρ_i)`
at its index, the spend's record gives `vMemo` and `salt`, the change value is `vMemo − (pad_0, pad_1)` with the pad
from `C_9(ρ_(i+1), nf; π + salt)` (PQP-0033), and the change leaf `leaves[changeIndex]` is checked by rebuilding it with
the line's owner `a′` (its creator memo) and
`β = 1`; it never needs the spender's `w`, fees or seed. A zero change does not end a line: the contract inserts it as any change, no rule of the contract layer refuses
its spend, and the built relation accepts it (`pqz-core/pqzh/ligero/src/pool/rel.rs`: the spent note's `v` is two
range-checked limbs with no non-zero constraint, and the conservation `amount + fees + v′ = v` holds at zero), so the traversal goes on through it and ends only at a ragequit or at a note whose nullifier is not in the
spend pages (the Zether design's Codex full read of 2026-12-14, A-2: the same class here; this read "a line also ends
at a zero change" before; test: a full withdraw followed by a spend of its zero change, both in the restored line, and
an unspent zero change shown as the line's live note; a mutant that stops at a zero change killed by the first). The spending wallet
keeps every unfinished obligation of a spend, zero change or not: a step A whose step B has not landed (`w` from
`wMemo`), a withdraw or step A whose link has not landed (its link proof rebuilt from `ρ_l`'s derivation, PQP-0036),
each **re-proved and re-sent by the spending wallet only** (it alone holds their derivations: `ρ_w` and `ρ_l` are on the spend branch, PQP-0090; a view key shows them, never re-proves them, ruling 17's Q4) until it lands; the
creator's wallet shows them as the payee's pending spends. The recovery test (§15) restores an ordinary payee as well as
the depositor: a received note of 10, a withdraw of 3, the change of 7 found after a reinstall; and under `CREATOR`
fresh restores of both the creator's and the payee's wallets after the payee's hidden partial spend of a passed note,
the creator finding the change from `vMemo`, the payee re-proving its pending step B (RR-10); a deposit for another
owner on a private third-party request, restored from the seed alone: shown outgoing with its deposit number, value
and leaf index, the payee's UA `unknown` (Codex U-3; no owner address, Fable F11-7); member B's deposit on member A's request of
a two-seed `msig`: B's restore shows it outgoing, A's finds and follows it, each member's own self-deposit outside the
other's (Codex U-5).

<a id="PQP-0092"></a>**PQP-0092 — Delivery and scanning.** A payment request (off chain) carries ZAP-0054's `(recipient UA,
family 2, payment KEM version, kemPkHash)` and the pool's own fields `(chainUid, token, k, a_k)` (and, only on a
request offering a hidden PQZ-account payout, the payout-key bundle below; PQP-0090, Codex R5-6), `a_k` derived for that
token's hash instance (its set, the token's parameter set by CTR-PQZ-0042's identity, and `hashMatrix`, from
`poolConfig()`, the pair checked against `poolPsid()` (PQP-0051) before any address is derived; Codex ALL-1: the two
matrices give one key set
two different addresses, both canonical, so a note paid under the other instance fails the payee's leaf rebuild and,
a `LINEAGE` deposit for another owner having no ragequit by its depositor alone and its payee proving no key chain to
that leaf for the cooperative one, is lost); the payer's wallet shows both and refuses, before
step 1 or a public debit, a request whose `chainUid` or token is not the one it pays (the Zether anonymity spec's ZAP-0055 rule
for the same check), takes the payee's payment KEM key from the request itself (`kemPk`, the canonical 1,601 B key, a
fixed-length named field, PQP-0115), refuses one whose `keccak256` is not the request's `kemPkHash` (`KemHashMismatch`),
and encapsulates (PQP-0081). **Nothing secret of the payee** (controller call 64 as restated by the owner 2026-12-02;
owner: yes; review P-3): the payer reads no secret key material keyed by the payee; public data keyed by the payee
(its `kemPk`, a published request, registry records) may be read, since a lookup proves no payment and a wallet may
read many UAs' receiving data, cache it and spread its reads over its node list. On an off-chain request the payer
builds from the request alone; the key's match to the payee's registry record is the issuing wallet's check (PQP-0090),
and the request's integrity covers `kemPk` as it covers the recipient UA it names, so a node learns no depositor →
payee link a hidden deposit's chain record does not show. **Paying by UA alone** (owner 2026-12-02): with no request
in hand the payer reads the payee's published request and key (ZAP-0054, PQP-0080: what `paymentRequestLatest(payee, 2,
token)` and `paymentKemAt(payee, 2, kemVersion)` return, as storage words and SSTORE2 code at the pinned layout, each record with its stored signature, the payment KEM record's pointer list with its length word bounded before any piece is read, controller call 106) under the decryption-read rule, refuses a token with none published (`AnonRequestNone`, zero
sends), verifies both records itself as ZAP-0054's payer rule states (both digests rebuilt from the words read, both
signatures checked under the registration's whole key data whose hash is the payee's UA, in `requirePortable`'s
form, a quorum needing an ERC-1271 member refused; an `msig` payee, at any structure version, and a payee whose quorum
uses an `msig` member only under the majority option with at least three nodes; any failure `AnonRequestUnverified`,
zero sends; with three or more nodes every such read under the majority option, as defence in depth; controller
calls 79, 93, 94, reviews R4-X-1, R5-F-1, R5-U-1), builds the
request form with the chain word of the registry read and the token asked, and runs the same checks
(`KemHashMismatch` against the key record's stored hash and, when the published request's `kemPkHash` is non-zero,
against it: a request that names key A is never paid with another key of that version, zero sends,
[ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash), owner 2026-12-13, Codex L3L4 D-1; the `a_k` words; `AnonRequestForeign` when that form is used for another
chain word or token; review R3-C-2); such a request is note-only, and the node sees a lookup of the payee, which the
owner accepts. The signatures authenticate the records without proving publication or recency.
A lying node can withhold the request, serve an earlier genuine one or present a genuine signed record that
never landed. Both substitutions still pay the payee's signed address (ZAP-0054, call 79). For a group UA whose request leaves `kemPkHash` zero,
ZAP-0054's stated limit remains (the other key of that version served beside it: the note undeliverable, not
stolen), and the SDK adds no condition of its own for such a payee. **Reads** (review E-6, A-22): delivery records, leaves, roots,
deposit and nullifier records feed a decapsulation, an acceptance or a recovery, so they follow
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)'s rule for reads that feed a decryption (named or default nodes, or
discovered nodes only under the majority option with at least three); leaves are downloaded in whole pages in order from
the wallet's last position (never the pages around its own index), the root recomputed and accepted only against a root
of `poolRoots()` read that way; one node per path build, failover between builds, never mixing pages of two nodes.
The roots of the leaf tree, of the association tree and of an ASP list are computed by `ua-rs`'s public tree calls
(PQP-0115, controller call 68), never by SDK code. **Which block** (controller call 66, review Z-2): every read that
feeds a scan, an acceptance, a recovery or anything shown as a balance is made at one **final** block
([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)), so a note is shown as received only from final blocks (a read longer than
the node serves that block: PQP-0117's Change of 2026-12-23); the
proof's root alone is read at the **head**: the leaf pages from the wallet's last final checkpoint to the head and the
newest root of `poolRoots()` there, the root recomputed from them and checked against it, never fed to a decapsulation
and never shown. The 30-root window and the chain refuse a stale or reorganised root (`UnknownRoot`, the node's
`POOL_ROOT_STALE`), and on that refusal the SDK rebuilds the proof against the newest root. **The proof's association root is read at the
head too** (Codex re-read of 2026-12-14, B-3; the overview's controller call 293: call 66 read for both roots a proof names). The
association root of the final block can leave the 30-root window before the head: 30 association inserts under
`CHAIN_DERIVED`, or 30 posts under `NAMED_ASP`, inside the finality lag. So a proof's association path is built at
the same head as its note path: under `CHAIN_DERIVED` from the `poolDeposits` pages and the completion log between
the last final checkpoint and the head, applied by **Checkpoints**' rules, the root recomputed and accepted only
against the newest of `poolAssocRoots()` there; under `NAMED_ASP` against the newest root of `poolAspRoots()` at the
head whose verified list includes the label (the lists below). What is read at the head serves the proof alone: it
feeds no decapsulation, moves no checkpoint and changes no note's shown state, which stays the final block's. A head
whose `assocEpoch` is not the final block's (an exclusion in between) builds no proof until a final read holds it.
`UnknownAspRoot` (the node's `POOL_ROOT_STALE` too) is answered as `UnknownRoot`: both paths rebuilt at the newest
head. If the label has no verified witness there, the SDK cannot build a new proof. It still follows the sent
attempt under PQP-0116. An ASP can post the original root again while that attempt is live
([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)).
**A job read `dead` ends the SDK's work on that attempt** (controller call 308, replacing call 307's build
after a `dead` job, call 306's dispatch by the entry's inputs and the twin of the Zether design's B-23 rule; fix
re-read 4 of 2026-12-14, P-R23 to P-R27; the mechanism's review did not converge in four rounds, so it is removed).
The rule is for the job of an unsigned pool entry (a step 2, a withdraw of any form, a step A, a step B, a link);
step 1 is a signed envelope and keeps CLI-SDK-0018's rules (PQP-0116). Whatever the job's error (`POOL_REPROVE`,
"expired before submit", `POOL_PARENT_FAILED`, a contract error by name;
[NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)) and whether or not the wallet read the job `queued` under a
waiting reason before, the SDK proves nothing and posts nothing because of it, reads no cause from it and takes no
relayer or submitter as free by it; and once a job of an operation has read `dead`, the SDK builds no further
attempt of that operation's first spend by itself (for a first spend, PQP-0093's next relayer is for an operation
none of whose jobs has read `dead`). The status stays a hint ([PQP-0131](2026-12-08-pqz-anonymity-node.md#PQP-0131)): it ends no row,
no operation and no obligation. An attempt's row ends by PQP-0116's facts alone (landed, consumed, expired at its
own bound), and an attempt held by another relayer can still land. The SDK reports the operation's state (PQP-0116)
and beside it the job's status and error as the node gave them. **An obligation in contract state is never ended by
an attempt and never driven by a `dead` reading** (fix re-read 2, P-R13): an unconsumed credit, a pending step B
and a pending link have no deadline, and each proceeds by its own rule alone, as that rule read before this
thread, from the pending record the SDK reads in state: step 2 by PQP-0091 (retried with no deadline; the kept
proof posted again, a new proof only when the step-2 struct expired or a proof-bound input changed), a step B and a
link by the spending wallet's rule above (re-proved and re-sent by the spending wallet only, until it lands; step B
at the recipient's current version, PQP-0028's rotation path). Such a re-proved step B or link is no first
spend: built for a relayer of the list, it is bound to that relayer as any build is, and on that relayer's refusal
or timeout it goes to the next one (PQP-0093, PQP-0101), whether or not a job of the obligation read `dead` (fix
re-read 5, P-R30; controller call 309). PQP-0093's exits for a committed fee below every quote still hold, after a
`dead` job too: a step B or a link the user chooses to send with `relayer = 0`, within that rule's `OFFCHAIN`
limits, is bound to no relayer (fix re-read 6, P-R36). **A new first spend starts only when the caller
calls the withdraw again.** That call is a new operation and a first submission: built from state read then, shown
and confirmed as any first submission, refused as one; the one nullifier lets at most one of all the attempts
land. The SDK posts an entry, a new proof or the kept one
(PQP-0091), and passes on the node's answer. What its `intent_id` is, and what a post under an id the node already
holds is answered, are the node's rules alone ([PQP-0129](2026-12-08-pqz-anonymity-node.md#PQP-0129), with
[PQP-0130](2026-12-08-pqz-anonymity-node.md#PQP-0130)'s renewal) and are restated nowhere here (controller call
309; fix re-read 5, Z-R26, P-R29). Tests: the job of a first spend (a public withdraw, a merged hidden withdraw, a step A) read `dead`: zero
proofs and zero posts, the counts unchanged after the same terminal job is polled again, after a restart and a
`resume`, and after another job of the operation then answers a stale root or times out with a third relayer free
(P-R32), over the error (`POOL_REPROVE`, "expired before submit"), the job read `queued` before or never, and the
list (one relayer; a second one free; a second one holding a live job); a group whose step B's job reads `dead`
while its step A is still queued, and one whose step A's job reads `dead` while its step B is `broadcast`: the
same, nothing posted to the relayer that holds the other job; the result names the operation's state and the job's
error. With no first spend of the operation in state, the dead attempt's row is live until its bound and expired
after it, and the caller's second call is the control: a first submission, proved and sent. With one in state (the
group whose step B is `broadcast`: a compatible step A landed through another sender), the row is landed or
consumed by PQP-0116's facts, the caller's second call is refused for the spent note with zero proofs, and the
journaled step B settles (fix re-read 5, P-R31). **The withdraw request names the note's position** (controller
call 2026-12-27 on review row S1-02 of the L4 round's PR 2; owner: no, the owner may override; SPECIFIED: as built
a later call alone compares it): the leaf index of the note's live note as the note list showed it
(`PqzAnonNote.position`), a required field of the first call too. The first call compares it with the line's live
note before any proof, and a difference is the refusal of a spent note, `Argument`, with zero proofs. Reason: a
note is named by its line, and once a withdraw of it landed and was scanned the line's live note is that withdraw's
change, so the same first call repeated would pay a second time out of the change. Test: the same first call
twice, the first landed and scanned in between: `Argument`, zero proofs; the control, the call that names the
position the list shows then, proves. A pending obligation after a job of it read `dead` (a pending step 2,
the credit unconsumed; a pending step B; a pending link): still pending and shown so, completed by its own rule:
a step 2 whose job ended by the job's time bound, its struct live and its proof-bound inputs unchanged: zero new
proofs, the kept proof posted again and landed; its struct expired: one new proof, the control; a step B after a
final rotation of the recipient's key: two step-B proofs at the current version, one bound to each relayer (the
first refused or timed out, the second landed), both with the salt step A fixed (PQP-0064: no fresh salt), the
stale-version proof sent to no relayer, zero first-spend proofs (P-R30, P-R39); the link the same, its relayer
refusing or timing out; a step B whose job read `dead` and whose `feeB` is below every quote: the state shown by
name with PQP-0093's exits, `relayer = 0` among them, nothing sent unasked (P-R36). Mutants: one that builds an attempt when a
job reads `dead` killed by the zero counts; one that ends an obligation when its job reads `dead` killed by each of
the three obligations. **Bounds** (review P-6):
a pointer's bytes are read within the length its record type fixes (CTR-PQZ-0040's stored sizes; PQP-0081's delivery
record), refused above it before any parse, and the read fails over to another node.
**Privacy** (Codex ALL-7; the Zether anonymity spec's ZAP-0056 rule taken over): a node sees every read, and majority agreement
gives integrity, not query privacy; so a wallet's and the auditor's pool reads are whole ordered pages from position 0
or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings, with
the two `poolDeposits` rereads of **Checkpoints** below and delivery replay under **Delivery coverage**) plus reads
keyed by the reader's own UA (`poolDepositCount(ua)`, `poolDepositAt(ua, i)`, its PQZ account and its own PQZ key
records at the scopes of the tokens it uses, its payment KEM versions), which name only what the node already sees the
reader to be; never a read keyed by a nullifier, deposit
number, label, leaf or change index of its own notes (`poolNullifier`, `poolDeposit`, `poolStepA`, `poolLink`), never a
page chosen around its own position; matching is local. **The bytes behind the pages too** (Codex RR-7): a reader
fetches the bytes of **every** pointer of every page it scans (a step-1 credit's op blob, a hidden payout's blob, a
link ciphertext, a delivery record), in position order, whether or not it matches, never only the blobs of its own
matches, and caches each pointer's bytes (Codex R2-9; the cache rule below). **`NAMED_ASP` lists** (review Z-6): the SDK fetches none; its caller (the app layer) hands it each posted
root's leaf list as bytes with the size limit it sets (PQP-0038's "wallet's size limit"), and the SDK reads the list
within that limit before parsing, parses it by PQP-0038's bounds, rebuilds its root through the facade's tree call (sparse: its work follows the record
count, whatever position a record names, PQP-0115; test: a one-record list at position `2^32 − 1`, used when its root is
in the ring and refused when it is not, within the memory bound of PQP-0115's row) and
uses it for a note's state only when that root is one of `poolAspRoots()` read at the scan's final block, and for a
proof alone when it is one of the head's (**Which block**, B-3); a list whose root is in neither ring, or that does
not rebuild its root, is dropped (`AspListRefused`, local, nothing sent). The scan reads the head's ring for this
(roots only, **Which block**'s proof read) and keeps a verified list whose root is the head's alone beside the
window's, for the proof and nothing else: at most the ring's 30 roots, each list within the caller's limit, dropped
once its root has left both rings. `pqz_anon_withdraw` takes no list: it proves from the lists the last scan kept
(fix re-read P-4). **A note's state is PQP-0038's, over the
whole window** (Codex re-read of 2026-12-14, B-4): its four states are derived from every verified list of the window's roots, a dropped
list counting as an unavailable one. So a note that a verified older list includes is "spendable using an older
root", with that state's warning (spend before newer posts push the root out), whatever became of a newer list,
and "no verified witness" only where no verified list of the window includes the label. **Which keys** (Codex R2-5,
R3-4, R4-4):
not only the version but the UA is chosen by the pages, never by a match: for every page it scans, the reader fetches
the whole PQZ key-version list of **every UA the page names publicly as a hidden-payout recipient** (a ragequit's
depositor included; a list is read as the versions `latest − 2048` to `latest`, `ua-rs`'s bound of a list of known
versions and a stated limit: 2026-12-26, as built), and of every auditor epoch's UA, and the key bytes of every
`(ua, version)` those blobs record,
in position order on the same schedule as the page, matched or not; and, for every **pending** obligation the pages show
(a step-A record not consumed, a link record not landed) and for the token's **active auditor**, the keys of the
recipient and of the epoch auditor at the token's scope by [PKR-0001 to
PKR-0006](2026-12-23-pqz-pool-key-refresh.md#PKR-0002) (2026-12-23, the key-refresh spec; SPECIFIED; this replaces the
read of each one's current key record at every incremental read): at every scheduled read the tails of the registry's
rotation lists ([CTR-UA-0078](../../contracts/accounts.md#CTR-UA-0078)), the current word of each followed UA a tail
names, in PKR-0002's order, and key bytes only where a word names an entry not held, matched or not, so a restored
spender re-proves a step B or a link after a rotation with no read keyed by its own match, and a build after an auditor
rotation needs no build-time read (Codex R4-4); so the
key reads are a function of the pages and the token's configuration alone, and two wallets with different matches
over the same pages make the same reads. **A destination** (every proposed recipient of a hidden payout, **whether or
not** the scanned history names it: a recipient paid at version 1 may have rotated to version 2 with nothing pending,
Codex R4-4) is never looked up during a build: its payment request carries a **payout-key bundle** (Codex R3-4): the
key class and scope the token reads (`registry`, [CTR-UA-0042](../../contracts/accounts.md#CTR-UA-0042), on a `PRECOMPILE`
token; the `offchain-shared` or `offchain-token` scope of [CTR-UA-0043](../../contracts/accounts.md#CTR-UA-0043) on an
`OFFCHAIN` one), the record's `version`, the key bytes `pqzKey` and, on an opening scope, the opening KEM key `openKem`,
with the hashes exactly as the registry and `clientkeys` compute them (Codex R4-2): `pqzKeyHash =
keyHashOf(0x0142, pqzKey)` (`pqzKeyHashOf`: the `pqz-mlwe` group tag before the key, the registered hash of
CTR-UA-0016, CTR-UA-0042 and CTR-UA-0043; never `keccak256(pqzKey)`), and `openKemHash = keccak256(openKem)` over the
canonical 1,601-byte key (`0x01 ‖ ek ‖ x25519`, CTR-UA-0043) when the scoped record carries one, **zero** when it does
not (an `offchain-token` scope with the opening off; never the hash of empty bytes); a `registry` bundle (CTR-UA-0042)
has no opening field, since that record signs none. The recipient's wallet issues its current version only, taken
from its own UA's current record and matched to it (PQP-0090; never rebuilt from its seed, Codex R4-3); the payer checks
the chain word, the token and the scope against the token it pays, the key length against the set and both hashes
against the bytes, requires a bundle for a `(ua, version)` whose key it already holds from the pages to equal that
key, and builds with them: it needs no read keyed by the destination until the job's submission, when the recipient
becomes public in `ctx` anyway (public reads keyed by it are allowed, controller call 64 as restated). The bundle's integrity is the request's (whoever
can change it can change the recipient UA it names); the chain binds it at landing: the statement takes the
recipient's current key at the scope from state (a stale or wrong `pqzKey` fails it, `StaleKeyVersion` on step B), the
`OFFCHAIN` verifier checks the key on its scoped record (PQP-0062), and a wrong `openKem` under the right key would make
only the recipient's own opening unreadable (CTR-PQZ-0040's contract checks lengths only), which the issuance match of
PQP-0090 excludes for an honest issuer.
**A stale bundle** (the recipient rotated after issuing) costs nothing on the merged form (the node's simulation
refuses; nothing is spent), but on the **two-step** form step A spends the nullifier and commits the recipient before
step B reads its key, so it leaves a **recoverable pending payout**: the step-A record stays with no deadline, and the
spending wallet re-proves step B at the recipient's current version, which the pending-obligation reads above supply
(PQP-0028's rotation path), never lost. **The cache** (Codex R3-5): every cached pointer's bytes and every cached key
record is an observation at a block, keyed by the chain and, for a key, by PKR-0001's name (the token's registry, the key class and scope, the UA, the
version and the pointer; 2026-12-23, was `(registry, scope, ua, version)`) (one
`(ua, version)` names different keys at different scopes and registry generations), and carries the canonical
checkpoint it was learned under; when a checkpoint is discarded as no longer canonical (below), the reader rereads from position 0 (owner
2026-12-22; owner: yes; PQP-0117's Change of that day: this replaces "the checkpoint the reader resumes from"), and
every entry learned under the discarded checkpoint is dropped and fetched again on that reread (SSTORE2 writes by `CREATE`,
so a replacement branch can put other bytes at the same pointer, and a key version first published on an orphaned
branch can be another key on the canonical one). Keep entries learned under a checkpoint that is canonical.
Reuse them without refetching on a canonical page reread, subject to the
[replay read policy](../../decisions/ARCH-POS-0031.md#delivery-replay-policy) for delivery replay.
The kept openings follow the same rollback rule (Codex E-6): after a
discarded checkpoint every entry of the box (an opened delivery's, a replacement opening's) is checked again
against the reread canonical leaf and deposit record before it is shown or
used, and one that no longer matches is kept apart, never counted (PQP-0117's Change of 2026-12-22 says which
entry is deleted and which is kept, marked unused). A wallet never
calls a statement view (PQP-0061) with its own note values (the SDK builds statements locally with the Rust builder;
the views serve relayers, verifiers and tests). **One word has no view** (2026-12-26, BUILT in
`pqz_pool/pages.rs`, UNAUDITED): the step-1 credit `sinkCredit[depositNo]` is read as a storage word at its slot of the
pool's namespace, the slot pinned by `test/v2/layout/namespaces.json`, with the blob's code, for every hidden deposit of
a page, matched or not; `ua-rs` parses the word. No view is added for it.
Cost [estimate]: ≈ 14–19 KB per hidden deposit or hidden payout blob
without openings (§10's state figures at ≈ 1,530 gas per byte) and **≈ 30 KB on an opening token** (the design set's
op-1 blob with the auditor is 30,165 B [cited, `pq-zero-knowledge.md` CTR-PQZ-0040's stored sizes]), so a first scan of
10^5 such entries reads ≈ 1.4–1.9 GB, or ≈ 3.0 GB on an opening token, plus ≈ 18 KB per distinct `(ua, version)` key
(the design set's `PK` bytes), then incremental. A first scan reads every list from the token's creation (position 0)
and incremental scans resume from the wallet's stored checkpoint (review P-11): for a pool of 10^6 such entries the first scan
is ≈ 14–19 GB, ≈ 30 GB on an opening token [estimate, the figures above], a stated limit on a phone. Building an entry
reads nothing keyed either (a ragequit takes its
record and leaf from the pages it holds). **Checkpoints** (Codex ALL-12): a reader's checkpoint (its last position
per list, among them a cursor for each registry rotation list of each generation, of each pool's scan,
[PKR-0002](2026-12-23-pqz-pool-key-refresh.md#PKR-0002)) is bound to the block it was read at (number and hash) and to `assocEpoch` (under `NAMED_ASP`, `aspSeq`);
every incremental read runs at one block. The lists are append-only except fields that change in place behind a
cursor: a step 2 shows as its leaf in the leaf pages (the wallet computes the leaf of a pending deposit it opened), a
link or a step B as a new spend log entry (events 4, 5), an exclusion as a new `assocEpoch`, on which the reader rereads
the `poolDeposits` pages from 0 at one block, accepts them only when the association tree they give equals that
block's association root, and reclassifies every note it holds; and where `poolAssocStep() = 2` a step 2 inserts its
association leaf at its old `depositNo`, behind any cursor, with neither `assocEpoch` nor `depositCount` moving (Codex
RR-8), so the reader also follows the **completion log** (PQP-0009, `poolCompletions` from its last position; Codex
R2-9): each entry names the `depositNo` whose step 2 landed, and the reader inserts `H_5(H_6(π; depositNo))` there
unless the record is `excluded`, so every reader advances by the same append-only list and never rereads from an old
pending position (the two page rereads below are single pages, not a scan resumed from one). **A pending record's flag moves in place too** (Codex B-15, C-3): where `poolAssocStep() = 2` the
exclusion of a record still `status = 1` sets only `excluded`; the root, `assocEpoch` and every list stay (PQP-0037),
so neither the epoch nor the completion entry (a bare `depositNo`) shows it, and a reader inserting the leaf from its
cached record would hold another tree than the chain's and blame an honest node. So a reader rereads `poolDeposits`
pages behind its cursor, whole pages at the read's block, in two cases and no other (Codex L3L4 round 2, P-12; the
overview's controller call 292). **(a) At a completion:** at every incremental read, before it applies the read's
completion entries, the pages that hold the `depositNo` of each of those entries; it takes each named record's
`excluded` and `status` from the reread and inserts no leaf for an excluded one. The tree needs no more: a pending
record has no association leaf, so its flag reaches the tree only when its completion entry is applied. The cost is
at most one page per completion entry of the read: it follows the pool's new completions, never the records left
pending. **(b) The sweep:** the pages that hold a record the reader last saw `status = 1`, all of them, at the first
incremental read whose block is 86,400 s or more, by block timestamps, after the block of its last sweep (a first
scan and a reread from 0 read every page and count as one); it takes each such record's `excluded` and `status` and
from that scan on shows an excluded pending deposit as excluded. The sweep serves the display alone: a pending
deposit excluded before its step 2 is shown excluded at its completion or at the next sweep, whichever is first, so
up to a sweep interval late (a stated limit; the overview's checkpoint vector, ALL-12). **Cost** (a stated limit): a
credit never expires, so `K` step 1s left pending for good cost every reader at most `min(K, ⌈depositCount / 100⌉)`
page calls per sweep, once a day while they stay pending, and nothing at the reads between; each such record cost
its depositor a landed step 1. A reread fetches no pointer bytes again (kept, above). Both cases keep **Privacy**'s
rule of whole pages not chosen around the reader's own position: (a)'s pages are named by the completion log's
entries from the reader's position, (b)'s by the pending records of pages every reader of this pool holds, never by
the reader's own notes, so they name nothing a node does not already see. At every incremental read it then compares the association tree it holds with that block's
association root, and a difference (a node that served inconsistent pages) discards the read and fails over to
another node, one full reread from 0 at one block as the last resort (controller call 39); a checkpoint whose
block is no longer canonical is
discarded and the reader rereads from position 0 (owner 2026-12-22; owner: yes; it replaces "resumes from its
last canonical one"), so a delivery reorganised to a reused position is read
again. An excluded note stays in the wallet with its exit, its depositor's ragequit where one exists, never silently
dropped.
**Delivery coverage.** Apply [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-coverage)
to the family-2 keys verified under PQP-0126. The replay read policy covers both prior and new `poolDeliveries`
pages, pointer bytes, leaves, deposit records, key records and held credits for the sink check.
Merge by PQP-0112's delivery identity before
counting or reporting a note, using `(pool, depositNo)` for a pending or completed deposit and
`(pool, leafIndex)` for a change. A fresh read starts at zero. The two `poolDeposits` reread rules
within an incremental scan stay unchanged.
**Test.** A named node omits version 2 while serving genuine pages with deliveries for versions 1 and 2.
Restart and fail over to an honest node at the same final block. A shared incoming handle and a full handle
each find both deliveries exactly once, as on a fresh scan, with their own tier's display and issuance
restrictions. Repeat with a pending deposit, then complete it and check that only one note remains. No read
depends on which records opened. Restart from the single-source cache with strict majority enabled on three
nodes at unchanged block hash and list counts. Require a fresh whole read including the delivery and sink
credit bytes before opening. Without a whole-read majority, refuse replay and leave coverage unchanged.
Repeat with the first node also returning a same-length substitution in version 1's delivery bytes.
Its failed opening advances version 1's coverage. At the same pointer and note root the majority
returns the genuine bytes and both versions. Recover both notes exactly once, as on a fresh scan,
including the sink check on an opening token.
**Change (spec fix 2026-12-22; owner: no): the versions a scan tries.** "Each verified `pqz-pool` payment KEM
version" below is every family-2 version the scanned UA has published, never version 1 alone: at the scan's final
block the reader takes the UA's list by the registry's `paymentKemVersions(ua, 2, …)` view, the read the next
paragraph and PQP-0080 name (the rule for this pool; the `payKemList[ua][2]` words are what that view returns, and
a reader that takes them as storage words reads the same rows), its count held to PQP-0126's bound of 2,048
versions before any element is read, and each listed version's `kemPkHash`, keyed by its own or its watched UA,
under ARCH-POS-0015's decryption-read rule; it tries each version whose key it holds or derives and skips, with no
fault, a version of another seed. A list above the bound refuses the scan (`Argument`) for every handle of that
UA, on a group UA for every member (a stated limit).
The `UAStore` rows read as words are rows of `smartcontracts/evm/test/v2/layout/namespaces.json`, PLANNED until
added. [ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056)'s Change of this day is the rule and carries the
tests; the registry and its rows are one for both families.
**Per record** try each verified `pqz-pool` payment KEM version whose retained prefix ends before this record
(`paymentKemVersions(ua, 2, …)`, PQP-0080). Decapsulate and open under the record's anchor (PQP-0081), take `(v, β, ρ, k, depositNo)` (the
record's `depositNo` for a deposit, the sealed one for a pass), rebuild the leaf with `a_k` of the sealed `k` (a sealed `k = 0` is dropped as a bad record; a sealed positive `k` of any size is taken, PQP-0090) under the version of the key that opened the record (PQP-0090: `d_k` from
`ivkSeed_v`; review R2-X-1) and accept only
if it equals `leaves[leafIndex]` (all inside `ua-rs`'s `poolScan`, PQP-0112: the SDK receives the position, `v`, `β`,
`k`, the deposit number, the opening key's payment KEM version and, on a handle that returns it, the nullifier (none on
an incoming handle, PQP-0126); `ρ` and
`seedLeg` stay in the facade); on a handle that returns the nullifier a note whose nullifier is in the spend pages is
followed to its change (PQP-0091), never shown at its old value; on an incoming handle the note stays receipt-only
(PQP-0117; Codex U-4, controller call 147). On an opening token a hidden deposit's record also passes **the payee's sink check** (Codex
ALL-5, RR-2, PQP-0020): with the sealed `seedLeg` the wallet re-encrypts the step-1 credit's sink leg (`u`, `v_t` under
`pk_pool`) to the sealed `v`'s digits and compares byte for byte, and, exactly when the step-1 blob carries the auditor
leg, `v_a` under the auditor key at the recorded version and `O_a` (CTR-PQZ-0040's deterministic opening); a `CREATOR`
pass of a hidden-deposit line runs the same check on the label's step-1 credit with the digits recovered from `v_t`
(Codex RR-3), in `poolScan`'s two calls (PQP-0112; Codex re-read of 2026-12-14, A-2): the first returns the sealed deposit number and
accepts nothing, and the SDK hands the second that deposit's record and credit from the pages and pointer bytes it
holds, with no read the number chooses; a record that fails is dropped as any bad record. A proving call over a
received note takes the same words and runs the check again (owner 2026-12-24; PQP-0112). **A record of a
hidden deposit still `status = 1`** (Fable re-review R-6) precedes its leaf: the wallet checks `C_11(C_7(a_k, ρ), β)` (`a_k` under the opening key's version, as above)
against the deposit record's `commitment` (from the deposit pages) at once, keeps the opened record with the deposit
number, and watches the leaf pages for the leaf it computes, then checks it as above (an incremental scan never drops a
pending deposit's record); **before showing** the note, check its deposit record in the pages it holds: not
`excluded` and, under `CHAIN_DERIVED` its label in the current association root, under `NAMED_ASP` PQP-0038's
spendability, and show that the note's exit depends on that label (review E-12 (a)); a note that fails only this
label check is kept apart, not shown as money, with its exit (Codex ALL-12); a record that does not open or match
is dropped silently (≈ one hybrid decapsulation per record and version; 10^6 records ≈ 30–60 s of one core
per version [estimate, research note §7.3]). A newly usable version incurs this cost for the full history.
An existing version incurs it for the invalidated suffix and new records.
The payer's SDK checks after landing that the delivery record's bytes (`kemCt ‖
sealedNote`) equal the ones the facade sealed, by the `keccak256` it kept with the operation (the facade checked the
open while the encapsulation secret was live and erased it; nothing kept reopens the record after a restart) and
**shows** a record the recipient reports unopenable; the resend is off chain, to the
request's custody version only, never the UA's latest version as such (ruling 8, PQP-0039: no on-chain repair; Codex
R2-4, R3-3). **Importing a replacement opening** (the Zether anonymity spec's ZAP-0054 rule taken over): the opening is
off-chain input, so the payee's wallet accepts it only against its locally scanned canonical pages: it rebuilds the
leaf with `a_k` of the sealed `k` and the UA and KEM version the request was issued under, requires it to equal
`leaves[leafIndex]` of this pool at the position named (for a hidden deposit still in the sink, first `C_11(C_7(a_k,
ρ), β)` against the deposit record's `commitment`, then the leaf once step 2 lands), runs the payee's sink check above
on an opening token, on a handle that holds the note's nullifier material (PQP-0091) follows the note's spend status in
the `poolSpends` pages (a spent note is followed to its change, never shown at its old value), and on an incoming
handle keeps it receipt-only as its scan does ("received; this handle does not report spend status", never a balance,
PQP-0117; Codex T-3), and merges by the delivery's identity (PQP-0112: `(pool, depositNo)` for a deposit's delivery, `(pool, leafIndex)`
for a withdraw's change; never the sink's `2^32 − 1` as a key, Codex A-5, C-4) with what the scan and the vault already hold, before
any balance is shown; it keeps the opening in the device vault, outside seed-only recovery (a stated limit). The `k`
and KEM version `poolImport` returns (PQP-0112) classify the note against the requests this handle issued (PQP-0117)
as a scanned note's do, also when the original delivery is unreadable; a sealed `k = 0` is refused (round-2 review
P-10). The deposit number, `β` and, on a handle that returns it, the nullifier come back with them (PQP-0112;
Codex re-read of 2026-12-14, A-3), so an imported note gets the label checks, the depositor's name, the unpassed mark and the spend
status of a scanned one, a pass among them. Failures stay local: dropped, no read keyed by the note, nothing sent back. Test: an unreadable original
delivery and a replacement opening for an issued `k`: the request marked paid by the returned `k` and version; the same
opening sealed with `k = 0`: refused, nothing kept.

**Change (owner 2026-12-09): the dedication point's log read.** After a restore the wallet may read its own UA's
`UAPaymentKemSet` log, filtered by that UA, through `scaas-rpc`, for the dedication point of PQP-0117. It is a read
keyed by the reader's own UA, inside the Privacy rule above. The point stays display data, absent when the logs are
not served.

<a id="PQP-0093"></a>**PQP-0093 — Wallet.** Shows what each step reveals (§13) before signing; sends a withdraw through a relayer (any open node) by default; a self-relay (the user's own account as sender: a withdraw,
a merged hidden withdraw or a step A, the generic `resend` of [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)
included; its `relayer` the user's own address, fee 0) is allowed on the user's explicit choice, after the display
shows what it links: the sender account is public, so it ties that account to the withdrawal (owner 2026-12-02,
replacing review Z-4's refusal); on an `OFFCHAIN` token binds a relayer in every withdraw (its
`poolNoteOut` request is signed by the relayer, so the recipient need not link itself early; review E-14); uses the
newest root and one fee schedule; sets `β = 1` on a `CREATOR` deposit for another owner and writes the creator memo of
every delivery; warns before a deposit for another owner under `NAMED_ASP` with `LINEAGE` (PQP-0030's lock and
extortion note; Fable F9-8); **shows a received `CREATOR` note as revocable** by
its label's depositor (named, from the deposit record)
until it has left the pool, never as settled money (review E-4); holds unrequested notes (a delivery to an address it
gave no request for) apart and never sweeps them with others, so a duster cannot link its payee's spends (review E-12
(b)); **on a handle that returns nullifiers, compares the nullifier of every received note and does not show as money a
note whose nullifier equals that of any own note, spent or not** (an incoming handle returns none and shows no note
as money, PQP-0117, so it makes no such comparison; Codex U-4) (only one of them can ever be spent; it keeps such a note apart and says why; review E-12
(c), restored in this form after Fable's re-review R-2, which showed the index alone did not make nullifiers unique);
keeps pool notes in the device vault. **Another relayer** (review Z-5): a withdraw's `ctx` binds its relayer (PQP-0026),
so its bytes are refused by every other relayer; on a refusal or a timeout the SDK builds again for the next relayer
of its list (a fresh salt, `ctx` bound to that relayer, a new proof; each new fee shown and confirmed again unless the
first confirmation covered the whole relayer list at one fee, review R3-Z-1; every such build, and a rebuild on a
stale root (PQP-0092), hands the proving call the payee terms and the request the user confirmed, kept with the
operation, never ones taken again from its caller, so a request its caller replaces between two attempts is not
read, and a request that reaches the proving call other than the confirmed terms is `Argument` at
PQP-0114's comparison, with no proof and no send; the Zether fix re-read's Z-1, checked here; re-read 3, P-9); a pass that pays a payee's off-chain request through passed change carries the payer's **chosen change** `q` ([QR §3](2026-11-28-qr-payloads.md#payment-requests) "Requested output", [CLI-QR-0002](../../decisions/CLI-QR-0002.md)) as the withdraw's own input beside the request and the payout, kept with the operation: every build, the first and each attempt for another relayer or on a stale root, hands the proving call `q` as the change value, never the residual of its fees, and a build whose `v − w − fee − feeB − feeL` (applicable fees only) differs from `q` is `Argument` before any proof, with zero sends, until the payer explicitly chooses a new amount or a payout that leaves `q`, the revision quoted and confirmed again with both outputs and every fee (re-review 4, P4-24; the Zether twin is ZAP-0059's chosen change). The revision is an input of that re-confirmation of the kept operation (the step that confirms a new fee, [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)), made through the shared call `Op::revise` ([lifecycle §5](2026-12-08-confidential-op-lifecycle.md#5-calls-by-state); re-review 7, L6-15), and replaces the kept `q` or `w`, never a new withdraw call, for an operation none of whose jobs has read `dead`: every attempt on the note stays in one operation, an earlier attempt still live after a timeout is shown beside the revised one, and either landing reports its own amounts (re-review 5, Opus P4-28). Once a job of the operation has read `dead`, the SDK builds no further attempt of its first spend ([PQP-0092](#PQP-0092)), and the revised `q` or `w` are inputs of the caller's new withdraw call, a new operation, the earlier attempt still shown live, under its own group id (re-review 6, Opus P4-30; re-review 7, Opus P4-30). Within
one operation (its retries, rebuilds and revisions before any job has read `dead`) the SDK keeps both attempts as that
operation until one lands or each expires at its block bound (one nullifier: at most one lands), the earlier attempt shown as still live
(on an `OFFCHAIN` token an attempt waiting for its association root holds its nullifier's claim at its relayer until
its bound, PQP-0170, so the next attempt is built for another relayer, or not built when there is none: nothing
is proved ahead and held, and nothing is built because a job read `dead`, PQP-0092);
a relayer-bound entry is never sent as the same bytes to another gateway (the exception to PQP-0117's write rule).
**A committed fee below every quote** (review P-2): `feeB` and `feeL` are fixed at the first spend (§6), so after a
gas-price rise or a quorum raised within the cap no relayer may take step B or the link at its quote (the node's
`POOL_FEE_BELOW_QUOTE`). The SDK shows that state by name (PQP-0117) and offers the exits the contract already allows:
step B and the link may carry `relayer = 0`, and anyone may then send them; their recipient is already public in the
step-A or nullifier record, so the SDK may send them from the recipient's own account, or from an account the user
names, after showing what that links (§13); else it waits for a later quote. On an `OFFCHAIN` token that
continuation's `poolNoteOut` request needs the recipient's `requestSig` (VS-0003), so there the exit is a send from the
recipient's own account (its wallet signs the request, PQP-0102), or the recipient's wallet handed the continuation; or an
account the user names, bound as that continuation's own `relayer`, which signs its request (VS-0003 accepts the bound
relayer's `requestSig`) and sends it, after showing what that links (§13; review P-R3-1); otherwise a payout to another
party waits for a later quote (review P-R2-1; test: an `OFFCHAIN`
payout to another UA offers only those exits). A self-relay of any spend follows PQP-0093's rule above (owner 2026-12-02).

<a id="own-account"></a>**The own account** (PQP-0093's self-relay, for every pool entry; controller call 2026-12-27,
from the owner's rule of 2026-12-02 and ZAP-0059's
["The own account"](2026-11-30-zether-anonymity-sdk.md#own-account), one rule for both pools; owner: no, the owner may
override; **status BUILT with the L6 round's Tasks 27 and 29 (`a9bdc5edc`; in `dev` since pull request 226), UNAUDITED**; the
[L6 plan](../plans/2026-12-09-pqz-anonymity-l6.md)'s Task 27; tests `own_account_*` of `pool_withdraw_tests.rs` and
`pool_deposit_tests.rs`, `a_bound_entry_is_self_relayed_by_its_own_account_alone`. The table's last column and every sentence
below that begins "As built at `2977dd645`" say what the tree held before that build, kept to show what changed).
The user's own native account sends a pool entry only by the user's explicit choice for that one operation. The
account, and what the chain then shows beside it for good, are shown and confirmed before a scan opens anything and
before anything is proved. Its build pays no relayer: a first spend goes at `fee = 0` and step 1 at an envelope fee of
0, and a continuation keeps the fee its first spend fixed (on an `OFFCHAIN` token step 1's transfer still carries the
verifier's fee, which is no relayer's). A path that leaves the choice to the SDK (`SubmitPath::Auto`) never resolves
to it, and nothing goes to it as a fallback. In this pool every signer of an entry is a PQ UA
([CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012)), never the sending account's native id: an
own-account entry always shows a tie the chain did not hold, so the confirmation that names the account is asked for
every entry (ZAP's exception for a signer that is the account itself has no case here).

| Entry | Its authority | Built for the own account | What the chain ties to the account | As built at `2977dd645` |
|---|---|---|---|---|
| step 1 of a hidden deposit, `mtxPoolDepositHidden` | the depositor's signature over its envelope | the envelope at `fee = 0`, no relayer and no fee recipient bound; the transfer's verifier fee on an `OFFCHAIN` token stays | the depositor's UA and that deposit | `Auto`'s payer sends it where the chain profile lists no gateway, with no confirmation |
| step 2, `mtxPoolDepositComplete` | its proof; nobody signs | the bytes a gateway would get | that deposit, and so its depositor's UA | the hidden deposit's `payer` counts as step 2's path with no display; `Auto`'s payer sends it where no gateway lists it (`pool_door::self_relays`), with no confirmation |
| the public deposit, `mtxPoolDepositPublic` | the depositor's `poolAuth` | the bytes a gateway would get | the depositor's UA and the denomination | `Auto`'s payer, as step 2 (test `a_signed_direct_entry_has_three_paths_or_none`) |
| a first spend: `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `mtxPoolWithdrawStepA`, a taxed payout's step A among them | its proof, which binds `relayer` | `relayer` the account, `fee = 0` | the withdrawal: its nullifier, its recipient and, where public, its amount | BUILT as the carrier's choice (`PqzAnonCarrier::Own`, its `linked`), never by `Auto`; the refusal of a missing display comes after the scan; CLI-SDK-0042's check before the scan is built on neither path |
| what a first spend owes: the link `mtxPoolLink`, step B `mtxPoolWithdrawStepB` (the hidden payout's credit), the taxed step B `mtxPoolPayWithTax` | its proof over the record | `relayer` the account, or `relayer = 0` sent through the linked submit; the fee is the one the first spend fixed | the withdrawal's record, whose recipient is public already; for the taxed step B the purchase and its seller | BUILT for the link and step B (`PqzAnonOwedBy::Anyone`, `Own`; the display's word is checked before any read); the taxed step B is not built |
| the ragequit `mtxPoolRagequit`, the depositor's half of a cooperative exit among them | the depositor's `poolAuth` | the bytes a gateway would get | the depositor's UA and that exit | `Auto`'s payer, as step 2; its `prepare` proves before a path is known and answers `SubmitPathNone` at the submit |
| the ASP's root, `mtxPoolPostAspRoot` | `aspUA`'s signature | the bytes a gateway would get | the ASP's UA | `Auto`'s payer, as step 2 |

- **The choice** is the user's, made for one operation, and names the account that sends. `SubmitPath::Auto` with a
  payer goes to a gateway that takes the entry and otherwise answers `SubmitPathNone`: zero sends, nothing proved, the
  detail naming the two ways (a gateway that lists the entry; the own account, chosen). After `SubmitPathNone`,
  `NoFreeRelayer`, a gateway's refusal or a timeout the own account sends only on a new choice. A job-API submitter
  (PQP-0124) is not the own account and keeps its path.
- **Where the choice is given** (controller call 2026-12-28; owner: no, the owner may override). Every call whose
  `prepare` proves, or reads the pool's pages for the entry, takes it in its request: a field that names the account,
  the confirmation beside it, as the Zether pool's `own_account`. Those are a hidden deposit,
  `pqz_anon_deposit_complete`, a first spend and its next attempt, what a spend owes, the ragequit and the depositor's
  half of a cooperative exit. So `prepare` knows the path before it proves: with no gateway that takes the entry and
  no such field it answers `SubmitPathNone` there, and with the field it reads no announce. An entry prepared so goes
  on that account's path alone. The path alone carries the choice only for the public deposit and the ASP's root,
  whose `prepare` proves nothing: their submit names the account (`Op::submit_linked`). As built at `2977dd645`: a
  first spend, what it owes and a hidden deposit have a field for it (the carrier, `PqzAnonOwedBy`, the deposit's
  `payer`, this last with no confirmation); the ragequit and step 2 have none; `Op::submit_linked` answers `Argument`
  for step 2, the public deposit, the ragequit and the ASP's root, which ask no confirmation today.
- **A hidden deposit is one operation of two transactions.** The choice is made before step 1 and says which of the
  two the account sends: step 1, step 2 or both, each shown. The own account counts as step 2's path (PQP-0091) only
  so chosen and confirmed, and only where its quote passes both caps; with no gateway and no submitter for step 2 and
  no such choice the operation is `SubmitPathNone` before step 1. A landed step 1 loses nothing by that: step 2 has no
  deadline, and `pqz_anon_deposit_complete` takes the own account on a new choice.
- **What is shown, and when.** The review names the sending account, the table's fourth column and the lines of the
  next point. The confirmation names that account; without it, or with one that names another: `ConfirmationMissing`,
  zero sends. Where the request carries the choice it comes before any read of the pool, before the scan opens
  anything and before anything is proved. For the public deposit and the ASP's root it comes before anything is signed
  or leaves the device. A continuation at `relayer = 0` names no sender in its bytes, so its submit names the account
  too (`Op::submit_linked`, BUILT).
- **What every own-account review says** (one set of lines for both pools, the same in ZAP-0059's
  ["The own account"](2026-11-30-zether-anonymity-sdk.md#own-account); BUILT with Task 27, UNAUDITED; controller call
  2026-12-28; owner: no, the owner may override). The account's other transactions stand beside this one for good, and an account that
  sends both a deposit and the withdrawal of its note ties the two through itself: the pool then hides nothing for
  that note.
  Where the wallet's own operation records hold a deposit into the token's pool sent by this account (for a deposit's
  review, a withdrawal), the review says so and names them. Those records alone are read, never a node, so a restored
  wallet shows the general line alone. On an `OFFCHAIN` token an entry that names the account as its `relayer` has its
  verdict request signed by the account (VS-0003): the review says that the verifier service holds the account, the
  nullifier and the recipient before anything lands, and keeps them where the verdict is refused or the user stops.
- **What is built.** A first spend names the account as its `relayer`, at `fee = 0`, as PQP-0093 has it; this is not
  the Zether pool's `relayer = 0`, for two reasons. The token takes a named relayer's call from that address alone
  (PQP-0026), so no other account can send the bytes. And on an `OFFCHAIN` token the verdict request of a first spend
  is signed by its bound relayer (VS-0003), so `relayer = 0` would leave a payout to another party with nobody to sign
  it (`withdraw::bound_relayer`). One form on both verify modes. `feeB` and `feeL`, which pay whoever carries the
  continuations, stay the person's figures, 0 among them. A continuation's fee was fixed by its first spend and no
  build changes it; above 0 it names the fee's recipient, the person's choice, shown, else `Argument`. A taxed payout
  by the own account is a step A as above and a taxed step B with no fee leg. Step 1's envelope binds no relayer and
  carries a fee of 0. No gateway is asked: an own-account operation reads no announce and posts nothing, so a wallet
  with no gateway in its chain profile builds and sends it.
- **What a copy can do.** To an entry that names the account, nothing: no other sender is taken. An entry that names
  no sender may be sent first by whoever sees it pending, with the same effect and nothing to take: its fields are
  under its signature or its proof. The user's transaction then fails and costs its gas, the operation ends landed on
  the chain's facts ("When an operation ends" in PQP-0116), and the failed transaction still shows the account beside
  the call.
- **Attempts.** A first spend built for a gateway is never sent by the own account: its proof names that relayer. The
  own account is the operation's next attempt (`pqz_anon_withdraw_next`): a new proof, one nullifier, at most one
  lands, the earlier attempts that may still land shown. While one of them may still land, the review of the
  own-account attempt says (both pools; BUILT with Task 27, UNAUDITED; controller call 2026-12-28): that attempt's relayer can land it
  first and take its fee; the account's transaction then fails, costs its gas and still shows the account beside the
  nullifier and the recipient; and the block after which that attempt can no longer land, since waiting for it at a
  final block avoids both. It says too, waiting or not, that a gateway given any attempt of this operation knows its
  nullifier and so ties its client to the account. A later attempt through a gateway carries the same nullifier, and
  its review says the same of that gateway.
- **`resend`.** The account that already sent an entry may `resend` it with no second question, by the generic
  `Op::resend`. Any other own account sends a kept entry that names no sender only on the confirmation that names it,
  through the linked resend (`Op::resend_linked`, the Zether pool's call): a second own account, and equally the own
  account after a gateway was given the entry, which is a new choice and never a fallback. Without it:
  `ConfirmationMissing`, zero sends. The review of such a resend says that the gateway may still land the entry first:
  the account's transaction then fails, costs its gas and still shows the account beside the call. Both pools take
  this form (Task 27 moves the Zether pool's fee-0 entries to it). For an entry that names the first account another
  account's send is a rebuild. An entry built for the own account is never posted to a gateway and never quoted on
  another path: `Argument`.
  **Which answer, case by case** (controller call 2026-12-28; owner: no, the owner may override; BUILT with Task 27,
  UNAUDITED: `op/pool_door.rs` `resent_by`, `resendable`; test `own_account_resend`). The name says what would make the send go: `ConfirmationMissing` where the
  confirmation that names the account is all that is missing, `Argument` where no confirmation can make these bytes
  go from that account. Both pools answer so; they differ only where their entries do.
  (a) *The first attempt named a gateway* (a first spend of any form, a continuation that names a relayer): the own
  account cannot land it, since the token takes those bytes from that relayer's address alone (PQP-0026). `Op::resend`,
  `Op::resend_imported` and `Op::resend_linked` on the own account's path each answer `Argument`, zero sends, at the
  quote as at the submit, and the linked one before it asks for anything a display would have to show; the detail
  names the way, the next attempt on the own account (`pqz_anon_withdraw_next`). Built for all three
  (`op/submit.rs`; the linked one through `op/pool_door.rs` `resent_by`, which takes PQZ rows since Task 27). The Zether pool's withdraw is not this
  case: its proof binds who is paid and not who sends, so its own account sends the kept bytes through the linked
  resend, and the fee still goes to that relayer (ZAP-0059). Its twin of this case is a hidden deposit built for a
  gateway: `Argument`.
  (b) *The first attempt named the own account* (`relayer` the account, `fee = 0`): that account's `Op::resend` sends
  the same bytes again with nothing asked (built), and `Op::resend_linked` naming that account does the same; a
  confirmation naming another account is `ConfirmationMissing`; any other account, own or not, is `Argument` (its
  send is a rebuild); a gateway is `Argument`.
  (c) *The next attempt switched to the own account*: this is no resend. `pqz_anon_withdraw_next` with the account as
  its carrier makes a new proof at `relayer` the account and `fee = 0` ("Attempts" above); without the confirmation
  that names the account it is `ConfirmationMissing` before the scan, zero proofs, the pool's pages not read. The row
  it writes is case (b)'s from then on, and the gateway's row stays case (a)'s.
  (d) *An entry that names no sender* (step 2, the public deposit, the ragequit, the ASP's root, a continuation at
  `relayer = 0`), given to a gateway or sent by another own account: the generic `Op::resend` on the own account is
  `ConfirmationMissing`, and `Op::resend_linked` on its confirmation sends.
  As built at `2977dd645`: `Op::resend_linked` refuses every PQZ row, and the generic `Op::resend` moves step 2, a
  public deposit, a ragequit and an ASP's root from a gateway to a payer's account with no question.
- **Gas.** [CLI-SDK-0042](../../decisions/CLI-SDK-0042.md) holds before the scan opens anything, on the own-account
  path as on a gateway's: ["The gas check before the pages"](#gas-before-pages) below says for each entry where its
  row comes from and what is built. Then the own account's quote decides as for every self-relay (CLI-SDK-0009): the
  two caps as CLI-SDK-0009 holds them, `FeeAboveCap`, `PayerDelegated`, and with no figure `GasUnquoted`, zero sends.
- **The quote and the submit agree** for every pool entry and every path: what the quote prices the submit takes, and
  what the submit refuses the quote refuses under the same name.
- **What a consumer of `Auto { payer }` changes.** Where a gateway takes the entry, nothing but the gas check before
  the pages, which refuses there what the chain would not take. Where none does, the answer is `SubmitPathNone` in the
  place of a send from the payer, for step 1, step 2, the public deposit, the ragequit and the ASP's root; and a
  hidden deposit's `payer` is no path for step 2 by being named. A consumer that wants the own account shows the
  review's lines, takes the person's choice for that operation, names the account with its confirmation in the call's
  request (in the linked submit for the public deposit and the ASP's root) and passes `SubmitPath::SelfRelay` of that
  account. It never does so on its own after a refusal, and its retry on the own account after a gateway is the linked
  resend, never the generic one. Operations outside the pool keep CLI-SDK-0009's `Auto`.
- **Outside this rule:** the registry writes of a payment KEM version and of a published request (standalone writes no
  gateway route takes, controller call 304) and the exclusion (a governance operation, CTR-GOV-0034).

**Tests** (required properties; a local chain; "no gateway" is a chain profile that lists none; every case counts the
sends, the proofs and the requests of its trace). (1) No gateway, the own account chosen and confirmed: a hidden
deposit with both steps, a public deposit, a withdraw of each form with what it owes, a ragequit of each payout, an
ASP's root and a taxed payout each land; the trace holds no announce read and no post; each first spend records the
account as its relayer and a fee of 0. (2) No gateway and no choice, for each: `SubmitPathNone`, zero sends, zero
proofs (a call whose `prepare` proves answers it there), the detail naming the two ways; the same with
`SubmitPath::Auto` and a payer; a hidden deposit that names a payer without the choice: `SubmitPathNone` before step
1; after `NoFreeRelayer` and after a gateway's refusal, no send from the own account without a new choice. (3) The own
account without its confirmation, and with one naming another account: `ConfirmationMissing`, zero sends, and for
every call whose request carries the choice zero proofs and the pool's pages not read. (4) A third account sends a
pending ragequit and a pending continuation at `relayer = 0` first: the same effect, nothing to the third account, the
user's transaction failed, the operation landed; a first spend's bytes from a third account: `PoolNotRelayer`. (5)
After a gateway's attempt that timed out and may still land, the own account through `pqz_anon_withdraw_next`: one
operation, two attempts, at most one lands, and the review holds the three lines of "Attempts" with that attempt's
last block and the line on the gateway; the gateway lands its attempt first: its fee paid, the account's transaction
failed, the operation landed once; past that block at a final block the review holds the gateway's line alone. (6)
`resend` by the account that sent: sent, nothing asked; a ragequit from a second own account on its confirmation:
sent, and without it `ConfirmationMissing`; a ragequit and a step 2 first given to a gateway, then resent on the
own-account path: by the generic `resend` `ConfirmationMissing` and zero sends, by the linked one on its confirmation
sent; an own-account entry to a gateway: `Argument`, zero posts; a first spend built for a gateway, on the own
account's path: `Argument` from the generic, the imported and the linked resend alike, zero sends, nothing asked,
the detail naming the next attempt; then `pqz_anon_withdraw_next` with the account, confirmed: a second row of the
group at `relayer` the account, which that account's `resend` sends again unasked and a second own account's answers
`Argument`; a continuation at `relayer = 0` given to a gateway: as the ragequit.
(7) Every pool entry on each path: the quote and the
submit answer alike. (8) No row and no figure: `GasUnquoted`, zero sends; the tests of "The gas check before the
pages" run on the own account's path as on a gateway's. (9) With the `OFFCHAIN` steps (the L6 plan's Task 16; at
`2977dd645` a first spend on an `OFFCHAIN` token is `VerdictRefused` whoever carries it, `spend::verdict`): an
own-account withdraw to another party's account, its verdict request signed by the account, lands, and its review
names the verifier service. (10) In each pool every own-account review holds the general line; with a recorded deposit
sent by the account it names that deposit, and its trace holds no request made for that line. Mutants, one change
each: the own account taken where `SubmitPath::Auto` names a payer; taken after `SubmitPathNone`; a hidden deposit's
payer counted as step 2's path unchosen; the confirmation not asked, or asked after the scan; an announce read on the
own-account path; a relayer's fee above 0 in an own-account first spend or in step 1's envelope; a first spend built
at `relayer = 0`; the quote accepting what the submit refuses; a proof made where the answer is `SubmitPathNone`; the
generic `resend` taking an entry from a gateway to the own account unasked; the linked `resend` signing a
transaction for a first spend that names a gateway; a second own account taken as the one that sent; a relayer that
refused at its intake taken again while that attempt can still land; the lines of an attempt that may still
land dropped; the line on a deposit and its withdrawal dropped.

<a id="gas-before-pages"></a>**The gas check before the pages** ([CLI-SDK-0042](../../decisions/CLI-SDK-0042.md) in
this pool, its Change of 2026-12-28: one rule for every entry whose `prepare` reads the pool's pages, on a gateway's
path and on the own account's; controller call 2026-12-28; owner: no, the owner may override; **BUILT with the L6
round's Task 27, UNAUDITED**: `pqz_pool/availability.rs`, `spend.rs`, `ragequit.rs`; test `own_account_gas`; the table's last
column says what the tree held before. One exception as built, stated in CLI-SDK-0042: a taxed payment's step A is checked
after the scan).
Before the scan opens anything, before a note or a credit is read and before the proof, `prepare` holds the gas figure
of the entry's shape to the cap: `GasAboveTxCap`, zero proofs, nothing opened. Without a row nothing is refused here
and the quote decides, as CLI-SDK-0042 has it. The shape comes from the request, the signing key and the token's own
words, read from the token before the pages: never from a note, and never by a read keyed by a nullifier or a deposit
number of the wallet's own (the **Privacy** rule of PQP-0092). A landed link proved again makes no transaction and has
no row.

**Which figure.** On every path, a gateway's and the own account's, the row without its margin: the figure
[CLI-SDK-0009](../../decisions/CLI-SDK-0009.md) holds to the caps since its Change of 2026-12-27, regular gas to the
regular cap and regular + state to the total cap, which is also what the pool's `Fit` computes. The margin is on the
gas limit alone, which is cut to the total cap, so no margin decides a refusal. The reason: a withdraw cannot be split
as a multi transfer can, so the margin must not end it ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). With the
reference rows and a regular cap of 2^24 = 16,777,216 the row `mtxPoolWithdraw`,
`A=1,C=1,L=1,hashMatrix=p2,delivery=empty,path=precompile`, has regular gas 11,446,000, which the chain takes: it is
built on both paths and lands self-relayed. With the margin it was 17,169,000 [computed from the reference table at
`2977dd645`], the one pool row of the PQZ token's table between the cap / 1.5 and the cap, refused on the own
account's path before that Change. The name is `GasAboveTxCap`. On an `OFFCHAIN` token the pool's built
`Fit` check of the same entry is the check: it moves before the pages, keeps its own name (`NoFittingPath`,
`AnonExitUnfit`, `AnonContinuationUnfit`) and the entry is not checked twice. A taxed payout's step B keeps its own
rule (PTX-0041).

**After the answers that need no note.** A step that has landed answers "landed", and one whose first spend is still
out answers that it waits, whatever its row: the check stands after them and before the first note or credit is read.

| Entry | Its row's shape comes from | As built at `2977dd645` |
|---|---|---|
| a first spend and its next attempt | the payout in the request with the token's `poolWithdrawForm()`; the delivery; the token's mode words | the form and the head read's mode words (association, ragequit, link, auditor, opening) come after the scan, since that read takes the kept leaf count; the one check, `Fit::takes`, is after the scan, answers `NoFittingPath` and passes a token with no verifier side |
| the ragequit; the depositor's half of a cooperative exit | the payout in the request (public or hidden), the signing key's kind, the token's mode words | `fit.exit` after the scan; the depositor's half on an `OFFCHAIN` token alone |
| the holder's half of a cooperative exit | as the ragequit's, but its signer is the depositor, whom only the pages name: before the scan the row at the shortest signature a depositor's key can have, so it is refused only where no depositor could send it; the depositor's half then holds its own kind | no check |
| what a spend owes: the link, step B | from the nullifier's public record in the committed pages or, while the first spend is not in them, from the wallet's own row of that spend: which of the two is owed, whether a step A came before, and whether the first spend's fee and the step's own (`feeL`, `feeB`) are above 0; then the token's mode words. The call runs no scan; the check is before any note is read | `Fit::takes` on an `OFFCHAIN` token alone, after the wallet's notes were read |
| step 2 | one shape, and PQP-0091's figure: the budgeted step-2 transaction that step 1's look ahead priced, by the same computation on each path, so a deposit is not stopped between its two transactions by two figures. The call runs no scan; the check is before the credit is opened | `Fit::takes` on an `OFFCHAIN` token alone |

**An entry already owed stays owed.** A link, a step B or a step 2 whose row no longer fits is refused by
`GasAboveTxCap`, and the refusal says that the step stays owed: no record, no kept operation and no pending credit is
dropped, `pqz_anon_withdraw_owed` and `pqz_anon_deposit_complete` answer it again, and it goes once its row fits.

**Tests** (required properties; a `PRECOMPILE` token; an entry that is sent, on a gateway's path and on the own
account's). For each of the five rows, the cap lowered under the path's figure: `GasAboveTxCap`, zero proofs, the
calls that open a note or a credit counted at zero and, for the kinds that scan, no page request in the trace. A row
under the cap whose figure with the margin is above it: built on both paths, and on the own account's it lands
self-relayed with a gas limit at most the total cap (the reference row above at a cap of 2^24 is one). On an `OFFCHAIN` token the entry's `Fit` refusal comes
before the pages under its own name, and `GasAboveTxCap` is not asked beside it. The holder's half: refused where the
shortest signature's row is above the cap, proved where only a longer kind's is. An owed link, an owed step B and a
pending step 2 refused so are answered again by their calls and land after the cap is raised; the refusal's detail
says the step stays owed; a landed link and a landed step 2 whose rows are above the cap answer "landed". Step 1's
look ahead and step 2's check give one answer for one cap. The check's own reads are the token's words alone: no read
keyed by a nullifier or by a deposit number. Mutants, one change each: the check after the scan in a first spend, in
the ragequit, in the depositor's half and in the holder's half; after the notes are read in the owed call; after the
credit is opened in step 2; an owed step dropped on the refusal; the margin added on either path; the check put
before the "landed" answer.

## 20. Client behaviour toward the verifier service (SPECIFIED)

<a id="PQP-0096"></a>**PQP-0096 — What a client does toward the verifier service.** **Status: SPECIFIED**, rewritten on
2026-12-02 against the lean verifier-service spec (review P-1, X-9); re-reviewed in this form (L4 review, area P rounds 2–3). Owner
2026-12-01 ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)): the node and the verifier service are specified
separately; the verifier-service spec ([2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md)) holds
the service only, its API the wire protocol every client calls; the client behaviour the pool needs is here
([PQP-0097](#PQP-0097) … [PQP-0105](#PQP-0105), each naming its former `VS-n`). In this section `VS-n` names a rule of that
spec and `R<n>-<k>` a row of its earlier Codex review. **What the lean service dropped, and the client with it:** the
signed descriptor and its channels (VS-0015 … VS-0017), every encryption and reply secret (VS-0012, VS-0013, VS-0035), padding
(VS-0033), the per-backend rules and the `http` mailbox (VS-0037 … VS-0044) and the per-signer assertion bound (D-V5).
Requests and results are plain named fields (VS-0001, VS-0010); a result is fetched by `requestId` (VS-0020, VS-0021) or from a
store by `(writer, requestId)` (VS-0034, VS-0036); the service checks VS-0018's nine steps and nothing the token refuses by
itself. So a client keeps no seal, reply secret, descriptor version or path-size level; endpoints and stores are its
configuration and the signers' keys come from the chain (PQP-0097). The node's own rules
([NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) … [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036),
[NODE-STO-0011](../../node/store.md#NODE-STO-0011)) are the node's (PQP-0094); `NO_FITTING_PATH` is an SDK-local refusal
(PQP-0098), not a node answer.

**The earlier review rows**, as they stand after the rewrite:

| Row | Item | State |
|---|---|---|
| R6-1 | a signing list with a member the wallet cannot bound is not counted; none countable: zero step-1 sends | kept, PQP-0098 (the bound is the signer's `sig_max`) |
| R7-1 | the wallet signs only with a list PQP-0098 counted | kept, PQP-0104 |
| R7-3 | parts held for one digest counted once per slot | kept, PQP-0099 |
| R8-3 | the counted-list rule only where the admission decision is held; a standalone or restored signer assembles from actual bytes | kept, PQP-0104 |
| R8-4 | budget figures for worst-shape checks, the actual floor for a completion | kept, §10's pins and the pins below |
| R9-1 | a restored signer reuses a handed `verdictValidUntil` still within the signers' caps, so held parts count | kept, PQP-0104 |
| R6-2, R7-2, R8-1, R8-2, R9-2, R9-3 | request sizes per path level (256 KiB, 512 KiB) and the per-digest fit before an attachment | withdrawn: no path levels exist (VS-0033 dropped; a request within VS-0005's `sig_max` is within `body_limit`) |
| R10-1, R10-2, R10-3 (open) | a carrier's fit refusal repeated by a reused deadline; no signing-list fallback after it; the fresh-digest candidate | closed: the carrier's per-path fit refusal they patched no longer exists |

**Putting an operation on a store for carriers, and carrying one** (owner 2026-12-03 for the flow; SPECIFIED). **The
client** that puts a debit's request for others to land: for a direct-form operation the request row is enough; for a
signed-form operation it adds `signedForm` (the envelope and its signature) and signs that envelope over the empty
`accHint`. A signed-form row without `signedForm` serves only a carrier that already holds the envelope and its
signature. **A client never puts a disclosure request on a store**; it asks a verifier directly, and only when it
wants the token's view form on an `OFFCHAIN` token (CTR-PQZ-0081); a signer with no direct endpoint in the client's
configuration gives no disclosure verdict, and the offline check is unaffected. **A carrier** (the holder, a
verifier, a relayer, a
third party): (1) reads the request row and recomputes the request's id itself; (2) reads the results for that id under
the token's current verifier (for an `msig` verifier each accepted member's rows `(member, requestId)`, VS-0055, the
members resolved at the block it pins, PQP-0097, each read within PQP-0101's bounds, one part per slot, assembled by
PQP-0099) and trusts them only after checking the verdict's signature and shape, its epoch,
`statementHash` and `proofHash` against the row's statement and proof, and `validUntil`; (3) **a signed form:**
builds the node job from named fields only (the request's `op.entry`, `op.args` under the job's own field names
where the two differ: for `mtxPoolDepositHidden` the request's `op.args.t` (VS-0003's view argument) is the job's
`args.args`, its `commitment` and `delivery` the job's of the same names, NODE-JOB-0030's pin; Codex re-read of 2026-12-14, C-6; and for `mtxUnshield` its
`op.amount` and `op.recipient`, for `mtxUnshieldUnwrap` its `op.unwrap`, which the SDK puts beside `args`; `proof` and `pqzAuth`, `pqz_fee`
from the statement's fee word, `pqz_verdict` from the result, the row's `signedForm.envelope` and `auth`, `accHint`
empty: it is signed so) and posts it through a node's ordinary job API
([NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)), then follows its own job; a `409 DUPLICATE_DIGEST` names the
`uid` of its own namespace's live job of this operation, which it follows; (4) **a direct form:** no node takes it
as a job today; the carrier sends the transaction itself, with `accHint` empty or materialised from chain state (no
signature binds it). The node and the token check everything again, so a wrong row costs the carrier a refusal and
nothing else; a carrier may post to another node at any time (the nonce lands once, and a job that ends `consumed`
counts against nobody; nodes compete, and a node whose transaction lands late bears its own gas, NODE-JOB-0022).
The holder need not be online.

<a id="PQP-0097"></a>**PQP-0097 (was VS-0026) — Where a client finds a signer; the reads that choose it.** **Keys come from
the chain:** the token's `pqzVerifyConfig().verifier` and, for an `msig` verifier, its structure, version and accepted
slots (`msigOf`, `memberAccepted`), read at one block on the client's RPC list under
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) (failover by default, never mixing nodes; the strict-majority option where
the client sets it), as §10's admission reads; a read that cannot be made sends nothing (`RECIPIENT_UNVERIFIED`).
**Paths come from configuration:** per chain and verifier or member UA, the client's configuration names the signer's
endpoints (the chain profile's signer list, the Change below;
[CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)), asked in order
with failover, and the stores (VS-0036 adapters) it puts requests into (never a disclosure's request, VS-0030); nothing names a path on chain. The verdict needs
no majority: it is self-authenticating (`requireAuthorized`). The token refuses a verdict of a verifier it no longer
names, of another epoch or of a changed shape (CTR-PQZ-0028, VS-0054), so neither the client nor the service pre-checks
those (VS-0018). **A pool wallet never calls a pool statement view** with its own note values: it builds the statement
locally (PQP-0092), and only a verifier, a relayer or a test calls the views (R1-2).

<a id="pqz-signers"></a>**Change (controller call 2026-12-26; owner: no, the owner may override; BUILT with
the L4 round's PR 2, UNAUDITED): the signers' paths are a field of the chain profile.** Before it no production
build named a signer's path: the SDK's table of them was filled by tests alone, so every `OFFCHAIN` operation was
`at-send` without a word of why, and no signer of an `OFFCHAIN` token was counted. The chain profile's `verifiers` is one list for the chain,
asked in the request's first form, and names no signer UA: it stays the `at-send` path and is not this field.

- **The field** (feature `pqz`): `pqz_signers`, a list, empty by default. An entry names one signer of the
  chain: `ua`, the verifier's or the `msig` member's UA (`0x` and 64 hex digits); `endpoints`, asked in order
  with failover; and three caps its operator tells, each optional: `sig_max` (absent: 7,856 B, the least any
  signer sets, VS-0005), `request_max_secs` (absent: 600, VS-0004's default) and `valid_max_secs` (absent: 300,
  the least that (d) of PQP-0098 counts, since VS-0004 gives that cap no default: a `verdictValidUntil` within
  it is in range at every signer that is counted). It is release data of the app, as `verifiers` and `tokens`
  are. It holds no secret but an endpoint's own credential, which no log line and no `Debug` output shows.
- **Refused at `Sdk::open`:** `Argument` for a `ua` of another form and for one UA twice in a chain;
  `EndpointScheme` for an endpoint that is not HTTPS, loopback excepted. An entry without an endpoint is read:
  its signer has no path and is not counted (PQP-0098 (a)).
- **Its stores** (since 2026-12-29, BUILT, UNAUDITED): `stores`, a list, empty by default, of `{name, adapter,
  place}`; the adapter built is `dir` (VS-0036). [PQP-0143](#PQP-0143) point 2 has the rule.
- **Without a path the SDK says so by one name.** A signer the profile gives no path is not counted and not
  asked (PQP-0098). Where the token is `OFFCHAIN`, its verifier was read, and the profile gives no endpoint to
  any of that verifier's signers (the verifier itself, or every member of its `msig`), every pool call that
  would ask them is refused `SignerPathUnconfigured`: a hidden deposit before step 1, a withdraw and every
  other spend, a ragequit with a public or a hidden payout, and the continuation of an operation already begun
  (step 2 alone, what a first spend still owes), which is resumed once the profile names a path. It is decided
  before anything is built or a note is opened: zero sends, zero requests. The name is a new code of
  `SdkError`, for this case alone. `AnonDepositUnavailable`, `AnonContinuationUnfit` and `AnonExitUnfit` keep
  their own cases, an operation that does not fit, and never stand for a profile that names no path. A
  verifier some of whose signers have a path, with no admissible list among them, stays as PQP-0098 says. A
  token that is not `OFFCHAIN` never gets the name. `pqz_anon_availability` is an answer, not a refusal: "not
  available", with the signers as unreached. A plain debit is not refused: its `commitment` is decided in
  `prepare` from the configuration and the token's verifier
  ([lifecycle](2026-12-08-confidential-op-lifecycle.md#OPL-0005), its Change of 2026-12-26). Where the profile
  names a signer path, the verifier is read there with the other public reads, before the facade is called
  and with no request to a signer; where it names none, nothing is read. With paths that reach members below
  the verifier's threshold it is refused in `prepare` (`NO_FITTING_PATH`, PQP-0098). With no path for any signer of that
  verifier the debit stays `at-send` through `verifiers`, and its review carries beside `commitment` a second
  field, `commitment.reason`, with the one value `signer-path-unconfigured`, the refusal's own words; the
  field is absent in every other case.
- **An older profile file.** The profile carries no version. A build that knows the field reads a profile
  without it as the empty list: it opens, and on an `OFFCHAIN` token it gets the answers above. A build that
  does not know the field, an older one or one without feature `pqz`, refuses the whole profile that carries
  it, as with `zether_pool`: both file forms refuse a field they do not know. So a release puts the field only
  into a profile that no such build reads.

*Tests:* `pqz_signers_refused_at_open` (a malformed UA; one UA twice; an HTTP endpoint; the control:
loopback HTTP opens); `pqz_signers_absent_is_named` (an `OFFCHAIN` token and an empty list: availability
unreached; a hidden deposit, step 2 alone, a withdraw, what a first spend owes and a ragequit with each payout
`SignerPathUnconfigured`, each with zero sends, zero requests and no note opened; a debit's review `at-send`
with `commitment.reason` `signer-path-unconfigured`; the controls: with a path for the token's verifier each
goes on and the review has no such field, a verifier whose paths reach members below its threshold keeps
`NO_FITTING_PATH`, and a token that is not `OFFCHAIN` goes on with the empty list); `pqz_signers_absent_caps` (an
entry without caps is counted and asked within 7,856 B, 600 s and 300 s); `profile_without_signers_opens`;
`profile_with_signers_refused_without_the_feature`. *Mutants:* an empty list leaves `at-send` without its
reason; the later of two entries of one UA wins; an entry without an endpoint is counted; an absent
`valid_max_secs` is taken as the largest VS-0004 allows; `SignerPathUnconfigured` given as the operation's
own unfit code.

<a id="PQP-0098"></a>**PQP-0098 (was the second half of VS-0034) — What a client checks before it counts a signer** (D-V7,
pool §10; the SDK's and any relayer's rule). For each signer a client would count (a single-key verifier, or an `msig`
member): **(a) a path**, an endpoint or store its configuration names for that signer (PQP-0097); **(b) the result**,
the outcome that signer returns (a single-key verifier's `verdict` with its full kind-specific `UASig`, a
`webauthn-p256` key's 96-byte `keyData` included; a member's `part`, its `MemberSig`, no `keyData`) at the request's
own field values and the signer's longest signature (its kind's length; a variable-length signer the longest whose
result fits, §10), within VS-0034's 64 KiB in one encoding (VS-0007), the encoding the client then asks it in;
**(c) the request**, every leaf signature of its authentication within that signer's `sig_max` (VS-0005: from the
client's configuration, else 7,856 B, the least any signer sets), so no request is `BAD_REQUEST` for a signature's
length (VS-0005 derives `body_limit` from the same maxima). **(d) the times**, the signer's configured `valid_max_secs`
at least the SDK's verdict margin (OPL-0003; 180 s by default) plus 120 s (300 s by default): 60 s of use, and up to
59 s to the next multiple of 60, so that PQP-0105's rule leaves a candidate at every head time (Codex re-read of 2026-12-14, B-6, C-5:
with a 240 s cap and a head at 12:00:01 the only instant the two rules allow is 12:04:01, no multiple of 60, and a
signer counted before step 1 could not be asked after it), and its configured `request_max_secs` at least 120 s, by
the same count for `expiresAt`: 60 s of request life and up to 59 s to the next multiple of 60 (fix re-read P-3:
VS-0004 sets no floor on that cap, and at a 30 s cap with a head at 12:00:01 it admits no `expiresAt`); a
cap learned only by refusal is applied from that refusal on. A member of the subject's own signing list whose kind has
no fixed length counts at the longest signature the wallet's own signer for it produces, a bound the wallet never exceeds
when it signs (PQP-0104); a list with a member the wallet cannot bound within `sig_max` (a foreign ERC-1271 contract, an
authenticator whose longest assertion exceeds it) is not counted (R6-1). A signer that fails (a), (b), (c) or (d) is not
asked. With no countable list, or when the signers that pass cannot reach the threshold with their worst admissible
list within the gas fit (§10), the SDK refuses a deposit before step 1 (`AnonDepositUnavailable`, zero sends) and any
later request `NO_FITTING_PATH` (SDK-local, zero requests sent); a profile that names no path for any signer of
the verifier has a name of its own, `SignerPathUnconfigured` ([PQP-0097's Change](#pqz-signers)).
**When `NO_FITTING_PATH` is decided** (controller call 2026-12-26; owner: no, the owner may override; BUILT with
the L4 round's PR 2, UNAUDITED: before it no code raised it): from the same reads as `SignerPathUnconfigured`,
which comes first, and before a note is opened, for a withdraw, an own ragequit with either payout, the signing
of a handed ragequit, step 2 alone and what a first spend owes (this last after its record is found, before
the proof). A plain debit whose verifier's paths reach members below its threshold is refused in `prepare`,
before the proof, where it was committed at `submit` and then `VerdictRefused`, its lane held for nothing; the
gas fit of a debit's lists is not judged there, being built for the pool's entries. Where no gas row prices an
entry its lists are not judged either, and its quote names it. An operation over its limits with no verdict
counted keeps its own name (`AnonContinuationUnfit`, `AnonExitUnfit`), and `pqz_anon_availability` then gives
no quorum figure. So a hidden ragequit that is over only with its verdict lists is `NO_FITTING_PATH`, where
§10 said `AnonExitUnfit`: the public exit may still fit, and an app offers it on either name. At `submit` or
a resume, where the profile or the verifier changed since `prepare`, the row is refused by the same two names,
zero requests; `VerdictRefused` is left for what only a signer's answer shows (signers that ended the
statement, times cut shorter). *Tests:* each call above with paths below the threshold and with
lists over the gas fit, `NO_FITTING_PATH` with no note opened and zero requests, the deposit
`AnonDepositUnavailable`; a debit refused in `prepare` with no proof built; a hidden ragequit over with its
lists refused by this name and its public exit admitted; a row prepared with a path and resumed without one;
the controls with one more member's endpoint, asked. *Mutants:* the lists' refusal given as the operation's
own unfit code; a debit below the threshold shown `at-request`; the check after the note is opened. The lists
priced are §10's, over its eligible
members: a signer that fails (a), (b), (c) or (d) and a variable-length member §10 leaves out are outside every list, never
asked, and their parts never assembled (PQP-0099; Codex C-9). Pins: §10's boundary rows; a depositor's WebAuthn
authenticator bounded at 1,024 B counted, one whose longest assertion is 8,192 B not counted against a signer at the
7,856 B floor (no other list: zero step-1 sends) and counted against a signer configured with `sig_max` 8,192 B; a
verifier whose configured paths reach members below its threshold: `NO_FITTING_PATH`, zero requests, and with one more
member's endpoint configured: asked (the positive control); a signer capped at 120 s and one capped at 240 s not counted, one at 300 s counted,
asked at a head time of 12:00:01 with `verdictValidUntil` 12:05:00, and its verdict used; a signer whose
`request_max_secs` is 30 s and one at 60 s not counted, one at 120 s counted and asked at a head time of 12:00:01 with
`expiresAt` 12:02:00 (P-3).

**The price of an `msig` verifier's signature in the look ahead** (2026-12-29; BUILT, UNAUDITED, `op/gas.rs` `msig_part`,
`slot_signer`; pool §10). The figure holds the `msig`'s own check beside its members': the `msig`'s verify row at the
count of the slots that sign (never the structure's), each such slot's own verify row, and the memory the check holds
the signatures in (their bytes squared over the table's divisor). A member that is an EOA counts as the native
reference, which has no verify row of its own (kind `0x0001` in a structure). No row for the `msig` or for a slot's
kind: no figure, `GasUnquoted`; slots not known, or more than the row was measured at: `GasCountUnknown`.

<a id="PQP-0099"></a>**PQP-0099 (was VS-0052) — Assembly by anyone.** A pure function (in `ua-rs`, used by the SDK; any
relayer or the node may run the same): given the `msig`'s structure and version at a block and the parts for one
`PqzVerdict`, keep the parts whose index is an accepted, enabled slot and which verify (each a result within VS-0034's
64 KiB, D-V6), keep one part per slot (a copy delivered on two paths counts once; R1-14, R7-3), sort by index, take the
shortest prefix whose weight reaches the threshold (**which parts it is given**, below), and build `UASig{keyData: "", signature: tag, members: [parts]}`
with `tag` the structure's version tag ([CTR-UA-0074](../../contracts/accounts.md#CTR-UA-0074): empty at version 0, else the
version as 8 bytes big-endian). **The predicate** is the ordinary verdict check, `requireAuthorized` through
`UARegistry._msig` ([CTR-UA-0007](../../contracts/accounts.md#CTR-UA-0007)): members at enabled and accepted slots in
strictly increasing slot order, the weight accumulated before the last member below the threshold, the total at least
the threshold, a member after the threshold refused, **no minimality** (the "every slot necessary" form belongs to
stored portable signatures and `updateMsig`, not to a verdict); the shortest index prefix reaching the threshold always
meets it. The assembler checks the result by `eth_call` of `requireAuthorized(verifier, PURPOSE_PQZ_VERDICT,
verdictDigest, sig)` before use. Parts made for different `verdictValidUntil` never combine (different digests).
**Which parts it is given** (Codex B-10): the function assembles what it is handed, so its caller chooses. A caller
that holds the admission decision (the SDK that priced the continuation, §10) hands it only the parts of §10's
eligible members: a part of a member left out is not used, even when it arrived (a store row any member can answer),
as PQP-0104 does for a signing list (R7-1), so the prefix is a list §10 priced and fits. A caller without that
decision (a carrier, the node, a restored signer) hands it every verified part, checks the final encoded transaction
(PQP-0094) and, when that does not fit, searches the lists the predicate admits over the verified parts (an `msig`
has at most 16 members, [accounts.md](../../contracts/accounts.md)'s quorum table, so at most 2^16 lists) in a fixed
order, by encoded length ascending, then by the index list in lexicographic order, and takes the first whose final
transaction fits; none fits: it holds the parts and waits as with fewer than k (PQP-0100). Dropping the longest part
of the prefix is not that search: a list without it can fall below the threshold while another fits (round-2 review
P-5). Pins: threshold 2 over three weight-1 members at
`n2304-kmax4096`, slot 0 a `webauthn-p256` member at 64,512 B, all three parts in hand: `[1, 2]` assembled and slot
0's part unused by the SDK; the same parts with a caller that has no admission record: `[0, 1]` tried by its actual
bytes, over, then `[1, 2]`; with slot 0's actual assertion short enough to fit, that caller's `[0, 1]` used (the
positive control); threshold 2, slot 0 weight 1 with a short part, slot 1 weight 2 with a part long enough that
`[0, 1]` is over: that caller's `[1]` used, never a refusal for the threshold.

<a id="PQP-0100"></a>**PQP-0100 (was VS-0053) — Fewer than k; refusals; the client's action per answer.** With fewer than
k parts no verdict exists and the op waits. Until `verdictValidUntil` the client may ask more members, or the same
members on another endpoint or store, and keeps collecting parts as PQP-0105 says, after `expiresAt` too (D-V9). After
`verdictValidUntil` the parts are useless; the client sends a new request with a later `verdictValidUntil` (a new
`requestId`, VS-0002; its authorization by class, PQP-0104), and members check and sign again. A refusal carries no
signature, so it is a hint: the client reads every row a store returns for `(writer, requestId)` (an adapter that
cannot authenticate writers returns a collection, VS-0036) and the direct fetch, keeps reading until a valid part or
`verdictValidUntil`, and a valid part always wins over a refusal; parts are never mixed with a refusal. A refusal read
from a store selects no row of the table below and counts as a missing result row (the node's rule, PQP-0134); only a
refusal on the direct transport of a configured endpoint selects a row. A member that
only refuses is reported by its code. **A refusal never makes a client re-prove** (D-V10): a signer of a request checks
the proof before it signs (PQP-0104), and a client that receives `VERDICT_ZERO` does not discard its proof for that
answer alone. **The action per answer** (VS-0018's steps, VS-0011's records, VS-0020's routes):

| Answer | Where it comes from | The client's action |
|---|---|---|
| a valid `verdict` or `part` | a final `ok` record (VS-0011) | used (PQP-0101's expected verdict, PQP-0099); it wins over every refusal for the same digest, whenever received |
| `202 {"status": "pending"}` | a `pending` record | fetch later: `GET /v1/pqz-verify/{requestId}`, or the store's `getResult(writer, requestId)` |
| `RATE_LIMITED`, `BUSY`, `BODY_TIMEOUT`; `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY` at steps 3 and 4 | no record exists (kept nowhere, VS-0011) | the same request again, unchanged, after a back-off or at the signer's next endpoint, while it is usable (PQP-0105) |
| `404 UNKNOWN_REQUEST` | a fetch of an id the signer does not hold (never taken, or past VS-0023's retention) | the same request again while it is usable (a repeat creates the record if absent, VS-0022) |
| `REQUEST_EXPIRED`, `VALID_UNTIL_RANGE` | step 2: the times outside that signer's caps (VS-0004) | a new request with shorter times (PQP-0105), down to `verdictValidUntil = expiresAt` |
| `CHAIN_MISMATCH`, `NOT_THIS_VERIFIER`, `OP_NOT_SERVED`, `NOT_A_TOKEN`, `UNKNOWN_RELEASE`, `FOREIGN_REGISTRY`, `FOREIGN_CHAIN_UID` | steps 2 and 3: that endpoint does not serve the request | the signer's next configured endpoint; none left: that signer is not reached (PQP-0098) |
| `UNKNOWN_ENTRY` | step 1: the endpoint's release has no such entry in its map (VS-0007) | the signer's next configured endpoint, as the row above; it is not the signer's answer on the request and nothing is counted against the signer for it; none left: see [below](#PQP-0100-unknown-entry) |
| `BODY_TOO_LARGE`, `JSON_TOO_DEEP`, `BAD_REQUEST`, `STATEMENT_LENGTH`, `PROOF_TOO_LARGE`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` | steps 1, 2 and 4: the request is wrong | never sent again unchanged; a new request only after the client fixed what it built |
| `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL`, a quota hook's code | a final `refused` record (steps 5 to 9; a final record never changes) | a new request (another `expiresAt`, so another `requestId`) after a back-off, or another member; never the same request, which its record answers again |
| `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` | step 6 | read the chain again: a new request once the client's own rebuild at a newer block equals the statement, else the op is rebuilt (the state moved); for a step B and a link the chain is read again by the next scheduled scan ([PKR-0004](2026-12-23-pqz-pool-key-refresh.md#PKR-0004)) |
| `KEY_*`, `POP_*`, `KEY_SINK_MISMATCH` | step 7 | no new request over that statement to that signer (a key the statement names fails CTR-PQZ-0030 there) |
| `VERDICT_ZERO` | step 8 | no new request over that proof to that signer; other members' results still fetched until `verdictValidUntil`; never a re-prove for this answer alone |
| `RESULT_TOO_LARGE` | step 9 | asked in JSON: a new request in ABI (PQP-0098 sizes first, so this is rare); asked in ABI: that signer is not counted |

<a id="PQP-0100-unknown-entry"></a>**Change (controller call 2026-12-31, the review of the OFFCHAIN pool landing, row S-10;
owner: no, the owner may override; SPECIFIED; UNAUDITED).** **`UNKNOWN_ENTRY` has its row.** The service answers it
for an entry outside its map (VS-0007), which for an entry this SDK builds means an endpoint on a release older than
the entry. So it is that endpoint's limit, never a fault of the request: the same request goes to the signer's next
endpoint, the request is not marked wrong and the signer is not ended by it. When every configured endpoint of a
signer says it, that signer is not reached (PQP-0098) and is reported with this code; when that leaves fewer than k
signers, the user is told that the signers' services do not serve this entry yet, by the signers' names, and that the
operation waits: nothing is built again and nothing is proved again for it. Test (required): a signer whose first
endpoint answers `UNKNOWN_ENTRY` and whose second signs gives its part, and with every endpoint answering it the
signer is reported not reached with the code while the other signers' parts are still fetched (the control: the same
with `BAD_REQUEST` ends the request).

<a id="PQP-0100-continuation"></a>**Change (controller call 2026-12-31, the same review, row S-9; owner: no, the owner
may override; SPECIFIED; UNAUDITED).** **A continuation is asked only once the first spend's record is final here.**
A step B, a taxed step B and a link take their subject from the record of the spend before them (VS-0003:
`poolStepA(nf)`, for a link of another spend `poolNullifier(nf)`), and a service that does not find that record at its
pinned block answers `SUBJECT_MISMATCH`, which the table above never sends again unchanged. The table stays; the
request is not sent early. The SDK sends a verdict request for one of these three entries only when its own read at
its final block ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) shows that record with the recipient the
request's subject is. This holds for a request over an operation the SDK built and for one over an operation it was
handed, and it is PQP-0101's rule for a relayer (a dependent child's request only once its parent's record is
canonical, NODE-JOB-0032), now said for the SDK's own request. Until then no request exists: no `requestId` is made,
no endpoint is asked, nothing is counted against any signer, and the user is told that the operation waits for the
first spend to be final, with that spend's block and the final block read, and that no verifier was asked yet.
**Why the final block is margin enough.** The service pins its node's latest block (one block under it when it asks a
strict majority of its nodes; `scaas-pqz-verifier` at `379f08383`), not a final one, so a service node that follows
the chain sees the record before this SDK's final block does, by the whole finality lag; and a record at a final
block cannot leave. No further margin and no temporary reading of `SUBJECT_MISMATCH` is added. What remains: a
signer whose every node is behind the chain's final block answers the mismatch and is not asked again over that
request, as the table says; the other signers are still asked, and a service that came to pin a final block would
need this paragraph written again. **The cost** is the wait: a continuation's verdict is asked one finality lag
after the first spend lands, which is minutes on a chain with slow finality, and the continuation's last block must leave room
for it. Test (required): with the record at the head and not at the final block the SDK sends no request and reports
the wait (the fake service counts zero calls), and at the next final block that shows the record it sends one (the
control: a first spend's request is sent at once); the mutant that reads the record at the head is caught.

<a id="PQP-0101"></a>**PQP-0101 (was VS-0070) — Clients.** The SDK builds the request from the op it is preparing (VS-0001:
the statement, the proof, the op's `pqzAuth`, the token's config read through `scaas-rpc`), sends it to the signers
before it hands the op to anyone where its own signer authorizes the request (the debits, step 1, a ragequit, a step 2;
PQP-0104), keeps the request and its verified parts as PQP-0105 says (no reply secret exists,
D-V12), picks endpoints and stores from its configuration (PQP-0097), checks results (PQP-0098 and the expected verdict
below) and assembles parts (PQP-0099). A relayer-bound withdraw, step A, step B or link is handed over without a
verdict: its `poolNoteOut` request is the bound relayer's (PQP-0102), which checks the proof itself at intake and obtains the
verdict after it, before its first simulation ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170); reachability, PQP-0133), a dependent child's only once its parent's record is canonical (NODE-JOB-0032); a state refusal the
simulation names (a root out of the window) is then read as the job's `reason` (PQP-0131), not as the intake's answer; the
wallet shows the node's refusal by name and builds again for another relayer (PQP-0093).
**A relayer that was given an attempt holds it while that attempt can still land, whatever it answered** (one rule
for both pools, ZAP-0060; controller call 2026-12-28; owner: no, the owner may override; BUILT, UNAUDITED,
`77e0cc64c`: `pqz_pool/relay.rs` `next`; test `a_refusing_relayer_is_free_after_its_last_block`). A refusal at the intake is
the gateway's word: it was given the whole entry, and here it is the one address that can land it (PQP-0026), so a
refused attempt is live until its last block has passed at a final block, as every attempt is. The next attempt
therefore goes to the next relayer of the list that holds no such attempt, a refusing one among them, and with none
`NoFreeRelayer`, whose detail names the first block at which a relayer is free again and the own account as the
other way. What a second attempt would give the relayer that refused: no new link, since the nullifier is the one
it has, but a second proof it alone can land, with a fresh salt and, where the fee moved, the choice between two
fees; and its refusals would decide how often the wallet proves for it. In this pool no intake answer is a stale
root (a root out of the window is a job's `reason` after admission, above), so the Zether pool's case of a proof
that can no longer land before its last block does not arise at the intake. The same for every form of a first
spend (public, hidden, a taxed payout's step A) and for a continuation that names its relayer.
While such a job waits at its relayer, the SDK builds the next attempt for another
relayer ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170)'s stated limit and
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) hold the node's admission rule, restated nowhere here; fix re-reads 6
and 7, P-R38, P-R41), or builds nothing when the list has no other (`Op::revise` then answers `NoFreeRelayer` with zero proofs and posts,
[lifecycle §5](2026-12-08-confidential-op-lifecycle.md#5-calls-by-state), re-review 8, Z-25; PQP-0092: nothing is proved ahead and held, and nothing is
built because a job read `dead`; fix re-read 3, P-R21; controller call 308). **Reading a result** (review
P-6): a result body is read within 64 KiB plus 1 KiB
of framing (VS-0034, VS-0036's row bound) before any parse, its JSON depth checked on the raw bytes before materialising (at
most 6, VS-0005's rule), a collection reply element by element within VS-0036's bound; a longer or deeper body is dropped
unparsed, as an answer that did not arrive. **The expected verdict** (was VS-0010; one rule for the SDK, the node and any
relayer): the client rebuilds `PqzVerdict` from its own request (the type's seven fields: token, chain id, the
`proofSystemId` by entry, the two hashes, the epoch it read, `verdictValidUntil`; the verifier it read is no field of
`PqzVerdict`: it is the subject of the signature check and a field of `PqzVerifyRequest`) and accepts a result only if
equal and if the signature
verifies (`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)` by `eth_call`, a part as VS-0051). The
`proofSystemId` by entry (D-V13, pool PQP-0061): the token's value `proofSystemId()` for every op outside the pool (step 1
included) but the taxed payment (op 16), whose verdict names the token's tax id (VS-0003); its `poolPsid()` for ops 8–12 and 14
(VS-0003's map); the taxed ids are read with the rest of the token's configuration, `proofSystemIdTax()` for op 16
and `poolTaxPsid()` for op 17 ([PPX-0063](2026-12-22-pqz-pool-taxed-payment.md#PPX-0063)): a view that reverts or
answers 0 says that the token has no taxed entry, and no request is made for one (2026-12-26, BUILT in
`pqz_pool/verifier.rs`, UNAUDITED); a verdict built with the other id is refused by the token
(`PqzVerdictMismatch(2)`). A result whose epoch or verifier is not the one the client now reads is never an answer
(VS-0011, PQP-0105). Nothing in a result is trusted for having come from a store or an endpoint; an unsigned refusal is a
hint only (PQP-0100). **`ua-rs`**, the one signer, signs nothing new for a debit (its `pqzAuth` is the op's, after the
proof under gas-8037's release); it signs `PqzVerifyRequest` for a pool deposit's step 2, a withdraw and a disclosure
(one new purpose in its signing table) after PQP-0104's check, encodes and decodes both encodings (VS-0007) and runs the
assembly of PQP-0099; nothing is encrypted to a verifier (VS-0062; PQP-0113). clientkeys gets the same functions for the
vectors.

<a id="PQP-0102"></a>**PQP-0102 (was VS-0071) — The node and relayers.** The node is specified separately in `docs/node/`
([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)); this is the client-side view of a relayer or the node as a caller of
the service's API: (a) its verdict fetch (NODE-JOB-0022) moves to `POST /v1/pqz-verify`; for the requests it authorizes
with the job's own `pqzAuth` / `poolAuth` (a debit, step 1, a ragequit) and for its own `poolNoteOut` requests it
builds the request from the job and chooses `verdictValidUntil` and `expiresAt` itself (PQP-0105); no new job field is
needed for a debit; **a step 2's (`poolNoteIn`) request is never the node's**: it dispatches the depositor's request,
handed to it by the job's submitter, with the depositor's `verdictValidUntil` and `expiresAt` (PQP-0104; D-V14);
(b) a node or relayer reaches a signer only through the endpoints and stores of its own configuration (the first
form's `http` mailbox and `forwarders` went with VS-0042); (c) it dials only endpoints in its own configuration, checked
at every dial by its SSRF guard ([admin-auth.md](../../node/admin-auth.md#mesh-peer-url)), with no redirects followed;
the SDK too refuses a non-HTTPS URL and a redirect. Neither signs a verdict. **One request signature is allowed:** for
a pool withdraw whose context word names its address as `relayer`, the key of that address (for the node: the lane key
it named there) signs that request's `PqzVerifyRequest` under `PURPOSE_PQZ_VERIFY_REQUEST` (owner Q1): typed, off
chain, it authorizes nothing and gives the key no contract role. Before it signs, it makes PQP-0104's check, running
`pqz-offchain` on a withdraw's proof (its own check, so it never signs a junk proof a client handed it).

<a id="PQP-0103"></a>**PQP-0103 (was VS-0072) — The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-0031) the
verifier serves the pool's PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, which carries
no signature: its request is the depositor's `requestSig`, VS-0003; D-V4), `poolNoteOut` (the withdraws, step A, step B
and the link, `requestSig` by the struct's relayer or the recipient), `poolRagequit` (by its depositor signature,
`poolAuth`); `transfer` covers the deposit's step 1 (op 1 to the sink, `pqzAuth`). VS-0003's map names each entry's op,
class and statement view, VS-0018 its checks. Their lengths and ids and the ragequit's typed struct come from the pool's
spec, whose `PqzPoolRagequitAuth` binds `proofHash` (C15, VS-0006). A request is never signed by the note's owner, whose
identity the pool hides.

<a id="PQP-0104"></a>**PQP-0104 (was VS-0073) — Request authorization by class, and who renews it** (pool PQP-0063, PQP-0094;
D-V4, D-V10, D-V14). A request's authorization is VS-0003's. A **renewal** (a new request over the same statement and
proof, PQP-0105: a verdict expired, its epoch or the verifier changed, the request expired with none held, or a final
`refused` record for a fault the verifier names, review P-R2-2) needs a
fresh signature only where the authorization binds the times:

| Class | A renewal's authorization | Its `verdictValidUntil`, `expiresAt` | Sent by |
|---|---|---|---|
| the debits (`transfer`, `burn`, `refresh`, `unwrap`; the pool's step 1), `poolRagequit` | the operation's own `pqzAuth` / `poolAuth`, unchanged, while the operation is unexpired (it binds the proof, not the times) | the requester's (PQP-0105) | whoever holds the operation: the SDK, a relayer, the node |
| `disclose` | a fresh `PqzVerifyRequest` by one of VS-0003's subjects for its kind | the signer's | the signer |
| `poolNoteOut` | a fresh `PqzVerifyRequest` by either authorized subject: the struct's `relayer` (for the node its lane key, PQP-0102) or the recipient | the signer's | the signer, or whoever it hands the signed request to |
| `poolNoteIn` (step 2) | a fresh `PqzVerifyRequest` by the depositor's signer, on the wallet side only (its wallet or SDK, or a wallet process of an operator), never a relayer's or the node's key ([NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)) | the depositor's | the depositor's signer, or the step-2 job's submitter it hands the request to |

**Before a `requestSig`** (C24) the signer checks what it signs: the statement equals the one its own builder rebuilds
from the entry's struct (for step 2 a struct naming its own deposit and the leaf it re-derives, pool PQP-0091), both hashes
recompute (VS-0002), the verifier and epoch equal its own reads (ARCH-POS-0015), the times follow PQP-0105's rule within every
signer it asks, and every leaf signature it makes is within the bound PQP-0098 counted it at; where it holds the admission
decision (the SDK that funded a deposit), the signing list it assembles is one PQP-0098 counted: a contribution of a
member outside every counted list is not used, so with `[1]` counted and `[0, 1]` not, the request carries `[1]` (R7-1);
a signer with no admission record assembles an admissible list from the contributions it holds whose signatures are
within the asked signers' `sig_max`, preferring lists without a member whose length it cannot bound (R8-3); a wallet
restored through the pool's handoff (PQP-0094) leaves the gas fit to the carrier and reuses a handed `verdictValidUntil`
still within the signers' caps, so that the parts held for that digest count (R9-1); and the proof is known valid: its
`proofHash` one it recorded when it proved or verified that statement, else it runs `pqz-offchain` on the proof against
its rebuilt statement first. **A handed-over proof is bounded first** (review P-6): the statement's length is the set's
for its op (op 8 for a step 2) and `len(proof) ≤ max_proof_len(rel, set, matrix)` (§10), `rel` the handed entry's
own relation at its flags (`R_NOTE_IN` for a step 2; for a withdraw, a step A, a step B or a link its own row of
the generated bounds, never `R_NOTE_IN`'s, which a valid step-A or merged proof exceeds; Codex re-read of 2026-12-14, B-2, C-4), before
`pqz-offchain` runs, and the outcome is remembered per `(proofSystemId, op, statementHash, proofHash)` (VS-0011's identity: a changed
`validUntilBlock` is another statement), so one submitter's proof is verified once whatever it
sends again; a proof outside those lengths, or one that fails, gets no signature, and the signer proves afresh where it
can (a refusal of the service is never the trigger, PQP-0100). **A carrier** (a relayer or submitter dispatching a
request whose times it did not choose, e.g. the node with a depositor's request) sends the request unchanged: it never
signs, edits or relaxes it; what the node checks before it carries a depositor's request is the node's rule
([NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035)).

**Change (controller call 2026-12-29, the owner may override; SPECIFIED).** The table's third column holds for every
request that one party signs and another sends, a recipient's `poolNoteOut` request built by the spender among them:
the signer sets the times, and the sender checks them before it sends ([PQP-0143](#PQP-0143), point 4).

<a id="PQP-0105"></a>**PQP-0105 (was VS-0074) — A request's lifetime: times, delivery, usability, expiry, held results.**
One rule for every client (the SDK, a relayer, the node); a client that holds a verdict may use it whichever request
produced it.

**Change (controller call 2026-12-29, the owner may override; SPECIFIED; as built the SDK puts the row on the stores
first).** In "Delivery" below, a signer that has an endpoint is asked there first and its stores are written only
where no endpoint of it took the request; what a row keeps is stated whole in [PQP-0143](#PQP-0143), points 3 and 5.

- **The times** (was a sentence of VS-0004). `expiresAt` and `verdictValidUntil` are multiples of 60 within every asked
  signer's caps (`request_max_secs`, `valid_max_secs`: VS-0004, the signer's configuration, learned from the operator,
  hence the client's configuration, or by refusal). A client picks one `verdictValidUntil` drawn at random among the
  multiples of 60 in `[expiresAt + 60, expiresAt + 600]` where the caps allow, never a fixed offset of `expiresAt` (a
  fixed offset would link a request to its op's timing); where the caps leave that range empty, the largest multiple of
  60 they allow at or above `expiresAt`, `verdictValidUntil = expiresAt` included (R1-20). Every candidate, drawn or the fallback,
is also at least the head time plus the verdict margin (OPL-0003) plus 60 s, at every request, a retry and a
renewal included (a verdict that expires inside the margin is never used); a signer whose caps leave no such
candidate is not asked for that request (round-2 review P-6). A `REQUEST_EXPIRED` or
  `VALID_UNTIL_RANGE` refusal is answered by a new request with shorter times (PQP-0100).
  Pin: a signer whose `valid_max_secs` is 300 s with an `expiresAt` 60 s ahead: every drawn `verdictValidUntil` at
  least head time + 240 s, never 120 s; a cap that leaves no such candidate: that signer not asked.
- **Delivery.** The client sends the request to each signer it asks (an endpoint's `POST /v1/pqz-verify`, or a
  request row put into a store, VS-0032) until that signer has taken it: `200`, `202`, or the store accepted the row;
  then it fetches the result by `requestId` (`GET /v1/pqz-verify/{requestId}`) or by `getResult(writer, requestId)` on
  the stores it put the row into, until a valid verdict or part, or `verdictValidUntil`. Each answer takes PQP-0100's
  action; a repeat is answered from the record (VS-0022). Through a store a missing result row is no answer (pending and
  lost work look alike, and an identical row put again is the same `rowId`, which a signer processes once, VS-0036):
  where no valid result row (a verdict or a part) of a signer has appeared within 60 s of the put, the client sends the
  same request to that signer's
  endpoint where it has one, else a new request (another `expiresAt`; PQP-0104 for its authorization) before `expiresAt`.
  The 60 s step is taken only while the request is unexpired: where `expiresAt` comes first nothing is dispatched
  at 60 s, and the item "At `expiresAt` with no verdict held" below applies as it stands (no dispatch, the old
  digest's results still fetched, a replacement request with its own authorization; Codex re-read of 2026-12-14, B-7).
  A transport error fails over (PQP-0097) under the same conditions.
- **Usable** while its `verifier` and `pqzVerifierEpoch` are the token's current ones (read at each new block the
  client reads) and either `now < expiresAt` or a verdict over it is held (a single verifier's verdict, or verified
  parts reaching the threshold, PQP-0099) whose `validUntil` and epoch are current.
- **At `expiresAt` with no verdict held** dispatch stops (VS-0004 refuses new work), but the client keeps its verified
  parts and keeps fetching delayed results by id (VS-0021, within VS-0023's retention) for the same verdict digest while that
  digest's `validUntil` and epoch are current, and assembles them with any later part over that digest (parts combine
  by digest, never by request: a replacement with the same `verdictValidUntil` asks for the same digest). Meanwhile it
  may send a replacement request (PQP-0104 for its authorization). The first usable verdict, over the old digest or a
  replacement's, is used: no signature binds when a result was received (D-V9).
- **A held verdict that expires or whose epoch passes** ends the request's use; a new request follows (PQP-0104).
- **A change of the token's verifier or epoch**, before the first result or after: the old `(verifier,
  pqzVerifierEpoch)`'s results and parts are discarded, never an answer to a request for the new one (VS-0011, VS-0022),
  and a request for the new one is sent.
- **What a client keeps** (D-V12): the request and its verified parts, while a verdict over that request can still be
  used (its `validUntil` and epoch current), not only until `expiresAt`, also after a replacement request is sent and
  across the client's restart; then it drops them. The SDK keeps them in its wallet store, the node in its own
  ([NODE-STO-0011](../../node/store.md#NODE-STO-0011)).
- **Pins** (each a required build test of the SDK and, for the node's side, of the node): a request expiring at 12:02
  with `verdictValidUntil` 12:10, the verifier unavailable until 12:03: no dispatch after 12:02, a replacement sent at
  12:03 and answered; a verdict obtained at 12:01 with `validUntil` 12:10 kept until 12:10 and used only while the head time is at most
  12:07:00 (the 180 s margin, OPL-0003): sent at 12:07:00, renewed at 12:07:01 (Codex re-read of 2026-12-14, B-10); a two-member quorum both signing by 12:01, one part
  received before 12:02, the second fetched at 12:03 by `GET /v1/pqz-verify/{requestId}`, the verdict assembled with no
  new request signature; the same through a store with the client restarted between 12:02 and 12:03, the second part
  fetched by `getResult(writer, requestId)` from the kept request; a signer answering `202`, restarting and then finalising
  the record `refused VERIFIER_FAULT` (VS-0011, VS-0023: the durable record survives the restart): a renewal with a fresh `requestSig`, one verdict (review P-R2-2); a final `refused` record
  `RPC_UNAVAILABLE`: a new request with another `expiresAt`, and the same request never sent again (its record answers
  it); a verifier switch A (epoch 7) → B (epoch 8) at 12:01 before the first result: the late A result discarded, B's
  verdict used; D-V11's two service pins (VS-0011, VS-0022): the same proof, service and `verdictValidUntil` across a
  reassignment A (epoch 7) → B → A (epoch 9) before the epoch-7 verdict's `validUntil`, answered with a fresh epoch-9
  verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last, the epoch-9 verdict fetchable
  under its own `requestId` and the epoch-7 one never returned for it; a store holding only a refusal row, the signer's
  endpoint up: the request sent to the endpoint at 60 s, a part arriving later on the store used.

**Pins of this section** (required build tests of the SDK, and of a carrier where named): the anonymity spec's §15
swapped-id pair refused by the client's expected verdict (PQP-0101); an `msig` assembly row (three parts out of order,
threshold two, the expected `members` list) at version 0 and at version 1 (the tag `0x0000000000000001`); a part after
the threshold dropped; a part at a slot not accepted dropped; parts for two `verdictValidUntil` that never combine; a
depositor whose only signing list holds an unboundable ERC-1271 member: zero step-1 sends (R6-1); a threshold-2
depositor with a foreign ERC-1271 member of weight 1 at slot 0 and an `mldsa65` of weight 2 at slot 1, both
contributions in hand, only `[1]` counted: the request carries `[1]` with no second signing round (R7-1); the
worst-shape budget checks at 16,651,160 and 16,858,008 at the 234,238 B proof budget, and the completion's floor from
its actual encoded transaction over a valid proof (16,423,832 at the measured 230,686 B proof), never the budget figure
(pool §10; R8-4); a two-of-two verifier with A's part held, the depositor's wallet restored through the handoff with the
handed `verdictValidUntil`: the replacement over the same digest sent to B only and assembled with A's held part (R9-1);
**result bounds** (review P-6): a store answering a 200 MB body for a `(writer, requestId)` dropped unparsed after
65 KiB, a JSON result nested seven deep dropped before materialising, and a 64 KiB result accepted as the positive
control; a handed-over step-2 proof one byte over `max_proof_len` refused before `pqz-offchain` runs, and the same junk
proof handed twice verified once; the bound by relation (Codex re-read of 2026-12-14, B-2, C-4), at `n2304-kmax4096` on the committed
proofs: the step-A proof `WITHDRAW-COMMIT-A1C1L1U0-p2` (219,176 B; its bound 222,088, `R_NOTE_IN`'s 208,408) and the
merged `WITHDRAW-HIDDEN-A0C0L0U0-mds` (226,872 B; its bound 230,008, `R_NOTE_IN`'s 206,248) each within its
bound and verified (red under `R_NOTE_IN`'s bound; the committed contexts bind the relayer `0xabab…abab`, a key no
test holds, and the merged form is `PRECOMPILE` only, so these two pin the bound and the verification, and a
request's signing keeps its own tests, on a step A bound to the test's relayer; fix re-read P-6), and each padded to its own bound plus one byte refused
before verification; a store row put 45 s before `expiresAt`, with an endpoint and without one (B-7): no dispatch
at 60 s, a replacement request sent (a `poolNoteIn` one only with the depositor's fresh `requestSig`), and a part
that arrives later on the store for the old digest used; the valid proof handed after the same proof failed under an altered `validUntilBlock`:
verified and signed; the seven-field digest, and a result that verifies under another verifier refused.

<a id="PQP-0143"></a>**PQP-0143 — The landing of `OFFCHAIN` tokens through the SDK: the rules that were missing**
(controller calls 2026-12-29 where the rules above are silent, the owner may override each; points 2, 3, 5 and 6 BUILT, UNAUDITED, and point 4 but for a taxed payout; the rest SPECIFIED;
the [landing plan](../plans/2026-12-29-offchain-pool-landing.md) and its entry record). Each point names the rule it
adds to or changes and the code that follows; `P/` is `clients/scaas-sdk/src/confidential/pqz_pool/`, `O/` is
`clients/scaas-sdk/src/op/`.

1. **The route, by entry.** Every pool entry that needs a verdict asks by the authenticated request of this section
   (`POST /v1/pqz-verify`, or a request row on a store) and is committed at its request (OPL-0005). A plain debit
   takes that route where the chain profile names a signer path for the token's verifier, and otherwise the older
   request of the chain profile's `verifiers`, at the send, which serves no `msig` verifier. A public deposit has no
   proof and asks nothing. The merged hidden withdraw is never built for an `OFFCHAIN` token: the token's form is
   fixed at its creation and is two-step there, so the hidden payout is step A and step B, chosen from
   `poolWithdrawForm()` with no word from the caller (PQP-0116's withdraw row). Tests: the landing plan's Tasks 7
   to 11, one per entry, and its Task 6 for the route of a plain debit.
2. **A signer's stores stand in the chain profile** (adds to [PQP-0097's Change](#pqz-signers)). An entry of
   `pqz_signers` names, beside its endpoints, zero or more stores, each by its adapter's name (a `dir` adapter among
   them) and its place. A store's credential is named by reference (an environment variable, a file, a keystore
   entry), never by value: a value in the profile is refused at load, and so is a place that carries one (user
   information in a URL, a token or a key in its query or its path). A token whose verifier, or enough of whose
   `msig` members, have neither an endpoint nor a store is `SignerPathUnconfigured` before any proof, as built. Code:
   `clients/scaas-sdk/src/config.rs`, the CLI's `config.rs`, `P/ask.rs` (`Paths.stores` is filled by tests alone
   today). Tests (the plan's Task 3): a profile of stores alone lands an operation; a credential's value, and a
   place with user information or a token in its query, each refused at load; the example configuration holds no
   secret. Mutant: `credential-by-value`, which the place's case kills too.
3. **The endpoints first, a store only where no endpoint took the request** (changes PQP-0105's "Delivery", which
   put the row on the stores and asked an endpoint 60 s later; code: `P/verifier.rs`). For each signer asked: the
   request goes to its endpoints, in order with failover. It is put on that signer's stores only where the signer
   has no endpoint in the profile, or every endpoint of it failed in this round (a transport error, `503`, `429`, no
   answer). A `200` or a `202` is "taken": the result is then fetched from that endpoint and no store is written
   meanwhile. **Taken is bounded:** a taken request with no result that passes the expected verdict 60 s later, by
   the head's time, counts as that endpoint's failure; the request goes to the next endpoint and, after the last
   one, to the signer's stores. **A renewal goes on where the last request stopped**: it starts at the path the
   last request had reached (the next endpoint, or the stores), never at the first endpoint again, so a short
   lifetime with several endpoints still reaches the store; a path that gave a valid result is the first asked
   next time. An endpoint that answers that it does not serve the request counts as failed at once. **What the
   row records for this**, per signer: each endpoint and each store by its name in the chain profile, never by
   its place in a session's list; for an endpoint the head's time of its `202`; for a store its put. **A put is
   recorded before it is made**: after a kill between the two, a recorded put that never happened costs one read
   that finds nothing, while a put made and not recorded would never be read, its result lost and, once the
   request has expired, a handed class asked for a new signature. Once a row is on a store, PQP-0105's 60 s step stands as written.
   **A store is read only where the row records a put on it** (where the profile names stores alone for a signer,
   the put comes first): no round and no restart asks a store for a request that was never put there. A read by the
   writer and the `requestId` would show the store's operator the reader's network address and an id that anyone
   computes again from the landed call, so it would join the address to the operation for nothing. A disclosure's request goes on no store
   (VS-0030). The same bytes, so the same `requestId`, go everywhere; a row may so live on both paths, the first
   result that passes the expected verdict (PQP-0101) is used, a later one is dropped, and the operation lands once.
   **Why this order.** A store sees the whole request: the statement, the proof, the entry's arguments, the
   signature, who put it and when, also of an operation that never lands, and a public store shows it to everyone
   ([PQP-0114](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)'s table). The verifier sees the same whichever path is
   taken. So the endpoint adds no reader and a store adds one; the store is the path for when the verifier cannot
   be reached, and the path a caller chooses on purpose by a profile of stores alone, where the verifier then does
   not see the caller's network address and the store's operator does.
   **What each party can do under it.**

   | Party | What it can do | What bounds it |
   |---|---|---|
   | an endpoint that stays silent, or refuses | delay the operation | the next endpoint, then the store, then the next round; nothing is sent without a verdict, and a refusal is a hint (PQP-0100) |
   | an endpoint that takes the request (`202`) and never gives a result | delay it by 60 s | the bound above: the next endpoint, then the store |
   | whoever blocks every endpoint of a signer (on the network path, or the endpoints' host) | force the row onto that signer's stores, a public one among them | it gains what the store shows: the whole request before inclusion, also of an operation that never lands, to the store's operator with the putter's network address, and on a public store to everyone. It forges no verdict and lands nothing the holder did not make; a disclosure goes on no store. A profile that names no store for the signer never falls back: the operation waits and is renewed. The review before the signature says that every store the row is put on sees the whole request ([PQP-0114](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)'s common line), and the stores are the caller's own choice in its chain profile |
   | a verifier that keeps the request | land the operation itself once a verdict exists, or never answer | landing it is the operation the holder made, to the parties its message names (VS-0062); the operation lands once; never answering is the row above |
   | a store that stays silent or drops the row | delay | the 60 s step: the endpoints again, else a new request |
   | a store that keeps a row | show it later, or hand it to a verifier again | a request is refused after `expiresAt` (VS-0004) and a repeat is answered from the record (VS-0022); a verdict serves only its statement and proof until `validUntil`; the operation lands once and not after its last block. What stays is what the store learned |
   | a store that answers with a result of its own | nothing | every result is checked against the expected verdict and the verifier's signature; an unsigned refusal is a hint |
   | whoever reads a public store | learn the request | the caller's choice of profile; never a disclosure |

   Tests: a profile of endpoints and stores, an endpoint answering: no store call at all, put or read (a recorder),
   in the round and after a restart of a row that records no put; every endpoint silent: the store written, then
   an endpoint's late `200` and the store's result both present: one verdict used, one landing; a `202`, then
   "pending" for more than 60 s: the next endpoint asked, then the store written, one landing; every endpoint
   blocked on a profile without stores: nothing put, the row waits and is renewed; a kill after the put's record
   and before the put: the store read once, empty, and the row goes on; a kill after the put: the result read
   from the store and used; a restart with another order of endpoints in the profile: the `202`'s endpoint found
   by its name; a lifetime shorter than the endpoints' turns: the store reached over two renewals; a profile of stores alone lands
   through the store; a signer with neither refused before the proof. Mutants: the store written while an endpoint
   answers; a store read without a put; a taken request never passed over; a `202` treated as silence at once; the put
   recorded after it is made; a renewal that starts at the first endpoint; a path kept by its place in the list.
4. **A request another party signs: the signer sets the times, the sender checks them** (PQP-0104 stands and is
   widened from step 2 to every handed request; code: `P/handoff.rs` as built for step 2, `P/ask.rs` for the other
   classes and for the sender's check). A request under `requestSig` is signed by the party VS-0003 names. Where
   that party is the caller, or a relayer for its own request, nothing is handed. Where it is another party (the
   depositor of a step 2 that a submitter carries; the recipient of a withdraw, a step A, a step B, a link or a
   taxed pool payout that the spender builds and neither relays itself nor gives to a relayer), the party that
   signs chooses `expiresAt` and `verdictValidUntil` at its own head by PQP-0105's rule, after PQP-0104's check of
   what it signs. Whoever then sends the request sends it unchanged or not at all, and before it sends checks, at
   its own head: the times are multiples of 60, `expiresAt` is ahead and no further than the caps it holds for the
   signers it asks, `verdictValidUntil` is inside PQP-0105's range and margin, the operation's own last block is
   ahead of its head, and the signature is the named party's over exactly the statement and proof hash it holds. A request that fails this is refused by a name of
   its own (`RequestAuthRefused`) with nothing asked and nothing sent; the signer is asked again and signs, over the same proof, a new
   `expiresAt` and the `verdictValidUntil` last posted while that is still within the caps and the margin, so that
   an `msig`'s parts held for that digest count (PQP-0104); only where it no longer is, a new one. A request that
   expires with no verdict is renewed the same way. No operation is proven twice for a renewal. **The calls**
   ([PQP-0116](#PQP-0116)): for a step 2 the built `pqz_anon_request_auth`; for a payout, the spender's
   `pqz_anon_payout_handoff` gives what the recipient is to sign, the recipient's `pqz_anon_payout_auth` signs it
   with its times, and the spender's `pqz_anon_payout_attach` makes the sender's check above and then asks. An
   operation that waits for the signature tells `RequestAuthDue` and asks nothing meanwhile. **Every handoff
   carries what the built handoff of step 2 carries** (PQP-0094): the statement and the proof with their hashes,
   the verifier and its epoch as the sender read them, the signers asked with their caps, the `verdictValidUntil`
   last posted, the operation's last block and the sender's own name of its job; without the caps and the last
   `verdictValidUntil` the signer and the sender could refuse each other without end.
   **Why the signer.** The signature binds the times, so only the signer can be held to them; it already reads its
   own head and the signers' caps for PQP-0104's check; the node carries a depositor's request with the depositor's
   times already (PQP-0102). The other order, the sender choosing and the signer signing exactly those, needs one
   more message each way and gives the signer nothing it does not check anyway.
   **What each party can do under it.**

   | Party | What it can do | What bounds it |
   |---|---|---|
   | the signer, choosing late times (a deadline stretched) | keep a request and its verdict usable longer | the caps: the sender refuses times beyond those it holds and the verifier refuses them by `VALID_UNTIL_RANGE` and `REQUEST_EXPIRED`; the operation's own last block ends it whatever a verdict says |
   | the signer, choosing times already past, or never signing | delay | the sender's refusal by name and a new handoff; where VS-0003 names a relayer too, the relayer's own request; nothing is sent meanwhile |
   | the sender, changing a time | nothing | the signature no longer verifies |
   | the sender, or a carrier, sending a stale signed request again | nothing new | answered from the record or refused as expired; a verdict from it is for the same statement and proof, and the operation lands once |
   | the sender, holding the signed request back | let it expire | the signer signs again; no funds moved on the request's account |
   | the signer, by what it is shown | learn the operation before it lands | it is the operation's recipient or depositor, which the landed call names |

   Tests: per handed class, the signer's times within its caps and never a fixed offset (PQP-0105's pins); a handed
   request whose `expiresAt` passed at the sender's head, one beyond the sender's caps, and one whose operation's
   last block is not ahead, each refused by the name with nothing asked; a renewal within the caps keeps
   `verdictValidUntil` and the held parts of an `msig` count, one past them takes a new one and an empty list; a time changed after the signature refused; a second handoff over new times lands the
   same proof with one proving call; a carrier's request sent unchanged. Mutants: the sender's check dropped; the
   sender's own times written into a handed request; a renewal that proves again.
5. **What a row keeps to ask again** (adds to PQP-0105's "What a client keeps"). The request as sent with its
   signature, never the `requestId` alone (it is computed again, VS-0002); what was asked of whom, written before
   and after each round; for an `msig` verifier the verified parts, kept under the digest of the verdict they sign,
   so that a renewal with another digest starts an empty list. After a restart the row is fetched by `requestId`
   from every path it was sent on (an endpoint that took it, a store it records a put on) before anything is
   asked. **A restart makes no request that the row already holds**: it asks anew only where the row holds no live
   request of the operation. A further request beside a live one is made only in the cases PQP-0105 and PQP-0100
   require (times a signer found too long, a result that fits no answer, the store's 60 s step), and the row
   keeps each of them while a verdict over it can be used, as built. Tests and mutants: the plan's
   Task 5 (a kill between each two writes of the row, one request and one landing; a replacement of PQP-0100 or
   PQP-0105 still made beside a live request; `restart-asks-anew-over-a-kept-request`,
   `request-id-read-from-the-row`) and Task 4 (`parts-of-two-requests-assembled`).
6. **The last moment is the operation's own.** [OPL-0003](2026-12-08-confidential-op-lifecycle.md#OPL-0003)'s
   Change of 2026-12-29 holds it: the last block is read from where each class's message keeps it, and a proof
   whose last block has passed is asked and sent no more, and its row ends once a final block is past it. Its
   tests and mutants are in that Change.
7. **The key an `OFFCHAIN` token reads** (code: `clients/scaas-sdk/src/confidential/pqz.rs`, `pqz_debit.rs`,
   `pqz_received.rs`, `pqz_tax.rs`, `P/hidden.rs`, `P/complete.rs`). The token reads the holder's key from its
   scoped record, the token's own scope or the chain's shared one, never from the registry's record. The SDK
   therefore opens, for every debit, balance, received read and pool deposit of such a token, the key of the class
   the token reads ([PQP-0142](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142)), and holds it to that record at the
   pinned block (`LegKeyMismatch` otherwise, as built). As built it opens the registry's key for a plain debit, a
   balance and a received read, which no scoped record equals on a chain, so none of them works on an `OFFCHAIN`
   token today.
   - **The acceptance of an own key's exposure is a named field of each request that opens that key**: a token of
     its own key without the opening is served only where the request carries the holder's acceptance, a value
     that names the chain and the token (`chainUid`, token), shown with what it means (the token's verifier can
     learn that token's key) before the confirm; without it the request is refused by name before a word of the
     holder is read. No setting, default or earlier request gives it. The SDK's confirm refuses a review that does
     not carry the line. The CLI asks for it at the confirm of that operation; it never takes it from a flag's
     default, a configuration or the environment. A caller of a binding can always set the field itself: the rule
     binds the SDK, `ua-rs` and the clients of this repository, and the field is the caller's statement that the
     holder was asked.
   - **A read that feeds a decryption** (the balance and the received reads of a token of its own key without the
     opening, which decrypt with the PQZ secret) reads the chain by
     [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): a discovered node only under the strict-majority option
     with at least three nodes; otherwise the read is refused by name before the key is opened.
   - **A scoped key is registered by a call of the SDK and a command of the CLI**: the registry's writes for the
     scoped record and its proof of possession (`setPqzScopedKey`, `storePqzScopedPop`), reviewed, quoted and
     confirmed write by write as a registration is: the quote makes no signer call and puts no signature on the
     wire ([CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)). For an own key without the opening the review carries
     the acceptance above. Four things it states: (i) **the version**: the first is 0, a later one is the
     registry's highest stored version plus one and its key has the length of version 0's (the registry refuses
     another version by `UAPqzKeyVersion`, another length by `UAKeyData`); (ii) **the restart between the two
     writes**: the first write signs the hash of the proof of possession, so the proof's bytes are made and kept
     in the row before the first write is sent, and after a restart the second write sends those kept bytes, never
     a new proof (its hash would not be the record's, `UAPqzPopHash`); (iii) **the first write's last block** is
     shown in the review and ends its row by [OPL-0003](2026-12-08-confidential-op-lifecycle.md#OPL-0003)'s Change;
     (iv) **an `msig` on the chain's shared scope** is refused by name before the proof is made, as the registry
     refuses it (`UAPqzHolder`). A signed write is public data, anyone's to land. **Who sends** (ruled 2026-12-30; it
     replaces "the registration goes relayed", which met the gateway's rule): on confirm the call gives each write as the named fields of the job API's `registry` row ([NODE-JOB-0028](../../node/job-api.md#NODE-JOB-0028)), for the application's own server to post: one object per write, in order, each with its deadline, the second given only once the first one's record is read at a final block. The object carries no credential, and the SDK posts nothing itself. The review says before the signature who posts the writes and that nothing is sent until then. A gateway path is `SubmitPathNone`: the gateway has no route for a standalone registry write ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), NODE-GW-0010). **The quote:** the
     gas table has no row of either entry today (the plan's Task 15 lists them, with and without the opening KEM
     key, per set); until it has (controller call 2026-12-29), the writes go by the job API as above, where the node's lane pays and
     no figure of the client is needed; **a
     self-relay of either write is refused `GasUnquoted`**, by name and with nothing sent, never quoted by another
     entry's row or by an estimate (the first write's signature check is its last check, so its unsigned form
     reverts and gives no figure). The self-relay opens with Task 15's rows.
   Tests: each debit, the balance and the received read on a token whose scoped record holds the class's key as the
   registry stores it (never the registry-class key written into the scoped record by the test); the registry key
   offered on such a token refused before a proof; a request without the acceptance refused, with it served (the
   control), with another token's and with the same token's of another chain refused; a confirm of a review
   without the line refused; the CLI with the acceptance set only in its configuration or environment refused; a
   balance read on a discovered node without the majority option, or with two nodes, refused before the key is
   opened, and served with three under it; the registration's writes land and the debit that follows lands; a
   second version; a kill between the two writes, then the same proof bytes sent; an `msig` on the shared scope
   refused before the proof. Mutants: the registry key opened on a scoped token; the scope of another token; the
   acceptance defaulted; the acceptance read from the configuration; the read's node rule dropped; a new proof
   made after the restart.
8. **The quote of an `OFFCHAIN` entry** is [CLI-SDK-0009](../../decisions/CLI-SDK-0009.md)'s Change of 2026-12-29.
9. **The requests under `requestSig` are asked** for every class of VS-0003 that has one, through one shared
   function of the pool (the two stubs of today go); a class whose signer is the caller is renewed by the caller's
   own signature, a handed one by point 4. Tests and mutants: the plan's Task 4 (per class the request's digest
   against the shared vector rows; `request-signed-by-the-notes-owner`, `renewal-proves-again`,
   `handed-signature-not-checked`).

<a id="PQP-0171"></a>**PQP-0171 — A token whose transactions may carry the proof's hash alone: what the SDK does**
([CTR-PQZ-0082](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0082), owner 2026-12-30; SPECIFIED, nothing built,
UNAUDITED). It holds for every proof-carrying operation of an `OFFCHAIN` PQZ token through the SDK, the pool's and a
balance's alike.

1. **The setting is read, never assumed.** `pqzProofCarry()` is read in the build read, with the verifier mode, from
   the same nodes under the same policy (ARCH-POS-0015), and again where the row is resumed. A read that fails is a
   refusal; no default stands in for it.
2. **The request does not change.** The request to the verifier carries the whole proof on either token; `requestId`,
   `PqzAuth`, `requestSig` and the verdict are byte for byte the same.
3. **The landing call: the proof is carried by default, and the user can turn that off** (owner 2026-12-30). On a `HASH` token the SDK builds the call with the proof when the whole transaction, proof included,
   fits the connected chain's transaction size and gas limits, and with an empty `proof` otherwise. A named option
   of the operation forces either: `carry` (refused by the fit's name when it does not fit, never downgraded) or
   `hash-only`. When the whole transaction does not fit with the proof, the hash alone goes, and the review says so before the
   signature. The hash is in the verdict either way. Whoever is handed the operation to land is handed the call
   as built, and the SDK never adds or removes the bytes after the review.
4. **The fit and the quote count the bytes that are sent**, with the proof and without, since the fit decides
   point 3. The quote in the review shows the gas of the chosen form and what leaving the proof out would save. A form's size against the connected chain's limits
   ([SAU-0061](2026-12-27-second-auditor.md#SAU-0061)) and its gas are taken for the call as built for that token.
5. **The review before signing says which, and what the user's signature covers.** Before anything is signed the SDK
   returns, for a `HASH` token, whether this operation's transaction is built with the proof, and why (it fits; it
   does not fit; the option). Only an envelope that the user signs covers the bytes. On every other form (the direct
   entry of a debit, a ragequit, a pool operation nobody signs, an envelope another party signs) whoever lands the
   call may send it without them, so there the review says **"may land without the proof"**, never that the proof
   will be on the chain, and shows the sentence of the exposures as for an operation that carries none. After the
   landing the SDK reads whether the bytes were carried and notes it on the row; what the user relies on is the
   hand-over to the verifier and its `kept` answer (point 6). Where the operation carries
   none: the statement that the proof of this operation will not be on the chain, that nobody can check it from chain data afterwards, and
   what the token's verifier states it keeps and for how long ([VS-0081](2026-11-30-pqz-verifier-service.md#VS-0081)),
   or that it states nothing. The same statement is shown before a shield into such a token and at its creation.
   **The three accepted exposures** (owner 2026-12-30) are stated too, in one sentence: in the review of a creation
   of a `HASH` token (the SDK's and the console's), and in the review before signing of an operation that carries no proof or may land without it, where one applies (an `msig`
   holder's debit; a pool operation of a token whose auditor reads links; a payment with a second auditor on an
   own-key token without the opening): where a landing of a `HASH` token carried no proof the chain holds none, so for that landing three readers depend on a copy that the holder, the payer, a cosigner, the auditor or the verifier kept: an `msig` account whose own part has a wrong tag and of whose debit no copy is left cannot spend that key version again; the token's auditor cannot read a pool link whose proof is lost; a second auditor on an own-key token without the opening concludes nothing without the proof.
   **What the verifier kept** is shown before the operation is submitted: the answer's `kept` field, and with `kept:
   false` its reason and that the SDK's own copy is then the only one it knows of (VS-0081).
6. **The SDK keeps the proof of what it landed** beside the committed row for as long as it keeps the row, and hands
   it out by its hash. After the landing is final it asks the verifier whether the item is kept and, if not, hands the
   proof over again (VS-0081's second hand-over); the answer is noted on the row and shown. The holder's signer keeps the proof of its own last debit of each account until a later debit
   of that account lands. No new store.
7. **A reader that needs a past proof** takes the hash from state to find one, on every token (CTR-PQZ-0083; for a pool payout by the nullifier at the end of its blob, a direct read, no page walk): the holder's own copy first, then the
   verifier's route. The hash only locates. A proof is accepted when it verifies against the statement rebuilt from
   state and the call's arguments, also where its hash is not the one state holds (an unsigned pool entry landed with
   another live verdict). So after a landing the SDK reads the landed hash back and keeps, beside the row, the proof
   and the hash state holds. None found is the reader's named refusal (`PQZ_OWN_PART_UNPROVEN`, `ProofUnavailable`,
   the link not read), never a decryption without it. The auditor's client keeps the proof of a link it read.
8. **After an `msig` account's debit lands on a `HASH` token**, with or without the bytes, the operator's client reads the own part back, at a
   final block under the agreed read (ARCH-POS-0015), never from one node or an unfinal block, and checks its tag.
   On a failure it takes the own part by the proof it still holds and **proposes** a repair: a refresh, shown with
   its reason (the tag of the own part of that debit is wrong) and its cost (the verifier's fee, the relayer's fee
   and gas), reviewed and signed by the quorum as any debit, once. Nothing is sent without that review. Until the
   repair lands the account shows the named state `PQZ_OWN_TAG_REPAIR_DUE` and builds no other debit. If the repair's
   own part has a wrong tag too, the client stops with `PQZ_OWN_TAG_REPAIR_FAILED` and proposes nothing more by
   itself: no loop (MOK-0017's Change).

Tests: each operation on a `HASH` token whose transaction fits carries the proof and lands; one that does not fit
builds an empty `proof` and lands; each option forces its form, `carry` refused by the fit's name when it does not
fit (control: the same on a `PROOF` token with the proof); a direct call built with the proof and landed without it by its sender lands, its review had said "may land without
the proof" with the sentence, and the row notes that the bytes were not carried (control: an envelope the user signed
cannot be stripped, and its review promises the bytes); the review names the form and its reason, and its quote the gas of the
chosen form with the saving of the hash-only form beside it; a failed read of the setting refuses before proving; the review carries the statement on a `HASH` token's
operation without the bytes, and not on one that carries them nor on a `PROOF` token; the creation's review carries the sentence of the three exposures, and the signing review carries each
only where one applies (an `msig` holder; a pool operation of a token whose auditor reads links; a second auditor on
an own-key token without the opening), a single key's debit on an opening token as the control; the fit of a pool payout under 131,072 B on a `HASH` token that is over it on a `PROOF`
token; the kept proof returned by its hash, and a reader refusing by name when no copy exists; a valid proof whose hash
differs from state's is read (control: a proof that does not verify under the same hash as state's is refused); a
planted wrong tag on an `msig` account is found at the final block (not at an unfinal one, not from one node: the
controls), the repair is proposed with its reason and cost and sent only after the quorum's review, the account in
`PQZ_OWN_TAG_REPAIR_DUE` meanwhile; a second wrong tag ends in `PQZ_OWN_TAG_REPAIR_FAILED` with no further proposal;
the review before submitting shows `kept: false`; the second hand-over is made when the item was not kept.

## 27. The SDK's calls, records and quotes (SPECIFIED)

<a id="PQP-0172"></a>**PQP-0172 — A handed request is reviewed before it is signed** (controller call 2026-12-30,
the owner may override; the review's sentence on the verifier is the owner's of 2026-12-28; SPECIFIED, UNAUDITED; it
closes the gap [scaas-sdk.md](../../clients/scaas-sdk.md) names for a request signed for another submitter). It
covers the two requests a wallet signs for an operation another party holds
([PQP-0143](#PQP-0143) point 4): a step 2's, signed by the depositor (`pqz_anon_request_auth`), and a payout's, signed
by the recipient (`pqz_anon_payout_auth`). The rows of [PQP-0116](#PQP-0116) land with the code.

1. **A review call beside each signing call**: `pqz_anon_request_review` and `pqz_anon_payout_review`. Each takes what
   its signing call takes without the review, makes every read and every check of the signing in the same order, and
   has its refusals by the same names. It signs nothing (the key's signing call is not reached), asks no verifier,
   posts nothing and writes nothing.
2. **What it answers**, all of it the SDK's own reading of the checked handoff and of the chain, no word of the party
   that handed it:
   - `terms`: every field of the request that would be signed, named and decoded, taken from the value given to the
     signer and not from the handoff: the class and the entry, the chain and the token, the UA that signs, the
     verifier and its epoch, the two hashes, the entry's own struct (a step 2's deposit number, leaf and last block; a
     payout's recipient, relayer and last block), and whether the request links the recipient to the payout;
   - `learns`: the request's row of what the verifier learns
     ([PQP-0114](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0114)), with who posts it: the party that handed it, from its
     own address; this wallet posts nothing;
   - `expires_at` and `verdict_valid_until`: the times the signer sets at its own head (PQP-0143 point 4);
   - `handoff_hash`: the hash of the whole handoff as given, the sender's own name of its job included.
3. **The signing call takes the review back**, beside its request and the handoff, and has no form without it. It
   makes the whole check again at its own head, builds the review of what it would sign now with the times shown,
   and signs only where that review equals the one given in every field. Otherwise nothing is signed and the key is
   not used: `HandoffMismatch` where the handoff, the terms or the sentence are not those shown (a verifier or an
   epoch that moved since is such a case); `VerdictRefused` where the times shown no longer stand at this head (past,
   beyond a signer's limit or inside the margin). It never picks new times: the caller reviews again. An own
   operation's request is not concerned: its review is the operation's.
4. **Why the handoff is given twice, and not the review alone.** These calls keep nothing: no row, no prepared value
   in the SDK, so a review and its signing may be two processes. A review that stood alone would have to carry the
   proof (up to 147,456 B) or the SDK would have to keep it. The check runs again at the signing in any case, since
   the head and the verifier's epoch move. The binding is the one of
   [CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008): what is signed is exactly what the review call answered,
   here by rebuilding and comparing in place of keeping. Neither shape proves that a person read it: showing it and
   asking is the front end's, and the CLI's command prints the review and signs only on its confirmation.
5. **No oracle for the party that handed it** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The review and the
   signing decrypt nothing the handoff carries: no decapsulation, no note opened, no opening read. Their checks are
   over the chain, the handoff's own bytes and the statement rebuilt from them; the one value from the seed is the
   step 2's leaf of the wallet's own deposit (pool PQP-0091), compared for equality with the word handed. A refusal
   is the caller's alone: the SDK sends the other party nothing, and a front end answers it with the signed fields
   or with nothing signed, never with the refusal's name.

*Tests:* each review call beside its signing call over one handoff: equal refusals case by case, and a recorder on
the key, the verifier's paths and the store that shows no call from the review; the signing with the review just
answered signs (the control); then one change at a time between the two calls, each refused with no call on the key:
every field of the handoff (a hex digit's case among them), every field of the review, another token, another UA or
key in the request, the verifier's epoch moved on the chain (`HandoffMismatch`), the head moved past `expires_at` and
past the margin of `verdict_valid_until` (`VerdictRefused`); for every field of the signed struct, a change of it
changes `terms` or one of its two hashes (a field added to the struct without a place there turns the test red);
`learns` equal to the row PQP-0114 gives the class, with the poster's sentence; a recorder on `ua-rs` showing no
decapsulation and no opening call in either call; the CLI's command printing the review before it asks, and its
answer to a refusal. *Mutants:* the comparison removed; only the times compared; the terms built from the handoff;
the review reaching the key; the signing picking new times; the signing accepting an absent review for a handed
request.

<a id="PQP-0116"></a>**PQP-0116 — One call per step.** The calls live in the SDK's `confidential` module
([CLI-SDK-0001](../../clients/scaas-sdk.md#CLI-SDK-0001)), each an operation that is quoted, confirmed, written ahead and
sent ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)); a multi-transaction step is one operation that ends only
on chain facts ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)). Inputs are named fields; secrets stay in `ua-rs`
(PQP-0112). The contract's errors reach the caller under their own names
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)); the SDK pre-checks nothing the contract enforces, and refuses on
its own, with zero sends, only what no contract can see (a continuation that would not fit, an off-chain request that
does not match), and the one pre-check below the table (a public destination):

| Step | Call | Inputs | Output | The SDK's own refusals |
|---|---|---|---|---|
| availability | `pqz_anon_availability` | token | available or not; the continuation that does not fit; the largest fitting quorum (§10) | `AnonDepositUnavailable` (a read the answer needs cannot be made: nothing is taken as available), `GasUnquoted` (a part with no measured row on the chain: never taken as fitting); SPECIFIED, drafted and not built (2026-12-26) |
| payment request (spend handle or either view key, PQP-0126) | `pqz_anon_request` | token, own UA, payment KEM version, `k`, whether it offers a hidden PQZ-account payout | the request's named fields (PQP-0092), the payment KEM key `kemPk` among them (controller call 64), with the payout-key bundle when offered | `KemKeyNotOwn` (PQP-0090's same-seed check), `PayoutBundleNotCurrent`, `KemVersionDedicated` (a version dedicated to another pool, or another version for a pool with a dedicated one; on a per-version view handle, a pool that none of its carried entries dedicates to its version, decided from the carried entries before any read, nothing issued and no `k` taken; PQP-0126 and its Change of 2026-12-14, owner: yes), `KemDedicationsUnconfirmed` (a wallet restored from the seed before the user confirms the dedications, or any handle under a version first seen outside the versions its sealed store knows and not yet confirmed there; PQP-0126, controller calls 71, 76, 81; on a shared or a full view handle, every pool of a chain whose registry lists a version that neither the handle's `knownVersions` nor a carried entry names, decided from the issuance's own read of that chain's `paymentKemVersions`, nothing issued and no `k` taken, until a new export is imported, the confirm call not lifting it; PQP-0126's second Change of 2026-12-14, owner: yes, controller call 297), `ViewKeyCheckUnconfirmed` (an imported view handle whose `check` the user has not yet confirmed equal to the value the exporting device showed; PQP-0126, verdict P-1) |
| dedications (PQP-0126, controller calls 76, 81) | `pqz_anon_dedications_confirm` (the spend handle or a view handle) | own UA, the entries (`chainUid`, token, version each; an empty list is a valid answer; at most 1,024, controller call 82) | the entries shown; on the spend handle they are then added to the sealed store (PQP-0117) for versions not yet confirmed, the versions the registry lists that no entry names being shared; on a view handle nothing is kept and no version's status changes (PQP-0126's definition of the confirm call; fix re-read 4, P-10) | `Argument` (an entry naming a version the registry does not list for the UA, or, on a per-version handle, another version; an entry that contradicts one the handle holds; a list with two versions for one `(chainUid, token)` or one version for two pools, of one chain or of two; more than 1,024 entries; reviews R4-S-1, R4-U-1) |
| published request (owner 2026-12-02, ZAP-0054, PQP-0080) | `pqz_anon_publish_request` (the spend handle: it signs), `pqz_anon_published_request` (anyone: the read) | token, own UA, payment KEM version, `k` (`seq` from the token's current count; `kemPkHash` the own key's hash by default, an option of the call leaves it zero, ZAP-0054, owner 2026-12-13); for the read, the payee UA and token | operation (the registry's `setPaymentRequest`, fee 0 allowed; a standalone registry write, which no gateway route takes (controller call 304, replacing 303): the SDK self-relays it from a native payer to `holderOf(ua)` (CLI-SDK-0009, CTR-UA-0065) and with no payer sends nothing, `SubmitPathNone`; a record signed with `ua-rs` is public data that anyone lands, a server-side client as the job API's plain `registry` row, [NODE-GW-0003](../../node/gateway.md#ua-standalone-writes)); the signed record kept as pending in the sealed store until it lands or is dead (the token's count passed its `seq`), its display saying that anyone may land a pending one (controller call 80, review R4-C-1); for the read the request's named fields, verified (ZAP-0054's payer rule), no bundle, its chain word the registry's and its token the one asked | as `pqz_anon_request`'s (a pool's dedication covers its published request, controller call 74); for the read `AnonRequestNone` (none published), `AnonRequestUnverified` (a record or key whose signature does not verify under the UA's key data, or an `msig` structure not tied to the id without the majority option; controller call 79), `KemHashMismatch` |
| hidden deposit (step 1, then step 2) | `pqz_anon_deposit_hidden` | token, amount, payee (a request, a payee UA whose published request the SDK reads and verifies, PQP-0092, or none for self), relay path | the deposit number and, once step 2 lands, the leaf index | `SignerPathUnconfigured` (an `OFFCHAIN` token whose verifier's signers have no path in the chain profile, [PQP-0097's Change](#pqz-signers)); `AnonDepositUnavailable` (step 2 or another continuation would not fit, or a fit read could not be made, §10), `AnonPayeeDepositUnfit` (the owner's Q7 restriction, §10), `AnonRequestForeign` (chain word or token, PQP-0092), `KemHashMismatch` (the request's `kemPk` against its `kemPkHash`), `AnonRequestNone` (a payee UA with none published), `AnonRequestUnverified` (a published request that does not verify, ZAP-0054), `AnonBlockTooSmall` (§10's block rule), `SubmitPathNone` (no path for step 2, PQP-0091) |
| step 2 alone (resume, recovery) | `pqz_anon_deposit_complete` | token, deposit number | the leaf index | none but `SignerPathUnconfigured` (an `OFFCHAIN` token whose verifier's signers have no path in the chain profile, [PQP-0097's Change](#pqz-signers)) and `NoFittingPath` (PQP-0098): it waits (PQP-0091) |
| a handed request's review (PQP-0172) | `pqz_anon_request_review`, `pqz_anon_payout_review` | the signing call's request and handoff | `terms`, `learns`, `expires_at`, `verdict_valid_until`, `handoff_hash`; nothing signed, asked or posted | the signing call's, by the same names |
| a submitter's handoff (PQP-0094) | `pqz_anon_request_auth` | the retained request inputs, the review as answered | the five fields to attach | `HandoffMismatch` (another deposit, leaf or statement; the handoff, terms or sentence not those shown), `ProofNotValid` (a proof outside the set's lengths or one that fails, PQP-0104), `VerdictRefused` (the times shown no longer stand; review again) |
| a payout's handed request, the spender's side: what its recipient is to sign ([PQP-0143](#PQP-0143) point 4) | `pqz_anon_payout_handoff` | the operation of this install that waits for the signature | the entry and its arguments, the statement and the proof with their two hashes, the operation's last block, the verifier and its epoch as the sender read them, the signers to ask with their limits, the last `verdictValidUntil` posted, the sender's own name of the operation; no proof is made | an operation that does not wait for one is an argument error; the waiting operation itself tells `RequestAuthDue` while no signature is attached, or the attached one expired with no verdict, and asks nothing |
| the same, the recipient's side: it authorizes the request | `pqz_anon_payout_auth` | the recipient's UA and its single key, the handoff, the review as answered | the signature with the times the recipient set, the verifier and its epoch, the origin given back; nothing is sent | `HandoffMismatch` (a payout of another recipient, told before the proof is parsed; another statement, hash, verifier or epoch; the handoff, terms or sentence not those shown), `ProofNotValid` (a proof longer than the relation's or one that fails), `VerdictRefused` (the signers' limits leave no time, or the times shown no longer stand; review again); no signer, one that is no single key or an entry this build does not sign is an argument error |
| the same, the spender's side again: the signature is checked and the request asked | `pqz_anon_payout_attach` | the operation, the recipient's answer | none; the operation goes on as a resumed one | `RequestAuthRefused`, nothing asked and nothing sent (times that are past, beyond the caps held for the signers or no multiples of 60; another verifier or epoch; an operation whose last block is not ahead; a signature that is not the recipient's over this statement and proof): the recipient is asked again, no proof is made again |
| public deposit | `pqz_anon_deposit_public` | token, denomination, payee (as the hidden deposit's: a request, a payee UA alone, or none for self; review R4-X-3) | deposit number, leaf index | `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified` |
| withdraw (public, merged, two-step, linked; the form from `poolWithdrawForm()` and the link) | `pqz_anon_withdraw` | token, note with the position the note list showed for it (required, PQP-0092), recipient, payout (a public amount, or a hidden credit with the recipient's request), relayer and fee schedule, `change` (`kept`, or under `CREATOR` `passed` with the payee's request, PQP-0033; review P-4; with a passed change whose amount the payer chose, the chosen change `q`, PQP-0093) | one operation over its one to three transactions | `ReceiverUnregistered` (a public destination, below the table; SPECIFIED); `SignerPathUnconfigured` (an `OFFCHAIN` token whose verifier's signers have no path in the chain profile, [PQP-0097's Change](#pqz-signers)); `NoFittingPath` (`NO_FITTING_PATH`, PQP-0098: the verifier's paths below its threshold, or its lists over the gas fit); `AnonContinuationUnfit` (§10, with no verdict counted), `PayoutBundleRequired` (a note-only request for a hidden payout, PQP-0090), `PayoutBundleMismatch` (PQP-0092), `AnonRequestForeign`, `KemHashMismatch` (a passed change's request, PQP-0092); `Argument` (the position named is not the line's live note: the note is spent, PQP-0092); a self-relay only after the confirmation that names the link (PQP-0093) |
| what a first spend still owes (PQP-0092, PQP-0093; [PKR-0003](2026-12-23-pqz-pool-key-refresh.md#PKR-0003), [PKR-0004](2026-12-23-pqz-pool-key-refresh.md#PKR-0004); BUILT with the L4 round's PR 2, UNAUDITED) | `pqz_anon_withdraw_owed` | token, the own spend by its nullifier (a scan's, or a sent withdraw's), who sends it (the next relayer that takes it at its fixed fee, or an account the person names) | one operation a call: the auditor's link first, then step B, until the answer is that it landed. A wallet restored from its seed needs a scan before it and nothing else. The SDK proves and sends a continuation only at this call: it makes no request of its own because one is owed | `SignerPathUnconfigured` (an `OFFCHAIN` token whose verifier's signers have no path in the chain profile, [PQP-0097's Change](#pqz-signers)); `NoFittingPath` (`NO_FITTING_PATH`, PQP-0098: the verifier's paths below its threshold, or its lists over the gas fit); `Argument` (no such spend of this wallet; a last block less than its relayer's margin past the first spend's), `NoFreeRelayer`, `ConfirmationMissing` (an account of the person's own without the display of what it links) |
| ragequit | `pqz_anon_ragequit`; the cooperative exit (PQP-0030; controller call 127) as `pqz_anon_ragequit_prove` (the owner: a proof over the statement with payout 1, handed to the depositor) and `pqz_anon_ragequit_sign` (the depositor) | token, note or deposit number, payout (public or hidden; the cooperative exit public only); the note's value the person confirmed, a required field whatever the payout (one request for both), compared with the scanned note before anything is proved, `Argument` otherwise (controller call 2026-12-27; BUILT `6b3138608`, UNAUDITED; below the SDK, `ua-rs` takes it for a credit, PQP-0114 "The value of a credit", and holds a public payout's amount in the signed struct); for `…_prove` the two shown terms, the deposit's depositor and the note's value (PQP-0114); for `…_sign` the handoff | operation; `…_prove` returns the handoff: the complete typed operation it proved over, `PqzPoolRagequit` with every field (`chainUid`, `token`, `depositor`, `depositNo`, `leafIndex`, `nullifier`, payout 1, `amount`, `keyVersion`, `salt`, `openingsHash`, `validUntilBlock`; PQP-0109; Codex U-1, Fable F10-2, controller call 144), and the proof, its length within the set's bound (PQP-0104), so a depositor's wallet sharing no private state with the owner's builds the entry from it (Codex T-7) | `SignerPathUnconfigured` (an `OFFCHAIN` token whose verifier's signers have no path in the chain profile, [PQP-0097's Change](#pqz-signers)); `NoFittingPath` (for the own exit and for `…_sign`; `NO_FITTING_PATH`, PQP-0098: the verifier's paths below its threshold, or its lists over the gas fit); `AnonExitUnfit` (priced with the depositor's key class, over with no verdict counted, §10); `HandoffMismatch` (`…_sign`, before it signs: a `chainUid`, token or depositor other than the token's and the signing UA's, a record for `depositNo` whose depositor is not the signing UA or whose `status ≠ 2`, `leafIndex ≥ nextIndex`, a spent nullifier, a payout other than 1, an `amount` other than the value the depositor confirmed, a `validUntilBlock` already passed, or a proof longer than the bound or failing locally against the statement rebuilt from the typed operation and the stored leaf by the contract-equivalent checks: the call PQP-0104 uses, `pqz-offchain`'s `verify_offchain` (PQP-0052's one pool dispatch, the precompile's `verify_input` too) with op 12, the token's `poolPsid` and the rebuilt statement, after `1 ≤ len(proof) ≤ max_proof_len` of op 12's relation at the token's set (PQP-0052), so it accepts what the precompile or the verifier accepts (PQP-0060; Fable F11-5); PQP-0094's local check; Codex U-2, controller call 145) |
| scanning | `pqz_anon_scan`, `pqz_anon_notes`, `pqz_anon_replay` (the user's own reread from position 0, on the wallet's spend handle; none on an imported view handle; PQP-0117's Change of 2026-12-27, (4)) | token; under `NAMED_ASP` each posted root's leaf list from the caller, with its size limit (PQP-0092) | notes and their states (PQP-0117) | `AspListRefused` (local, the list dropped, PQP-0092) |
| a replacement opening | `pqz_anon_import_opening` (payee), `pqz_anon_resend_opening` (payer: the opening sealed to the request's custody version, PQP-0039, with the payee's `kemPk` kept from the paid payment request, never read again, call 64; review R4-Z-1) | payee: token and the replacement's bytes. Payer: token and the own payment by its delivery's position (a hidden deposit by its number), never an opening | payee: the merged note. Payer: the bytes for any off-chain channel | payee: `OpeningRefused` (local only, PQP-0092). Payer: `Argument` (no own payment there as of the last scan, or no kept request of it; below the table) |
| payment KEM version | `pqz_anon_publish_kem` | own UA, version and, on the user's choice, the pool (`chainUid`, token) it is dedicated to (PQP-0126) | operation (on a UA without version 1, version 1 first, as the first-receive row below; PQP-0080; the registry's `setPaymentKemKey`, a standalone registry write, sent as the published request's row above states; test: a registered UA with no native payer publishing a KEM version, then a request, beside a gateway that announces every route: `SubmitPathNone`, zero sends and zero posts; with a native payer each self-relayed to `holderOf(ua)`, the control; a mutant that posts the write to `/v1/ua/register` killed by the first; controller call 304); when that pool has a published or a pending request, its republication under the version (one `setPaymentRequest`, confirmed by the user), sent once the version's record has landed (final by the chain's rule), shown as pending until it lands; the [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice) shows the latest published version or, at count zero, that payment by UA is unavailable (`AnonRequestNone`), and warns about any signed pending request even if republication is declined or fails (controller calls 77, 80, 84) | `KemVersionDedicated` (check [PQP-0126](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126) before publication or reuse of a held version. Refuse a number already used in any registry the wallet uses or dedicated in the sealed store unless the dedication is for the identical `(chainUid, token)`. A different chain conflicts even at the same token address. Send nothing on conflict) |
| payment KEM at UA registration (owner 2026-12-02; owner: yes; ZAP-0054, PQP-0080) | the account module's registration, ZAP-0077's row (one row for both families: `payment_kem.pqz_pool`, `true` by default); it is built unsigned by `review_register`, reviewed with its quote, then signed unchanged by `prepare_register`, ZAP-0077's next row (owner 2026-12-13: the user sees the review first, then decides to sign); family 2's entry with version 1 and its `kemPkHash`, or the family named as left out, is among the review's rows, and `payment_kem.pqz_pool` off or a registry that lists no family 2 signs no family-2 record (round-3 reread P3-1; round-5 rereads P5-1, P5-2, P5-4, P5-5); as that row also: only what the value's writes carry is signed, a pending cache part puts the proof in `storePqzPop`, a part or a proof stored meanwhile is landed and not refused, and no signed calldata leaves the device before the user confirms sending that write: a fresh random placeholder in the signer's own format, at the longest the signer can produce, in every request before it and no `OpStack` L1 data fee read on any write's bytes (it is the bound computed from the envelope's length, for every write), the shared sender as built after it (a refusal at its simulation sends nothing, keeps the operation for `resend` and, for a write that carries a signature, says the endpoint has seen it; a record landed by another sender is `Landed` on a decisive read, `Reverted` only with the record absent at or after the failed receipt's block; the later writes resumed from the entries and the proof kept in `sdk.state`, each confirmed again), no `Linea` fee request of its own in the registration,  `registerWebAuthn` as `register`, a stored key row carrying its payment KEM entries, a payment-only value signing one record and no PoP, `setPaymentKemKey` sent to the UA's holder (owner 2026-12-13; round-6 rereads P6-2, P6-3, P6-4, Z6-1; round-7 rereads P7-1 to P7-5; round-8 rereads P8-1 to P8-3, P8-5, Z8-4; round-9 rereads P9-1 to P9-6; round-10 rereads P10-1 to P10-5, Z10-1 to Z10-4; round-11 rereads P11-1 to P11-5, Z11-1 to Z11-4; round-12 rereads P12-1 to P12-3, Z12-1 to Z12-3) | — | the family-2 entry at version 1, as ZAP-0077's row (the families from `paymentKemFamilies()`, a group UA none by default, the split sent as `register`, `storePqzPop`, then one `setPaymentKemKey` per entry; a registry without the view refused `RegistryReleaseUnsupported`; a UA registered from a registration blob (a sponsored registration: the receiver's blob, sent by the sender) carries none, the blob's `v: 1` omitting `paymentKems`, its wallet sending `setPaymentKemKey` itself at first receive, controller call 108; controller calls 87, 90, 92, 98) | as ZAP-0077's row |
| first receive (owner 2026-12-02; ZAP-0054, PQP-0080) | `pqz_anon_request`, `pqz_anon_publish_request` and `pqz_anon_publish_kem` on a UA whose family-2 version 1 is not registered (absent from `paymentKemAt` for `(ua, 2, 1)`: registered without it, from a registration blob included, or an older UA; a dedicated version published first does not count, so the trigger is never `paymentKemCount(ua, 2) == 0`; ZAP-0077's row, one rule for both families; Codex re-read of 2026-12-14, B-5, C-3) | as the call's own | first, before any send, apply the payment KEM row's dedication check to the requested dedication, including a held record, and check the sealed store for version 1. Version 1 dedicated to another pool (on any chain, PQP-0126) is `KemVersionDedicated` with zero sends (round-2 review P-9); then version 1's `setPaymentKemKey` (the shared version; PQP-0114's row confirmed), final by the chain's rule; then, for a call that names or publishes a dedicated version, that version's `setPaymentKemKey` once version 1's has landed, sent only when `paymentKemAt` holds no record of that version (a version already registered, such as a dedicated version 7 published before version 1, is never sent again: the registry refuses a used version, `UAKemVersion`; fix re-read P-2); then only the request the call names, under its version, once that version's record has landed or is the one already held (PQP-0090's issuance check reads it): a user who wants the pool on its own key from the first request calls `pqz_anon_publish_kem` with the pool first and requests under that version, so no shared-version address is issued for it; for an `msig` or a group-key UA (`0x0110`–`0x0113`, `0x0121`) only on the group's explicit choice, PQP-0090's custody terms shown before any participant signs the record (controller call 87, review R5-X-3) | on a view handle `AnonTierRefused`, zero sends; `KemVersionDedicated` (above). Tests (P-9): `pqz_anon_publish_kem` with a number dedicated to another pool on another chain refused, zero sends, and with the same dedication taken; a first receive whose store holds version 1 dedicated to another pool refused, zero sends, and with version 1 undedicated sent (the positive control). Tests (B-5, C-3): a first `pqz_anon_request` and a first `pqz_anon_publish_request` each under a dedicated version on a UA with no version: version 1 registered first, then the dedicated one, and only the dedicated request issued; `pqz_anon_publish_kem` of a dedicated version 7 on a UA with no version: version 1 registered before it, and a later request for another pool under version 1 issued with no further registration (red under the count trigger, which never registers version 1); the same calls on a UA that already has version 1: no second version-1 send. Tests (fix re-read P-2; re-read 3, P-8), each starting from a UA that holds version 7 alone, dedicated to T, with no published or pending request: `pqz_anon_request` and `pqz_anon_publish_request` for T under version 7: version 1's record the only `setPaymentKemKey` sent, then the request issued under the held record of 7; `pqz_anon_publish_kem` of that same dedication: version 1's record the only write, no request and no republication (none was published or pending), then a `pqz_anon_request` for T under 7 issued as the control (each red when 7 is sent again: `UAKemVersion`) |
| group custody (PQP-0090, PQP-0112; review X-6) | `pqz_anon_custody_attest` (the building member), `pqz_anon_custody_check` (each cosigner, before it approves the group's deposit, KEM version or published request) | the `msig`, the role (1 the deposit, 2 the family-2 KEM record, 3 a published family-2 request) and the record itself as named fields, never a bare digest (role 1 the prepared deposit operation, role 2 the `UAPaymentKemRecord`, role 3 the `UAPaymentRequestRecord`; `ua-rs` rebuilds the digest and shows the record, PQP-0112; Codex D-2, E-1); for the check the same record, from the transaction the cosigner is asked to approve, the attestation and, for role 1, the payee the cosigner is shown (the proposal's request, or self), with which `ua-rs` rebuilds role 1's record (PQP-0112's "Role 1 binds the payee", controller call 298) | the `PqzPoolCustody` attestation; the attesting member, shown with who can spend, recover and ragequit (PQP-0090); a role-2 attestation the cosigner approves is kept in its sealed store (PQP-0117) | `CustodyAttestationRefused` (on `…_attest`: a record this handle's seed did not make, PQP-0112's three role checks, nothing signed; on `…_check`: it does not verify under the member's registered key, names no member of that `msig`, or carries another digest than the one asked (PQP-0090's vector; review R2-X-3), for role 1 the payee shown to the cosigner included (a request replaced in the proposal alone; test: the builder's deposit and attestation checked beside another payee's valid request, and beside "self", each refused and nothing approved, the builder's request approved and its payee shown; a mutant that checks the deposit digest alone killed by the swap), or for role 3 names another member than the role-2 attestation this cosigner kept for the version (reviews R3-X-2, R4-X-2); the cosigner approves nothing); with no kept role-2 attestation for the version, "the version's member is not verified" and no approval by default (controller call 83) |
| issuer and ASP | `admin::pqz_anon_exclude`, `admin::pqz_anon_post_asp_root` | exclusion takes token, deposit number and `ref`. ASP posting takes token and root | exclusion direct or through the router's `mtxPqzPoolExclude` (CTR-GOV-0034). ASP posting by `aspUA` through `mtxPoolPostAspRoot` (PQP-0038) | — |
| auditor | `pqz_anon_audit_scan`, `pqz_anon_audit_export`, `pqz_anon_audit_import` | token; the export | amounts, endpoints and links read; the three unread cases of PQP-0036; an amount this build has no read of is `NoRead`, never a zero ("The auditor's scan" below) | a reader without a key handle for the token's scope, by name ("The auditor's scan" below) |
| a payee's terms before a deposit (PQP-0114; BUILT with the L4 round's PR 2, UNAUDITED) | `pqz_anon_payee_terms` | token, the payee (as the deposits take it) | the payee's terms, for the person to confirm | `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified` |
| what each payment KEM version is for (PQP-0126; built) | `pqz_anon_versions` | own UA, token | the use of each payment KEM version of the UA on the chain (shared, or the pool it is dedicated to) and the token's payment notice | — |
| the steps of a receiving call (the request, published-request, payment KEM and first-receive rows; PQP-0117; built) | `pqz_anon_receive_quote`, `pqz_anon_receive_submit`, `pqz_anon_receive_owed`, `pqz_anon_receive_next`, `pqz_anon_receive_resume` | the call's plan as it was shown, with the terms the person confirmed; for a later step, the owed call | the quote of the registry write the plan's first step sends, or none where it sends nothing; the first step signed and sent, the later ones owed; the calls whose later steps wait, with no read of the chain; the next owed step as a plan to show; that step sent on the confirmation this process still holds | `ConfirmationMissing` (other terms than the confirmed ones; a resume after a restart: the step is planned, shown and confirmed again), `PreparedUnknown` (the steps changed since the plan was shown, it was submitted before, or it is another pool's) |
| the calls of an imported view handle (PQP-0126; built) | `pqz_anon_view_scan`, `pqz_anon_view_notes`, `pqz_anon_view_request`, `pqz_anon_view_import_opening`, `pqz_anon_view_dedications_confirm` | the imported handle, then the inputs of the call each stands for | as `pqz_anon_scan`, `pqz_anon_notes`, `pqz_anon_request`, `pqz_anon_import_opening` and `pqz_anon_dedications_confirm` on that handle: a full key's notes as watched, an incoming key's received notes; the dedications are held to what the key carried, nothing is kept and no version's use changes | `ViewKeyCheckUnconfirmed`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `AnonTierRefused`; `OpeningRefused` (the opening's import, as on the spend handle) |
| a withdraw's relayers, its next attempt and its state (PQP-0092, PQP-0093; BUILT with the L4 round's PR 2, UNAUDITED) | `pqz_anon_withdraw_relayers`, `pqz_anon_withdraw_next`, `pqz_anon_withdraw_state` | token and the payout's form; the withdraw by one of its operations and who sends the next attempt (an account the person names, or the next relayer that holds no job of it); the withdraw by one of its transactions | the relayers with their fees, for the person to confirm; the next attempt prepared from what was confirmed and kept, its relayer and fees in the review beside every earlier attempt that can still land; the withdraw over all its attempts, told from the pool's records at a final block, with a gateway's report beside it that ends nothing | `SubmitPathNone`, `NoFreeRelayer`, `WalletLocked`; `Argument` (a job of it read `dead`, it ended, the new fees leave no chosen change, or there is no such withdraw): nothing is proved or posted |
| the own account's send (PQP-0093 ["The own account"](#own-account); controller call 2026-12-27, the owner may override; BUILT with the L6 round's Task 27, UNAUDITED) | the calls of the rows above that make an operation (both deposits and step 2, the withdraw with its next attempt and what it owes, the ragequit and the depositor's half of the cooperative exit, the ASP's root) and the taxed payout's | the row's own inputs, and the user's choice of the own account in place of a relayer: the native account that sends, named by the user; for a hidden deposit which of its two steps | operation; a first spend with `relayer` the account and `fee = 0`, step 1 at an envelope fee of 0 with nothing bound, the entries that name no sender as built for a gateway | `ConfirmationMissing` (no confirmation that names the sending account, or one that names another; zero sends, and nothing read or proved where the entry is built for its path); `SubmitPathNone` (no gateway takes the entry and no own account was chosen: never a fallback, never `Auto`); `Argument` (a relayer and the own account both named; an own-account entry on another path); `GasUnquoted`, `FeeAboveCap`, `PayerDelegated` as CLI-SDK-0009's self-relay |
| a landed link proved again (["A landed link proved again"](#link-again); PFS-0030; BUILT with the L6 round's Task 28, UNAUDITED) | `pqz_anon_link_proof` (the spend handle) | token, the nullifier of an own spend | an export of the auditor's kept evidence holding one item: the link, its `PqzPoolLinkOpen` with a last block of 0, a new proof; sent nowhere | `AnonTierRefused`; `Argument` (no such spend in the scan, no landed link, a `PRECOMPILE` token, a commitment or ciphertext that is not the record's): nothing proved |
| a taxed payment from a note ([PPX-0060](2026-12-22-pqz-pool-taxed-payment.md#PPX-0060); BUILT, UNAUDITED, `pqz_pool/tax_pay.rs`) | `pqz_anon_tax_review` (everything decided before the person confirms; nothing encrypted, proved or sent), `pqz_anon_tax_pay` (the transaction the review is of, once every field and `one_deposit` are confirmed), `pqz_anon_tax_continue` (the next transaction after step A: the link, then the taxed step B, one a call, from what was kept and confirmed), `pqz_anon_tax_reread` and `pqz_anon_tax_confirm` (the seller's side, or a new relayer's fee account, read anew; what changed is shown and waits) | the scan, the payment and the seller; for the review the note, the sender, the change's payee, the two validity spans | the review with its fields and `one_deposit`; a prepared operation; the next step or `Landed`; the changes to confirm | a withdraw's refusals; the tax rule's, the invoice's and the read's names (`TAX_…`, `PAY_…`, `Qr…`); `TX_EXCEEDS_CHAIN_LIMIT`, `GasUnquoted`, `PayIdPaid`, `TaxReadUnconfirmed`, `LaneCommitted`, `PaymentNonceSpent`, `ConfirmationMissing`, `NoFreeRelayer`, `VerdictRefused`, `Argument` |
| view keys (ruling 17, PQP-0126) | `pqz_anon_view_key_export` (the spend handle; a full view key for either incoming key; a shared incoming key for a per-version one; the dedication entries of the export's scope from the sealed store, controller call 71, and for a shared or a full key the versions that store knows, `knownVersions`, controller call 297), `pqz_anon_view_key_import` (the watching device), `pqz_anon_view_key_check_confirm` (the imported handle, once, after the user compared; verdict P-1) | own UA, tier and, for an incoming key, the shared scope or one version (a pool's dedicated version); the export's bytes and the chain whose registry the import checks (PQP-0126), and for the import the watched UA, named by the caller: every read of the import is keyed by that UA, so a client shows PQP-0126's notice with it before the call (round-3 reread P3-2); for the confirm call the handle and the `check` its display showed | the bytes, after PQP-0114's row, which shows their `check`, is confirmed; a view handle of that tier for that chain's pools, its import display showing the `check` `ua-rs` recomputed (all 32 bytes, 64 hex digits, to compare with the exporting device's) and, for a shared or a full key, listing every registered version with its status (dedicated by a carried entry, shared when `knownVersions` alone names it, unconfirmed when neither does, with the notice that the handle issues nothing on this chain until a new export; PQP-0126, controller calls 81, 297), for a per-version key naming the pools it issues for (its carried entries) or saying that it watches only, with no version shown as unconfirmed and no such notice (PQP-0126's first Change of 2026-12-14, C-1 (b); fix re-read 4, P-11); for the confirm call the confirmation kept with the handle (PQP-0117) | `AnonTierRefused` (a tier or scope above the handle's: a full key from an incoming handle, the shared key or another version from a per-version handle); for the export `KemDedicationsUnconfirmed` (the exporting handle's dedications are not confirmed, PQP-0126: a wallet restored from the seed before the confirm call, or a version of the export's scope first seen and not yet confirmed there; its list would be read as complete, each version its `knownVersions` alone names taken as shared; the gate is the request's, read included: a shared or a full export first makes the issuance's read of the UA's `paymentKemVersions` at one final block, so a version another device of the same seed published since this handle's last scan is seen and refuses the export until confirmed (on a view handle, a full handle's export of the shared incoming key, until a new import: `pqz_anon_dedications_confirm` keeps nothing there; PQP-0126's second Change of 2026-12-14; fix re-read 4, P-10), and a failed read exports nothing; a per-version export makes no such read; Codex re-read of 2026-12-14, B-1, C-2, and its fix re-read, P-1; as ZAP-0077's row); `ViewKeyCheckUnconfirmed` (an export from an imported handle whose `check` is not confirmed; a request the same, above); for the confirm call `Argument` (a value other than the handle's `check`); `Argument` from `ua-rs` (more than 1,024 dedication entries, or a list that is not well formed; controller calls 81, 82; a `knownVersions` list of more than 2,048 versions, out of ascending order or with a duplicate, at export and at import; at import, bytes whose `ua` is not the named one, nothing kept; test: an import naming another UA than the bytes' refused, every recorded read keyed by the named UA, the bytes' own UA named as the control; P3-2) |
| on a view handle (either tier; review X-3): `pqz_anon_deposit_hidden`, `pqz_anon_deposit_complete`, `pqz_anon_request_auth`, `pqz_anon_request_review`, `pqz_anon_payout_review`, `pqz_anon_deposit_public`, `pqz_anon_withdraw`, `pqz_anon_ragequit`, `pqz_anon_ragequit_prove`, `pqz_anon_ragequit_sign`, `pqz_anon_resend_opening`, `pqz_anon_link_proof`, `pqz_anon_publish_kem`, `pqz_anon_publish_request`, `pqz_anon_custody_attest` (each proves, signs or seals for another party); a view handle keeps `pqz_anon_availability`, `pqz_anon_request`, the scans, `pqz_anon_import_opening`, `pqz_anon_custody_check`, `pqz_anon_dedications_confirm` and the view-key calls; the issuer, ASP and auditor calls take their own keys, never a pool handle | — | — | — | `AnonTierRefused` (the handle's tier lacks the right; zero sends) |

**Refusals of the paths every pool operation shares** (2026-12-29; BUILT, UNAUDITED): `ReceiverUnregistered` and
`ReceiverKindNotAccepted` of the paragraph below; on the own account's path the quote's `PayerDelegated` (a payer whose
account is an EIP-7702 designator: the payer signs with its own key and runs no code) and `FeeAboveCap` (the fee above the configuration's cap), each before anything is sent
([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)).

**Change (controller call 2026-12-30; owner: no, the owner may override; SPECIFIED; built on branch
`offchain-pool-landing` for the pool's own entries: the hidden deposit, the hidden exit and a first withdraw held
for the step B or the link it will owe, an owed step taken by a gateway; the taxed payment from the pool is held to
this text when that branch lands; UNAUDITED): a form without a gas row.** It replaces what this rule and the gas check said of a missing row, which
named the hidden deposit and the hidden ragequit alone. On a chain profile that holds no row for an operation's form
(its `gas` rows, then the module tables named in `gas_opt_in`; no figure in code, PQP-0118), on a `PRECOMPILE` and an
`OFFCHAIN` token alike:

1. **An operation of one transaction is prepared and goes by a gateway**, which asks no figure of the client: a
   public deposit, a public withdraw and a merged hidden withdraw on a token without the auditor's link, a ragequit
   with a public payout. Its quote has no gas figure and says so. Only its self-relay (the person's own account) is
   `GasUnquoted`, with nothing sent.
2. **An operation that owes a further transaction is `GasUnquoted` before the proof, on every path**, a gateway's
   included: the hidden deposit (its step 2); a hidden payout in two steps (step B); any withdraw on a token whose
   auditor reads links (the link); a ragequit with a hidden payout; the taxed payment from the pool. Nothing is
   proved, signed or sent, and the note or the balance stays as it was. An amount must not wait behind a transaction
   whose cost nobody can state.
3. **A step already owed is one transaction, and point 1 holds for it.** A step 2, a link or a step B without its
   row is prepared and goes by a gateway; only its self-relay is `GasUnquoted`, and the step then stays owed, with
   nothing kept dropped. Refusing it on every path would lock the very amount point 2 protects.
4. **A chain gets these forms by its measured rows in the release data.** Until a chain has them, a caller that
   names a module table in the chain profile's `gas_opt_in` is quoted by that table, and the quote names its
   source. The SDK takes no row of another form and no estimate in its place.

*Tests:* on a chain profile with no row and no opt-in, for a token of each mode: each entry of point 1 is taken and
its self-relay refused by the name; each operation of point 2 is `GasUnquoted` with the prover never called and
nothing sent, by a gateway and by the own account; an owed step B, link and step 2 each taken by a gateway, its self-relay
`GasUnquoted` and the step still owed (`without_a_gas_row_only_what_owes_another_is_held_back`, which also shows the
first withdraw held for the step B or the link it will owe); the control: with the rows, or with the table opted in,
each of them is prepared and quoted. *Mutants:* the hold made only for an `OFFCHAIN` token; only for a self-relay;
the hold after the proof; a one-transaction entry held; an owed step held at a gateway; an owed step dropped at its self-relay's refusal.

**A public destination is checked before the proof** (BUILT, `5f400f90d`, UNAUDITED, but for a fee recipient that a
relayer supplies on a first spend, which is not checked; controller call 2026-12-27; owner: no, the owner may
override). The receiver check every payment prepare makes ([SDK spec](2026-11-17-scaas-sdk.md) §7.1; owner 2026-11-19,
R3) is made for each derived id a pool spend pays in public units, the recipient of a public payout and a fee
recipient: one that no generation of the registry line holds, or any on a chain profile naming no registry, is
`ReceiverUnregistered`, and one whose kind does not sign `ReceiverKindNotAccepted` (§7.1 of that spec), with no proof
made and nothing sent. The token reverts `UANotRegistered` or `UAKindNotAccepted` for it
([contract file](2026-11-30-pqz-anonymity-contract.md), "Public payout destination"), today after the proof. It is the
one condition of the contract the SDK checks first, because the proof is the cost. The read is of a registry record,
public data keyed by the payee, which PQP-0092 allows ("Nothing secret of the payee"); it is never made for a hidden
payout, whose destination is not looked up (PQP-0092, "A destination"). The token's revert stays the guard. *Test,
by property:* a public withdraw to a derived id nothing registered is refused by that name with the prover never
called (a call counter), nothing sent and the note live; once that id is registered the same withdraw lands; a native
id passes with no registry read; the trace of a hidden payout holds no read keyed by its destination. Mutants: the
check after the proof; the fee recipient left out; the check made for a hidden payout.

**The calls as built and as drafted** (2026-12-26, the PQZ pool L4 round, read at `ec1990f64`; where a line adds to
a rule it is a controller call: owner: no, the owner may override; all of it UNAUDITED).

- **View keys (BUILT).** `pqz_anon_view_key_terms` answers what the user is shown of a key before its export
  (PQP-0114's row: the `check`, no bytes), and the export takes back the `check` that was confirmed: `Argument` for
  another, or for a key that changed since. `pqz_anon_view_key_import_notice` gives PQP-0126's notice for the named
  UA; it asks nothing of a node, and the import is `ConfirmationMissing` before any read until its caller states
  that the user was shown it. An imported handle is one per chain, tier and scope, never one per token. The
  `check` confirmation is kept under the `check` itself, with no version list beside it, so it holds for the same
  bytes imported again.
- **The submitter's handoff (BUILT).** What `pqz_anon_request_auth` takes holds the step-2 struct (deposit number,
  leaf, last block), the statement and the proof with their two hashes, the verifier and its epoch as the submitter
  read them, the signers to ask with their limits, the last `verdictValidUntil` and the job's origin. It has no
  field for the family, the registry, the release, the set or the class, which PQP-0094 lets a submitter send: the
  wallet takes those from the token it names and from its own reads, and trusts nothing handed.
- **A payer's resend (BUILT with the L6 round's Task 21, UNAUDITED).** `ua-rs`'s `poolResend` rebuilds an own payment
  from the seed and the payment's kept terms, holds it to the words on chain and seals its opening again to the paid
  request. `pqz_anon_resend_opening` makes no request at all: it works on the pages of the last scan and on the request
  as this wallet kept it. So a payment made on another device, or before a restore, has no resend here (`Argument`). A
  deposit goes by its number, a landed one or a passed change also by its leaf's index. A deposit still in the sink is
  held to its commitment, which does not bind the amount: the amount is the payer's kept word until the leaf is in the
  tree. A resend has no creator memo.
- **The group custody (BUILT with the L6 round's Task 20, UNAUDITED).** `pqz_anon_custody_attest` and
  `pqz_anon_custody_check` take the record by its named fields, and read the `msig`, its current structure and its
  members' keys themselves at one final block: no caller hands a member set. The attestation is shown first and is
  signed once the caller gives back the text it was shown.
- **The auditor's scan (BUILT with the L4 round's PR 2, UNAUDITED).** What the
  auditor is promised stands as [PQP-0035](2026-11-30-pqz-anonymity-contract.md#PQP-0035) and
  [PQP-0036](2026-11-30-pqz-anonymity-contract.md#PQP-0036) state it: the amounts of hidden deposits and of
  hidden payouts, the endpoints, the links. Two things the build does not give, each a limit of the build
  and none a change of that promise, after the read that was the third:
  - *A hidden payout on an opening token* is read (BUILT with the L6 round's Task 23, UNAUDITED; `NoRead` until
    then, controller call 2026-12-26)*.* The read is the opening `O_a` in the payout's blob (PQP-0027's layout),
    checked as a deposit's sink credit is: `O_a` alone is opened, the ciphertexts are compared and never decrypted,
    the PQZ key is not used (ARCH-POS-0013). The auditor is the one of the epoch in the spend's record, the
    recipient's keys are the registered ones of the version the blob names, and a copy that does not pass is
    `Refused`, never a number.
  - *Two readers have no derived three-key handle* and read with a key of their own (written with the L6 round's Task 24,
    UNAUDITED; refused whole until then, controller call 2026-12-26)*.* An `msig` auditor's request names the `msig` with one
    `Member` slot, whose seed is the wallet that holds the group's PQZ keys; nothing is signed. The key is the held one the
    record was made from ([MOK-0014](2026-12-23-pqz-msig-opening-keys.md#MOK-0014)), found by the registered key's hash and
    never derived for the `msig`; a version this wallet does not hold is `NotThisKey` at its place. On a token whose keys are
    a scope's, every page has to be one a strict majority of the chain's nodes gave (MOK-0003), else the scan is refused whole
    with `ReadNotAgreed`; on a token with its own key and no opening no held key exists, and it is `Argument`. The auditor of
    such a token by a single key reads on the caller's word alone, `accept_token_key_exposure`, as
    [ABS-0017](2026-12-24-auditor-by-sender.md#ABS-0017) takes it: without it the scan refuses whole on the token's
    configuration, before any key is derived, with `TokenKeyExposureNotAccepted`; with it the answer says what the key is
    exposed to. A link there is read only after its landed proof verified, with this key too (PQP-0036).
  - *A taxed payout's amounts are not in the scan yet* (controller call 2026-12-26)*.* A spend of event 6
    ([PPX-0043](2026-12-22-pqz-pool-taxed-payment.md#PPX-0043)) is listed with its link, and the scan answers
    `NoRead` for its amount (the one `NoRead` left), decided from the event before any key is used: never
    `Refused`, which would be a statement about a copy that nobody checked, and never the untaxed reader's
    answer over a taxed blob. `N`,
    `T` and `F` are the auditor's by the blob record
    ([PPX-0044](2026-12-22-pqz-pool-taxed-payment.md#PPX-0044), the auditor's row); that read is the third
    cell of the L6 plan's Task 24, built with its Task 25.
- **Gas rows: what is measured, and what is not.** The reference table (forge, with stand-ins,
  `clients/scaas-sdk/gas/reference/PqzToken.json`) has rows for the pool's entries at an empty delivery; a step 1
  without an auditor has its rows at association step 0 on both paths and none at step 1 or 2. The round's local
  landing (`clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.txt`; `n2304-kmax4096`, the software and the
  precompile configuration) landed a public deposit, a hidden deposit with its step 2, a public withdraw, a withdraw
  with its link, a public and a hidden ragequit, each within its quote's gas limit, and found three figures the
  reference table lacks. It measured them as that copy's own rows, rounded up to 1,000 (regular; regular + state;
  software, then precompile):
  - `mtxPoolWithdraw` `A=0,C=1,L=1,hashMatrix=mds,delivery=empty,path=precompile`: 6,180,000 in both; 9,122,000,
    9,125,000;
  - `mtxPoolRagequit` `payout=hidden,C=1,U=0,hashMatrix=mds,path=precompile`: 7,449,000, 7,450,000; 28,909,000,
    28,910,000;
  - an `mldsa65` signature checked in software: 5,828,000.

  A copy's rows are that chain's and not the reference table's. The two variants get their reference rows by a forge
  gas run, as every gas pin does (isolated, at the repository's gas limit, old → new in the commit); the software
  `mldsa65` check has no reference row by the owner's ruling of 2026-12-01
  ([ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)) and stays a chain's own row. **Not measured on any chain:** a
  populated delivery on any entry; an opening token's value proof and payout parts (`op1=pqzl-split`, `opening=1`);
  outside the pool, a PQZ debit with its `pqzAuth` checked in software (CLI-SDK-0009's second Change of 2026-12-27:
  its quote is the row and the kind's verify row twice, a sum and not a landing). The first two are `GasUnquoted`, so
  a deposit for another owner is not available until a row is measured (PQP-0120); so are the three PQZ entries
  without a row, the multi transfers and the taxed payment. A forge gas pin is a computed figure, not a timing:
  AGENTS.md's "no calibration without asking" speaks of measurements that other work can skew, so the run waits for
  no word of the owner (controller call 2026-12-26).
- **Where a withdraw's link is confirmed (BUILT with the L4 round's PR 2, UNAUDITED).** A self-relay binds its account as the relayer in
  the proof, so the confirmation that names the link (PQP-0093) is an input of the prepare: the person was shown
  what that account's transaction links and chose it, before anything is proven. A continuation with
  `relayer = 0`, whose bytes any account may send, goes from the person's own account only through the linked
  submit, whose confirmation names that account; without the display it is `ConfirmationMissing`.
- **The head reads of a spend and of an exclusion (BUILT with the L4 round's PR 2, UNAUDITED).** A withdraw is proved on one read at the
  head: the token's words, its rings, the leaves after the kept ones and, under `CHAIN_DERIVED`, every deposit, the
  same requests whatever the note. The exclusion's path (PQP-0037) is rebuilt from the token's whole deposit pages
  at one head block and held to its newest association root; the deposit's number is in no request of its own.
- **The exits (BUILT with the L4 round's PR 2, UNAUDITED).** A ragequit with a hidden payout is sealed to the depositor's own key as the
  registry holds it at the head the exit is proved on. The depositor's check of a cooperative exit's handoff
  (`check_ragequit_handoff`: the statement rebuilt from the operation and the stored leaf, the proof verified over
  it) is a call of the `ua-rs` crate that the SDK makes; PQP-0115's surface has no command for it.
- **Who signs as a depositor and as the ASP (BUILT, UNAUDITED; a stored external key SPECIFIED as refused).** The
  token takes a pool signature only from a holder of
  [CTR-PQZ-0012](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0012) (`UAPqzHolder`): a single-key PQ UA, or an
  `msig` that is PQ-eligible. The calls that sign as the depositor (the hidden and the public deposit, the ragequit, the
  cooperative exit's signature) and `admin::pqz_anon_post_asp_root` sign for both. An `msig` that is not eligible as it
  stands is `UAPqzHolder`, met before anything is proved, signed or sent.
  - **An `msig`'s deposit has one builder.** `pqz_anon_deposit_public_propose` and
    `pqz_anon_deposit_hidden_propose` build it on one member's wallet and sign nothing. The caller says that the person
    was told what that means (`ConfirmationMissing` otherwise). For a hidden one that wallet holds the `msig`'s PQZ key.
    The member attests what it built, and every member prepares the deposit from the same named fields, the built part
    and the attestation.
  - **Each slot signs over the attestation checked again.** The check runs when the deposit is prepared, over a final
    block when a slot signs, and inside `ua-rs`'s cosigner call over the structures that slot signs under. A failure is
    `CustodyAttestationRefused` and no key is used. The review names the attesting member and who can spend, recover and
    take back the note.
  - **A hidden deposit takes two signatures of each slot:** the debit's `PqzAuth` and the envelope. A member's
    `MemberSig` text holds both.
  - **The amount** is recovered and compared where the signing wallet holds the `msig`'s PQZ key. Elsewhere the review
    says that it is the building member's word. The review also says that the building member's mnemonic does not recover
    a pending step 1 alone: the vault or backup entry of the `msig`'s PQZ key of that version is needed too.
  - **One structure.** A member's signature of a pool operation names the version of the structure, and of an inner
    `msig`'s, that it was made under. Two versions together are `PreparedStale`, before any send.
  - **Limits.** No call of the SDK installs an `msig`'s PQZ key: a wallet has it from its restored vault or from
    `ua-rs`'s share call. A ragequit with a hidden payout is signed on the device that proved it; members on other
    devices sign the public one through the cooperative exit's handoff.
  - For a native key and a Zether key `Argument` is the token's own refusal met before a send: neither is a holder.
    A stored external key stays `Argument` with them (controller call 2026-12-26; SPECIFIED).

**The paths of the signed direct entries** (PQP-0124; Codex E-4). A ragequit, a public deposit and an ASP root are
direct calls with the signature in their arguments and no envelope twin (an exclusion is not one of them: it is relayed
as the router's `mtxPqzPoolExclude`, the issuer and ASP row). The SDK sends one by self-relay from a native payer,
through a job-API submitter, or at a gateway whose announce lists the entry; with none of them `SubmitPathNone`, zero
sends. That was the form before the L6 round's Task 27: `Auto`'s payer sent the entry where no gateway listed it. By
["The own account"](#own-account) (BUILT with that task) the payer sends only as the user's chosen and confirmed own
account, never by `Auto`.
Door A takes such an entry as a `call` job when the gateway's announce lists it in `fee0_entries` for the token
(owner 2026-12-13, [PQP-0169](2026-12-08-pqz-anonymity-node.md#PQP-0169): its signature checked before any proof work,
under the fee-0 rule); a gateway that does not list it is no path for it.

<a id="link-again"></a>**A landed link proved again** (the withdrawer's side of
[PFS-0030](2026-12-27-payment-from-state.md#PFS-0030)'s replacement; what the lines below add is a controller call of
2026-12-28; owner: no, the owner may override; **BUILT with the [L6 plan](../plans/2026-12-09-pqz-anonymity-l6.md)'s
Task 28, UNAUDITED** (`9eb0ec070` and after; test `a_landed_link_is_proved_again_after_a_restore`); the prover below the SDK is
`ua-rs`'s `PqzPoolSpend::prove_link`).
On an `OFFCHAIN` token state keeps a link's ciphertext and never its proof; the record is to keep the proof's hash
([PFS-0031](2026-12-27-payment-from-state.md#PFS-0031): SPECIFIED, the payment-from-state plan's Task E1;
`PqzPoolLinkRecord` holds none at `2977dd645`), and nobody is bound to keep the link's transaction. The link's owner,
the wallet that made the withdraw, makes another proof at one call, `pqz_anon_link_proof`: its inputs the token and
the nullifier of an own spend, nothing else.

- **From state, through the scan alone** (controller call 2026-12-28; the **Privacy** rule of PQP-0092). The call runs
  the pool's scan on to a final block, whole ordered pages from the reader's last position as every scan, and takes
  every word from what that scan committed: the token's words; the spend's record, for its `salt`; the link's record
  (`linkCommit`, `linked`, the auditor's epoch, the key version); the ciphertext at its pointer, whose bytes the pages
  fetch for every record; the auditor of that epoch and its PQZ key at the recorded version, which the scan reads and
  keeps for every landed link, whoever reads (`pages.rs`'s `recorded`, `Kept::key`; key records are never deleted,
  PQP-0036). Each of these words is kept at `2977dd645`. The call makes no read keyed by the nullifier
  (`poolNullifier`, `poolLink`), no pointer read and no key read of its own: its requests are the same whichever own
  nullifier it names.
- **From the wallet's own secrets:** the pool seed on the spend branch, which gives `ρ_l` and the link's encryption
  seed from the nullifier, the salt and the key's hash (PQP-0036); and from its own committed scan (PQP-0117) the
  nullifier and the deposit number `n` of the note it spent. Nothing kept from the first proof is used: a wallet
  restored from its seed needs a scan and nothing else.
- **Held before the proof:** the record's `linkCommit` is the commitment the wallet derives for `n`, and the
  ciphertext it makes again equals the stored bytes. Where either differs nothing is proved and nothing is given out.
- **The new proof** is another op-14 proof over the same record, key and ciphertext, made with fresh randomness
  (PFS-0031's condition), so its hash is not the record's `proofHash`. Its `PqzPoolLinkOpen` names `relayer = 0`,
  `feeRecipient = 0` and `validUntilBlock = 0`: no record keeps the landing call's three words (PQP-0036), and a last
  block of 0 is refused by the token at every block (`PoolExpired`: the pool's common checks hold `block.number ≤
  validUntilBlock`), so the item is evidence and never a transaction. 0 is expired, never "no bound": a pool of any
  family keeps that reading, and a test pins it at the token. Its statement differs from the landed one's in that
  context word alone. The second proof is safe by more than fresh bytes: the prover draws its masks from its random
  bytes hashed with the op, the statement and the witness (CTR-PQZ-0019's hedge, `pqzh/ligero`'s `Rng`), so a repeated
  seed still gives unrelated masks for two statements whose context words differ. Without that hedge one seed over the
  two statements would open the witness, `n` with it; a change of the prover keeps it.
- **Whoever reads it verifies it against state, never against the hash.** PQP-0036 says so for a read ("any proof that
  verifies against those state inputs shows the stored ciphertext well formed, with any `ctx`") and PFS-0031's fourth
  case for the import; they are the one place for it. That is enough for the auditor's reader: the proof ties the
  ciphertext in state to the commitment in state under the key in state, and the context word guards a landing call's
  sender and fee, which a read does not use. It is not enough for a misconduct report, which takes the landing call
  (PFS-0031); a replacement is shown as not the landed one and never stands in for kept landed evidence.
- **The output** is an export of the auditor's kept evidence in PFS-0030's form that holds this one item (the link in
  its own field, the `PqzPoolLinkOpen`, the proof, no landing place), so `pqz_anon_audit_import` reads it as any
  export. The SDK sends it nowhere. **The item names neither the auditor's UA nor the key version it was made for;
  the review shows both, and the form stays so** (2026-12-29, as built): the two are words of the record in state,
  which the reader takes from there, and the proof verifies under no other key, so a field for them in the item would
  be a second source that state already overrules.
- **To whom, and what it tells.** The item is public data: every word but the proof is in state or was in the landing
  call, and the proof shows nothing of `n`. It serves the auditor of the record's epoch, who alone reads `n` from the
  stored ciphertext, as after the landed proof. To anyone it shows that a holder of that withdraw's spend seed made a
  second proof of that link, so whoever hands it over is tied, by the channel, to that withdrawal's owner. The review
  says so before the proof is made.
- **Nothing is decrypted.** The call encrypts to a public key and proves. The stored ciphertext is compared as bytes:
  the wallet holds no key for it. `n` is the wallet's own, from its scan under PQP-0092's rules, and the call opens
  nothing of its own. No ciphertext, key or number named by another party is an input
  ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).
- **Refused by name, nothing proved;** no promise that every link can be proved again. `AnonTierRefused`: a view
  handle (`ρ_l` is on the spend branch). `Argument`: no spend of this wallet under that nullifier in its committed
  scan; no landed link at the final block (what is owed is `pqz_anon_withdraw_owed`'s); a `PRECOMPILE` token (the
  chain verified the proof, and no reader takes one); a commitment or a ciphertext that differs from the record's. It
  waits, nothing proved: the scan has not been given the auditor's key at the recorded version yet. **The case seed
  and state do not recover:** a note whose opening reached the wallet only off chain (a replacement opening, PQP-0039)
  and was not imported again after a restore. The scan then holds no such note, so neither its nullifier nor `n`:
  `Argument`, and `n` is never searched for against `linkCommit`.

**Tests** (required properties). After a restore from the seed and a scan, the item of a landed link is imported by
the auditor's reader, verified and read, `n` equal to the landed read's, shown as not the landed one. Two calls give
two proof hashes and one ciphertext, equal to the stored bytes. After the auditor's rotation the item is made for the
recorded version and reads. The trace holds the scan's ordered pages and nothing else, no read keyed by a nullifier
and no post; the calls for two own nullifiers from one committed position give one request trace; no key is applied to
a ciphertext (counted). At the token (forge): `mtxPoolLink` with a last block of 0, on a link not yet landed, reverts
`PoolExpired`, and with the current block it lands, the control. At the prover: one random seed and one witness with
two context words give unrelated first commitments on op 14 (`hedged_and_deterministic` holds op 7 and a changed
witness alone). Each refusal above by its name, with zero proofs: a view handle; another wallet's spend; a spend whose
opening was imported and is not in the restored wallet; a link not landed; a `PRECOMPILE` token; a node that answers
another key for the recorded version in the scan's read (the ciphertext made again differs). Mutants, one change each:
the sender words taken from the caller; a last block above 0; the current key version taken for the recorded one; the
comparison with the stored ciphertext skipped; a link not landed taken; `n` searched for when the scan has no note;
the item made on a view handle; a fixed randomness source; a read keyed by the nullifier.

**When an operation ends** (review Z-3; CLI-SDK-0018's terminal facts read as the pool has them): every pool entry but
step 1 is a direct call, with no executed event and no lane nonce of the user's, so its facts are the consumption
column of [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)'s rows, read from the ordered pages the wallet already reads
at a final block (PQP-0092), never by a read keyed by the note: **landed** when the record the operation writes is there
with its own values (a withdraw, merged withdraw or step A: its nullifier in the `poolSpends` pages with its event (1, or
3 for step A) and `leaves[changeIndex]` equal to the change leaf it proved, the nullifier record's `salt` equal to the salt of one of the operation's own attempts (PQP-0093) and its `w` as the record holds it (the attempt's `w` for a public payout, 0 for a hidden one, step A included, PQP-0009; round-2 review P-7), `fee` and, where the record holds it, recipient equal to that attempt's; step B and the link: their spend log entries (events 5 and 4); step 2: the
deposit's completion entry and its leaf; a ragequit: its nullifier with event 2 and its own salt; a public deposit: the depositor's UA nonce used with its
record; an ASP root: `aspUA`'s UA nonce used and its root in `poolAspRoots()` at a ring sequence (from the slot and
`aspSeq`) above the `aspSeq` read when the post was built; round-2 review P-8; an equal root pushed there by another
post of `aspUA` is shown as landed too, an equivalent outcome: the same signer, root and token, no fee and no other
party depending on which signature pushed it; review of 2026-12-13, S-8); an ASP root whose nonce is used while
its root is not in `poolAspRoots()` at such a sequence (pushed out by 30 later posts while the wallet was away, or the
nonce used by another operation of `aspUA`) ends **consumed**, shown "not in the current window", or "root in the
window by an earlier post" where the same root sits only at a sequence at or below that `aspSeq`, never landed: a
root outside the ring serves no proof either way; **consumed** when that record was written by
another operation (under `CREATOR` the depositor's ragequit ahead of the payee's withdraw: the nullifier spent with
event 2, the payee shown its note revoked, never paid), or by another device's attempt on the same note: the nullifier
there with another salt, whatever the change leaf (under `CREATOR` with `β = 1` two attempts of equal amount and fees
prove one change leaf); **expired** when the struct's `validUntilBlock` is below
a final block's number with the record absent. **No pool operation has a cancel**: an unsigned entry handed to a
relayer stays live until it lands, is consumed or expires, so the wallet shows it as live until then and never as
cancelled. For an exclusion through `mtxPqzPoolExclude`, CLI-SDK-0018 uses the router's event and nonce.
A native holder's direct `poolExclude` follows the [SDK's native send](2026-11-17-scaas-sdk.md#85-native-keys-and-evm-sends),
including [after restart](2026-11-17-scaas-sdk.md#135-following-fable-f4-follows-the-revised-cli-rpc-0009).
The deposit's `excluded` flag cannot settle this transaction. If another holder excludes first and this call
reverts with `PoolAlreadyExcluded` (PQP-0037), its final result is `Reverted`.
Step 1 keeps CLI-SDK-0018's facts (its envelope's event and UA nonce). The SDK sends step 1 as its
`UAEnvelope` twin only, and its landing is also read from state: the deposit record whose `commitment` and salt are its
own (PQP-0091), so a lost submission answer is settled from the pages. Pins (round-2 review P-7, P-8): two attempts
on one note, one hidden payout and one public, each landing in turn: the hidden one landed against a record `w` of 0,
the public one against its own `w`, the other attempt consumed; an ASP root posted again while the same root is still
in the ring, its nonce then used by another `aspUA` operation: consumed, "root in the window by an earlier post",
never landed, and the root posted at a new sequence: landed (the positive control).

**Change (owner 2026-12-09).** (a) **A withdraw's relayer and fee.** The preparation of `pqz_anon_withdraw` collects
them, before any facade work, from the announce of each gateway of the SDK's list
([PQP-0128](2026-12-08-pqz-anonymity-node.md#PQP-0128): `relayers`,
`fee_min`, read by entry: `fee` for the withdraw, `feeHidden` for the hidden withdraw, `feeA` for step A, `feeB`, `feeL`, a gateway without the entry's key passed over, controller call 302; test: a gateway announcing `fee` 2 and `feeHidden` 5, a hidden withdraw bound at 5 and a public one at 2, a mutant that takes `fee` for every entry killed by the gateway's `POOL_FEE_BELOW_QUOTE`; the chain's `fee_recipient`, `release_margin_blocks`) and shows them; the caller confirms them or overrides
them with its own inputs. The review quote reads the collected announces and issues no request (BCF-0001, OPL-0007); the
gateway requests are part of the paired traces. A dependent child (the link, step B) is built with a `validUntilBlock`
at least
`release_margin_blocks` past its parent's (NODE-JOB-0032's check), and again from the next relayer's announce when the
operation is built for it (PQP-0093); pin: a pair with equal bounds is never built. (b) **Registration with a family
whose signer the build lacks** follows ZAP-0077's Change
of the same day (`FeatureMissing`; the shared row built once, by whichever pool's SDK round comes first).

<a id="PQP-0117"></a>**PQP-0117 — Records, scanning and reads.** **Kept** in the open profile's sealed store, never in
clear: each own deposit (deposit number, salt, step state, the step-2 proof's `proofHash` with its statement), each
outgoing deposit for another owner (deposit number, value, leaf index, the payee's UA and request; its opening in `ua-rs`'s vault,
by position; Fable F10-3, F11-7), each passed change (its delivery's position, the payee's UA and the paid request, kept for PQP-0039's resend as the deposit's is; ZAP-0078 is the Zether design's record), each note with its line (PQP-0091), each pending obligation of a spend (a step A without step B, a withdraw or step A
without its link) with what re-proving needs, each verifier request with its verified parts while usable (PQP-0105),
the auditor's verified link evidence (PQP-0036), the checkpoints and caches of PQP-0092 (a scan's place is one
sealed item: its checkpoints, the sources asked, the reader's own payment KEM versions it tried and each word's
evidence. The rotation keys it follows are items of their own, one per key part and named by the hash of its
content, removed once no word and no followed UA names them, so no item grows with the keys followed towards the
store's limit of 16,777,216 B an item; of all these the key bytes alone may stand in clear. Controller call
2026-12-27 on review rows S2-02 and S2-03 of the L4 round's PR 2; SPECIFIED: as built the place is one item in
clear that holds every part), the UA, version and part
hashes each pending step B or link attempt sealed to, the nodes or groups PKR-0005's round asked with the endpoint that
did not answer and a stopped long read's checkpoint (PKR-0004 to PKR-0006), replacement
openings (the vault, outside seed-only recovery) and unrequested notes, apart; **the payment requests this handle
issued** (Codex C-11: per request the pool, the payment KEM version and `k`, off chain or published; PQP-0090's next
unused `k` of a version is the one above the highest `k` of it kept, or seen in an accepted delivery (a scanned or
imported note) or in a published request (the token's last 1,024 published requests of the UA are read; a UA with
more takes its
next `k` above the highest of those and of its own store, a stated limit: 2026-12-26, as built), on every handle
(round-2 review P-11; test: an older box handed back after a
request was issued and paid: the next request takes a `k` above the paid one), and PQP-0093's "a delivery to an address it gave no
request for" is a delivery whose pool, version and `k` match none kept), outside seed-only recovery; the payment KEM versions dedicated to
a pool (PQP-0126: chain, token and version; as display data only, the dedication point, the block at which the
version's `setPaymentKemKey` landed on that chain, which a restored wallet re-reads from the `UAPaymentKemSet` event
(display data, absent when the logs are not served; controller call 84, review R4-S-2), and the list of earlier
versions that still cover the pool's history; controller call 75); each signed `setPaymentRequest` as pending until
it lands or is dead (the token's count passed its `seq`; controller call 80, review R4-C-1); a cosigner's approved
role-2 custody attestations (PQP-0090; controller call 83, review R4-X-2),
outside seed-only recovery: a wallet restored from the seed holds the entries the user confirmed and a view handle those its import carried (`pqz_anon_dedications_confirm` keeps nothing on a view handle, PQP-0126), and neither issues a request before (`KemDedicationsUnconfirmed`, controller call 71); a shared or a full view handle's `knownVersions`, as its import carried them, kept with its entries and changed only by a new import (controller call 297); an imported view handle's `check` confirmation (PQP-0126), kept with the handle and absent until `pqz_anon_view_key_check_confirm`: without it the handle scans and reads but issues no request and makes no export (`ViewKeyCheckUnconfirmed`, verdict P-1). **The issuance
history after a restore** (Codex C-11; a stated limit): a wallet restored from the seed, and a handle just imported,
hold no issued requests. An accepted delivery passed the leaf rebuild with `a_k` (PQP-0092), an address only a holder
of the UA's incoming keys can have made, so such a handle takes the version and `k` of every delivery it accepts, and
of every request the UA published for the token (read from the registry, keyed by its own UA), as issued, records
them, and issues above the highest `k` it has seen for the version; what the lost history told apart (a request
another device or a view key's holder issued, shown unrequested before) is no longer told apart, and a `k` issued
before the restore and never paid may be issued again (one address handed to two payers, ZAP-0052's payer-linking,
PQP-0126's stated limit for two issuing devices). **Note states** shown by
`pqz_anon_notes`: spendable; pending (in the sink, waiting for step B or the link, waiting with a named node reason, or
"committed fee below every quote" with PQP-0093's exits);
revocable (`CREATOR`, by the named depositor); excluded, or no verified witness, with its exit, and spendable using
an older root, with its warning (PQP-0038's states under `NAMED_ASP`, derived over the whole window, PQP-0092); unrequested;
a duplicate nullifier (PQP-0093); outgoing, a deposit for another owner (payee or `unknown`, deposit number, leaf
index; under `LINEAGE` no exit by this wallet alone, the cooperative exit on the owner's handoff, PQP-0030; Fable
F10-3, controller call 146). **Scans by tier** (ruling 17, PQP-0126): the reads are PQP-0092's whole ordered pages
for every tier, so a watching device's reads equal the wallet's and tell a node nothing new. The **full** tier shows
what the spend handle shows (every note and line, spends, changes, hidden amounts, pending obligations as the
spender's, never re-proved), except an own hidden deposit's step-1 amount (Q5: its notes shown with their spends), and never a spendable state:
its notes are shown as watched. **Display states** (Codex T-5): an own hidden deposit's original amount is shown with
the value the transfer-recovery path (PQP-0091, by `seed_enc`) gives and the chain confirms, else `unknown` (no
candidate: every view handle, since no export carries `seed_enc`), and so is every value of its line that depends on
it; a later `w` read on that line from `wMemo` or a payout blob is shown `unverified` (no change-leaf check without
`v`, PQP-0090), and a public withdraw's amount as its record states (the record is authenticated state; Codex U-12). The **incoming**
tier shows the notes delivered to the UA's addresses (value, `k`, deposit number, label checks as PQP-0092) as
"received; this handle does not report spend status", never as a balance (the handle returns no nullifier, so a spent
note would show at its old value; Codex S-14). **An unpassed delivery** (controller call 110, Codex L0 C-2): under `CREATOR` a delivered
note whose opening has `β = 0` (a public deposit's `passed = 0`) is accepted, and every tier's scan shows it as
"unpassed" (its kept change takes a free `ρ′`, PQP-0033). A view handle issues payment requests (PQP-0090's checks on it; a per-version one only for a pool that a carried entry dedicates to its version, `KemVersionDedicated` otherwise, PQP-0126's Change of 2026-12-14) and refuses every call that
proves, signs or seals for another party (PQP-0116's last row names them), `AnonTierRefused` with zero sends. **Reads** go through `scaas-rpc` with its node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): every read that feeds a decapsulation, an acceptance or a recovery under
the decryption-read rule ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010), PQP-0092) at a final block, the proof's
root alone at the head (controller call 66), whole ordered pages, and reads of nothing secret of another UA (public
data keyed by another UA may be read: a payee's published request and `kemPk`, a watched UA's `paymentKemVersions`,
read again at each scan by a shared or full view handle, PQP-0126; controller call 64 as restated by the owner
2026-12-02, which closes review R2-Z-4); writes
send the same signed bytes to every gateway chosen, except a relayer-bound pool entry, which goes to its relayer only
and is built again for another (PQP-0093); verifier requests follow §20. Events by subscription ([CLI-SDK-0011](../../clients/scaas-sdk.md#CLI-SDK-0011)): a deposit landed or completed, a
continuation pending or landed, a note received, revoked or excluded, a job waiting with its reason.

**Change (owner 2026-12-09): the sealed store needs no user profile.** What a pool wallet keeps between calls (a
note's opening, `ρ` and `seedLeg`, a replacement opening, the sealed records above) is sealed by `ua-rs` into a box
under the handle's box key (PQP-0112's Change of the same day: its own key and associated data, one box per pool, never the balance cache's; Codex D-3); the SDK stores that box as an item of the `SecureStore`
it was opened over, whichever it is, and hands it back to `ua-rs`. No pool call needs feature `user-profile`.
"`ua-rs`'s vault", "the vault" and "the device vault" (PQP-0092) read as that box.

**Change (owner 2026-12-14): no count limit, no eviction.** [PQP-0112](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)'s
Change of this day is the rule. Each kept entry is sealed on its own and stored as an item of the `SecureStore`.
A profile uses [CLI-UPR-0019's PQZ tree](../../clients/scaas-sdk.md#pool-manifests).
"That box" above reads as the set of those items; a call is handed only the entries of the line or the delivery
identities it works on; no entry is removed, replaced or refused to make room; a line of unknown value is continued
by a sealed entry that holds no value and is barred from proving. The records the SDK reads back (every item of
**Kept** that is no opening) take PQP-0112's record form, which `ua-rs` opens to the SDK; a record of the UA as a
whole (the dedication list, a role-2 attestation, the `check` confirmation) is sealed under the UA's scope, no pool
(Codex re-read of 2026-12-14, A-4).

**Change (controller call 2026-12-26; owner: no, the owner may override; SPECIFIED): names that say nothing, one
sealed index in ranges.** The items of **Kept** take the form of
[ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of 2026-12-25 (a) (the Zether pool's rule, BUILT), this
pool's records and calls in place of the Zether pool's. On a plain `SecureStore` an item's name is random and says
nothing; which item holds which record, and the checkpoints, are one sealed index per scope with its head; the index's
own record holds the lowest names and the others rest in ranges, so the Change of 2026-12-14 above holds for the names
as for the entries; what a plain store still shows is what that rule lists. What differs is PQP-0112's alone (its Change
of this day): the seal is this pool's record form under an index type, and the two names found without an index take
this pool's label. **A refused index** has that rule's consequence and its stated limit: `PoolIndexRefused` to every
read and write, never read as empty or as fewer names; a scan writes the pool's again from the chain, and
`pqz_anon_dedications_confirm` begins the UA's again; a `SecureStore` lists nothing, so what the index named and neither
the chain nor the seed gives (the records of **Kept** that are outside seed-only recovery, a verifier request among
them) is lost to the wallet with it, as to a wallet restored from its seed alone, and no recovery from the store is
built or planned. Tests: that rule's, in this pool's terms.

**Change (spec fix 2026-12-22; owner: no): following a line across scans**
([PQP-0112](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)'s Change of this day;
[ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s is the Zether pool's, one rule). "Each note with its
line" of **Kept** is a line record in PQP-0112's record form: the public outputs `poolRecover` returned, the live
note's position and nullifier among them, beside the sealed entry of its live opening. A scan from a checkpoint
matches each line's kept nullifier against the spend records from its lower end to the read's spend count (the
new pages for a live line, from its kept ordinal for a waiting one), locally; hands `poolRecover`,
for each match, that line's entry, the record, the leaf count and the words at the entry's position and the
record's change position, named by index; commits what it returns with the checkpoint; and matches, from its floor, each
nullifier a line gained in the scan, until the loop ends as below. It hands no input of a line's root and no line that matched nothing. The words come from whole
pages only, the scan's final read or the pages kept under a canonical checkpoint. **A discarded checkpoint always
rereads from position 0** (owner 2026-12-22; owner: yes; ZAP-0078's rule and its list of what the ruling removed:
the cut to a surviving checkpoint, the restart of a line at its root, "resumes from its last canonical one"): the
line records, the head entries, the checkpoint with its coverage and the kept pages are dropped and every list is
read again from position 0, by every reader alike. **The read-policy case** (spec fix 2026-12-22; owner: no;
ZAP-0078's paragraph of that name, word for word, with its tests and mutant in this pool's terms): a checkpoint,
or a kept leaf or spend page, whose inputs came from a source or under an agreement setting that the current
read policy does not accept counts as discarded and is reread from position 0
([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)); both record their agreement setting
and an identifier of their sources in the sealed store; a move to a weaker policy keeps them; the cause is a
setting and not a line, so it tells a node nothing about the client. The notes shown equal a fresh wallet's over the same final read. The rule is a spend or a full handle's
(an incoming handle has no nullifier). The nullifier is secret-derived, no public output: it rests sealed in the
line record and is never logged or sent. These rules of ZAP-0078's Change bind here word for word (fix of
2026-12-22, review P2-1, P2-3, re-review R1 to R4): **what a match covers** (a note is shown live only after its
nullifier was compared with every spend record from its floor to the read's spend count, whichever call gave the
line that nullifier, and is shown waiting until then; the floor is one above the record that made a change, the
starting checkpoint's spend count for a root at or above its leaf count, and 0 for any other root: a fresh scan's,
an imported opening's, a later-listed version's delivery's; so "the new pages" above holds for
a live line's kept nullifier alone, and a waiting line is matched from its kept ordinal); **what a scan may
read** (re-review S1: neither the requests a scan, an import or a recovery sends nor their time depends on the
wallet's own lines; they are a function of the call, the checkpoint, the public state read and the reader's UA
with its public registry records; the leaf pages and the spend pages below the checkpoint are kept by rule, used
only at the checkpoint's counts, and every match and named word below the checkpoint comes from them, never from
a read a line asks for; the reads below a checkpoint that remain are ZAP-0078's list, the two `poolDeposits`
rereads of PQP-0092 for its (b); a read short of its own counts fails for every reader; no delivery record below
the checkpoint is read for a line, and where a `CREATOR` continuation needs one ZAP-0078's case binds: an
imported opening spent below the checkpoint waits for the next reread from position 0, a stated limit. The pages
are always kept (owner 2026-12-22; owner: yes). Kept per spend log position: its key, its event and the nullifier record, the
words a match and a continuation use; per leaf, its words. The byte figures are the L4 plan's to pin from
PQP-0009's sizes, ZAP-0078 gives the Zether pool's); **the loop ends** (a line is matched again only on a nullifier other than the one
handed; a line returned waiting or as it was is handed once more with the named evidence, then kept as waiting
with its record's ordinal and shown waiting; at most two calls per spend record of the ranges matched); **a
record behind its checkpoint** (the checkpoint carries `linesDigest`, ZAP-0078's bytes, over the live and waiting
line records and their entries, written by every commit that writes one of them, taken again before any match, a
difference dropping the pool scope's line records, head entries and checkpoint and rereading from position 0; a
store put back whole is consistent and not detected); **a mismatch and a discarded checkpoint delete only what a reread writes
again** (never an imported replacement opening, an outgoing deposit's opening or an opened delivery's entry, nor
another record of the scope: the reread is handed them as roots); **not yet visible is not unmatched**
(re-review S2; ZAP-0078's three results, "unmatched" for "stale": a read whose final block is below the
checkpoint's is behind and changes nothing; an entry at or above the read's leaf count is handed to no call and
neither it nor its line record is deleted, its note shown waiting until a later read passes it; only an entry
below the leaf count that `ua-rs` returns unmatched is proven so, and then an opened delivery's entry is deleted
and found again from its delivery record; **an imported replacement opening and an outgoing deposit's opening are
never deleted** (owner 2026-12-22; owner: yes): proven unmatched, the entry keeps its stored bytes and is marked
unused, a record of the pool scope beside it ("kept apart, never counted" of PQP-0092's cache rule), its line
record dropped, its note not shown, handed to no call that follows a line; **only a reread from position 0 clears
the mark**: it has `ua-rs` recheck every imported and outgoing entry, marked or not, against its own pages before
any call takes one, a matched entry losing its mark and becoming a root of floor 0, while a scan from a
checkpoint leaves the mark, the word at the position being a kept one that cannot change under a canonical
checkpoint; a head entry returned unmatched in a scan from a canonical checkpoint is a digest mismatch, with ZAP-0078's
stated limits and distinctions, the same here (reviews T1, T2, T4, T5): a head at or above the checkpoint's leaf
count is checked against a word of the scan's own read, so a node that lies in page content can make this wallet
alone reread, which shows that node one bit; a non-head entry contradicted by a kept word is deleted or marked
with no reread, being an input and not the scan's own result; in the default mode one node's block hash discards
the checkpoint, at the cost of a reread from 0 and no loss, and the majority option removes that; an imported
opening whose leaf landed again at another position stays marked, a new import being the way back); and what a
continued line is named by (PQP-0112's Change (2)).
Tests: ZAP-0078's, in this pool's terms, the earlier-pair case with its control, the waiting case, the four
gains below the checkpoint with their controls and the mismatch over an imported opening among them, and those
of re-review 2 (the request sequence computed from public inputs with its planted read, the kept counts, the
short read, the discarded checkpoint reread from position 0 with and without lines, the entry above a lagging
read's leaf count, the read behind the checkpoint, the imported entry proven unmatched kept and marked unused
with the deleted opened-delivery entry as its control, the mark cleared only by a reread from position 0).

**As built (2026-12-26; controller call; owner: no, the owner may override; UNAUDITED): this pool keeps no line
record, so no `linesDigest` and no stored mark.** The pages are kept, as the owner ruled, and each call follows
every line again over them from its root (an own deposit by its record's public depositor, a received note by its
kept entry). No line record exists that could fall behind its checkpoint, so the checkpoint carries no
`linesDigest`. The owner's rule on the openings stands: an imported replacement opening and an outgoing deposit's
opening are never deleted. The "unused" mark and its clearing by a reread from position 0 are how the text above
carried that rule out on a line record, and with no line record this note replaces them (review row PP-7). One
proven unmatched keeps its stored bytes and is shown by no scan in which it does not
rebuild; it carries no "unused" mark, being tried again at every call, which answers as the mark did while the
checkpoint stands (the kept word at its position cannot change under it) and shows the note again when a later
read rebuilds it. A scanned entry proven unmatched is deleted and its record tried again, as above. The tests above
that name a line record, the digest or the mark are read in these terms.

**Change (controller 2026-12-23; owner: no, the owner may override): a history longer than one read**
([ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056)'s Change of this day is the rule, its seven points; here
what differs in this pool, from `PqzPoolStore` and its libraries; revised the same day after the Codex reading,
W1-1 to W1-3). A reader never refuses an honest history for its length: it reads a list in runs of one fixed size
at one pinned final block, keeps the runs when the source no longer serves that block, pins a newer final block
and goes on, and commits nothing before the whole is checked at the last pinned block. **A newer pin is an
incremental read from the older one**, by **Checkpoints**' rules above, the retained runs standing where a
checkpoint's pages stand. *Leaf pages:* written once, proven by the note root at the last pin. *Delivery records*
(`leafIndex`, `depositNo`, the pointer and its code) are written once and never again: a hidden deposit's record
is written at step 1 and stays as written, its `leafIndex` the sentinel `2^32 − 1`. *The completion log and the spend log* are append-only. *Deposit
pages:* `status` and `leafIndex` change once, at step 2, and each step 2 appends its `depositNo` to the
completion log; `excluded` changes once, and moves `assocEpoch` when the record's leaf is in the association tree.
So at the later pin the reader applies the completion entries appended since by **Checkpoints** (a), reading again
the single pages those entries name, and rereads the deposit pages from position 0 when `assocEpoch` moved.
**One field has no counter:** where `poolAssocStep() = 2`, `excluded` of a record still `status = 1` moves with
nothing (PQP-0037); it is covered as **Checkpoints** covers it and no better: at that record's completion, and by
the sweep (b), a first scan's pass over every page counting as one, so up to a sweep interval late (the stated
limit there). *Spend records:* the record a spend-log position returns changes when a link or a step B lands, and
each appends an entry (events 4, 5) that returns the record as it then stands; the reader takes the record of a
key from the last entry that names it, as **Checkpoints** has it, and rereads no older page for it. *No list:* the
counters, the root rings, `assocEpoch`, `aspSeq`, the pause word and the registry records,
accepted from the last pin only (an earlier pin's values serve the comparison between pins). The spend and delivery records, which no root proves, count from an earlier pin only with the evidence of
the read-policy case above, from the same source or strict majority that serves the last pin (the pins one read
for replay evidence only, each bounded RPC read keeping its own pin and deadline; under the majority option each
later read asks for the same agreeing group, by CLI-RPC-0005), else
they are read again under
the replay policy before any coverage advances; a newer block that does not hold the older block's
runs as its prefix restarts the read from position 0. A run of deliveries is dropped only when every trial the
accepted registry list requires has been made on it; the list is read before the trials and again at the last
pin, and a version that appeared in between gets its trials on whole pages in order, whatever matched before. The
final pass (those words, the scanned UA's registry list, each list's tail since the pin before, one page per completion
entry in it, and each registry rotation list's tail since the pin before with the words it names and their parts,
[PKR-0006](2026-12-23-pqz-pool-key-refresh.md#PKR-0006)) is bounded by what the chain appended in one pin's life.
**Progress is not judged (owner 2026-12-23; this replaces "the outstanding work under it has not shrunk over three
consecutive pins" and its numbers):** a source counts as failed only by a failed call, a timeout or a contradicting
answer at a pin it still serves (PKR-0003; a lost pin fails no source), or by a length below its own cursor. A read
takes at most B pins (default 16; controller call 2026-12-23, the owner may override), a lost pin counted. On a failure
the next source of the list is then taken, with the restart and evidence rules above (the move drops the read's missing
marks), and with none left the scan ends by `EndpointAllFailed`
([CLI-RPC-0004](../../clients/scaas-rpc.md#CLI-RPC-0004), `EndpointNoMajority` under the majority option,
[CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005)) with nothing committed. When the pins are spent, or no source
is left, the read keeps its checkpoint and the next scheduled scan resumes from it at the next source of PKR-0005's
round; a source failed wrongly or kept too long is a stated limit (2026-12-23-pqz-pool-key-refresh §6, point 4;
[ARCH-POS-0047](../../decisions/ARCH-POS-0047.md)).
**The open point is closed (2026-12-23; Codex W2-2):** [PQP-0092](#PQP-0092)'s **Which keys** reads a pending
obligation's keys by the registry's rotation lists ([PKR-0001 to
PKR-0007](2026-12-23-pqz-pool-key-refresh.md#PKR-0002)), so that part of the final pass is bounded by the appends. With
it: a scan commits without a part recorded missing (PKR-0005); "the registry records, accepted from the last pin only"
reads with PKR-0006's confirmed words and standing parts; the note states gain PKR-0005's waits; the scan's time may not
follow what the wallet owes (PKR-0002). The new pin,
its reads and the run's size do not depend on what the wallet holds. Memory is one run plus what **Kept** keeps
and the evidence records.

**Change (2026-12-22): a step that is owed and not yet signed.** A later step of a registry sequence (a first
receive: the dedicated version after version 1, the request after its version; `pqz_anon_publish_kem`'s
republication) is signed only once the record it waits for is final, with no row held (OPL-0001's Change of
2026-12-09); what tells the SDK after a lock or a restart that it is owed was not named (spec fix; owner: no, but
for the ruling below). **Kept** gains one **owed-step record** per such call, in PQP-0112's record form under the
UA's scope, with the content, the life and the tests of
[ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)'s Change of this day, family 2 and this pool's calls in
place of the Zether pool's: the group id, the call, the chain, the UA, each owed step's kind and named inputs and
the record it waits for; no signature, no built transaction, no key, no secret; no row and no state of the
lifecycle page; written with the first step's row, a step leaving it with its own row, deleted when none is left
or when a waited step ended with its record absent. It authorizes nothing. **After a restart, a new
confirmation** (owner 2026-12-22; owner: yes): after a wallet restart an owed step is confirmed again by the user
before it is signed; nothing of the record is signed or sent on its own. **What a restart is** (spec fix
2026-12-22; owner: no): a new process; the first confirmation is held in the memory of the process that took it
and never written, as ZAP-0078 states it. **An unlock within the session** (the writer's reading, not the owner's
ruling; owner: no, the owner may override): no restart; the step is signed at the unlock with no new
confirmation.

**Change (2026-12-27): nothing that a key decided decides a request** (controller calls; owner: no, the owner may
override; SPECIFIED; under [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) and
[CLI-UAL-0037](../../clients/ua-libraries.md#CLI-UAL-0037)'s Change of this day; the review of this pool's reads, its
rows 7 to 11 and the mechanism it calls `doubt`). (1) **A refusal after a key was used is final for that run** and is
never the ground for a request, in that run or a later one. A flag, a list or a checkpoint kept in the store that
changes what is asked next counts as a request: no scan is marked to start again, at position 0 or at another source,
because something of the wallet's did not read. (2) **A record or a blob that does not read is that line's own
state:** `waiting`, the name a matched line has already, with no amount and no balance, and no second name that tells
which check failed; an audit row has its unread result. **A kept received note whose public check fails in a later
scan is not deleted** (controller call 2026-12-27, one case more): it is shown `waiting`, without an amount. A note
that an earlier false source invented therefore waits too, until the user's own reread of (4), which starts from an
empty state; that limit is recorded here, and no text offers the reread for it. The scan goes on, commits, and its
checkpoint advances as for any reader. Only public words lead to asking again (a length, a version, a public key, a
missing key version, an op-14 proof checked before the key), and only where the check is made on every record of the
read alike: a public check of the records that this wallet holds or has just matched is a check after the key. (3)
**No second source for a blob.** A lying node is answered by the strict-majority option of
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md), whose comparison ends before a key is used; failover stays the
default, and under it one source can keep a payment unread until a reread. Where false words do read, the residual is
the source's ([CLI-UAL-0038](../../clients/ua-libraries.md#CLI-UAL-0038)). (4) **A full reread is the user's own
call,** `pqz_anon_replay` (built, UNAUDITED; the Zether pool's is `zether_anon_replay`): one call per pool scope, on
the wallet's spend handle. An auditor's next audit goes on from it, and an imported view handle has none. It drops
what a discarded checkpoint drops and reads every list from position 0 at one final block, with the requests of a
fresh wallet, whatever the store holds. It takes its source as any scan does, by the read policy, never "another than
last time": a source chosen after a refusal follows the outcome. Neither the SDK nor an app starts, schedules or
offers it from a line's state. **What it gives away:** its source sees that this reader read everything again, and a
source that served a word that did not read learns from it that it did not: one answer a reread. So a reread is no
remedy for a line that waits, since the same source gives the same words; the remedy is the majority option or another
list of sources, settings chosen with no regard to a line. A user who rereads at each refusal answers a lying source
once each time, and 288 answers recover a PQZ key: that is within the trust of CLI-UAL-0038, and no code may do it for
the user. (5) **`ua-rs`:** the public checks are a call that takes no key, whose failure may lead to a request; after
the key there is one refusal. (6) **Test,** per reader (a spend or full handle, each view handle, the audit, an
import): the requests of this run and of the next one are equal for a word that reads and for one that does not, each
word of a record and of a blob altered in turn. Mutants: the checkpoint held back after a refusal; a kept flag that
starts the next scan at 0; the public check made only on the wallet's own records.

<a id="PQP-0118"></a>**PQP-0118 — Quotes and gas rows.** A quote takes the chain profile's gas rows for the entry and the
variant of PQP-0120 (regular and state apart, [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)) by CLI-SDK-0009's gas-table
rule; with no measured row, CLI-SDK-0009's estimate rule (the app's figure and the margin), never a figure in SDK code,
the quote naming its source. **The row's key** (review X-7): a pool row is keyed by the entry and its `variant`, the
string of PQP-0120's columns for that entry in that table's order, each named by its value (e.g. `mtxPoolWithdraw` with
`A=1,C=0,L=1`), beside CLI-SDK-0009's key (a direct pool call takes its domain kind from the token and has no fresh-lane
part); the SDK picks the variant from `poolConfig()`, the verifier shape it read (§10) and the operation's own fields,
and a column it may not read without a read keyed by the destination takes the dearest row of the entry over that
column. The token's `hashMatrix` and, on a withdraw and a step A, the change's delivery (empty for a kept change,
populated for a `CREATOR` pass) are columns of PQP-0120 like the flags (Codex re-read of 2026-12-14, B-8): `poolConfig()` and the
operation's own fields give them, so the SDK reads both and never quotes a pass from the kept change's row. The key field is CLI-SDK-0009's format's to carry (a key outside the format is `GasFieldUnknown`), added with the
pool's gas rows. The fit checks before the first irreversible step (§10's pricing) compute the actual or budgeted
calldata floor and the standard side from the same rows, the proof budget and the authorization shape. An operation's
quote holds that same figure to the regular cap, and a hidden deposit's `pqzAuth` is priced as the second signature
its entry has checked, by the holder's kind on this chain (BUILT, UNAUDITED;
[CLI-SDK-0009](../../decisions/CLI-SDK-0009.md)'s Changes of 2026-12-27).

**Tests** (review P-9; as L3's PQP-0115 for its layer): each refusal of PQP-0116's last column has a negative that can
fail beside its positive control, and a killed mutant run through `scripts/mutant_guard.py`: `KemKeyNotOwn` (a
`kemPkHash` of another seed; the own one issued), `PayoutBundleNotCurrent` (a superseded version; the current one),
`AnonDepositUnavailable` and `AnonContinuationUnfit` (§10's pins), `AnonPayeeDepositUnfit` (a populated delivery over
2^24; the self-deposit under it), `AnonRequestForeign` (another token, another `chainUid`; the request's own),
`KemHashMismatch` (a request whose `kemPk` is one byte off its `kemPkHash`, for a deposit and for a passed change, and a
published record whose stored key is one byte off its stored hash; the matching key; and the published request's
own `kemPkHash`, ZAP-0054, owner 2026-12-13, on the fake chain's lying mode with a two-seed group payee holding
genuine family-2 records A and B for one version: a request naming key A served with key B's record refused by a
hidden and by a public deposit, zero sends, red before the check; the same request served with A's record paid, the
positive control; a request with `kemPkHash` zero paid on today's path with either record, the stated limit shown;
`pqz_anon_publish_request` filling the own key's hash by default and zero with the option), a published request for token A
refused when paying token B (`AnonRequestForeign`; owner 2026-12-02), a payment by UA alone reading the payee's
published request and key, `AnonBlockTooSmall`, `SubmitPathNone` (no gateway, submitter or payer configured: zero step-1 sends; the only path a native payer whose quote is over the cap: zero step-1 sends; one
configured), `HandoffMismatch` (another deposit, another leaf, another statement; the matching handoff), `ProofNotValid`
(a proof one byte over `max_proof_len`, a proof changed in one place; the valid one), `PayoutBundleRequired`,
`PayoutBundleMismatch`, the self-relay display (a self-relayed withdraw sent only after the confirmation that names the link; without it, zero
sends; through a gateway, no such row; owner 2026-12-02), `OpeningRefused` (PQP-0092's import checks; a matching opening merged), `AspListRefused` (a list that
does not rebuild a posted root, one over the caller's limit, one with a duplicate position; a matching list used),
`CustodyAttestationRefused` (on the attesting side a record of each role built by another member's seed, nothing signed, the own record attested; PQP-0090's vectors: an attestation naming another member, one bound to another record
digest, a role-3 attestation by a member other than the version's, one handed with that member's own role-2
attestation for the version while the cosigner kept another's, review R4-X-2; the attesting member shown; a cosigner
with no kept role-2 attestation shows the member as not verified and approves nothing), `AnonTierRefused` (on an incoming and on a full view handle: a withdraw, a step B
re-prove, a link, a ragequit, a deposit, step 2, a KEM publication, a full export from an incoming handle, and a
shared or another version's export from a per-version handle; the same calls on the spend handle, a per-version export
from a shared handle, and a request on each view handle, as positive controls), `KemVersionDedicated` (both directions,
for `pqz_anon_request` and for `pqz_anon_publish_request`: a request or a publication for another pool under a
dedicated version, one for the dedicated pool under another version; the dedicated pair issued and published as
control; review R4-X-3), `ViewKeyCheckUnconfirmed` (verdict P-1: an export with `o` replaced, the KEM material genuine and `check` recomputed, imports, its display's `check` differs from the one the export's row showed, and with no confirmation it issues zero requests and makes no export while its scan runs; the genuine export imported: zero requests before `pqz_anon_view_key_check_confirm`, one after; the confirm call given another value refused `Argument`, nothing kept; the confirmation still there after the profile is closed and reopened; a mutant that drops the gate is killed by the zero-requests case), `KemDedicationsUnconfirmed` (a wallet restored from the seed, the UA
with two versions: zero requests before `pqz_anon_dedications_confirm`, one after, an empty list accepted; a shared
view handle whose export names no dedication issues with no dedication confirm (its `check` confirmed), both versions shared and in its `knownVersions`; a version published after the
import stops the handle's issuing for that chain's pools until a new export is imported, the confirm call not lifting it (PQP-0126's second Change of 2026-12-14); on the original spend handle a version another
device of the seed published refused until confirmed there; reviews R2-Z-2, R3-S-1, R4-S-1), the confirm call's `Argument` (an entry that
contradicts a held one, a list with two versions for one pool of one chain, one with a version for two pools (of one
chain, and of two chains), 1,025
entries; each beside an accepted list; reviews R4-S-1, R4-U-1), `AnonRequestUnverified` (ZAP-0054's vectors: a
substituted `aK`, a substituted `kemPk` with its matching hash, a record signed by a key not hashing to the UA, a
version-0-tagged record of an `msig` whose current version is 1 served by one node, an `msig` never updated read from
fewer than three nodes (paid with three that agree), a MuSig2 payee read with only `Q`, a quorum needing an ERC-1271 member: zero sends; reviews R5-F-1, R5-U-1; a pointer-list length word above the kind's bound, refused with no piece read: review R7-C-1, controller call 106; a genuine version-0 record that landed before an `updateMsig`, read with
three agreeing nodes, paid, and one of three nodes serving a record signed by the retired version-0 slots outvoted,
the payment built from the majority's record: review R6-T-1, controller call 104; the honest read paid, and an
older genuine request served as the latest paid to the payee's own address, the residue; review R4-X-1), the late
dedication (owner 2026-12-02: the pool moves from version 1 to 2; the version-2 key misses the deliveries before the
point, the root key sees all, an old version-1 request still lands and is recovered by the root key; the pool's
published request republished under version 2 only after version 2's record is final and shown pending until it
lands, the notice and payment by UA using version 1 before and version 2 after (R3-X-3, R4-S-2)).
Repeat with only a signed version-1 request pending at dedication (R4-C-1). While republication is pending,
declined or unsuccessful, assert that the notice says no request is published and warns that anyone may land
the signed request. With accurate count-zero storage the payer gets `AnonRequestNone` with zero sends.
Separately, have one named node serve that genuine, unlanded request as latest with a matching count and
registered key for a single-signature payee. The payer verifies it and pays the payee's signed address.
Change only the served signature to an invalid one and require `AnonRequestUnverified` with zero sends.
With both requests signed at `seq = 0`, land each first in separate runs. On accurate reads the notice and
payment use the winning version. The registry can no longer accept the other signature.
Also test `AnonRequestNone` (a payment by UA to a token with none published, by a hidden
and by a public deposit: zero sends; the published one paid; review R4-X-3), the payment KEM at registration (owner 2026-12-02, ZAP-0054's vectors): the default registration carrying both families' version 1, one transaction where it fits ARCH-POS-0033's block share and `register` then `storePqzPop` then the `setPaymentKemKey` steps where it does not, a restart between the steps resumed from the entries and the proof kept in `sdk.state` (each write confirmed again, none sent on its own), both forms leaving the same state; on the cached path (no `mldsa65` precompile) an `mldsa65` registration with both families splitting by the regular cap on a 200 M block, both entries leaving (review R5-P-1); a registry without `paymentKemFamilies()` refused `RegistryReleaseUnsupported` with zero sends (review R6-X-1, controller call 98), and a `PaymentKemFamily` simulation refusal registered without the entries, with zero entries sent (review R5-S-1); a FROST registration by default carrying no entry, and its first receive showing the custody terms before the group signs (review R5-X-3); switched off for one family, that family registered at its first payment request, the request issued only after the record landed, and on a view handle refused (`AnonTierRefused`, zero sends); a UA registered from a registration blob read back with no entry, repaired at its first receive (review R7-X-1, controller call 108); a registration front-run without its entries repaired by `setPaymentKemKey`, `AnonExitUnfit`, `NO_FITTING_PATH` and `RECIPIENT_UNVERIFIED` (PQP-0097, PQP-0098).
Each "zero sends" is asserted on a counting gateway and a counting RPC list. With them: §10's lying-node pin (review
P-5), PQP-0101's result bounds, PQP-0104's handoff bounds and PQP-0092's
pointer bound (a node serving a delivery record one byte longer than PQP-0081's: refused before parsing and the read
failed over; the right length accepted) (review P-6), the pending exclusion of PQP-0092 (Codex B-15, C-3; `poolAssocStep() = 2`: a pending
deposit excluded with no epoch change: its completion, in a later read, inserts no leaf, the page holding it reread
at that read's block, the honest node kept with no failover and no reread from 0 (a reader that skips the reread at a
completion fails it); shown excluded by the first read 86,400 s after the last sweep and by no read before it, or at
its completion when that comes first; the cost (Codex L3L4 round 2, P-12), on a counting RPC list: three records
left pending on three pages and fifty incremental reads inside one day with no completion: zero `poolDeposits` calls
behind the cursor; one completion among them, of a fourth record (another depositor's, on a page of its own; Codex re-read of 2026-12-14, B-11): one page; the first read past the day:
three pages, once (a reader that rereads every pending page at every read fails the count); the
exclusion of an inserted leaf, a new `assocEpoch`, as the other case), the issuance history of PQP-0117 (Codex C-11:
the next `k` after a restart one above the highest issued; after a restore from the seed one above the highest `k`
found in the accepted deliveries and the published requests, the stated reissue of a never-paid `k` shown), the terminal facts of PQP-0116 (a `CREATOR`
withdraw consumed by the depositor's ragequit shown revoked, never landed; a withdraw past its block bound shown expired,
never cancelled), the relayer failover of PQP-0093 (the first relayer refusing: a second build bound to the second
relayer, both attempts shown live until one lands), and the committed-fee state of PQP-0093 (every quote above `feeB`:
the state named, the recipient's own send of step B with `relayer = 0` offered after the display, never sent unasked).
With them (Codex review of 2026-12-12): an `msig` depositor's pending step 1 restored after a rotation of its PQZ key:
completed with the vault entry of the record's version, shown pending with the missing key version named without it
(A-2); two devices withdrawing one `CREATOR` `β = 1` note, equal amount and fees, two recipients: one landed, the other
consumed; two competing ragequits likewise (B-1); an ASP post read back after more than 30 later posts: consumed, never
landed (E-5); a passed change's opening resent after the payer's restart and the payee's later rotation, sealed to the
request's custody version (C-12); a restart between the seal and the landing: the check made from the kept hash (D-4); a
replacement opening validated at a position a reorganisation then reuses: not shown after the replay (E-6).
With them (Codex re-read of 2026-12-14): the proof's roots at the head (B-3): 30 association inserts between the final block and the
head under `CHAIN_DERIVED`, the withdraw built with the head's association root and admitted (red when it takes the
final block's: `UnknownAspRoot`), the note's shown state unchanged; under `NAMED_ASP` 30 posts in that gap and the
head's newest list handed: proved against it, its notes' states still the final block's, the list handed to
`pqz_anon_scan` and the proof made by `pqz_anon_withdraw` with no list input (fix re-read P-4; red when the scan
drops a list outside the final block's ring), and a list in neither ring `AspListRefused`; a later
proof under one approval (the Zether fix re-read's Z-1, checked here): a `CREATOR` pass confirmed once for a list of two
relayers at one fee, the first refusing, in two cases (re-read 3, P-9): (i) between the attempts the caller's
copy of the request changed (`kemPk` with its matching `kemPkHash`, then `k` alone): the second build is made from
the kept request and sent, the changed copy never read; (ii) the request handed to the proving call replaced the
same two ways at that call's input, the confirmed terms unchanged: `Argument`, no second proof and zero sends,
each; both cases again after a stale root; the unchanged request built for the second relayer (the control); a
mutant that takes the request again from the caller for the second build killed by case (i); a head with another
`assocEpoch`: no proof built before the next final read; the window's states (B-4): a newer list that does not
rebuild its root beside a verified older list that includes the label: "spendable using an older root" with its
warning, never "no verified witness"; the export's `KemDedicationsUnconfirmed` (B-1, C-2): a wallet restored from
the seed, the UA with two versions, exports no view key of any tier before `pqz_anon_dedications_confirm`; after an
empty confirmation the shared export carries no entry (the control); after a confirmation of T → 2 it carries that
entry and its import refuses T under version 1; a mutant that drops the export's gate killed by the first case; a stale
store (fix re-read P-1): device A's store knows version 1, device B of the same seed publishes version 2 dedicated
to T, and A, with no scan in between, is asked for a shared and for a full export: each refused
`KemDedicationsUnconfirmed`, the version read in the recorded requests; after A confirms T → 2 the export carries
that entry and its import refuses U under version 2 (red when the gate reads the store alone: the export is made, with no entry for T; fix re-read 4, P-13); a per-version export of version 1 on the same store made with no version
read (the control); a mutant that skips the export's read killed by the refusals; the handle's fail-closed read
(fix re-read 3, P-7; owner 2026-12-14, controller call 297), each case for a shared and for a full key: the default
wallet (version 1 shared, no dedication) exports zero entries and `knownVersions` = {1}, and its import issues on
chains A and B, which both list version 1 alone (the positive control); device B of the same seed publishes
version 2, dedicated to T, on chain B alone, final before device A's export, whose read is of chain A: the bytes
import on both chains, the handle issues on A, and on B every request is refused `KemDedicationsUnconfirmed`, for T
and for U, under version 1 and under version 2, zero issued, no `k` taken (red under "taken as shared": U issued
under 2); B's import display and its scan show version 2 as unconfirmed, and a delivery under version 2 is still
found there (watching goes on); `pqz_anon_dedications_confirm` on that handle, with T → 2 and with an empty list, keeps nothing (its entries, its `knownVersions` and version 2's unconfirmed status as before; the same list on the spend handle added, the control) and leaves the refusal; a per-version handle of version 2 imported with no entry (watch-only), given the same T → 2, keeps none and still watches only, a request for T refused `KemVersionDedicated` (fix re-read 5, P-18); the full handle's own export of the shared incoming key, its read made on B, refused `KemDedicationsUnconfirmed`, no bytes, before and after that confirm call; a full handle whose import carried `knownVersions` = {1, 3}, version 3 on another chain alone, its read made on A, which lists version 1 alone, exports the shared incoming key with {1, 3}, byte for byte (the control, red when the list is rebuilt from the read; fix re-read 5, P-19; fix re-read 4, P-10, P-14); after A confirms
T → 2 and exports again, the new bytes (`knownVersions` = {1, 2}, the entry T → 2), imported and their `check`
confirmed, issue on B for T under 2 and for U under 1; a version published on A after the import refused the same
way from the issuance's read; a per-version handle with an entry for its pool issues on B with no version read (C-1
(b) unchanged); a `knownVersions` list out of order, one with a duplicate and one of 2,049 versions each refused
`Argument` at import, nothing kept, beside 2,048 ascending accepted; mutants `view-handle-issues-past-an-unknown-version`
(the check skipped), killed by B's refusals, and `export-drops-the-known-versions` (the list exported empty), killed by the positive control (version 1 unconfirmed, zero issued), `view-handle-confirm-keeps-entries` (the confirm call's entries added on a view handle), killed by the keeps-nothing case, and `view-handle-exports-past-an-unknown-version` (the full handle's export not refused), killed by the export's refusal on B; the
gas row's key (B-8): `mtxPoolWithdraw` and step A each quoted with a kept and with a passed change and at both
matrices, four keys and four rows each, regular and state apart, a pass never quoted from the kept change's row; a
`CREATOR` pass on an opening token scanned for the first time (A-2): the second `poolScan` call fed from the held
pages, the counting RPC list unchanged between the two calls; an imported replacement of an unreadable pass (A-3):
its label's depositor named and its exclusion checked from the returned deposit number, an unpassed delivery marked
unpassed, a spent one followed on a handle that returns the nullifier; a passed change whose request's `kemPk` and
`kemPkHash` were replaced after the confirmation (A-1): zero sends; a cosigner's kept role-2 attestation read back
after a restart over a plain `SecureStore` and used for the role-3 check (A-4); a store's step-1 request in JSON
and in ABI carried as the node's named job (C-6): `op.args.t` sent as `args.args`, accepted, its digest the signed
one.

**A per-version view handle's requests** (owner 2026-12-14; owner: yes; PQP-0126's Change of that day; Codex re-read
of 2026-12-14, C-1). Tests: a per-version view handle of version 2 whose bytes carry T → 2, its `check` confirmed,
issues a request for T (the positive control); the same handle refused `KemVersionDedicated` for a pool U its bytes
do not name, with no request, no `k` taken and no read made; a per-version handle of version 1 with no carried
entry, T dedicated to version 2 before the export, refused for T and for every other pool, its scan still showing
version 1's deliveries (the watch-only control); the shared incoming handle and the full handle of the same export
set issue for a pool of the shared version (the control that the refusal is the per-version handle's alone); the
import's display naming the pools the handle issues for, or "watches only", and, with a second version registered that its bytes do not name, showing no version as unconfirmed and no notice that issuing has stopped, the handle issuing for its pool (fix re-read 4, P-11); a mutant that skips the carried-entry
check killed by the second and third cases.
