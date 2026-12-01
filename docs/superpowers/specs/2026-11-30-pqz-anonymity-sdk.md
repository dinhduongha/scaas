# PQZ anonymity: the SDK layer

**Status:** SPECIFIED, except §20 (OPEN, not reviewed); nothing built; **UNAUDITED**. One layer of the PQZ anonymity
design, split by layer (owner 2026-12-01); the overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings, security, privacy, the vectors, the node and verifier-service requirements (§19) and the open
questions. Rule ids and section numbers are the design's, unchanged. PQZ ≠ Zether.

- **Consumes (the layer below):** [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md)'s derivations, proving, signing,
  sealing and assembly (PQP-112 … PQP-115); the [contract](2026-11-30-pqz-anonymity-contract.md)'s entries, views,
  ordered pages and errors (§6, PQP-42) through `scaas-rpc`, and its gas figures (§10); the
  [prover](2026-11-30-pqz-anonymity-prover.md)'s `max_proof_len` (§10); the node's job API and gateway (overview §19)
  and the verifier service's API (the verifier-service spec), as their client.
- **Offers (the layers above):** the calls of PQP-116 with their named refusals, the note states and records of
  PQP-117, quotes priced by PQP-118, events by subscription; the client behaviour of §20.
- **Build when:** the `ua-rs` layer is merged (PQP-107).

## 10. Gas: the SDK's pricing before sending (part of §10; SPECIFIED)

These items of §10 are the SDK's; the figures they read are the [contract file](2026-11-30-pqz-anonymity-contract.md)'s §10 and the gas rows of PQP-120.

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

  On `mtx*` the fee UA's signature and its framing are absent (≈ 3,392 B, ≈ 0.217 M at the floor, the difference of
  the historical rows), so a deposit for another owner there is ≈ 0.12 M under with the auditor [estimate]; an `msig`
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
  verifier, and the tree writes step 2 will make (the note insert, the first-insert frontier when the view shows an
  empty tree, and where `poolAssocStep() = 2` the full 66-slot association path), before it sends step 1. **The proof
  budget** (R3-1): a Ligero proof's length varies per build with the transcript's query indices, and the SDK learns
  `depositNo` and proves step 2 only after the debit, so no measured proof decides admission: every continuation is
  priced at the **verifier's maximum proof length** for its final relation at the token's set and `hashMatrix`, the
  bound the verifier itself enforces (`1 ≤ len(proof) ≤ max_proof_len(rel)`, the `pqzh_ligero` verifier's first
  check, `= max_len_exact`, from the relation's row count and the set's preset; the spike's `lig::max_len`), generated
  per `(relation, set, matrix)` into the vectors (§15); no proof the verifier accepts is longer, and the prover's
  output never is (its first attempt meets that limit by construction), so no retry policy is needed. Spike figures for
  `R_NOTE_IN`, L3, Cauchy matrix: 193,362 B at `n2048-kmax1024`, 206,248 B at `n2304-kmax4096`, 234,238 B at
  `n2560-kmax16384` (measured proofs 189,970 / 203,080 / 230,686 B) [computed, `lig::max_len` at the rows of
  `runs/2026-11-30-layouts.txt`]; the Poseidon2 matrix and the final relations take their own generated bounds. At
  those bounds, with the full step-2 ABI and a versioned flat `msig` verifier of `mldsa65` members, step-2 calldata is
  `772 + pad32(proof) + 3,520 × members` bytes (772 B of selector, struct, verdict, framing and version word; the proof
  padded to 32 B, so the bytes beside the raw proof differ per set; Codex R3-1, R4-8), and the calldata floor gives
  [computed]:

  | Set, Cauchy L3 | Maximum proof | Calldata-only ceiling (floor at it; one more) | Attainable quorum |
  |---|---:|---|---|
  | `n2048-kmax1024` | 193,362 B (+14 B padding) | 19 (16,720,792; 20: 16,946,072, over) | **16** (16,044,952): CTR-UA-44's 16 enabled slots bind first |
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
  `UARegistryRegLib._authBytes` (CTR-UA-44) is the registry's aggregate **budget**: it pairs sorted weights with sorted
  sizes and prices every classical and native signature at a 1,024 B allowance, so used as the encoding it refuses
  fitting verdicts (a versioned flat 16-of-16 EOA verdict on the measured 230,686 B `n2560-kmax16384` step-2 proof is
  16,073,624 at the floor by the budget and 15,123,352 by its actual ABI [computed, Codex R4-8]; the 26-of-26 example
  of the previous text exceeded CTR-UA-44's 16 enabled slots and was never a registrable verifier). Before the first
  irreversible step the SDK prices the **worst admissible signing list** of the token's current verifier
  (CTR-PQZ-28's kinds, one level: a nested `msig` is not an accepted verifier, so none is priced). **Admissible** is
  what the verdict's own check accepts (Codex R5-1): `PqzCore` calls `requireAuthorized(verifier,
  PURPOSE_PQZ_VERDICT, digest, sig)`, which for a registered `msig` runs `UARegistry._msig`, the ordinary transaction
  rule of [CTR-UA-07](../../contracts/accounts.md#CTR-UA-07): members at **enabled and accepted** slots in **strictly
  increasing** slot order, the accumulated weight **below the threshold before each member** (so before the last),
  the total **at least the threshold**, a member after the threshold refused; **no minimality** on this path (Codex
  R6-4: the registry's calls that do require the "every slot necessary" form, the stored portable signatures and
  `updateMsig`'s check over the stored structure, run `UARegistryCoreLib._msig` and follow the registry's own rules,
  [CTR-UA-07](../../contracts/accounts.md#CTR-UA-07), [CTR-UA-44](../../contracts/accounts.md#CTR-UA-44) and accounts.md's
  "Minimal form of a stored `msig` signature"; none of them authorizes a verdict). The R4 text applied that
  minimality and so under-priced. A verifier has at most 16 enabled slots (CTR-UA-44), so the SDK enumerates the
  subsets of its enabled and accepted slots at the pinned block (at most 2^16, each in slot order) and keeps those that
  predicate accepts. **For each admissible list** it builds the continuation's full transaction with that list's
  verdict (each member's 192 B head plus its signature rounded up to 32 B at the kind's length: `mldsa65` 3,309 B →
  3,520 B, 225,280 at the floor; `mldsa44` 2,420 B → 2,624 B; a native or `secp256k1` signature 65 B → 288 B; `p256`
  64 B → 256 B; `webauthn-p256` at its **committed bound**, below; plus the signing `msig`'s version tag word,
  CTR-UA-74) and computes both sides of that transaction: its **full calldata floor** and its **standard side**, the
  intrinsic gas plus that list's own standard calldata charge plus the execution, signature verification included (the
  ML-DSA precompile or, without it, the Solidity verifier, ≈ 5.81 M per `mldsa65` signature on the cached key
  [measured, CTR-UA-23]); only then does it take the maximum of each over the admissible lists (the two maxima may come
  from different lists) and checks each against 2^24 and the block. **The fixture** (threshold 8; eight EOAs of weight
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
  never three. **A `webauthn-p256` member** (R4-6): its assertion is variable (`authenticatorData`,
  `clientDataJSON`; `WebAuthnP256Verifier` accepts any canonical encoding), so it counts only at the maximum canonical
  encoded assertion length its **authenticated service descriptor** commits to (PQP-62, VS-15); a member whose
  descriptor commits to none is left out of every admissible list, so the SDK admits only when a supported quorum
  exists without it (never at the registry's 1,024 B allowance, which a 1,056 B canonical assertion exceeds).
  **Transport fit** (Codex R5-5, R6-3): before counting a signer (an `msig` member, or a single-key verifier), the SDK
  checks that at least one result path configured for it (its descriptor's endpoints, mailbox or stores, VS-34) carries
  its **largest framed response** in an encoding the client can select (VS-7: JSON or ABI). The response sized is the
  **outcome that signer returns** (VS-10, VS-7's `PqzVerifyResultWire`): for a single-key verifier `outcome =
  "verdict"`, the `pqzVerdict` and its full `UASig` (`pqzVerdictSig`: `keyData`, `signature`, `members`); for an
  `msig` member `outcome = "part"`, the `pqzVerdict` and its `MemberSig` (`index`, `members`, `sig`); each at the
  signer's maximum signature (the kind's length, or a WebAuthn signer's committed bound) and at the request's own field
  values (chain id, epoch, `verdictValidUntil`, the member's index), in that encoding, plus VS-34's `be32` length
  prefix, within the path's limit (VS-34's 64 KiB result bucket for a mailbox or store row). The SDK then sends its
  requests to that signer in an encoding that fits; a signer with no fitting path and encoding is left out of every
  admissible list, as above (a single-key verifier so fitting none leaves the token without a fitting verdict, the
  deposit refused before step 1 with zero sends). The single-key `verdict` carries the **full kind-specific `UASig`**
  (Codex R7-1, R8-4): a single-key verifier signs under `PURPOSE_PQZ_VERDICT`, checked by the verifier's kind
  (`UARegistry`'s kind dispatch): for a single-key `webauthn-p256` verifier the registry derives the UA from the
  supplied `keyData`, so empty `keyData` fails there and a `webauthn-p256` verdict carries the 96-byte
  `x ‖ y ‖ rpIdHash` ([accounts.md](../../contracts/accounts.md), derived kinds); a native EOA and registered `mldsa44`
  / `mldsa65` keys require `keyData` empty (an EOA is checked by address recovery, `UAStore.byCode`; registered ML-DSA
  keys are read from storage); a member's `part` signs under
  `PURPOSE_MEMBER` against its registered key, with no `keyData`. Every single-key size fixture first passes
  `requireAuthorized` (an `eth_call`). The two outcomes then differ at the boundary: with chain id 11155111, epoch
  1,000, ten-digit times, member index 0 and the JSON separators `", "` and `": "`, the framed sizes are [computed,
  Codex R7-1; the 32,448 B row at 2 B per signature byte in JSON, 1 B in ABI, the member figure as Codex R6-3]:

  | Assertion | Member JSON `part` | Single-key JSON `verdict` | Single-key ABI `verdict` |
  |---:|---:|---:|---:|
  | 32,288 B | 65,258 B | 65,473 B | 33,476 B |
  | 32,320 B | 65,322 B | **65,537 B** (over) | 33,508 B |
  | 32,416 B | 65,514 B | 65,729 B (over) | 33,604 B |
  | 32,448 B | **65,578 B** (over) | 65,793 B (over) | 33,636 B |

  (a 65,536 B signature: the single-key `verdict` 66,724 B framed in ABI, over in both encodings); the JSON byte counts
  depend on the serialization,
  which the build fixes from the verifier service's JSON form ([§19](2026-11-30-pqz-anonymity.md#PQP-95) D-V8) and regenerates. Every endpoint
  and store adapter takes both encodings (VS-7), so "a path in JSON" below is the same mailbox asked in JSON, not a
  mailbox that refuses ABI. JSON doubles a signature into hex: a
  32,768 B canonical assertion is 65,536 hex characters before the result's other fields and the prefix, so it does not
  fit a JSON mailbox result, while the same part in ABI does (at the `n2048-kmax1024` maximum step-2 proof, a versioned
  flat `msig` with that one member is 14,549,912 at the floor [computed, Codex R5-5], so the calldata alone would have
  counted it); a 65,536 B assertion fits neither encoding once framed. The node
  and the SDK check each verdict part against its own member's bound **before assembly** (a longer part is unusable:
  dropped, another member asked), then the assembled verdict, then the **final encoded transaction** with that verdict
  against 2^24 and the block before every broadcast (PQP-94): a whole-verdict check alone would let an oversized
  WebAuthn part pass inside room priced for a heavier alternative member. Pins: a weighted quorum; a versioned `msig`;
  the fixture above admitted at `n2560-kmax16384` where the earlier rule refused it: the **pre-funding budget test**
  asserts its worst list, seven EOAs followed by one `mldsa65`, at **15,410,072** at the 234,238 B maximum proof (the
  admission figure, never a landed one; a proof padded to the budget is not a valid proof); the **landing test**
  assembles that list over a **valid** step-2 proof, asserts the floor from that transaction's actual encoded length
  (15,182,744 at the measured 230,686 B proof [computed, Codex R6-5]; another valid proof's length moves it), checks
  `requireAuthorized` accepts it and lands it on the SCaaS testnet's profile (EIP-7825's 2^24 cap, its block gas limit)
  on a local Nethermind node, which enforces the cap where forge and anvil skip it by default, with the ML-DSA
  precompile (the 16-slot verifier registers there: its eight-signer registration worst is at most 8 × 400,000 +
  8 × 45,000 + 3,500 = 3,563,500 against the 12,000,000 budget [computed]); on the **software profile** (the Solidity
  `mldsa65` verifier, ≈ 5.81 M, CTR-UA-23) that verifier is **refused at registration**, pinned: its eight weight-1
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
  `max(floor, standard) ≤ 2^24` and `regular + state ≤` that profile's block gas limit (EIP-8037, ARCH-POS-33)
  (Codex R6-5, R7-2, R8-3); and an additional
  signature after the threshold (eight EOAs then one `mldsa65`; one `mldsa65` then an EOA) refused by it; the
  cap-crossing verifier refused before step 1 with zero sends, and the same members with the heavy one at slot 0
  admitted as its positive control; a flat 16-of-16 EOA verdict on the measured 230,686 B proof priced by its ABI (not
  `_authBytes`), its floor asserted at 15,123,352 (16,073,624 by the budget, both below 2^24) and landing; a
  `webauthn-p256` member's part at its committed bound used, and one at the next canonical
  encoded length above it (32 B longer) dropped before assembly with no broadcast; a member with no committed bound
  admitted only through a quorum without it; transport, each on one mailbox asked first in JSON, then in ABI (VS-7):
  an `msig` member at a 32,416 B committed bound counted with its requests in JSON (framed `part` 65,514 B), at the
  next canonical length (32,448 B, 32 B longer) not counted in JSON (65,578 B) and counted in ABI (its requests sent in
  ABI); a **single-key** `webauthn-p256` verifier sized as its `verdict` with its full `UASig` (the 96-byte `keyData`;
  each fixture verdict accepted by `requireAuthorized`), at a 32,320 B bound not counted in JSON (65,537 B, one byte
  over, though its `part`-shaped size would fit) and selected in ABI (33,508 B), the deposit admitted with its requests
  in ABI, and at 32,288 B counted in JSON (65,473 B) (Codex R7-1); and a 65,536 B bound counted in neither encoding as a
  member (admitted only through a quorum without it, else refused before step 1 with zero sends) nor as a single-key
  verifier (66,724 B framed in ABI; refused before step 1 with zero sends). The ragequits, which are exits rather
  than continuations, are priced with the depositor's key class and the quorum when chosen. Routes known unfit
  [estimate, ≈ 0.21 M per `mldsa65` verdict signature at the floor; the build prices the budget and the shape as
  above]: at `n2560-kmax16384` step B on an opening `OFFCHAIN` token is ≈ 16.47 M with one `mldsa65` verdict
  signature, ≈ 16.68 M with two and ≈ 16.89 M with three (over), so such a token's hidden withdraw is refused there
  from three signatures (a public withdraw instead: the owner's Q7 restriction); the link there is ≈ 16.05 M plus
  ≈ 0.21 M per signature (≈ 16.68 M at three, over from four); at the design set step B on an opening token is
  ≈ 14.48 M plus 0.21 M per signature (over from eleven) and the link ≈ 14.3 M (over from twelve); these rows use
  measured proofs and move to the generated bounds in the build. A verifier change after the first spend
  (`pqzSetVerifier` raising the quorum) can push a committed step 2, step B or link over: **§18 Q9 = (a), a stated
  limit**: the obligation stays in state and waits until the issuer sets a quorum that fits (PQP-28, PQP-94).

## 14. SDK and wallet (part of §14; SPECIFIED)

<a id="PQP-91"></a>**PQP-91 — The hidden deposit as one operation.** The SDK prices step 2 first (§10's continuations at
the verifier's maximum proof length, Codex R2-1, R3-1: a step 2 that would not fit refuses the operation with zero
sends, and the wallet has shown the token's deposit availability before funding), then sends step 1, waits for its
receipt, reads `depositNo` from `poolDepositAt(ua, i)`, proves step 2, records its `proofHash` with the statement
(PQP-94's handoff check) and sends it (itself or through any relayer; step 2 is unsigned); a failure of step 2 is retried with no deadline (on `OFFCHAIN` a quorum raised over the cap after
step 1 is waited out without broadcasts, §18 Q9 = (a), PQP-94; an expired verdict is renewed over the same proof,
which is re-proved only when the step-2 struct expired or a proof-bound input changed, Codex R3-8; the renewal's
request is the depositor's signer's, on the wallet side, PQP-63, so a step 2 waits for it as `POOL_REQUEST_AUTH` and
the depositor's wallet, on its next session, takes the retained request inputs from the job's submitter, checks them,
signs a fresh request over the same proof and returns it to that submitter, which attaches it to the waiting job,
PQP-94's submitter handoff, a proof it has no record of verified locally first; a fresh install recovers the credit from the seed and state but cannot rebuild the old
proof's hash, and without a submitter holding the job proves step 2 afresh; Codex R4-7, R5-3, R5-4, R6-1, R7-3). **Recovery from
the seed and state alone** (ruling 2; review A-18), by
PQP-92's reads only (ordered whole pages and reads keyed by the wallet's own UA, Codex ALL-7): for each own deposit
(`poolDepositAt(ua, i)`, keyed by its own UA; its record from the `poolDeposits` pages) still `status = 1`, take its `sendCounter`, key version and salt,
re-derive `(r, e1, e2)` from `seed_enc` (CTR-PQZ-19, CTR-PQZ-23; on an opening token from its `seed_leg`), recover the
digits from `v_t − pk_poolᵀ r − e2 = Δ·d` (no decryption: the sink has no secret), **re-encrypt and compare with the
stored `(u, v_t)` byte for byte** (so a lying node cannot feed it another credit; review F-11), re-derive `ρ` from the
record's salt, `a` from `nk_0` or, for a deposit for another owner, from the creator memo of the deposit's delivery
record, check `C_11(C_7(a, ρ), β)` against the record's `commitment`, and send step 2. A test stops between the steps
and completes from a fresh install with the seed alone, **for a self-deposit and for a deposit to another owner** (review
F-4). **Note recovery** (Codex ALL-8): the starting points are every own deposit (`ρ` and `v` rebuilt: hidden from the
credit, public the denomination; the leaf checked in the leaf pages) **and every received note**, the authenticated
deliveries of PQP-92's scan, **spent or not**. Each note's line is followed locally: its `nf` (the mode's nullifier at
its leaf index) is matched in the `poolSpends` pages; a terminal spend (`kind` bit 7) or a ragequit ends the line;
otherwise the change leaf is `leaves[changeIndex]` with `v′ = v − w − fee − feeB − feeL` (`w` from the record, a hidden
payout's `w` from its blob by its re-derived randomness, or from `wMemo` in the two-step form; every fee the spend
carried) and the mode's change rule: `LINEAGE`, and a `CREATOR` change kept, owner `a`, `ρ′` from the spender's own
`poolSeed` over `nf ‖ salt` (PQP-90; the payee of a received note is that spender); a `CREATOR` note with `β = 1`, or a
change passed, `ρ′ = H_8(ρ)`, the passed change's owner `a′` from its creator memo (the creator's view). **Two
traversals** (Codex RR-10): the **spender's** wallet (it holds `nk` and its own `poolSeed`) takes `w` as above, a
hidden payout's from its blob by PQP-64's seed over the keys at the blob's recorded versions; the **creator's**
wallet, for a `CREATOR` line whose later spends are another owner's (a passed note and its successors, `β = 1`), uses
only what it holds: for each note of the line with secret `ρ_i` (`ρ_(i+1) = H_8(ρ_i)`), its nullifier `H_2(ρ_i)`
at its index, the spend's record gives `vMemo` and `salt`, the change value is `vMemo − (pad_0, pad_1)` with the pad
from `C_9(ρ_(i+1), nf; π + salt)` (PQP-33), and the change leaf `leaves[changeIndex]` is checked by rebuilding it with
the line's owner `a′` (its creator memo) and
`β = 1`; it never needs the spender's `w`, fees or seed. A line also ends at a zero change, but the spending wallet
keeps every unfinished obligation of a spend, zero change or not: a step A whose step B has not landed (`w` from
`wMemo`), a withdraw or step A whose link has not landed (its link proof rebuilt from `ρ_l`'s derivation, PQP-36),
each **re-proved and re-sent by the spending wallet only** (it alone holds their derivations) until it lands; the
creator's wallet shows them as the payee's pending spends. The recovery test (§15) restores an ordinary payee as well as
the depositor: a received note of 10, a withdraw of 3, the change of 7 found after a reinstall; and under `CREATOR`
fresh restores of both the creator's and the payee's wallets after the payee's hidden partial spend of a passed note,
the creator finding the change from `vMemo`, the payee re-proving its pending step B (RR-10).

<a id="PQP-92"></a>**PQP-92 — Delivery and scanning.** A payment request (off chain) carries ZAP-54's `(recipient UA,
family 2, payment KEM version, kemPkHash)` and the pool's own fields `(chainUid, token, k, a_k)` (and, only on a
request offering a hidden PQZ-account payout, the payout-key bundle below; PQP-90, Codex R5-6), `a_k` derived for that
token's hash instance (its set and `hashMatrix`, read from `poolConfig()`; Codex ALL-1: the two matrices give one `nk`
two different addresses, both canonical, so a note paid under the other instance fails the payee's leaf rebuild and,
a `LINEAGE` deposit for another owner having no ragequit, is lost); the payer's wallet shows both and refuses, before
step 1 or a public debit, a request whose `chainUid` or token is not the one it pays (the Zether anonymity spec's ZAP-55 rule); it
reads the key under ARCH-POS-15, refuses one whose `keccak256` is not `kemPkHash`, and encapsulates (PQP-81). **Reads** (review E-6, A-22): delivery records, leaves, roots,
deposit and nullifier records feed a decapsulation, an acceptance or a recovery, so they follow
[ARCH-POS-15](../../decisions.md#ARCH-POS-15)'s rule for reads that feed a decryption (named or default nodes, or
discovered nodes only under the majority option with at least three); leaves are downloaded in whole pages in order from
the wallet's last position (never the pages around its own index), the root recomputed and accepted only against a root
of `poolRoots()` read that way; one node per path build, failover between builds, never mixing pages of two nodes.
**Privacy** (Codex ALL-7; the Zether anonymity spec's ZAP-56 rule taken over): a node sees every read, and majority agreement
gives integrity, not query privacy; so a wallet's and the auditor's pool reads are whole ordered pages from position 0
or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings) plus reads
keyed by the reader's own UA (`poolDepositCount(ua)`, `poolDepositAt(ua, i)`, its PQZ account and its own PQZ key
records at the scopes of the tokens it uses, its payment KEM versions), which name only what the node already sees the
reader to be; never a read keyed by a nullifier, deposit
number, label, leaf or change index of its own notes (`poolNullifier`, `poolDeposit`, `poolStepA`, `poolLink`), never a
page chosen around its own position; matching is local. **The bytes behind the pages too** (Codex RR-7): a reader
fetches the bytes of **every** pointer of every page it scans (a step-1 credit's op blob, a hidden payout's blob, a
link ciphertext, a delivery record), in position order, whether or not it matches, never only the blobs of its own
matches, and caches each pointer's bytes (Codex R2-9; the cache rule below). **Which keys** (Codex R2-5, R3-4, R4-4):
not only the version but the UA is chosen by the pages, never by a match: for every page it scans, the reader fetches
the whole PQZ key-version list of **every UA the page names publicly as a hidden-payout recipient** (a ragequit's
depositor included), and of every auditor epoch's UA, and the key bytes of every `(ua, version)` those blobs record,
in position order on the same schedule as the page, matched or not; and, for every **pending** obligation the pages
show (a step-A record not consumed, a link record not landed), the **current** key record of the recipient it names
and of its epoch auditor at the token's scope (the version list, then the current version's key bytes and, on an
opening scope, its opening KEM key), at every incremental read while the obligation pends, matched or not, so a
restored spender re-proves a step B or a link after a rotation with no read keyed by its own match; and, at every
incremental read, the **current** key record of the token's **active auditor** at the token's scope (its version
list, the current version's key bytes and, on an opening scope, its opening KEM key), whether or not a blob or an
obligation names that version yet, so a build after an auditor rotation needs no build-time read (Codex R4-4); so the
key reads are a function of the pages and the token's configuration alone, and two wallets with different matches
over the same pages make the same reads. **A destination** (every proposed recipient of a hidden payout, **whether or
not** the scanned history names it: a recipient paid at version 1 may have rotated to version 2 with nothing pending,
Codex R4-4) is never looked up during a build: its payment request carries a **payout-key bundle** (Codex R3-4): the
key class and scope the token reads (`registry`, [CTR-UA-42](../../contracts/accounts.md#CTR-UA-42), on a `PRECOMPILE`
token; the `offchain-shared` or `offchain-token` scope of [CTR-UA-43](../../contracts/accounts.md#CTR-UA-43) on an
`OFFCHAIN` one), the record's `version`, the key bytes `pqzKey` and, on an opening scope, the opening KEM key `openKem`,
with the hashes exactly as the registry and `clientkeys` compute them (Codex R4-2): `pqzKeyHash =
keyHashOf(0x0142, pqzKey)` (`pqzKeyHashOf`: the `pqz-mlwe` group tag before the key, the registered hash of
CTR-UA-16, CTR-UA-42 and CTR-UA-43; never `keccak256(pqzKey)`), and `openKemHash = keccak256(openKem)` over the
canonical 1,601-byte key (`0x01 ‖ ek ‖ x25519`, CTR-UA-43) when the scoped record carries one, **zero** when it does
not (an `offchain-token` scope with the opening off; never the hash of empty bytes); a `registry` bundle (CTR-UA-42)
has no opening field, since that record signs none. The recipient's wallet issues its current version only, taken
from its own UA's current record and matched to it (PQP-90; never rebuilt from its seed, Codex R4-3); the payer checks
the chain word, the token and the scope against the token it pays, the key length against the set and both hashes
against the bytes, requires a bundle for a `(ua, version)` whose key it already holds from the pages to equal that
key, and builds with them: no read keyed by the destination until the job's submission, when the recipient becomes
public in `ctx` anyway; a cancelled build reads nothing keyed by it. The bundle's integrity is the request's (whoever
can change it can change the recipient UA it names); the chain binds it at landing: the statement takes the
recipient's current key at the scope from state (a stale or wrong `pqzKey` fails it, `StaleKeyVersion` on step B), the
`OFFCHAIN` verifier checks the key on its scoped record (PQP-62), and a wrong `openKem` under the right key would make
only the recipient's own opening unreadable (CTR-PQZ-40's contract checks lengths only), which the issuance match of
PQP-90 excludes for an honest issuer.
**A stale bundle** (the recipient rotated after issuing) costs nothing on the merged form (the node's simulation
refuses; nothing is spent), but on the **two-step** form step A spends the nullifier and commits the recipient before
step B reads its key, so it leaves a **recoverable pending payout**: the step-A record stays with no deadline, and the
spending wallet re-proves step B at the recipient's current version, which the pending-obligation reads above supply
(PQP-28's rotation path), never lost. **The cache** (Codex R3-5): every cached pointer's bytes and every cached key
record is an observation at a block, keyed by the chain and, for a key, by `(registry, scope, ua, version)` (one
`(ua, version)` names different keys at different scopes and registry generations), and carries the canonical
checkpoint it was learned under; when a checkpoint is discarded as no longer canonical (below), every entry learned
after the checkpoint the reader resumes from is dropped and fetched again on the replay (SSTORE2 writes by `CREATE`,
so a replacement branch can put other bytes at the same pointer, and a key version first published on an orphaned
branch can be another key on the canonical one); entries learned at or below a canonical checkpoint are kept, so a
reread of a canonical page fetches none of them again. A wallet never
calls a statement view (PQP-61) with its own note values (the SDK builds statements locally with the Rust builder;
the views serve relayers, verifiers and tests). Cost [estimate]: ≈ 14–19 KB per hidden deposit or hidden payout blob
without openings (§10's state figures at ≈ 1,530 gas per byte) and **≈ 30 KB on an opening token** (the design set's
op-1 blob with the auditor is 30,165 B [cited, `pq-zero-knowledge.md` CTR-PQZ-40's stored sizes]), so a first scan of
10^5 such entries reads ≈ 1.4–1.9 GB, or ≈ 3.0 GB on an opening token, plus ≈ 18 KB per distinct `(ua, version)` key
(the design set's `PK` bytes), then incremental. Building an entry reads nothing keyed either (a ragequit takes its
record and leaf from the pages it holds). **Checkpoints** (Codex ALL-12): a reader's checkpoint (its last position
per list) is bound to the block it was read at (number and hash) and to `assocEpoch` (under `NAMED_ASP`, `aspSeq`);
every incremental read runs at one block. The lists are append-only except fields that change in place behind a
cursor: a step 2 shows as its leaf in the leaf pages (the wallet computes the leaf of a pending deposit it opened), a
link or a step B as a new spend log entry (events 4, 5), an exclusion as a new `assocEpoch`, on which the reader rereads
the `poolDeposits` pages from 0 at one block, accepts them only when the association tree they give equals that
block's association root, and reclassifies every note it holds; and where `poolAssocStep() = 2` a step 2 inserts its
association leaf at its old `depositNo`, behind any cursor, with neither `assocEpoch` nor `depositCount` moving (Codex
RR-8), so the reader also follows the **completion log** (PQP-9, `poolCompletions` from its last position; Codex
R2-9): each entry names the `depositNo` whose step 2 landed, and the reader inserts `H_5(H_6(π; depositNo))` there
unless the record is `excluded`, so every reader advances by the same append-only list and never rereads from an old
pending position; at every incremental read it then compares the association tree it holds with that block's
association root, and a difference (a node that served inconsistent pages) discards the read and fails over to
another node, one full reread from 0 at one block as the last resort (controller call 39); a checkpoint whose
block is no longer canonical is
discarded and the reader resumes from its last canonical one, so a delivery reorganised to a reused position is read
again. An excluded note stays in the wallet with its exit, its depositor's ragequit where one exists, never silently
dropped. **Per record** from the last position: decapsulate with each own `pqz-pool` payment KEM version (every version of
`paymentKemVersions(ua, 2, …)`, PQP-80) and open under the record's anchor (PQP-81); take `(v, β, ρ, k, depositNo)` (the
record's `depositNo` for a deposit, the sealed one for a pass), rebuild the leaf with `a_k` and accept only
if it equals `leaves[leafIndex]`; a note whose nullifier is in the spend pages is followed to its change (PQP-91), never
shown at its old value. On an opening token a hidden deposit's record also passes **the payee's sink check** (Codex
ALL-5, RR-2, PQP-20): with the sealed `seedLeg` the wallet re-encrypts the step-1 credit's sink leg (`u`, `v_t` under
`pk_pool`) to the sealed `v`'s digits and compares byte for byte, and, exactly when the step-1 blob carries the auditor
leg, `v_a` under the auditor key at the recorded version and `O_a` (CTR-PQZ-40's deterministic opening); a `CREATOR`
pass of a hidden-deposit line runs the same check on the label's step-1 credit with the digits recovered from `v_t`
(Codex RR-3); a record that fails is dropped as any bad record. **A record of a
hidden deposit still `status = 1`** (Fable re-review R-6) precedes its leaf: the wallet checks `C_11(C_7(a_k, ρ), β)`
against the deposit record's `commitment` (from the deposit pages) at once, keeps the opened record with the deposit
number, and watches the leaf pages for the leaf it computes, then checks it as above (an incremental scan never drops a
pending deposit's record); **before showing** the note, check its deposit record in the pages it holds: not
`excluded` and, under `CHAIN_DERIVED` its label in the current association root, under `NAMED_ASP` PQP-38's
spendability, and show that the note's exit depends on that label (review E-12 (a)); a note that fails only this
label check is kept apart, not shown as money, with its exit (Codex ALL-12); a record that does not open or match
is dropped silently (≈ one hybrid decapsulation per record and version; 10^6 records ≈ 30–60 s of one core, then incremental
[estimate, research note §7.3]). The payer's SDK checks after landing that the record opens to the request's key (it
encapsulated itself) and **shows** a record the recipient reports unopenable; the resend is off chain, to the
request's custody version only, never the UA's latest version as such (ruling 8, PQP-39: no on-chain repair; Codex
R2-4, R3-3). **Importing a replacement opening** (the Zether anonymity spec's ZAP-54 rule taken over): the opening is
off-chain input, so the payee's wallet accepts it only against its locally scanned canonical pages: it rebuilds the
leaf with `a_k` of the sealed `k` and the UA and KEM version the request was issued under, requires it to equal
`leaves[leafIndex]` of this pool at the position named (for a hidden deposit still in the sink, first `C_11(C_7(a_k,
ρ), β)` against the deposit record's `commitment`, then the leaf once step 2 lands), runs the payee's sink check above
on an opening token, follows the note's spend status in the `poolSpends` pages (a spent note is followed to its change,
never shown at its old value), and merges by `(pool, leafIndex)` with what the scan and the vault already hold, before
any balance is shown; it keeps the opening in the device vault, outside seed-only recovery (a stated limit). Failures
stay local: dropped, no read keyed by the note, nothing sent back.

<a id="PQP-93"></a>**PQP-93 — Wallet.** Shows what each step reveals (§13) before signing; never sends a withdraw from the
user's own account (a relayer, any open node); on an `OFFCHAIN` token binds a relayer in every withdraw (its
`poolNoteOut` request is signed by the relayer, so the recipient need not link itself early; review E-14); uses the
newest root and one fee schedule; sets `β = 1` on a `CREATOR` deposit for another owner and writes the creator memo of
every delivery; **never changes an approved payment on `TreeFull`** (Codex ALL-9, the Zether anonymity spec's ZAP-69 rule): it confirms a full
tree from canonical state (`nextIndex + reservedLeaves = 2^32`, read under ARCH-POS-15), re-proves as terminal without
asking only an already-approved zero-change exit with identical terms whose approval showed that it lands as terminal
and marks the note exhausted, and returns `TreeFull` to the caller for every other spend (a full exit then needs a new
approval showing the payout `v − fee` and the output that vanishes); **shows a received `CREATOR` note as revocable** by
its label's depositor (named, from the deposit record)
until it has left the pool, never as settled money (review E-4); holds unrequested notes (a delivery to an address it
gave no request for) apart and never sweeps them with others, so a duster cannot link its payee's spends (review E-12
(b)); **computes the nullifier of every received note and does not show as money a note whose nullifier equals that of
any own note, spent or not** (only one of them can ever be spent; it keeps such a note apart and says why; review E-12
(c), restored in this form after Fable's re-review R-2, which showed the index alone did not make nullifiers unique);
keeps pool notes in the device vault.

## 20. Client behaviour toward the verifier service (OPEN, not reviewed)

<a id="PQP-96"></a>**PQP-96 — What a client does toward the verifier service.** **Status: OPEN, not reviewed in this
place.** Owner 2026-12-01 ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)): the node and the verifier service are
specified separately; the verifier-service spec
([2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md))
holds the service only, its API the wire protocol every client calls; the client, wallet, carrier and pool behaviour the
pool needs moved here as it stood at commit `3715f6081` ([PQP-97](#PQP-97) … [PQP-105](#PQP-105), each naming its former
`VS-n`, and the
sentences below). In this section `VS-n` names a rule of the verifier-service spec and `R<n>-<k>` a row of that spec's
Codex review. The node's own rules ([NODE-JOB-34](../../node/job-api.md#NODE-JOB-34) …
[NODE-JOB-36](../../node/job-api.md#NODE-JOB-36), [NODE-STO-11](../../node/store.md#NODE-STO-11)) do not carry these
rows' later changes (`NO_FITTING_PATH`, the fit before an attachment per digest); aligning the node's side is open.

**Client sentences moved out of service rules** (2026-12-01):

- from VS-4, the choice of `verdictValidUntil`: A client picks one `verdictValidUntil` inside every asked signer's
`validMaxSecs`, drawn at random among the multiples of 60 in `[expiresAt + 60, expiresAt + 600]` where those caps allow,
never a fixed offset of `expiresAt` (PQP-98's linkage); where those caps leave that range empty (a signer's
`validMaxSecs` of 60 s), it takes the largest multiple of 60 the caps allow at or above `expiresAt`, `verdictValidUntil
=
expiresAt` included (R1-20).
- from VS-10, the expected verdict: **the expected verdict**
(one rule for the SDK, the node and any relayer): the client rebuilds `PqzVerdict` from its own request (token, chain
id,
the `proofSystemId` by entry, the two hashes, the verifier and epoch it read, `verdictValidUntil`) and accepts a result
only if equal, if the signature verifies (`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)` by
`eth_call`, a part as §8) and, for a `webauthn-p256` signer, if its signature is within the `maxAssertionLen` of the
descriptor the client counted that signer with (VS-15, PQP-98; a longer one is dropped, as PQP-99 drops a part; R1-16).
The `proofSystemId` by entry (D-V13, pool PQP-61): the token's value `proofSystemId()` for every op outside the pool
(step 1 included), its `poolPsid()` for ops 8–14 (VS-3's map); a verdict built with the other id is refused by the
token (`PqzVerdictMismatch(2)`). A result whose epoch or verifier is not the one the client now reads is never an
answer (VS-11, PQP-105). Nothing in a result is trusted for having come from a store or an endpoint; an unsigned refusal
is a hint only (PQP-100).
- from VS-11, the client's action per answer (R1-10; `retryable` as the service answers it):

| Answer | `retryable` | The client's action |
|---|---|---|
| a valid verdict or part | — | used (VS-10, PQP-99); it wins over every refusal of the same key, whenever received |
| `202 pending` | — | fetch later by VS-11's key or `resultId(w)` (PQP-105) |
| `RATE_LIMITED`, `SUBJECT_THROTTLED`, `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `404 UNKNOWN_REQUEST` after the signer took the request | `true` | send the same request again, unchanged, after a back-off, while usable and before `expiresAt` (PQP-105) |
| `RESULT_TOO_LARGE` | `true` | send the same request again in the other encoding (PQP-98); sealed, its results come under that encoding's own `resultId(w, enc)` from the same `replyMaster` (VS-12; R2-8, R3-5) |
| `KEY_RECORD_FULL` (`503`, the verifier's own key-record capacity), `BODY_TIMEOUT` (`408`) | `true` | send the same request again, unchanged, after a back-off or to the signer's next endpoint (R2-6) |
| a chain-state refusal of steps 11 to 14, answered at once or fetched after a `202` (R3-2) | `true` | read the chain again; send the same request again once the client's own reads at a newer block no longer show the refused state; `EPOCH_MISMATCH` or `NOT_THIS_VERIFIER` with a changed configuration: a new request for the current verifier and epoch (PQP-105) |
| a refusal of steps 1 to 10 (`BAD_REQUEST`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `REQUEST_EXPIRED`, …) | `false` | never sent again unchanged: the request is wrong; a new request only after the client fixed what it built |
| `VERDICT_ZERO` | `false` | no new request over that proof to that signer; the client keeps fetching results of the key until `verdictValidUntil` (a valid part still wins, PQP-100) and never re-proves for this answer alone (PQP-104) |

- from VS-16, descriptors on the client: A client reads descriptors from at least two channels where it
has them and stores, per (chain, verifier, signer), every version it has seen whose signature verifies. Once a version
is in use the client never goes back to a lower one, even if the higher one is later not served
again. Two validly signed descriptors of one signer with the same `keyVersion` and different **typed digests** (a
re-signed,
byte-different signature over the same record is no conflict): that signer is refused `DESCRIPTOR_CONFLICT` until a
higher
version is in use. A client served only the old version keeps sealing to it until its
`validUntil` at most, and those envelopes are not opened after the grace.
- from VS-31, stores on the client: Per recipient a client puts the envelope into the stores both its own list and the
  recipient's
descriptor name (matched by `kind` and `url`), the first `store_fanout` reachable of them (default 2); none in common:
the
direct transport, else `NO_COMMON_STORE`. It fails over at `store_timeout_ms`. A client whose request is refused before
authentication (no store row, VS-31) sees no result, as for an envelope that does not open (VS-35),
and fails over to the direct transport, where it is answered. The client reads a writer's results from the stores it
wrote
that writer's envelope to and, except for a `disclose` request, from that writer's `arweave` stores.
- from VS-55: A client that dies may restart from its
request and `replyMaster`, kept as long as PQP-105 says (D-V12).
- from VS-5, VS-38, VS-39, VS-50 and VS-54 (Codex R11-18): The client seals JSON when it fits the largest bucket, else
  the binary form, else (a debit or a pool class) it sends the request unsealed on the direct transport only; a `disclose`
  request that fits in neither is refused by the client by name, `REQUEST_TOO_LARGE_FOR_SEAL`, with no unsealed fallback
  (owner Q10). A client polls `get(result, resultId(w))` every `poll_ms` until a valid verdict or part, or
  `verdictValidUntil`. A client puts only into stores its own list names (VS-31), so a store known only from a descriptor
  is never written by it. the SDK refuses such a put before sealing (`DISCLOSE_PERMANENT_STORE`), and and the client reads
  none there (VS-31) It may skip members until the expected weight reaches the threshold, and add more after a timeout.
  clients show the stored shape's members.

**Open items** (the verifier-service spec's Codex review rows in this section's text; none re-reviewed here):

| Row | Sev | Here | Item | State |
|---|---|---|---|---|
| R6-1 | P2 | PQP-98 | a signing list with a member the wallet cannot bound is not counted; none countable: zero step-1 sends | text as moved, not re-reviewed |
| R6-2 | P2 | PQP-98, PQP-104 | the node never sizes a request it does not hold; the carrier check sizes the actual bytes | text as moved, not re-reviewed |
| R7-1 | P2 | PQP-104 | the wallet signs only with a list PQP-98 counted | text as moved, not re-reviewed |
| R7-2 | P2 | PQP-98, PQP-104 | before an attachment unfit only when no request size could fit; after it the gas rule over the reached members | text as moved, not re-reviewed |
| R7-3 | P2 edge (build test) | PQP-104 | the carrier counts parts held for the same digest by distinct slot | text as moved, not re-reviewed |
| R8-1 | P2 | PQP-98 | before funding, the carrier rule at every path-limit level a counted request can fall in | text as moved, not re-reviewed |
| R8-2 | P2 edge (build test) | PQP-98 | the pre-attachment fit counts held parts of a still-usable digest | text as moved, not re-reviewed |
| R8-3 | P2 | PQP-104 | the counted-list rule only where the admission decision is held; a standalone or restored signer assembles from actual bytes | text as moved, not re-reviewed |
| R8-4 | P3 | pins | budget figures for worst-shape checks, the actual floor for a completion | text as moved, not re-reviewed |
| R9-1 | P2 | PQP-104, PQP-94 | a restored signer leaves transport and gas fit to the carrier and reuses the handed `verdictValidUntil` | text as moved, not re-reviewed |
| R9-2 | P2 edge (build test) | PQP-98 | the pre-attachment fit per digest: each still-usable one with its held slots and a fresh one with none | text as moved, not re-reviewed |
| R9-3 | P3 | pins | pre-funding pin 17,146,776 at the 206,248 B proof budget; 16,944,024 only for an actual-size check | text as moved, not re-reviewed |
| R10-1 | P2 substantive | PQP-104, PQP-94 | mandatory reuse of a handed `verdictValidUntil` repeats a digest the carrier refused; after a conclusive fit refusal another permitted deadline is needed | open, not fixed |
| R10-2 | P2 substantive | PQP-104, PQP-94 | a restored wallet gets no signing-list fallback after the carrier's fit refusal although another held admissible list would fit | open, not fixed |
| R10-3 | P2 edge (build test) | PQP-98 | the fresh-digest candidate counts only where a deadline VS-4 permits gives a digest other than the held ones | open, not fixed |

**Pins** (moved from VS-80; required build tests of the SDK and of a carrier, open):

- the anonymity spec's §15 swapped-id pair refused by the client's expected verdict (formerly VS-10);
- descriptor selection: a higher version whose `validFrom` is ahead stored and not used, then used from its `validFrom`;
- an `msig` assembly row (three parts out of order, threshold two, the expected `members` list) at version 0 and at
  version 1
  (the tag `0x0000000000000001`); a part after the threshold dropped; a part at a slot not accepted dropped; parts for
  two
  `verdictValidUntil` that never combine;
- a WebAuthn part one canonical length over its member's bound dropped before assembly (PQP-99);
- a depositor whose only signing list holds an unboundable ERC-1271 member: zero step-1
sends; the 1,024 B-bounded depositor's attachment accepted and dispatched by the node over the 256 KiB path, and an
attachment over every path refused with zero dispatches (R6-1, R6-2); a threshold-2 depositor with a foreign ERC-1271
member of weight 1 at slot 0 and an `mldsa65` of weight 2 at slot 1, both contributions in hand, only `[1]` counted:
the request carries `[1]` and is dispatched with no second signing round (R7-1); the pool's §10 cap-crossing verifier
(one EOA and seven light `mldsa65` of weight 1, a heavy `mldsa65` of weight 8, threshold 8) with only the heavy member's
path too small for the step-2 request: the SDK funds, the node takes the attachment (no `POOL_QUORUM_UNFIT` before it),
asks the eight reachable members and completes, and the same with that member reachable refused with zero dispatches
(R7-2): the worst-shape budget checks assert 16,651,160 and 16,858,008 at the 234,238 B proof budget, and the completion
asserts the floor of its actual encoded transaction over a valid proof (16,423,832 at the measured 230,686 B proof),
never the budget figure (pool §10; R8-4); nine weight-1 `mldsa65` verifier members on 512 KiB paths and a weight-9
`webauthn-p256` verifier member (`maxAssertionLen` 32,288 B) on a 256 KiB path, threshold 9, a depositor whose own
assertion puts its requests at 256 KiB (1,024 B) or 512 KiB (its 32,288 B bound): the SDK refuses before step 1 (the
256 KiB level reaches the WebAuthn verifier member: 17,146,776 at the 206,248 B proof budget, 369,560 over the
16,777,216 cap), zero sends (R8-1, R9-3); 16,944,024, that list at the measured 203,080 B proof, only in an actual-size
check; an `msig` disclosure with a supplied ERC-1271 contribution that fits a seal, signing a list it assembled from
actual bytes (R8-3); a fresh wallet with no store in common with the verifier and no endpoint, completing through the
handoff over a mailbox only the carrier shares with the verifier, and the two-of-two restart below completed this way
with the handed `verdictValidUntil`, the carrier holding A's part and dispatching to B only (R8-3, R9-1); a two-of-two
verifier, A's part persisted, a restart, a replacement
over the same digest whose path reaches only B: sent to B and assembled, and with only `verdictValidUntil` changed
refused `NO_FITTING_PATH` (R7-3, build test); the same with A having no request path at any size: no
`POOL_QUORUM_UNFIT`, the replacement accepted and sent to B only (R8-2, build test); a two-of-three verifier (A a
`webauthn-p256` member at slot 0, B and C EOAs), A's part held, after a restart only B and C with paths and a lane cap
admitting B+C but not A+B: no `POOL_QUORUM_UNFIT` (a fresh digest fits), the same-digest replacement refused
`NO_FITTING_PATH`, a fresh-digest one accepted for B+C (R9-2, build test);
- a two-member `mldsa65` + `webauthn-p256` depositor at
`n2304-kmax4096` whose bounded step-2 request crosses from the 256 KiB to the 512 KiB bucket only with a 32,288 B
assertion: with no fixed bound a 256 KiB-only path not counted (zero step-1 sends), with the wallet's own authenticator
bounded at 1,024 B counted, and a request signature over that bound never made (R5-1);
- request fit (R4-8): the same oversized debit counted on a fitting clear endpoint and refused on a store-only path; a
  depositor `msig` with an `slhdsa128s` member whose bounded step-2 request crosses a path's limit while its response
  fits: that path not counted, and with no other path zero step-1 sends;

<a id="PQP-97"></a>**PQP-97 (was VS-26) — Clients take a list; the reads that choose a recipient.** A client reaches a
verifier through the
descriptor's `endpoints`, asked in order (failover); the verdict needs no majority, being self-authenticating. **The
reads
that decide whom a request is sealed or sent to** (the token's `pqzVerifyConfig().verifier`, an `msig` verifier's
structure,
version and accepted slots, the token's stored verifier shape, and the `requireAuthorized` check of each descriptor) are
made at one block on one RPC policy
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): under failover only on nodes the client's operator trusts; with any
discovered node only under the strict-majority option with at least three nodes; and **for a `disclose` request always
under
the strict-majority option with at least three nodes**. A read that cannot meet its policy refuses on the client
(`RECIPIENT_UNVERIFIED`; nothing is sealed or sent). **The shape check** (R1-1): at that block the client recomputes the
verifier's shape as the token does (`PqzCore.verifierShape`, CTR-PQZ-28's frozen shape: a native id's code hash, a
derived
key's kind, an `msig`'s structure with each slot's accepted flag and each native member's code hash, from `kindOf`,
`msigOf`, `memberAccepted` and code hashes) and compares it with the token's stored `pqzVerifierShape` (read by
`eth_getStorageAt` at its pinned layout slot, `test/v2/layout/`); a difference means the token refuses every verdict
(`PqzVerifierChanged()`, VS-54), so it is `RECIPIENT_UNVERIFIED` and nothing is sealed or sent, to no member. So a
member
accepted after the verifier's assignment never receives a request, a disclosure's included. The other chain reads (the
verdict's check, a debit's statement view) follow ARCH-POS-15 with the client's RPC list. **A pool wallet never calls a
pool statement view** with its own note values: it builds the statement locally (pool PQP-92) and only the verifier, a
relayer or a test calls the views (R1-2).

<a id="PQP-98"></a>**PQP-98 (was the second half of VS-34) — Transport fit before a signer is counted** (D-V7, pool §10;
the SDK's and any relayer's rule). For each signer a
client would count (a single-key verifier, or an `msig` member), it sizes the **outcome that signer returns** at the
request's own field values (chain id, epoch, `verdictValidUntil`, the member's index): a single-key verifier's
`verdict` with its full kind-specific `UASig` (VS-10: a `webauthn-p256` key's 96-byte `keyData` included), a member's
`part` (`MemberSig`, no `keyData`); each at the signer's longest signature (its kind's length, or a WebAuthn signer's
`maxAssertionLen`, VS-15); in JSON by VS-10's fixed form and in ABI by VS-7's types; plus the `be32` prefix. A signer
counts only where at least one path the client can use carries both ways in one encoding the client then sends its
request in (every path takes both, VS-7): the request in the form it travels there (a clear direct `POST` within VS-5's
body limit; a sealed one, on a store or a sealed direct `POST`, padded and sealed by VS-32 and VS-33, within VS-36 and
the backend's own limits, e.g. a chain backend's transaction, VS-40; R3-7) and that framed result within 64 KiB.
**Before the request exists** (the SDK before a deposit's step 1) its size is taken from above: the relation's
`MAX_PROOF` (the pool's generated `max_proof_len(relation, set, matrix)` where the pool gives one), the statement length
of its `(op, opTag)` at the set, `op.args` at the entry's largest form, the authorization at the largest of the
subject's admissible signing lists (`UARegistry._msig`'s predicate, PQP-99) with each member at its kind's longest
encoded signature (VS-5: an `slhdsa128s` member 7,856 B), in the chosen encoding with its framing (R4-1). A member whose
kind has no fixed length (a `webauthn-p256` member, a native ERC-1271 member, at any level) counts at the longest
signature the wallet's own signer for it can produce, a bound the wallet then never exceeds when it signs (PQP-104;
R5-1); a signing list with a member the wallet cannot bound (a foreign ERC-1271 contract) is not counted, as pool §10
leaves out a signer with no committed bound, and with no countable list the SDK refuses the deposit before step 1 with
zero sends (R6-1). A shorter request can reach more signers, so the SDK applies PQP-104's carrier rule (threshold and
worst
admissible list within the gas fit, over the signers reached) at every path-limit level any request of its counted lists
can fall in, from the shortest to the longest, and funds step 1 only when every such level fits (R8-1). The node never
sizes a request it does not hold: before an attachment it holds the job back as unfit
(NODE-JOB-34) only when no request size could fit at any digest a replacement could take, i.e. for every path limit
`L` among the verifier's members and for each digest (each still-usable one with the slots of parts it holds for it,
PQP-105, each slot once, R8-2; a fresh one with none, R9-2), the members whose results fit and whose request paths carry
at least `L`, with those slots, either cannot reach the threshold or put the worst admissible list over the gas fit; it
then sizes the request on the attachment's actual bytes and applies the full gas
rule to the members that request reaches (PQP-104's carrier checks; R6-2, R7-2). The actual bytes replace the bound once
they exist (R3-8). The path is one of the signer's endpoints, or a store both the signer's descriptor and the client's
own list
name (VS-31; R1-15, R2-9); a signer with no such path is not counted. Pins: the pool's §10 boundary rows (a member at a
32,416 B bound counted in JSON and at 32,448 B
only in ABI; a single-key `webauthn-p256` verifier at 32,288 B counted in JSON, at 32,320 B only in ABI; a 65,536 B
bound counted in neither), each figure regenerated from this JSON form and each fixture verdict accepted by
`requireAuthorized`.

<a id="PQP-99"></a>**PQP-99 (was VS-52) — Assembly by anyone.** A pure function (in `ua-rs`, used by the SDK; any
relayer or the node may
run the same): given the `msig`'s structure and version at a block and the parts for one `PqzVerdict`, keep the parts
whose
index is an accepted, enabled slot, whose signature is within its member's committed bound (a `webauthn-p256` member's
`maxAssertionLen`, VS-15; a part over it is dropped before assembly and another member asked, D-V6) and verifies, keep
one part per slot (a copy delivered on two paths counts once; R1-14), sort by index, take the shortest prefix whose
weight reaches the threshold, and build `UASig{keyData: "", signature: tag, members:
[parts]}` with `tag` the structure's version tag ([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74): empty at version
0,
else the version as 8 bytes big-endian). **The predicate** is the ordinary verdict check, `requireAuthorized` through
`UARegistry._msig` ([CTR-UA-07](../../contracts/accounts.md#CTR-UA-07)): members at enabled and accepted slots in
strictly
increasing slot order, the weight accumulated before the last member below the threshold, the total at least the
threshold, a member after the threshold refused, **no minimality** (the "every slot necessary" form belongs to stored
portable signatures and `updateMsig`, not to a verdict); the shortest index prefix reaching the threshold always meets
it. The earlier minimality instruction (pool review R4) is withdrawn. The assembler checks the result by `eth_call` of
`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, verdictDigest, sig)` before use. Parts made for different
`verdictValidUntil` never combine (different
digests).

<a id="PQP-100"></a>**PQP-100 (was VS-53) — Fewer than k; refusals.** No verdict exists; the op waits. Until
`verdictValidUntil` the client
may ask more members, or the same members on another endpoint or store, and keeps collecting parts as PQP-105 says,
after
`expiresAt` too (D-V9). After `verdictValidUntil` the parts are useless; the client sends a new request with a later
`verdictValidUntil` (a new key under VS-11, its authorization by class, PQP-104), and members re-check and re-sign. A
refusal carries no signature, so it is a hint: the client reads every row of a member's `resultId` (at most 4), keeps
reading until a valid part or `verdictValidUntil`, and a valid part always wins over a refusal; parts are never mixed
with
a refusal. A member that only refuses is reported by its code. **A refusal never makes a client re-prove** (D-V10): a
signer of a request checks the proof before it signs (PQP-104), and a client that receives `VERDICT_ZERO` from a
verifier
or a member does not discard its proof for that answer alone.

<a id="PQP-101"></a>**PQP-101 (was VS-70) — Clients.** The SDK builds the request from the op it is preparing (the
statement, the proof, the op's
`pqzAuth`, the token's config read through `scaas-rpc`), sends it to the verifiers before it hands the op to anyone,
keeps `replyMaster`, the request and its verified parts as PQP-105 says, picks endpoints and stores from descriptors and
its
configuration (VS-16, PQP-97, VS-31, VS-39), checks results (VS-10, PQP-98's transport fit) and assembles parts.
`ua-rs`, the
one signer, signs nothing new for a debit (its `pqzAuth` is the op's, after the proof under gas-8037's release); it
signs
`PqzVerifyRequest` for a pool deposit's step 2, a withdraw and a disclosure (one new purpose in its signing table),
after
PQP-104's check, seals envelopes (`seal`, BUILT), derives `replySecret`, `resultId` and `resultKey`, opens results,
encodes
and decodes both encodings, and runs the assembly of PQP-99. clientkeys gets the same functions for the vectors.

<a id="PQP-102"></a>**PQP-102 (was VS-71) — The node and relayers.** The node is specified separately in `docs/node/`
([ARCH-POS-35](../../decisions.md#ARCH-POS-35)); this is the client-side view of a relayer or the node as a caller of
the
service's API, as moved (OPEN): (a) its verdict fetch (NODE-JOB-22) moves to `POST /v1/pqz-verify`; for the requests it
authorizes with the job's own `pqzAuth` / `poolAuth` (a debit, step 1, a ragequit) and for its own `poolNoteOut`
requests
it builds the request from the job and chooses `verdictValidUntil` and `expiresAt` itself (VS-4); no new job field is
needed for a debit; **a step 2's (`poolNoteIn`) request is never the node's**: it dispatches the depositor's request,
handed to it by the job's submitter, with the depositor's `verdictValidUntil` and `expiresAt` (PQP-104; D-V14); (b) a
node may host the `http` mailbox of VS-42, or forward
direct requests, as a service of its own, holding no key; it then applies its own per-client limit, and a verifier may
list it
in `forwarders` to rate it apart from one client address (its subject quotas still apply); (c) a node or relayer dials
only
endpoints in its own configuration, or a descriptor's URLs through its SSRF guard
([admin-auth.md](../../node/admin-auth.md#mesh-peer-url)),
checked at every dial, with no redirects followed; the SDK too refuses a non-HTTPS URL and a redirect. A relayer may do
the
same. Neither signs a verdict. **One request signature is allowed:** for a pool withdraw whose context word names its
address as `relayer`, the key of that address (for the node: the lane key it named there) signs that request's
`PqzVerifyRequest` under `PURPOSE_PQZ_VERIFY_REQUEST` (owner Q1): typed, off chain, it authorizes nothing and gives the
key no
contract role. Before it signs, it makes PQP-104's check, running `pqz-offchain` on a withdraw's proof (its own check,
so it
never signs a junk proof a client handed it; the verifier still charges that subject's quota only after the proof check,
VS-24).

<a id="PQP-103"></a>**PQP-103 (was VS-72) — The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-31) the
verifier serves the pool's
PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, which carries no signature: its request
is
the depositor's `requestSig`, VS-3; D-V4), `poolNoteOut` (the withdraws, step A, step B and the link, `requestSig` by
the
struct's relayer or the recipient), `poolRagequit` (by its depositor signature, `poolAuth`); `transfer` covers the
deposit's step 1 (op 1 to the sink, `pqzAuth`). VS-3's map names each entry's op, class and statement view, VS-18 its
checks by entry. Their lengths and ids and the ragequit's typed struct come from the pool's spec, whose
`PqzPoolRagequitAuth`
binds `proofHash` (C15, VS-6); this spec applies every rule above. A request is never signed by the note's owner, whose
identity the pool hides.

<a id="PQP-104"></a>**PQP-104 (was VS-73) — Request authorization by class, and who renews it** (pool PQP-63, PQP-94;
D-V4, D-V10, D-V14).
A request's authorization is VS-3's. A **renewal** (a new request over the same statement and proof, PQP-105: a verdict
expired, its epoch or the verifier changed, or the request expired with none held) needs a fresh signature only where
the authorization binds the times:

| Class | A renewal's authorization | Its `verdictValidUntil`, `expiresAt` | Sent by |
|---|---|---|---|
| the debits (`transfer`, `burn`, `refresh`, `unwrap`; the pool's step 1), `poolRagequit` | the operation's own `pqzAuth` / `poolAuth`, unchanged, while the operation is unexpired (it binds the proof, not the times) | the requester's (VS-4) | whoever holds the operation: the SDK, a relayer, the node |
| `disclose` | a fresh `PqzVerifyRequest` by one of VS-3's subjects for its kind | the signer's | the signer (always sealed, VS-20) |
| `poolNoteOut` | a fresh `PqzVerifyRequest` by either authorized subject: the struct's `relayer` (for the node its lane key, PQP-102) or the recipient | the signer's | the signer, or whoever it hands the signed request to |
| `poolNoteIn` (step 2) | a fresh `PqzVerifyRequest` by the depositor's signer, on the wallet side only (its wallet or SDK, or a wallet process of an operator), never a relayer's or the node's key ([NODE-GEN-01](../../node/README.md#NODE-GEN-01)) | the depositor's | the depositor's signer, or the step-2 job's submitter it hands the request to |

**Before a `requestSig`** (C24) the signer checks what it signs: the statement equals the one its own builder rebuilds
from
the entry's struct (for step 2 a struct naming its own deposit and the leaf it re-derives, pool PQP-91), both hashes
recompute (VS-2), the verifier and epoch equal its own reads (ARCH-POS-15), the times follow VS-4's rule within every
signer it lists, the signature it makes stays within any bound it fixed for its own variable-length members when the
request's path was chosen, and, where it holds that admission decision (the SDK that funded a deposit), the signing
list it assembles is one PQP-98 counted: a contribution of a member outside every counted list is not used, so with
`[1]`
counted and `[0, 1]` not, the request carries `[1]` (PQP-98; R5-1, R7-1); a signer with no admission record instead
assembles an admissible list from the contributions it holds, preferring lists without a member whose length it cannot
bound (R8-3): a standalone disclosure, which it sends itself, one whose actual request fits a path to signers reaching
the threshold; a wallet restored through the pool's handoff (PQP-94) leaves the transport and gas fit to the carrier,
whose checks below run over the actual bytes with the parts it holds, and reuses a handed `verdictValidUntil` still
within VS-4's limits so that those parts count (R9-1); and the proof is known valid: its `proofHash` one it recorded
when it proved or verified that statement,
else it runs `pqz-offchain` on the proof against its rebuilt statement first. A proof that fails gets no signature and
the signer proves afresh where it can (a signed request spends the subject's quota at step 11; a refusal is never the
trigger, PQP-100).

**A carrier's checks** (a relayer or submitter dispatching a request whose times it did not choose, e.g. the node with
a depositor's request): before the first dispatch, at a block it reads, `verifier` and `pqzVerifierEpoch` equal the
token's current ones; both times are multiples of 60 and `now < expiresAt ≤ verdictValidUntil`; both are within VS-4's
limits of every signer it will ask (`expiresAt ≤ now + requestMaxSecs`, `verdictValidUntil ≤ now + validMaxSecs`, from
their descriptors); then the authentication VS-3 names for the class, with VS-3's subject (step 2's depositor read from
the deposit record): a `requestSig` over the `PqzVerifyRequest` rebuilt from the statement, proof and class it holds,
under `PURPOSE_PQZ_VERIFY_REQUEST`; a `pqzAuth` or `poolAuth` over the statement and proof as VS-3 checks it (an
`eth_call` either way); and the request, at its actual bytes, fits a path to each signer it will ask (PQP-98's request
side), else that signer is not asked; the signers it reaches, with the parts already held for the same verdict digest
(PQP-105, distinct slots counted once), must reach the threshold with their worst admissible list within the gas fit,
else the request is refused (R6-2, R7-2, R7-3). These are
steps 4, 10 and 12 run early, so a request every signer would refuse is not
dispatched; the carrier never signs, edits or relaxes the request (R1-7).

<a id="PQP-105"></a>**PQP-105 (was VS-74) — A request's lifetime: delivery, usability, expiry, held results.** One rule
for every client
(the SDK, a relayer, the node); a client that holds a verdict may use it whichever request produced it.

- **Delivery.** The client sends the request to each signer it asks (an endpoint, or a sealed row into a store) until
  that signer has taken it: `200`, `202`, or the store accepted the row. Each answer then takes VS-11's action: a
  retryable one (a `404 UNKNOWN_REQUEST` from a signer that had taken it, its restart having lost pending work, VS-23,
  included) sends the same request again while it is usable and before `expiresAt` (a repeat is idempotent, VS-22); a
  transport error fails over (PQP-97) under the same conditions. **On a store** a client cannot tell pending work from
  lost
  work (a missing result row is `ROW_UNKNOWN` either way), and an identical row put again is answered `200` and skipped
  by the poller (VS-38); so every send again through a store (after a retryable refusal row, or where no result row of
  that signer has appeared within `store_resend_secs`, default 60, of its last put) is a fresh seal of the same request
  (new encapsulation, so a new `envelopeId`; the same
  `replySecret(w)`, so the same `resultId(w, enc)` for the same encoding), at most once per `store_resend_secs` and
  before `expiresAt` (R1-11, R2-7). A
  verifier answers it from VS-11's kept key without a second proof check.
- **Usable** while its `verifier` and `pqzVerifierEpoch` are the token's current ones (read at each new block the
  client reads) and either `now < expiresAt` or a verdict over it is held (a single verifier's verdict, or verified
  parts reaching the threshold, PQP-99) whose `validUntil` and epoch are current.
- **At `expiresAt` with no verdict held** dispatch stops (VS-4 refuses new work), but the client keeps its verified
  parts
  and keeps fetching delayed results by id (VS-21, within VS-23's retention) for the same verdict digest while that
  digest's `validUntil` and epoch are current, and assembles them with any later part over that digest (parts combine by
  digest, never by request: a replacement with the same `verdictValidUntil` asks for the same digest). Meanwhile it may
  send a replacement request (PQP-104 for its authorization). The first usable verdict, over the old digest or a
  replacement's, is used: no signature binds when a result was received (D-V9).
- **A held verdict that expires or whose epoch passes** ends the request's use; a new request follows (PQP-104).
- **A change of the token's verifier or epoch**, before the first result or after: the old `(verifier,
  pqzVerifierEpoch)`'s results and parts are
  discarded, never an answer to a request for the new one (VS-11, VS-22), and a request for the new one is sent.
- **What a client keeps** (D-V12): the request, its `replyMaster` (the input of every `resultId(w)` and `resultKey(w)`)
  and
  its verified parts, while a verdict over that request can still be used (its `validUntil` and epoch current), not only
  until `expiresAt`, also after a replacement request is sent and across the client's restart; then it drops them. The
  SDK keeps them in its wallet store, the node in its own ([NODE-STO-11](../../node/store.md#NODE-STO-11)).
- **Pins** (each a required build test of the SDK and of the node): a request expiring at 12:02 with `verdictValidUntil`
  12:10, the verifier unavailable until 12:03: no dispatch after 12:02, a replacement sent at 12:03 and answered; a
  verdict obtained at 12:01 used until 12:10; a two-member quorum both signing by 12:01, one part received before 12:02,
  the second fetched at 12:03 from the direct result endpoint, the verdict assembled with no new request signature; the
  same on a mailbox-only path with the client restarted between 12:02 and 12:03, the second part opened from the kept
  `replyMaster`; a signer answering `202`, restarting and answering `404 UNKNOWN_REQUEST` before `expiresAt`: the
  request
  sent again, one verdict; a verifier switch A (epoch 7) → B (epoch 8) at 12:01 before the first result: the late A
  result discarded, B's verdict used; D-V11's two service pins (VS-11, VS-22): the same proof, service and
  `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9) before the epoch-7 verdict's `validUntil`,
  answered with a fresh epoch-9 verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last,
  the epoch-9 verdict fetchable under its own key and the epoch-7 one never returned for it.

## 27. The SDK's calls, records and quotes (SPECIFIED)

<a id="PQP-116"></a>**PQP-116 — One call per step.** The calls live in the SDK's `confidential` module
([CLI-SDK-01](../../clients/scaas-sdk.md#CLI-SDK-01)), each an operation that is quoted, confirmed, written ahead and
sent ([CLI-SDK-09](../../clients/scaas-sdk.md#CLI-SDK-09)); a multi-transaction step is one operation that ends only
on chain facts ([CLI-SDK-18](../../clients/scaas-sdk.md#CLI-SDK-18)). Inputs are named fields; secrets stay in `ua-rs`
(PQP-112). The contract's errors reach the caller under their own names
([CLI-SDK-13](../../clients/scaas-sdk.md#CLI-SDK-13)); the SDK pre-checks nothing the contract enforces, and refuses on
its own, with zero sends, only what no contract can see (a continuation that would not fit, an off-chain request that
does not match):

| Step | Call | Inputs | Output | The SDK's own refusals |
|---|---|---|---|---|
| availability | `pqz_anon_availability` | token | available or not; the continuation that does not fit; the largest fitting quorum (§10) | — |
| payment request | `pqz_anon_request` | token, own UA, payment KEM version, `k`, whether it offers a hidden PQZ-account payout | the request's named fields (PQP-92), with the payout-key bundle when offered | `KemKeyNotOwn` (PQP-90's same-seed check), `PayoutBundleNotCurrent` |
| hidden deposit (step 1, then step 2) | `pqz_anon_deposit_hidden` | token, amount, payee (a request, or none for self), relay path | the deposit number and, once step 2 lands, the leaf index | `AnonDepositUnavailable` (step 2 or another continuation would not fit, §10), `AnonPayeeDepositUnfit` (the owner's Q7 restriction, §10), `AnonRequestForeign` (chain word or token, PQP-92), `KemHashMismatch`, `AnonBlockTooSmall` (§10's block rule) |
| step 2 alone (resume, recovery) | `pqz_anon_deposit_complete` | token, deposit number | the leaf index | none: it waits (PQP-91) |
| a submitter's handoff (PQP-94) | `pqz_anon_request_auth` | the retained request inputs | the five fields to attach | `HandoffMismatch` (another deposit, leaf or statement), `ProofNotValid` |
| public deposit | `pqz_anon_deposit_public` | token, denomination, payee | deposit number, leaf index | `AnonRequestForeign`, `KemHashMismatch` |
| withdraw (public, merged, two-step, linked; the form from `poolWithdrawForm()` and the link) | `pqz_anon_withdraw` | token, note, recipient, payout (a public amount, or a hidden credit with the recipient's request), relayer and fee schedule | one operation over its one to three transactions | `AnonContinuationUnfit` (§10), `PayoutBundleRequired` (a note-only request for a hidden payout, PQP-90), `PayoutBundleMismatch` (PQP-92), `TreeFull` returned as PQP-93 says |
| ragequit | `pqz_anon_ragequit` | token, note, payout (public or hidden) | operation | `AnonExitUnfit` (priced with the depositor's key class and the quorum, §10) |
| scanning | `pqz_anon_scan`, `pqz_anon_notes` | token | notes and their states (PQP-117) | — |
| a replacement opening | `pqz_anon_import_opening` (payee), `pqz_anon_resend_opening` (payer: the opening sealed to the request's custody version, PQP-39) | token, the opening or the delivery's position | the merged note; the bytes for any off-chain channel | `OpeningRefused` (local only, PQP-92) |
| payment KEM version | `pqz_anon_publish_kem` | own UA, version | operation (PQP-80) | — |
| issuer and ASP | `admin::pqz_anon_exclude`, `admin::pqz_anon_post_asp_root` | token, deposit number and `ref`; root | operation (direct, or the router's `mtxPqzPoolExclude`, CTR-GOV-34) | — |
| auditor | `pqz_anon_audit_scan`, `pqz_anon_audit_export`, `pqz_anon_audit_import` | token; the export | amounts, endpoints and links read; the three unread cases of PQP-36 | — |

<a id="PQP-117"></a>**PQP-117 — Records, scanning and reads.** **Kept** in the open profile's sealed store, never in
clear: each own deposit (deposit number, salt, step state, the step-2 proof's `proofHash` with its statement), each
note with its line (PQP-91), each pending obligation of a spend (a step A without step B, a withdraw or step A
without its link) with what re-proving needs, each verifier request with its `replyMaster` and verified parts while
usable (PQP-105), the auditor's verified link evidence (PQP-36), the checkpoints and caches of PQP-92, replacement
openings (the vault, outside seed-only recovery) and unrequested notes, apart. **Note states** shown by
`pqz_anon_notes`: spendable; pending (in the sink, waiting for step B or the link, waiting with a named node reason);
revocable (`CREATOR`, by the named depositor); excluded, or no verified witness, with its exit (PQP-38); unrequested;
a duplicate nullifier (PQP-93); exhausted (a terminal spend). **Reads** go through `scaas-rpc` with its node list
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): every read that feeds a decapsulation, an acceptance or a recovery under
the decryption-read rule ([CLI-SDK-10](../../clients/scaas-sdk.md#CLI-SDK-10), PQP-92), whole ordered pages and reads
keyed by the reader's own UA only; writes send the same signed bytes to every gateway chosen; verifier requests follow
§20. Events by subscription ([CLI-SDK-11](../../clients/scaas-sdk.md#CLI-SDK-11)): a deposit landed or completed, a
continuation pending or landed, a note received, revoked or excluded, a job waiting with its reason.

<a id="PQP-118"></a>**PQP-118 — Quotes and gas rows.** A quote takes the chain profile's gas rows for the entry and the
variant of PQP-120 (regular and state apart, [ARCH-POS-33](../../decisions.md#ARCH-POS-33)) by CLI-SDK-09's gas-table
rule; with no measured row, CLI-SDK-09's estimate rule (the app's figure and the margin), never a figure in SDK code,
the quote naming its source. The fit checks before the first irreversible step (§10's pricing) compute the actual or
budgeted calldata floor and the standard side from the same rows, the proof budget and the authorization shape.
